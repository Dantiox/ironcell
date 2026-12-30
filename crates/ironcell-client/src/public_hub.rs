// SPDX-License-Identifier: AGPL-3.0-only
//! Anonymous, bounded metadata-only Docker Hub connection. Never uses the
//! management client's credentials, proxies, TLS pins or redirect targets.
use anyhow::{bail, ensure, Context, Result};
use rustls::{pki_types::ServerName, ClientConfig, RootCertStore};
use serde::de::DeserializeOwned;
use std::{
    io::Read,
    net::{IpAddr, Ipv4Addr},
    path::Path,
    sync::Arc,
};
use tokio::net::{lookup_host, TcpStream};
use tokio_rustls::TlsConnector;

const HOST: &str = "hub.docker.com";
const MAX_PEM: u64 = 1024 * 1024;
const MAX_RESPONSE: usize = 128 * 1024;

#[derive(Debug)]
pub struct HubHttpStatus(pub u16);
impl std::fmt::Display for HubHttpStatus {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "public registry HTTP status {}", self.0)
    }
}
impl std::error::Error for HubHttpStatus {}

pub(super) fn public_ipv4(ip: IpAddr) -> bool {
    let IpAddr::V4(ip) = ip else {
        return false;
    };
    let [a, b, c, _] = ip.octets();
    // Conservative global-unicast IPv4 subset. No IPv6/mapped, local,
    // documentation, carrier NAT, benchmark, multicast or reserved ranges.
    !matches!(a, 0 | 10 | 127 | 224..=255)
        && !(a == 100 && (64..=127).contains(&b))
        && !(a == 169 && b == 254)
        && !(a == 172 && (16..=31).contains(&b))
        && !(a == 192 && ((b == 0 && matches!(c, 0 | 2)) || (b == 88 && c == 99) || b == 168))
        && !(a == 198 && (matches!(b, 18 | 19) || (b == 51 && c == 100)))
        && !(a == 203 && b == 0 && c == 113)
        && ip != Ipv4Addr::BROADCAST
}

fn allowed_path(path: &str) -> bool {
    path.len() <= 512
        && path.bytes().all(|b| (0x21..=0x7e).contains(&b))
        && !path.contains(['#', '\\'])
        && !path.split('/').any(|part| matches!(part, "." | ".."))
        && (path.starts_with("/v2/search/repositories/?query=")
            || (path.starts_with("/v2/namespaces/")
                && path.contains("/repositories/")
                && path.contains("/tags/")))
}

pub(super) fn tls_connector() -> Result<TlsConnector> {
    // OS CA bundle only, fixed distro paths. No environment override or
    // user-provided management certificates, trust pin or TLS bypass.
    let ca = [
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/certs/ca-certificates.crt",
    ]
    .into_iter()
    .map(Path::new)
    .find(|p| p.is_file())
    .context("system CA bundle missing")?;
    let mut raw = Vec::new();
    std::fs::File::open(ca)?
        .take(MAX_PEM + 1)
        .read_to_end(&mut raw)?;
    ensure!(
        (raw.len() as u64) <= MAX_PEM,
        "system CA bundle exceeds limit"
    );
    let mut roots = RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut std::io::Cursor::new(raw)) {
        roots.add(cert?)?;
    }
    ensure!(!roots.is_empty(), "system CA bundle empty");
    let cfg = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(cfg)))
}

pub async fn get_json<T: DeserializeOwned>(path: &str) -> Result<T> {
    ensure!(allowed_path(path), "invalid public metadata path");
    let tls = tls_connector()?;
    // Resolve only the fixed origin, filter addresses before connect and
    // connect to the vetted address directly to avoid DNS rebinding.
    let mut tcp = None;
    for addr in lookup_host((HOST, 443))
        .await?
        .take(32)
        .filter(|a| public_ipv4(a.ip()))
        .take(3)
    {
        if let Ok(Ok(stream)) =
            tokio::time::timeout(std::time::Duration::from_secs(2), TcpStream::connect(addr)).await
        {
            tcp = Some(stream);
            break;
        }
    }
    let tcp = tcp.context("public registry connection unavailable")?;
    let mut stream = tls.connect(ServerName::try_from(HOST)?, tcp).await?;
    let request = format!("GET {path} HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\nAccept: application/json\r\nUser-Agent: IronCell-public-discovery/1\r\n\r\n");
    let bytes = super::exchange(&mut stream, request.as_bytes(), b"", Some(MAX_RESPONSE)).await?;
    parse_json(&bytes)
}

pub(super) fn parse_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    ensure!(bytes.len() <= MAX_RESPONSE, "public response too large");
    let split = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .context("missing response headers")?;
    ensure!(split <= 16 * 1024, "public response headers too large");
    let headers = std::str::from_utf8(&bytes[..split])?;
    let mut lines = headers.split("\r\n");
    let mut status = lines
        .next()
        .context("missing response status")?
        .split_whitespace();
    ensure!(
        matches!(status.next(), Some("HTTP/1.1" | "HTTP/1.0")),
        "invalid HTTP version"
    );
    let status: u16 = status.next().context("missing status")?.parse()?;
    // Explicitly refuse every redirect; never inspect/follow Location.
    if status != 200 {
        return Err(HubHttpStatus(status).into());
    }
    let (mut length, mut chunked, mut json) = (None, false, false);
    let mut content_encoding = false;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .context("invalid public response header")?;
        let (name, value) = (name.to_ascii_lowercase(), value.trim());
        match name.as_str() {
            "content-length" => {
                ensure!(length.is_none(), "duplicate content length");
                length = Some(value.parse::<usize>()?);
            }
            "transfer-encoding" => {
                ensure!(
                    !chunked && value.eq_ignore_ascii_case("chunked"),
                    "unsupported transfer encoding"
                );
                chunked = true;
            }
            "content-type" => {
                ensure!(
                    !json
                        && value
                            .split(';')
                            .next()
                            .is_some_and(|x| x.trim().eq_ignore_ascii_case("application/json")),
                    "invalid JSON content type"
                );
                json = true;
            }
            "content-encoding" => {
                ensure!(
                    !content_encoding && value.eq_ignore_ascii_case("identity"),
                    "unsupported content encoding"
                );
                content_encoding = true;
            }
            _ => {}
        }
    }
    ensure!(
        json && !(length.is_some() && chunked),
        "ambiguous public response framing"
    );
    let raw = &bytes[split + 4..];
    let body = if chunked {
        chunks(raw)?
    } else {
        ensure!(length == Some(raw.len()), "invalid public response length");
        raw.to_vec()
    };
    Ok(serde_json::from_slice(&body)?)
}

pub(super) fn chunks(mut bytes: &[u8]) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let eol = bytes
            .windows(2)
            .position(|w| w == b"\r\n")
            .context("invalid chunk header")?;
        ensure!(eol > 0 && eol <= 16, "invalid chunk size");
        let text = std::str::from_utf8(&bytes[..eol])?;
        ensure!(
            text.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid chunk size"
        );
        let size = usize::from_str_radix(text, 16)?;
        bytes = &bytes[eol + 2..];
        if size == 0 {
            ensure!(bytes == b"\r\n", "unexpected trailing chunk data");
            return Ok(body);
        }
        let end = size.checked_add(2).context("chunk size overflow")?;
        if end > bytes.len() || &bytes[size..end] != b"\r\n" {
            bail!("truncated chunk");
        }
        body.extend_from_slice(&bytes[..size]);
        bytes = &bytes[end..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    #[test]
    fn rejects_non_public_addresses_and_unsafe_paths() {
        for ip in [
            "127.0.0.1",
            "0.1.2.3",
            "10.0.0.2",
            "100.64.1.2",
            "169.254.169.254",
            "172.16.0.1",
            "192.0.0.9",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.1.1.1",
            "255.255.255.255",
            "::1",
            "::ffff:8.8.8.8",
        ] {
            assert!(!public_ipv4(ip.parse().unwrap()), "{ip}");
        }
        assert!(public_ipv4("8.8.8.8".parse().unwrap()));
        assert!(allowed_path(
            "/v2/search/repositories/?query=nginx&page=1&page_size=20"
        ));
        assert!(!allowed_path("//127.0.0.1/x"));
        assert!(!allowed_path("/v2/namespaces/../repositories/x/tags/y"));
    }
    #[test]
    fn strict_status_framing_and_bound() {
        let good =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(parse_json::<Value>(good).unwrap(), serde_json::json!({}));
        let chunk = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n";
        assert!(parse_json::<Value>(chunk).is_ok());
        let redirect = b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(
            parse_json::<Value>(redirect)
                .unwrap_err()
                .downcast::<HubHttpStatus>()
                .unwrap()
                .0,
            302
        );
        for bad in [
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 3\r\n\r\n{}".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n{}\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
        ] { assert!(parse_json::<Value>(bad).is_err()); }
        assert!(parse_json::<Value>(&vec![0; MAX_RESPONSE + 1]).is_err());
    }
}

pub mod inspection;

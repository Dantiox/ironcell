// SPDX-License-Identifier: AGPL-3.0-only
//! Digest-verified metadata only. Never fetches layers or sends management credentials.
use super::{chunks, public_ipv4, tls_connector, HubHttpStatus};
use anyhow::{bail, ensure, Context, Result};
use rustls::pki_types::ServerName;
use serde::{
    de::{MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer,
};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::fmt;
use tokio::net::{lookup_host, TcpStream};

const AUTH: &str = "auth.docker.io";
const REGISTRY: &str = "registry-1.docker.io";
const CDN: &str = "production.cloudfront.docker.com";
const MAX_MANIFEST: usize = 256 * 1024;
const MAX_CONFIG: usize = 1024 * 1024;
const ACCEPT: &str = "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum VolumePolicy {
    NoneDeclared,
    Declared,
}
pub struct VerifiedConfig {
    pub config_digest: String,
    pub volumes: VolumePolicy,
}

// JSON maps must never silently discard duplicated keys. Reject ambiguous
// case-folded keys too, conservative for Go's case-insensitive struct decoder.
struct Strict(Value);
impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Strict;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("unambiguous JSON")
            }
            fn visit_bool<E: serde::de::Error>(self, x: bool) -> std::result::Result<Strict, E> {
                Ok(Strict(x.into()))
            }
            fn visit_i64<E: serde::de::Error>(self, x: i64) -> std::result::Result<Strict, E> {
                Ok(Strict(x.into()))
            }
            fn visit_u64<E: serde::de::Error>(self, x: u64) -> std::result::Result<Strict, E> {
                Ok(Strict(x.into()))
            }
            fn visit_f64<E: serde::de::Error>(self, x: f64) -> std::result::Result<Strict, E> {
                Ok(Strict(x.into()))
            }
            fn visit_str<E: serde::de::Error>(self, x: &str) -> std::result::Result<Strict, E> {
                Ok(Strict(x.into()))
            }
            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Strict, E> {
                Ok(Strict(Value::Null))
            }
            fn visit_none<E: serde::de::Error>(self) -> std::result::Result<Strict, E> {
                Ok(Strict(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut a: A,
            ) -> std::result::Result<Strict, A::Error> {
                let mut out = Vec::new();
                while let Some(Strict(value)) = a.next_element()? {
                    out.push(value);
                }
                Ok(Strict(Value::Array(out)))
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut a: A,
            ) -> std::result::Result<Strict, A::Error> {
                let mut out = Map::new();
                let mut keys = std::collections::BTreeSet::new();
                while let Some((key, Strict(value))) = a.next_entry::<String, Strict>()? {
                    if !key.is_ascii() || !keys.insert(key.to_ascii_lowercase()) {
                        return Err(serde::de::Error::custom("ambiguous JSON key"));
                    }
                    out.insert(key, value);
                }
                Ok(Strict(Value::Object(out)))
            }
        }
        d.deserialize_any(V)
    }
}
fn strict(bytes: &[u8]) -> Result<Value> {
    Ok(serde_json::from_slice::<Strict>(bytes)?.0)
}
fn field<'a>(v: &'a Value, key: &str) -> Result<Option<&'a Value>> {
    let map = v.as_object().context("expected JSON object")?;
    ensure!(
        !map.keys().any(|k| k != key && k.eq_ignore_ascii_case(key)),
        "noncanonical JSON key"
    );
    Ok(map.get(key))
}
fn required<'a>(v: &'a Value, key: &str) -> Result<&'a Value> {
    field(v, key)?.context("missing metadata field")
}
fn digest_ok(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(|x| {
        x.len() == 64
            && x.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}
fn verify(bytes: &[u8], digest: &str) -> Result<()> {
    ensure!(
        digest_ok(digest) && format!("sha256:{}", hex::encode(Sha256::digest(bytes))) == digest,
        "metadata digest mismatch"
    );
    Ok(())
}
fn repo_ok(s: &str) -> bool {
    s.split_once('/').is_some_and(|(a, b)| {
        [a, b].iter().all(|x| {
            !x.is_empty()
                && x.len() <= 128
                && x.as_bytes()[0].is_ascii_alphanumeric()
                && x.as_bytes()[x.len() - 1].is_ascii_alphanumeric()
                && x.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
                })
                && !x.contains("..")
        })
    })
}
struct Descriptor {
    digest: String,
    size: usize,
}
fn descriptor(v: &Value) -> Result<Descriptor> {
    ensure!(
        field(v, "urls")?.is_none() && field(v, "data")?.is_none(),
        "external or embedded descriptor"
    );
    let digest = required(v, "digest")?.as_str().context("invalid digest")?;
    let size = required(v, "size")?.as_u64().context("invalid size")?;
    ensure!(digest_ok(digest), "invalid digest");
    Ok(Descriptor {
        digest: digest.into(),
        size: usize::try_from(size)?,
    })
}
fn manifest(bytes: &[u8], digest: &str) -> Result<(Descriptor, usize)> {
    ensure!(bytes.len() <= MAX_MANIFEST, "manifest bound");
    verify(bytes, digest)?;
    let v = strict(bytes)?;
    ensure!(
        required(&v, "schemaVersion")?.as_u64() == Some(2),
        "unsupported schema"
    );
    ensure!(
        matches!(
            required(&v, "mediaType")?.as_str(),
            Some(
                "application/vnd.oci.image.manifest.v1+json"
                    | "application/vnd.docker.distribution.manifest.v2+json"
            )
        ),
        "not image manifest"
    );
    ensure!(
        field(&v, "artifactType")?.is_none() && field(&v, "subject")?.is_none(),
        "artifact manifest"
    );
    let c = required(&v, "config")?;
    ensure!(
        matches!(
            required(c, "mediaType")?.as_str(),
            Some(
                "application/vnd.oci.image.config.v1+json"
                    | "application/vnd.docker.container.image.v1+json"
            )
        ),
        "unsupported image config"
    );
    let c = descriptor(c)?;
    ensure!((1..=MAX_CONFIG).contains(&c.size), "config bound");
    let layers = required(&v, "layers")?
        .as_array()
        .context("missing layers")?;
    ensure!(layers.len() <= 512, "too many layers");
    for l in layers {
        descriptor(l)?;
        ensure!(
            matches!(
                required(l, "mediaType")?.as_str(),
                Some(
                    "application/vnd.oci.image.layer.v1.tar"
                        | "application/vnd.oci.image.layer.v1.tar+gzip"
                        | "application/vnd.oci.image.layer.v1.tar+zstd"
                        | "application/vnd.docker.image.rootfs.diff.tar.gzip"
                )
            ),
            "unsupported layer descriptor"
        );
    }
    Ok((c, layers.len()))
}
fn config(bytes: &[u8], desc: &Descriptor, layers: usize) -> Result<VerifiedConfig> {
    ensure!(
        bytes.len() == desc.size && desc.size <= MAX_CONFIG,
        "config size mismatch"
    );
    verify(bytes, &desc.digest)?;
    let v = strict(bytes)?;
    ensure!(
        required(&v, "os")?.as_str() == Some("linux")
            && required(&v, "architecture")?.as_str() == Some("amd64"),
        "unsupported platform"
    );
    ensure!(
        matches!(field(&v, "variant")?, None | Some(Value::Null))
            || field(&v, "variant")?.and_then(Value::as_str) == Some(""),
        "unsupported variant"
    );
    let root = required(&v, "rootfs")?;
    ensure!(
        required(root, "type")?.as_str() == Some("layers"),
        "unsupported rootfs"
    );
    let ids = required(root, "diff_ids")?
        .as_array()
        .context("missing diff ids")?;
    ensure!(
        ids.len() == layers && ids.iter().all(|x| x.as_str().is_some_and(digest_ok)),
        "invalid diff ids"
    );
    let c = required(&v, "config")?;
    let volumes = match field(c, "Volumes")? {
        None | Some(Value::Null) => VolumePolicy::NoneDeclared,
        Some(Value::Object(map)) if map.is_empty() => VolumePolicy::NoneDeclared,
        Some(Value::Object(_)) => VolumePolicy::Declared,
        _ => bail!("invalid volume declaration"),
    };
    Ok(VerifiedConfig {
        config_digest: desc.digest.clone(),
        volumes,
    })
}

struct Response {
    status: u16,
    body: Vec<u8>,
    location: Option<String>,
    digest: Option<String>,
    content_type: Option<String>,
}
fn response(raw: &[u8], max: usize) -> Result<Response> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .context("missing headers")?;
    ensure!(split <= 16 * 1024, "header bound");
    let mut lines = std::str::from_utf8(&raw[..split])?.split("\r\n");
    let mut status = lines.next().context("missing status")?.split_whitespace();
    ensure!(
        matches!(status.next(), Some("HTTP/1.1" | "HTTP/1.0")),
        "invalid HTTP version"
    );
    let status: u16 = status.next().context("missing status")?.parse()?;
    let mut length = None;
    let mut chunked = false;
    let mut encoding = false;
    let mut location = None;
    let mut digest = None;
    let mut content_type = None;
    for line in lines {
        let (key, value) = line.split_once(':').context("invalid header")?;
        let value = value.trim();
        ensure!(
            !value.bytes().any(|b| b < 32 || b == 127),
            "invalid header value"
        );
        match key.to_ascii_lowercase().as_str() {
            "content-length" => {
                ensure!(length.is_none(), "duplicate length");
                length = Some(value.parse::<usize>()?);
            }
            "transfer-encoding" => {
                ensure!(
                    !chunked && value.eq_ignore_ascii_case("chunked"),
                    "invalid transfer encoding"
                );
                chunked = true;
            }
            "content-encoding" => {
                ensure!(
                    !encoding && value.eq_ignore_ascii_case("identity"),
                    "invalid content encoding"
                );
                encoding = true;
            }
            "location" => {
                ensure!(location.is_none(), "duplicate location");
                location = Some(value.to_owned());
            }
            "docker-content-digest" => {
                ensure!(digest.is_none(), "duplicate digest");
                digest = Some(value.to_owned());
            }
            "content-type" => {
                ensure!(content_type.is_none(), "duplicate content type");
                content_type = Some(
                    value
                        .split(';')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_ascii_lowercase(),
                );
            }
            _ => {}
        }
    }
    ensure!(!(chunked && length.is_some()), "ambiguous framing");
    let data = &raw[split + 4..];
    let body = if chunked {
        chunks(data)?
    } else {
        ensure!(length == Some(data.len()), "invalid response length");
        data.to_vec()
    };
    ensure!(body.len() <= max, "body bound");
    Ok(Response {
        status,
        body,
        location,
        digest,
        content_type,
    })
}
fn redirect_path(location: &str) -> Result<&str> {
    let path = location
        .strip_prefix("https://production.cloudfront.docker.com/")
        .context("unapproved CDN redirect")?;
    ensure!(
        !path.is_empty()
            && path.len() <= 8192
            && path.bytes().all(|b| (0x21..=0x7e).contains(&b))
            && !path.contains(['#', '\\'])
            && !path.starts_with('/')
            && !path
                .split('?')
                .next()
                .unwrap_or("")
                .split('/')
                .any(|p| matches!(p, "." | "..")),
        "unsafe CDN path"
    );
    Ok(&location["https://production.cloudfront.docker.com".len()..])
}
fn request(host: &str, path: &str, accept: &str, bearer: Option<&str>) -> Result<String> {
    ensure!(
        matches!(host, AUTH | REGISTRY | CDN)
            && path.starts_with('/')
            && !path.starts_with("//")
            && path.bytes().all(|b| (0x21..=0x7e).contains(&b)),
        "invalid fixed request"
    );
    ensure!(
        bearer.is_none() || host == REGISTRY,
        "bearer cannot leave registry"
    );
    let auth = if let Some(token) = bearer {
        ensure!(
            !token.is_empty()
                && token.len() <= 8192
                && token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
            "invalid anonymous token"
        );
        format!("Authorization: Bearer {token}\r\n")
    } else {
        String::new()
    };
    Ok(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nAccept: {accept}\r\nAccept-Encoding: identity\r\nUser-Agent: IronCell-public-inspection/1\r\n{auth}\r\n"))
}
async fn get(
    host: &'static str,
    path: &str,
    accept: &str,
    bearer: Option<&str>,
    max: usize,
) -> Result<Response> {
    let req = request(host, path, accept, bearer)?;
    let tls = tls_connector()?;
    let mut tcp = None;
    for addr in lookup_host((host, 443))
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
    let mut stream = tls
        .connect(
            ServerName::try_from(host)?,
            tcp.context("registry connection unavailable")?,
        )
        .await?;
    let raw =
        super::super::exchange(&mut stream, req.as_bytes(), b"", Some(max + 32 * 1024)).await?;
    response(&raw, max)
}
fn ok(r: Response) -> Result<Response> {
    if r.status != 200 {
        return Err(HubHttpStatus(r.status).into());
    }
    ensure!(r.location.is_none(), "unexpected location");
    Ok(r)
}
fn header_digest(r: &Response, digest: &str) -> Result<()> {
    ensure!(
        r.digest.as_deref().is_none_or(|x| x == digest),
        "registry digest mismatch"
    );
    Ok(())
}
/// Public fixed-host metadata probe: no registry credentials, layer downloads,
/// trust/signature assertion or mutable tag lookup. Caller bounds total duration.
pub async fn inspect(repository: &str, digest: &str) -> Result<VerifiedConfig> {
    // All errors are reduced to a fixed local message at the API boundary.
    ensure!(
        repo_ok(repository) && digest_ok(digest),
        "invalid immutable registry reference"
    );
    let a = ok(get(
        AUTH,
        &format!("/token?service=registry.docker.io&scope=repository:{repository}:pull"),
        "application/json",
        None,
        16 * 1024,
    )
    .await?)?;
    ensure!(
        a.content_type.as_deref() == Some("application/json"),
        "unexpected token media type"
    );
    let a = strict(&a.body)?;
    let token = required(&a, "token")?
        .as_str()
        .context("missing anonymous token")?;
    let m = ok(get(
        REGISTRY,
        &format!("/v2/{repository}/manifests/{digest}"),
        ACCEPT,
        Some(token),
        MAX_MANIFEST,
    )
    .await?)?;
    ensure!(
        matches!(
            m.content_type.as_deref(),
            Some(
                "application/vnd.oci.image.manifest.v1+json"
                    | "application/vnd.docker.distribution.manifest.v2+json"
            )
        ),
        "unexpected manifest type"
    );
    header_digest(&m, digest)?;
    let (desc, layers) = manifest(&m.body, digest)?;
    let c = get(
        REGISTRY,
        &format!("/v2/{repository}/blobs/{}", desc.digest),
        "application/octet-stream",
        Some(token),
        MAX_CONFIG,
    )
    .await?;
    header_digest(&c, &desc.digest)?;
    let c = if c.status == 307 {
        let path = redirect_path(c.location.as_deref().context("missing CDN location")?)?;
        ok(get(CDN, path, "application/octet-stream", None, MAX_CONFIG).await?)?
    } else {
        ok(c)?
    };
    header_digest(&c, &desc.digest)?;
    config(&c.body, &desc, layers)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hash(bytes: &[u8]) -> String {
        format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
    }
    fn checked_config(bytes: &[u8]) -> Result<VerifiedConfig> {
        config(
            bytes,
            &Descriptor {
                digest: hash(bytes),
                size: bytes.len(),
            },
            0,
        )
    }
    #[test]
    fn config_policy_requires_canonical_no_volume_declaration() {
        for c in ["{}", r#"{"Volumes":null}"#, r#"{"Volumes":{}}"#] {
            let b = format!(
                r#"{{"os":"linux","architecture":"amd64","rootfs":{{"type":"layers","diff_ids":[]}},"config":{c}}}"#
            );
            assert!(matches!(
                checked_config(b.as_bytes()).unwrap().volumes,
                VolumePolicy::NoneDeclared
            ));
        }
        let declared=br#"{"os":"linux","architecture":"amd64","rootfs":{"type":"layers","diff_ids":[]},"config":{"Volumes":{"/data":{}}}}"#;
        assert!(matches!(
            checked_config(declared).unwrap().volumes,
            VolumePolicy::Declared
        ));
        for b in [
            br#"{"os":"linux","architecture":"amd64","rootfs":{"type":"layers","diff_ids":[]},"config":{"volumes":{"/data":{}}}}"#.as_slice(),
            br#"{"os":"linux","architecture":"amd64","rootfs":{"type":"layers","diff_ids":[]},"config":{"Volumes":{},"Volumes":{"/data":{}}}}"#,
            br#"{"os":"linux","architecture":"amd64","rootfs":{"type":"layers","diff_ids":[]},"config":{"Volumes":[]}}"#,
            br#"{"os":"linux","architecture":"arm64","rootfs":{"type":"layers","diff_ids":[]},"config":{}}"#,
            br#"{"os":"linux","architecture":"amd64","rootfs":{"type":"layers","diff_ids":[]}}"#,
        ] {assert!(checked_config(b).is_err());}
        assert!(config(
            declared,
            &Descriptor {
                digest: hash(b"tamper"),
                size: declared.len()
            },
            0
        )
        .is_err());
    }
    #[test]
    fn manifest_checks_exact_child_and_descriptor() {
        let c=br#"{"os":"linux","architecture":"amd64","rootfs":{"type":"layers","diff_ids":[]},"config":{}}"#;
        let mut m = serde_json::json!({"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",
            "config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":hash(c),"size":c.len()},"layers":[]});
        let bytes = serde_json::to_vec(&m).unwrap();
        let (desc, layers) = manifest(&bytes, &hash(&bytes)).unwrap();
        assert!(config(c, &desc, layers).is_ok());
        assert!(manifest(&bytes, &hash(b"other")).is_err());
        m["config"]["urls"] = serde_json::json!(["https://untrusted.invalid"]);
        let bytes = serde_json::to_vec(&m).unwrap();
        assert!(manifest(&bytes, &hash(&bytes)).is_err());
        m["mediaType"] = "application/vnd.oci.image.index.v1+json".into();
        let bytes = serde_json::to_vec(&m).unwrap();
        assert!(manifest(&bytes, &hash(&bytes)).is_err());
    }
    #[test]
    fn redirect_and_anonymous_bearer_are_fixed() {
        assert_eq!(
            redirect_path("https://production.cloudfront.docker.com/registry/foo?Signature=abc")
                .unwrap(),
            "/registry/foo?Signature=abc"
        );
        for bad in [
            "https://production.cloudfront.docker.com.evil.invalid/x",
            "https://production.cloudfront.docker.com@127.0.0.1/x",
            "http://production.cloudfront.docker.com/x",
            "https://production.cloudfront.docker.com//evil",
            "https://production.cloudfront.docker.com/x#fragment",
            "https://production.cloudfront.docker.com:443/x",
            "https://127.0.0.1/x",
        ] {
            assert!(redirect_path(bad).is_err());
        }
        assert!(request(CDN, "/x", "application/octet-stream", Some("jwt")).is_err());
        assert!(
            !request(CDN, "/x?Signature=x", "application/octet-stream", None)
                .unwrap()
                .contains("Authorization:")
        );
        assert!(request(REGISTRY, "/x", "application/json", Some("jwt\r\n")).is_err());
        assert!(request(REGISTRY, "/x", "application/json", Some("jwt"))
            .unwrap()
            .contains("Authorization: Bearer jwt"));
        assert!(response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}",
            8
        )
        .is_err());
        assert!(response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Encoding: gzip\r\n\r\n{}",
            8
        )
        .is_err());
        let r=response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nDocker-Content-Digest: sha256:incorrect\r\n\r\n{}",8).unwrap();
        assert!(header_digest(&r, &hash(b"{}")).is_err());
    }
    #[tokio::test]
    #[ignore = "explicit anonymous registry metadata-only probe, no layers"]
    async fn live_http_echo_config() {
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            inspect(
                "hashicorp/http-echo",
                "sha256:2c213d6c05a0f68adfe9c7fe1a78a314e5c4fee783e2ee8592d49f10d0c4513f",
            ),
        )
        .await;
        let Ok(Ok(value)) = result else {
            panic!("fixed public metadata inspection unavailable");
        };
        assert_eq!(
            value.config_digest,
            "sha256:04fa556e62bddac2a783622a3cccc35d6d5c599199eecf75b6b4f2bc76c8c825"
        );
        assert!(matches!(value.volumes, VolumePolicy::NoneDeclared));
    }
}

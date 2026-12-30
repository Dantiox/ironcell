// SPDX-License-Identifier: AGPL-3.0-only
//! Strict metadata-only OCI manifest retrieval for the fixed public Quay
//! and GHCR origins. No user URLs, private credentials, layer downloads or pull.
//! Separate exact config inspection permits only reviewed CDN redirects.
use anyhow::{ensure, Context, Result};
use rustls::pki_types::ServerName;
use sha2::{Digest, Sha256};
use tokio::net::{lookup_host, TcpStream};

mod config;
pub use config::VerifiedConfig;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PublicRegistry {
    Quay,
    Ghcr,
}
impl PublicRegistry {
    pub fn host(self) -> &'static str {
        match self {
            Self::Quay => "quay.io",
            Self::Ghcr => "ghcr.io",
        }
    }
}
const MAX_RESPONSE: usize = 128 * 1024;
pub const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
pub const DOCKER_INDEX: &str = "application/vnd.docker.distribution.manifest.list.v2+json";
pub const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub const DOCKER_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";

#[derive(Debug)]
pub struct RegistryHttpStatus(pub u16);
impl std::fmt::Display for RegistryHttpStatus {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "public registry HTTP status {}", self.0)
    }
}
impl std::error::Error for RegistryHttpStatus {}

#[derive(Debug)]
pub struct ManifestBytes {
    pub body: Vec<u8>,
    pub media_type: String,
    pub digest: String,
}
fn segment(value: &str, max: usize) -> bool {
    if value.is_empty() || value.len() > max {
        return false;
    }
    let mut previous_alnum = false;
    for b in value.bytes() {
        let alnum = b.is_ascii_lowercase() || b.is_ascii_digit();
        if !alnum && !(previous_alnum && matches!(b, b'.' | b'_' | b'-')) {
            return false;
        }
        previous_alnum = alnum;
    }
    previous_alnum
}
pub fn valid_repository(value: &str) -> bool {
    value
        .split_once('/')
        .is_some_and(|(namespace, repo)| segment(namespace, 64) && segment(repo, 128))
}
pub fn valid_tag(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}
pub fn valid_digest(digest: &str) -> bool {
    digest.strip_prefix("sha256:").is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

// Credential-bearing requests can only be constructed here, with a fixed
// provider enum and validated repository/ref. A Quay request never sends it.
pub(super) fn bearer_token_valid(token: &str) -> bool {
    if token.is_empty() || token.len() > 8192 {
        return false;
    }
    let value = token.trim_end_matches('=');
    !value.is_empty()
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
        })
}

async fn request_bytes(
    registry: PublicRegistry,
    path: &str,
    accept: &str,
    token: Option<&str>,
    bound: usize,
) -> Result<Vec<u8>> {
    ensure!(
        token.is_none()
            || (registry == PublicRegistry::Ghcr
                && path.starts_with("/v2/")
                && token.is_some_and(bearer_token_valid)),
        "invalid public registry credential scope"
    );
    request_host(registry.host(), path, accept, token, bound).await
}

// Only fixed registry hosts and a validated CDN target call this private primitive.
async fn request_host(
    host: &'static str,
    path: &str,
    accept: &str,
    token: Option<&str>,
    bound: usize,
) -> Result<Vec<u8>> {
    ensure!(
        token.is_none() || host == PublicRegistry::Ghcr.host(),
        "credential target refused"
    );
    let tls = super::public_hub::tls_connector()?;
    // Resolve only the fixed public origin; connect to a vetted address
    // directly with the unchanged host used as the TLS SNI and Host.
    let mut tcp = None;
    for addr in lookup_host((host, 443))
        .await?
        .take(32)
        .filter(|a| super::public_hub::public_ipv4(a.ip()))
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
    let mut stream = tls.connect(ServerName::try_from(host)?, tcp).await?;
    let mut request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nAccept: {accept}\r\nUser-Agent: IronCell-public-discovery/1\r\n");
    if let Some(token) = token {
        request.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    request.push_str("\r\n");
    super::exchange(&mut stream, request.as_bytes(), b"", Some(bound)).await
}

pub(super) async fn manifest_response(
    registry: PublicRegistry,
    repo: &str,
    reference: &str,
    token: Option<&str>,
) -> Result<Vec<u8>> {
    ensure!(
        valid_repository(repo) && (valid_tag(reference) || valid_digest(reference)),
        "invalid public registry manifest selector"
    );
    let path = format!("/v2/{repo}/manifests/{reference}");
    let accept = format!("{OCI_INDEX}, {DOCKER_INDEX}, {OCI_MANIFEST}, {DOCKER_MANIFEST}");
    request_bytes(registry, &path, &accept, token, MAX_RESPONSE).await
}

pub(super) async fn ghcr_token_response(repo: &str) -> Result<Vec<u8>> {
    ensure!(valid_repository(repo), "invalid GHCR public repository");
    let scope = repo.replace('/', "%2F");
    let path = format!("/token?service=ghcr.io&scope=repository%3A{scope}%3Apull");
    request_bytes(
        PublicRegistry::Ghcr,
        &path,
        "application/json",
        None,
        16 * 1024,
    )
    .await
}

/// Normalize only deliberately public ASCII search terms; never accepts
/// a URL, query parameter, arbitrary host or credentials.
pub fn normalize_search_query(value: &str) -> Option<String> {
    if value.len() > 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b'_' | b'-' | b'/'))
    {
        return None;
    }
    let normalized = value
        .split(' ')
        .filter(|x| !x.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    (normalized.len() >= 2
        && normalized.as_bytes().first()?.is_ascii_alphanumeric()
        && normalized.as_bytes().last()?.is_ascii_alphanumeric())
    .then_some(normalized)
}
fn search_path(query: &str, page: u8) -> Option<String> {
    if !(1..=5).contains(&page) || normalize_search_query(query).as_deref() != Some(query) {
        return None;
    }
    let encoded = query.replace(' ', "%20").replace('/', "%2F");
    Some(format!(
        "/api/v1/find/repositories?query={encoded}&page={page}&includeUsage=false"
    ))
}
/// Provider-specific public repository candidates; no Quay OAuth or
/// registry token, not an image-type assertion or OCI global catalog.
pub async fn search_repositories<T: serde::de::DeserializeOwned>(
    query: &str,
    page: u8,
) -> Result<T> {
    let path = search_path(query, page).context("invalid public Quay search")?;
    let response = request_bytes(
        PublicRegistry::Quay,
        &path,
        "application/json",
        None,
        MAX_RESPONSE,
    )
    .await?;
    super::public_hub::parse_json(&response)
}
pub async fn get_manifest(repo: &str, reference: &str) -> Result<ManifestBytes> {
    let bytes = manifest_response(PublicRegistry::Quay, repo, reference, None).await?;
    let manifest = parse_manifest(&bytes)?;
    if valid_digest(reference) {
        ensure!(
            manifest.digest == reference,
            "registry manifest differs from requested digest"
        );
    }
    Ok(manifest)
}
/// Exact digest selector only; caller separately establishes parent/platform
/// selection and authorization before any future install policy.
pub async fn inspect_exact(repo: &str, digest: &str) -> Result<VerifiedConfig> {
    ensure!(valid_digest(digest), "invalid exact config manifest digest");
    tokio::time::timeout(std::time::Duration::from_secs(16), async {
        let child = get_manifest(repo, digest).await?;
        config::inspect(PublicRegistry::Quay, repo, &child, None).await
    })
    .await
    .context("exact config lookup timeout")?
}
pub(super) async fn inspect_ghcr_config(
    repo: &str,
    child: &ManifestBytes,
    token: &str,
) -> Result<VerifiedConfig> {
    config::inspect(PublicRegistry::Ghcr, repo, child, Some(token)).await
}

pub(super) fn parse_manifest(bytes: &[u8]) -> Result<ManifestBytes> {
    ensure!(bytes.len() <= MAX_RESPONSE, "registry response too large");
    let split = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .context("missing response headers")?;
    ensure!(split <= 16 * 1024, "registry response headers too large");
    let mut lines = std::str::from_utf8(&bytes[..split])?.split("\r\n");
    let mut status = lines
        .next()
        .context("missing response status")?
        .split_whitespace();
    ensure!(
        matches!(status.next(), Some("HTTP/1.1" | "HTTP/1.0")),
        "invalid HTTP version"
    );
    let code = status.next().context("missing response status")?;
    ensure!(
        code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit()),
        "invalid HTTP status"
    );
    let code = code.parse::<u16>()?;
    // No redirect or authentication fallback, even if a public repository
    // becomes private or a proxy returns a credential challenge.
    if code != 200 {
        return Err(RegistryHttpStatus(code).into());
    }
    let (mut length, mut chunked, mut media_type, mut digest) = (None, false, None, None);
    let mut content_encoding = false;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .context("invalid registry response header")?;
        ensure!(
            !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "invalid header name"
        );
        let (name, value) = (name.to_ascii_lowercase(), value.trim());
        match name.as_str() {
            "content-length" => {
                ensure!(
                    length.is_none()
                        && !value.is_empty()
                        && value.bytes().all(|b| b.is_ascii_digit()),
                    "invalid content length"
                );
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
                ensure!(media_type.is_none(), "duplicate manifest media type");
                let value = value
                    .split(';')
                    .next()
                    .context("missing manifest type")?
                    .trim();
                ensure!(
                    matches!(
                        value,
                        OCI_INDEX | DOCKER_INDEX | OCI_MANIFEST | DOCKER_MANIFEST
                    ),
                    "unsupported manifest media type"
                );
                media_type = Some(value);
            }
            "docker-content-digest" => {
                ensure!(
                    digest.is_none() && valid_digest(value),
                    "invalid or duplicate manifest digest"
                );
                digest = Some(value);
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
    ensure!(!(length.is_some() && chunked), "ambiguous manifest framing");
    let raw = &bytes[split + 4..];
    let body = if chunked {
        super::public_hub::chunks(raw)?
    } else {
        ensure!(
            length == Some(raw.len()),
            "manifest content length mismatch"
        );
        raw.to_vec()
    };
    let expected = digest.context("missing registry manifest digest")?;
    let actual = format!("sha256:{}", hex::encode(Sha256::digest(&body)));
    ensure!(
        expected == actual,
        "manifest bytes do not match registry digest"
    );
    Ok(ManifestBytes {
        body,
        media_type: media_type.context("missing manifest type")?.to_owned(),
        digest: actual,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn response(body: &[u8], digest: &str, media: &str) -> Vec<u8> {
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: {media}\r\nDocker-Content-Digest: {digest}\r\n\r\n", body.len());
        [head.as_bytes(), body].concat()
    }
    #[test]
    fn exact_manifest_hash_status_and_framing() {
        let body = br#"{"schemaVersion":2}"#;
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(body)));
        let good = response(body, &digest, OCI_INDEX);
        let parsed = parse_manifest(&good).unwrap();
        assert_eq!(parsed.body, body);
        assert_eq!(parsed.digest, digest);
        assert_eq!(parsed.media_type, OCI_INDEX);
        assert!(parse_manifest(&response(
            body,
            &format!("sha256:{}", "a".repeat(64)),
            OCI_INDEX
        ))
        .is_err());
        assert!(parse_manifest(&response(body, &digest, "application/json")).is_err());
        let mut bad = good.clone();
        bad.push(b'\n');
        assert!(parse_manifest(&bad).is_err());
        let redirect =
            b"HTTP/1.1 302 Found\r\nLocation: https://example.com/\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(
            parse_manifest(redirect)
                .unwrap_err()
                .downcast::<RegistryHttpStatus>()
                .unwrap()
                .0,
            302
        );
        assert!(parse_manifest(&vec![0; MAX_RESPONSE + 1]).is_err());
    }
    #[test]
    fn exact_public_search_path_no_extra_query_or_provider() {
        assert_eq!(
            normalize_search_query(" Next  CLOUD "),
            Some("next cloud".into())
        );
        assert_eq!(search_path("prometheus/node exporter",2).as_deref(),
            Some("/api/v1/find/repositories?query=prometheus%2Fnode%20exporter&page=2&includeUsage=false"));
        for bad in [
            "https://quay.io",
            "nginx&scope=write",
            "x%20y",
            "/bad",
            "one\nnext",
            "x",
            "Nginx",
            "a  b",
        ] {
            assert!(search_path(bad, 1).is_none());
        }
        assert!(search_path("nginx", 0).is_none());
        assert!(search_path("nginx", 6).is_none());
    }
    #[test]
    fn canonical_selector_no_user_url_or_query() {
        assert!(valid_repository("prometheus/prometheus"));
        for bad in [
            "quay.io/prometheus/prometheus",
            "https://quay.io/prometheus/prometheus",
            "prometheus/../prometheus",
            "prometheus/abc?x",
            "prometheus/abc%2Fdef",
            "a//b",
            "a/b..c",
            "a/b#x",
        ] {
            assert!(!valid_repository(bad));
        }
        assert!(valid_tag("v3.5.0"));
        for bad in [
            "../latest",
            "https://example.com",
            "sha256:bad",
            "a?b",
            "a/b",
        ] {
            assert!(!valid_tag(bad));
        }
        assert!(valid_digest(&format!("sha256:{}", "a".repeat(64))));
        assert!(!valid_digest(&format!("sha256:{}", "A".repeat(64))));
    }
}

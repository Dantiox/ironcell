// SPDX-License-Identifier: AGPL-3.0-only
//! GHCR public-only metadata session. No account credentials or redirect
//! following in manifest lookup. The separate config lookup permits only fixed CDN hosts.
//! The anonymous token is scoped to one canonical repository
//! and exists only during this bounded resolution, in process memory.
use super::public_quay::{self, ManifestBytes, PublicRegistry, RegistryHttpStatus};
use anyhow::{ensure, Context, Result};
use serde::Deserialize;

const REALM: &str = "https://ghcr.io/token";
const SERVICE: &str = "ghcr.io";
const MAX_CHALLENGE: usize = 128 * 1024;
const MAX_TOKEN_RESPONSE: usize = 16 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenReply {
    token: String,
}

fn exact_challenge(value: &str, repo: &str) -> bool {
    let Some((scheme, rest)) = value.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("Bearer") || !public_quay::valid_repository(repo) {
        return false;
    }
    let required_scope = format!("repository:{repo}:pull");
    let (mut realm, mut service, mut scope) = (false, false, false);
    for part in rest.split(',') {
        let Some((key, value)) = part.trim().split_once('=') else {
            return false;
        };
        let Some(value) = value
            .trim()
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
        else {
            return false;
        };
        match key.trim() {
            "realm" if !realm && value == REALM => realm = true,
            "service" if !service && value == SERVICE => service = true,
            "scope" if !scope && value == required_scope => scope = true,
            _ => return false,
        }
    }
    realm && service && scope
}
fn validate_challenge(raw: &[u8], repo: &str) -> Result<()> {
    ensure!(
        raw.len() <= MAX_CHALLENGE,
        "GHCR challenge response exceeds bound"
    );
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .context("missing GHCR challenge headers")?;
    ensure!(split <= 16 * 1024, "GHCR challenge headers exceed bound");
    let mut lines = std::str::from_utf8(&raw[..split])?.split("\r\n");
    let mut status = lines
        .next()
        .context("missing GHCR challenge status")?
        .split_whitespace();
    ensure!(
        matches!(status.next(), Some("HTTP/1.1" | "HTTP/1.0")),
        "invalid GHCR challenge HTTP version"
    );
    let code = status.next().context("missing GHCR challenge status")?;
    ensure!(
        code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit()),
        "invalid GHCR challenge status"
    );
    let code = code.parse::<u16>()?;
    if code != 401 {
        return Err(RegistryHttpStatus(code).into());
    }
    let mut found = false;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .context("invalid GHCR challenge header")?;
        ensure!(
            !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "invalid GHCR header name"
        );
        if name.eq_ignore_ascii_case("www-authenticate") {
            ensure!(
                !found && exact_challenge(value.trim(), repo),
                "unexpected GHCR authentication challenge"
            );
            found = true;
        }
    }
    ensure!(found, "missing GHCR anonymous pull challenge");
    Ok(())
}
fn token_from_response(raw: &[u8]) -> Result<String> {
    ensure!(
        raw.len() <= MAX_TOKEN_RESPONSE,
        "GHCR token response exceeds bound"
    );
    let token = super::public_hub::parse_json::<TokenReply>(raw)?.token;
    ensure!(
        public_quay::bearer_token_valid(&token),
        "invalid GHCR anonymous token"
    );
    Ok(token)
}

// Intentionally no Debug/Serialize/Clone; only one bounded operation owns
// the opaque token. No cookie, credentials provider, or persistence/cache.
pub struct GhcrResolution {
    repository: String,
    token: String,
}
impl GhcrResolution {
    pub async fn parent(repo: &str, tag: &str) -> Result<(Self, ManifestBytes)> {
        ensure!(public_quay::valid_tag(tag), "invalid public GHCR tag");
        Self::start(repo, tag).await
    }
    async fn start(repo: &str, tag: &str) -> Result<(Self, ManifestBytes)> {
        ensure!(
            public_quay::valid_repository(repo)
                && (public_quay::valid_tag(tag) || public_quay::valid_digest(tag)),
            "invalid public GHCR selector"
        );
        // First request is anonymous and challenge target is never followed.
        let challenge =
            public_quay::manifest_response(PublicRegistry::Ghcr, repo, tag, None).await?;
        validate_challenge(&challenge, repo)?;
        let token = token_from_response(&public_quay::ghcr_token_response(repo).await?)?;
        let session = Self {
            repository: repo.to_owned(),
            token,
        };
        let raw =
            public_quay::manifest_response(PublicRegistry::Ghcr, repo, tag, Some(&session.token))
                .await?;
        Ok((session, public_quay::parse_manifest(&raw)?))
    }
    pub async fn child(&self, digest: &str) -> Result<ManifestBytes> {
        ensure!(
            public_quay::valid_digest(digest),
            "invalid GHCR digest selector"
        );
        let raw = public_quay::manifest_response(
            PublicRegistry::Ghcr,
            &self.repository,
            digest,
            Some(&self.token),
        )
        .await?;
        let child = public_quay::parse_manifest(&raw)?;
        ensure!(
            child.digest == digest,
            "GHCR child differs from requested digest"
        );
        Ok(child)
    }
}
/// Exact digest selector only; no mutable tag lookup or credential forwarding
/// to the config CDN. Authorization and parent selection remain caller policy.
pub async fn inspect_exact(repo: &str, digest: &str) -> Result<public_quay::VerifiedConfig> {
    ensure!(
        public_quay::valid_digest(digest),
        "invalid exact config manifest digest"
    );
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        let (session, child) = GhcrResolution::start(repo, digest).await?;
        ensure!(
            child.digest == digest,
            "GHCR manifest differs from exact requested digest"
        );
        public_quay::inspect_ghcr_config(&session.repository, &child, &session.token).await
    })
    .await
    .context("exact config lookup timeout")?
}

#[cfg(test)]
mod tests {
    use super::*;
    fn challenge(value: &str) -> Vec<u8> {
        format!("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: {value}\r\n\r\n").into_bytes()
    }
    #[test]
    fn exact_public_challenge_no_realm_scope_or_scheme_fallback() {
        let repo = "home-assistant/home-assistant";
        let good = format!(
            "Bearer realm=\"{REALM}\",service=\"{SERVICE}\",scope=\"repository:{repo}:pull\""
        );
        assert!(validate_challenge(&challenge(&good), repo).is_ok());
        for bad in [
            good.replace(REALM, "https://127.0.0.1/token"),
            good.replace(SERVICE, "example.com"),
            good.replace(":pull", ":pull,push"),
            good.replace(repo, "other/repo"),
            good.replace("Bearer", "Basic"),
            format!("{good},scope=\"repository:{repo}:pull\""),
            format!("{good},unknown=\"value\""),
        ] {
            assert!(validate_challenge(&challenge(&bad), repo).is_err());
        }
        let dup=format!("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: {good}\r\nWWW-Authenticate: {good}\r\n\r\n");
        assert!(validate_challenge(dup.as_bytes(), repo).is_err());
        let redirect = b"HTTP/1.1 307 Temporary Redirect\r\nLocation: https://example.com/\r\n\r\n";
        assert!(validate_challenge(redirect, repo).is_err());
    }
    fn token_json(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }
    #[test]
    fn bounded_opaque_token_exact_json_and_header_safe_characters() {
        assert_eq!(
            token_from_response(&token_json(r#"{"token":"abc._-+/="}"#)).unwrap(),
            "abc._-+/="
        );
        for bad in [
            r#"{"token":""}"#,
            r#"{"token":"a\r\nb"}"#,
            r#"{"token":"a=b"}"#,
            r#"{"token":"abc","token":"def"}"#,
            r#"{"access_token":"abc"}"#,
        ] {
            assert!(token_from_response(&token_json(bad)).is_err());
        }
        assert!(token_from_response(&token_json(&format!(
            r#"{{"token":"{}"}}"#,
            "a".repeat(8193)
        )))
        .is_err());
        assert!(token_from_response(&vec![0; MAX_TOKEN_RESPONSE + 1]).is_err());
    }
}

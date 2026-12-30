// SPDX-License-Identifier: AGPL-3.0-only
//! Config-only inspection for fixed public registries. No layers or raw config
//! leave this module, and no redirect/auth response is retained or logged.
use super::{
    request_bytes, request_host, valid_digest, valid_repository, ManifestBytes, PublicRegistry,
    RegistryHttpStatus, DOCKER_MANIFEST, OCI_MANIFEST,
};
use anyhow::{ensure, Context, Result};
use serde::{
    de::{value::MapAccessDeserializer, MapAccess, Visitor},
    Deserialize, Deserializer,
};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, time::Duration};
use std::{fmt, marker::PhantomData};

const MAX_CONFIG: usize = 128 * 1024;
const MAX_HEADERS: usize = 16 * 1024;
const MAX_LOCATION: usize = 8192;
const MAX_WIRE: usize = MAX_CONFIG + MAX_HEADERS + 16 * 1024;
const OCI_CONFIG: &str = "application/vnd.oci.image.config.v1+json";
const DOCKER_CONFIG: &str = "application/vnd.docker.container.image.v1+json";

/// Verified content identity and declared-volume presence, not a publisher
/// signature, application compatibility, or proof of statelessness.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedConfig {
    pub digest: String,
    pub bytes: usize,
    pub declares_volumes: bool,
}

fn object_only<'de, D, T>(deserializer: D) -> std::result::Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct ObjectVisitor<T>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
        type Value = T;
        fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
            out.write_str("JSON object")
        }
        fn visit_map<A: MapAccess<'de>>(self, map: A) -> std::result::Result<T, A::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }
    deserializer.deserialize_map(ObjectVisitor(PhantomData))
}
fn json_object(raw: &[u8]) -> bool {
    raw.iter().copied().find(|b| !b.is_ascii_whitespace()) == Some(b'{')
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChildManifest {
    schema_version: u8,
    media_type: String,
    #[serde(deserialize_with = "object_only")]
    config: ConfigDescriptor,
    artifact_type: Option<String>,
    subject: Option<serde_json::Value>,
    #[serde(flatten)]
    unknown: Unknown,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConfigDescriptor {
    media_type: String,
    digest: String,
    size: usize,
    artifact_type: Option<String>,
    urls: Option<Vec<String>>,
    data: Option<String>,
    platform: Option<serde_json::Value>,
    #[serde(flatten)]
    unknown: Unknown,
}

// Go-based OCI consumers may accept JSON field names case-insensitively.
// Never issue a no-volume observation for alternate spellings of security-
// relevant fields that a runtime might interpret differently.
type Unknown = BTreeMap<String, serde::de::IgnoredAny>;
fn aliases(unknown: &Unknown, known: &[&str]) -> bool {
    unknown.keys().any(|key| {
        known
            .iter()
            .any(|field| key.as_str() != *field && key.eq_ignore_ascii_case(field))
    })
}

fn sha(body: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(body)))
}
fn descriptor(child: &ManifestBytes) -> Result<ConfigDescriptor> {
    ensure!(
        !child.body.is_empty()
            && child.body.len() <= super::MAX_RESPONSE
            && valid_digest(&child.digest)
            && sha(&child.body) == child.digest,
        "invalid child manifest integrity"
    );
    let expected = match child.media_type.as_str() {
        OCI_MANIFEST => OCI_CONFIG,
        DOCKER_MANIFEST => DOCKER_CONFIG,
        _ => anyhow::bail!("unsupported child manifest type"),
    };
    ensure!(json_object(&child.body), "invalid child manifest object");
    let child_doc: ChildManifest = serde_json::from_slice(&child.body)
        .map_err(|_| anyhow::anyhow!("invalid child manifest JSON"))?;
    ensure!(
        !aliases(
            &child_doc.unknown,
            &[
                "schemaVersion",
                "mediaType",
                "config",
                "artifactType",
                "subject",
                "layers"
            ]
        ),
        "ambiguous manifest field aliases"
    );
    let d = child_doc.config;
    ensure!(
        !aliases(
            &d.unknown,
            &[
                "mediaType",
                "digest",
                "size",
                "artifactType",
                "urls",
                "data",
                "platform"
            ]
        ),
        "ambiguous config descriptor aliases"
    );
    ensure!(
        child_doc.schema_version == 2
            && child_doc.media_type == child.media_type
            && child_doc.artifact_type.is_none()
            && child_doc.subject.is_none()
            && d.media_type == expected
            && valid_digest(&d.digest)
            && (1..=MAX_CONFIG).contains(&d.size)
            && d.artifact_type.is_none()
            && d.data.is_none()
            && d.platform.is_none()
            && d.urls.as_ref().is_none_or(Vec::is_empty),
        "unsupported configuration descriptor"
    );
    Ok(d)
}

#[derive(Deserialize)]
struct ImageConfig {
    os: String,
    architecture: String,
    variant: Option<String>,
    #[serde(rename = "os.version")]
    os_version: Option<String>,
    #[serde(rename = "os.features")]
    os_features: Option<Vec<String>>,
    #[serde(deserialize_with = "object_only")]
    config: RuntimeConfig,
    #[serde(flatten)]
    unknown: Unknown,
}
#[derive(Deserialize)]
struct RuntimeConfig {
    #[serde(rename = "Volumes")]
    volumes: Option<BTreeMap<String, VolumeObject>>,
    #[serde(flatten)]
    unknown: Unknown,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyVolume {}
#[derive(Deserialize)]
#[serde(transparent)]
struct VolumeObject {
    #[serde(deserialize_with = "object_only")]
    _value: EmptyVolume,
}
fn verify_config(raw: &[u8], d: &ConfigDescriptor) -> Result<VerifiedConfig> {
    ensure!(
        raw.len() == d.size && sha(raw) == d.digest,
        "config bytes differ from descriptor"
    );
    ensure!(json_object(raw), "invalid image config object");
    let doc: ImageConfig =
        serde_json::from_slice(raw).map_err(|_| anyhow::anyhow!("invalid image config JSON"))?;
    ensure!(
        doc.os == "linux"
            && doc.architecture == "amd64"
            && doc.variant.as_ref().is_none_or(String::is_empty)
            && doc.os_version.as_ref().is_none_or(String::is_empty)
            && doc.os_features.as_ref().is_none_or(Vec::is_empty),
        "unsupported config platform"
    );
    ensure!(
        !aliases(
            &doc.unknown,
            &[
                "os",
                "architecture",
                "variant",
                "os.version",
                "os.features",
                "config"
            ]
        ) && !aliases(&doc.config.unknown, &["Volumes"]),
        "ambiguous image config field aliases"
    );
    Ok(VerifiedConfig {
        digest: d.digest.clone(),
        bytes: d.size,
        declares_volumes: doc.config.volumes.is_some_and(|v| !v.is_empty()),
    })
}

const QUAY_CDNS: &[&str] = &[
    "cdn.quay.io",
    "cdn01.quay.io",
    "cdn02.quay.io",
    "cdn03.quay.io",
    "cdn04.quay.io",
    "cdn05.quay.io",
    "cdn06.quay.io",
];
const GHCR_CDNS: &[&str] = &["pkg-containers.githubusercontent.com"];
// No generic URL parsing or redirect following: only exact documented
// provider-specific authorities, an absolute ASCII request-target, HTTPS:443.
// Signed URL strings are intentionally not Debug/Serialize and never echoed.
struct CdnTarget<'a> {
    host: &'static str,
    path: &'a str,
}
fn cdn_target(registry: PublicRegistry, location: &str) -> Option<CdnTarget<'_>> {
    if location.len() > MAX_LOCATION
        || location
            .bytes()
            .any(|b| !(0x21..=0x7e).contains(&b) || matches!(b, b'\\' | b'#'))
    {
        return None;
    }
    let rest = location.strip_prefix("https://")?;
    let (authority, path_tail) = rest.split_once('/')?;
    // This also rejects userinfo, explicit ports, encoded authority, case
    // ambiguity and trailing-dot aliases. The request uses the fixed host.
    let hosts = match registry {
        PublicRegistry::Quay => QUAY_CDNS,
        PublicRegistry::Ghcr => GHCR_CDNS,
    };
    let host = hosts.iter().copied().find(|h| *h == authority)?;
    if path_tail.is_empty() || path_tail.starts_with('/') || path_tail.starts_with('?') {
        return None;
    }
    let path = &rest[authority.len()..];
    // Percent-encoded bytes in CDN signed path/query must be valid; reject
    // encoded ASCII controls/backslash as defense in depth.
    let mut i = 0;
    while i < path.len() {
        if path.as_bytes()[i] == b'%' {
            let code = u8::from_str_radix(path.get(i + 1..i + 3)?, 16).ok()?;
            if code < 0x20 || code == 0x7f || code == b'\\' {
                return None;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    Some(CdnTarget { host, path })
}

enum ConfigReply<'a> {
    Body(Vec<u8>),
    Redirect(CdnTarget<'a>),
}
fn parse_response<'a>(
    raw: &'a [u8],
    registry: PublicRegistry,
    redirect_allowed: bool,
    d: &ConfigDescriptor,
) -> Result<ConfigReply<'a>> {
    ensure!(raw.len() <= MAX_WIRE, "config response too large");
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .context("missing config response headers")?;
    ensure!(split <= MAX_HEADERS, "config headers too large");
    let mut lines = std::str::from_utf8(&raw[..split])
        .map_err(|_| anyhow::anyhow!("invalid config response headers"))?
        .split("\r\n");
    let mut status = lines
        .next()
        .context("missing config status")?
        .split_whitespace();
    ensure!(
        matches!(status.next(), Some("HTTP/1.1" | "HTTP/1.0")),
        "invalid HTTP version"
    );
    let code = status.next().context("missing config status")?;
    ensure!(
        code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit()),
        "invalid config status"
    );
    let code: u16 = code.parse()?;
    if code != 200 && !(redirect_allowed && matches!(code, 302 | 307)) {
        return Err(RegistryHttpStatus(code).into());
    }
    let (mut length, mut chunked, mut media, mut digest, mut location) =
        (None, false, None, None, None);
    let mut encoding = false;
    for line in lines {
        let (name, value) = line.split_once(':').context("invalid config header")?;
        ensure!(
            !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "invalid config header name"
        );
        let value = value.trim_matches([' ', '\t']);
        ensure!(
            value
                .bytes()
                .all(|b| (0x20..=0x7e).contains(&b) || b == b'\t'),
            "invalid config header value"
        );
        match name.to_ascii_lowercase().as_str() {
            "location" => {
                ensure!(
                    location.replace(value).is_none(),
                    "duplicate config redirect"
                );
            }
            "content-length" => {
                ensure!(
                    length.is_none()
                        && !value.is_empty()
                        && value.bytes().all(|b| b.is_ascii_digit()),
                    "invalid config length"
                );
                length = Some(value.parse::<usize>()?);
            }
            "transfer-encoding" => {
                ensure!(
                    !chunked && value.eq_ignore_ascii_case("chunked"),
                    "unsupported config transfer encoding"
                );
                chunked = true;
            }
            "content-encoding" => {
                ensure!(
                    !encoding && value.eq_ignore_ascii_case("identity"),
                    "unsupported config encoding"
                );
                encoding = true;
            }
            "content-type" => {
                ensure!(media.replace(value).is_none(), "duplicate config type");
            }
            "docker-content-digest" => {
                ensure!(
                    digest.is_none() && valid_digest(value),
                    "invalid config digest header"
                );
                digest = Some(value);
            }
            _ => {}
        }
    }
    ensure!(!(length.is_some() && chunked), "ambiguous config framing");
    if code != 200 {
        let target = cdn_target(registry, location.context("missing config redirect")?)
            .context("unsupported config CDN authority or path")?;
        return Ok(ConfigReply::Redirect(target));
    }
    ensure!(
        location.is_none() && digest.is_none_or(|value| value == d.digest),
        "unexpected config response"
    );
    let content_type = media
        .context("missing config content type")?
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    ensure!(
        content_type == d.media_type
            || content_type == "application/octet-stream"
            || content_type == "application/json",
        "unsupported config content type"
    );
    let body = &raw[split + 4..];
    let body = if chunked {
        crate::public_hub::chunks(body)?
    } else {
        ensure!(length == Some(body.len()), "config content length mismatch");
        body.to_vec()
    };
    ensure!(body.len() == d.size, "config read length mismatch");
    Ok(ConfigReply::Body(body))
}

async fn inspect_inner(
    registry: PublicRegistry,
    repo: &str,
    child: &ManifestBytes,
    token: Option<&str>,
) -> Result<VerifiedConfig> {
    ensure!(valid_repository(repo), "invalid config repository");
    let d = descriptor(child)?;
    let path = format!("/v2/{repo}/blobs/{}", d.digest);
    let raw = request_bytes(registry, &path, "application/octet-stream", token, MAX_WIRE).await?;
    let body = match parse_response(&raw, registry, true, &d)? {
        ConfigReply::Body(body) => body,
        ConfigReply::Redirect(target) => {
            // New TLS connection, no authorization, cookies, origin header or
            // redirect chaining. The URL is held only until the response ends.
            let bytes = request_host(
                target.host,
                target.path,
                "application/octet-stream",
                None,
                MAX_WIRE,
            )
            .await?;
            match parse_response(&bytes, registry, false, &d)? {
                ConfigReply::Body(body) => body,
                ConfigReply::Redirect(_) => anyhow::bail!("unexpected second config redirect"),
            }
        }
    };
    verify_config(&body, &d)
}

pub(super) async fn inspect(
    registry: PublicRegistry,
    repo: &str,
    child: &ManifestBytes,
    token: Option<&str>,
) -> Result<VerifiedConfig> {
    tokio::time::timeout(
        Duration::from_secs(12),
        inspect_inner(registry, repo, child, token),
    )
    .await
    .context("config inspection timeout")?
}

#[cfg(test)]
mod tests {
    use super::*;
    fn child(raw: &[u8]) -> ManifestBytes {
        let body = serde_json::to_vec(&serde_json::json!({"schemaVersion":2,"mediaType":OCI_MANIFEST,"config":{"mediaType":OCI_CONFIG,"digest":sha(raw),"size":raw.len()}})).unwrap();
        ManifestBytes {
            digest: sha(&body),
            body,
            media_type: OCI_MANIFEST.into(),
        }
    }
    fn check(raw: &[u8]) -> Result<VerifiedConfig> {
        verify_config(raw, &descriptor(&child(raw))?)
    }
    #[test]
    fn exact_config_identity_and_strict_platform_volume_projection() {
        let raw =
            br#"{"os":"linux","architecture":"amd64","config":{"Env":["NOT_RETURNED=secret"]}}"#;
        let v = check(raw).unwrap();
        assert_eq!(v.digest, sha(raw));
        assert_eq!(v.bytes, raw.len());
        assert!(!v.declares_volumes);
        assert!(
            check(br#"{"os":"linux","architecture":"amd64","config":{"Volumes":{"/data":{}}}}"#)
                .unwrap()
                .declares_volumes
        );
        assert!(
            !check(br#"{"os":"linux","architecture":"amd64","config":{"Volumes":null}}"#)
                .unwrap()
                .declares_volumes
        );
        assert!(
            !check(br#"{"os":"linux","architecture":"amd64","config":{"Volumes":{}}}"#)
                .unwrap()
                .declares_volumes
        );
        for bad in [
            br#"{"os":"windows","architecture":"amd64","config":{}}"#.as_slice(),
            br#"{"os":"linux","architecture":"arm64","config":{}}"#,
            br#"{"os":"linux","architecture":"amd64","variant":"v3","config":{}}"#,
            br#"{"os":"linux","architecture":"amd64","config":[]}"#,
            br#"{"os":"linux","architecture":"amd64","config":null}"#,
            br#"{"os":"linux","architecture":"amd64","config":{"Volumes":[]}}"#,
            br#"{"os":"linux","architecture":"amd64","config":{"Volumes":{"/data":[]}}}"#,
            br#"{"os":"linux","architecture":"amd64","config":{"Volumes":{"/data":{"x":1}}}}"#,
            br#"{"os":"linux","architecture":"amd64","config":{"Volumes":{},"Volumes":null}}"#,
            br#"{"os":"linux","architecture":"amd64","config":{"Volumes":{},"volumes":{"/data":{}}}}"#,
            br#"{"os":"linux","architecture":"amd64","config":{},"Config":{"Volumes":{"/data":{}}}}"#,
            br#"{"os":"linux","architecture":"amd64","OS":"windows","config":{}}"#,
            br#"{"os":"linux","architecture":"amd64","config":{},"config":{}}"#,
            br#"["linux","amd64",null,null,null,{}]"#,
        ] {
            assert!(check(bad).is_err());
        }
        let d = descriptor(&child(raw)).unwrap();
        assert!(verify_config(&raw[1..], &d).is_err());
        let mut mutated = raw.to_vec();
        mutated[1] = b' ';
        assert!(verify_config(&mutated, &d).is_err());
        let mut c = child(raw);
        c.digest = format!("sha256:{}", "a".repeat(64));
        assert!(descriptor(&c).is_err());
    }
    #[test]
    fn no_external_descriptor_or_unbounded_config() {
        let template = serde_json::json!({"schemaVersion":2,"mediaType":OCI_MANIFEST,"config":{"mediaType":OCI_CONFIG,"digest":sha(b"x"),"size":1}});
        for (key, value) in [
            ("urls", serde_json::json!(["https://example.com"])),
            ("data", serde_json::json!("eA==")),
            ("size", serde_json::json!(MAX_CONFIG + 1)),
            ("platform", serde_json::json!({"os":"linux"})),
            ("mediaType", serde_json::json!("application/octet-stream")),
        ] {
            let mut j = template.clone();
            j["config"][key] = value;
            let body = serde_json::to_vec(&j).unwrap();
            assert!(descriptor(&ManifestBytes {
                digest: sha(&body),
                body,
                media_type: OCI_MANIFEST.into()
            })
            .is_err());
        }
    }
    #[test]
    fn redirect_exact_provider_absolute_https_no_ambiguous_authority() {
        for host in QUAY_CDNS {
            let u = format!("https://{host}/sha256/path?signature=x%2By%3D");
            let t = cdn_target(PublicRegistry::Quay, &u).unwrap();
            assert_eq!(t.host, *host);
            assert_eq!(t.path, "/sha256/path?signature=x%2By%3D");
            assert!(cdn_target(PublicRegistry::Ghcr, &u).is_none());
        }
        assert!(cdn_target(
            PublicRegistry::Ghcr,
            "https://pkg-containers.githubusercontent.com/a/b?sig=x"
        )
        .is_some());
        for bad in [
            "http://cdn01.quay.io/a",
            "https://cdn01.quay.io.example.com/a",
            "https://cdn01.quay.io@127.0.0.1/a",
            "https://cdn01.quay.io:443/a",
            "https://cdn01.quay.io./a",
            "https://cdn01%2equay.io/a",
            "https://cdn07.quay.io/a",
            "https://cdn01.quay.io/a#fragment",
            "https://cdn01.quay.io//evil",
            "https://cdn01.quay.io/a%0d%0a",
            "https://cdn01.quay.io/a%zz",
            "https://cdn01.quay.io/a b",
            "https://cdn01.quay.io/a\\b",
            "https://cdn01.quay.io/a\r\nAuthorization:x",
            "/a",
            "//cdn01.quay.io/a",
            "https://pkg-containers.githubusercontent.com/a",
        ] {
            assert!(cdn_target(PublicRegistry::Quay, bad).is_none(), "{bad}");
        }
        assert!(cdn_target(
            PublicRegistry::Quay,
            &format!("https://cdn01.quay.io/{}", "a".repeat(MAX_LOCATION))
        )
        .is_none());
    }
    #[test]
    fn config_response_framing_redirect_only_once_and_hash_checked() {
        let raw = br#"{"os":"linux","architecture":"amd64","config":{}}"#;
        let d = descriptor(&child(raw)).unwrap();
        let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",raw.len());
        let bytes = [response.as_bytes(), raw].concat();
        assert!(
            matches!(parse_response(&bytes,PublicRegistry::Quay,true,&d).unwrap(), ConfigReply::Body(b) if verify_config(&b,&d).is_ok())
        );
        let r = b"HTTP/1.1 302 Found\r\nLocation: https://cdn01.quay.io/a?sig=x\r\nContent-Length: 0\r\n\r\n";
        assert!(
            matches!(parse_response(r,PublicRegistry::Quay,true,&d).unwrap(),ConfigReply::Redirect(t) if t.host=="cdn01.quay.io")
        );
        assert!(parse_response(r, PublicRegistry::Quay, false, &d).is_err());
        assert!(parse_response(r, PublicRegistry::Ghcr, true, &d).is_err());
        let dup = b"HTTP/1.1 302 Found\r\nLocation: https://cdn01.quay.io/a\r\nLocation: https://cdn01.quay.io/b\r\n\r\n";
        assert!(parse_response(dup, PublicRegistry::Quay, true, &d).is_err());
        let mut bad = bytes.clone();
        bad.push(b'x');
        assert!(parse_response(&bad, PublicRegistry::Quay, true, &d).is_err());
        let wrong = format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nDocker-Content-Digest: sha256:{}\r\n\r\n",raw.len(),"0".repeat(64));
        assert!(parse_response(
            &[wrong.as_bytes(), raw].concat(),
            PublicRegistry::Quay,
            true,
            &d
        )
        .is_err());
    }
}

#[cfg(test)]
mod live_metadata {

    // Reviewed upstream public NGINX unprivileged 1.28.0-alpine, resolved
    // independently on both providers; matching content identity does not
    // authorize cross-provider alias or imply signature/runtime verification.
    const REPOSITORY: &str = "nginx/nginx-unprivileged";
    const CHILD: &str = "sha256:a6bd0e0995ab4723fb65068665f8016decb67dc6a6a32eddc415c7d1229cada6";

    #[tokio::test]
    #[ignore = "anonymous public config metadata only, explicit opt-in (no image layers)"]
    async fn live_exact_quay_ghcr_config_metadata() {
        let quay = crate::public_quay::inspect_exact(REPOSITORY, CHILD)
            .await
            .unwrap();
        let ghcr = crate::public_ghcr::inspect_exact(REPOSITORY, CHILD)
            .await
            .unwrap();
        assert!(!quay.declares_volumes);
        assert!(!ghcr.declares_volumes);
        assert_eq!(quay, ghcr);
        println!(
            "both provider exact config metadata bytes={} digest={} declared_volumes=false",
            quay.bytes, quay.digest
        );
    }
}

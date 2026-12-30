// SPDX-License-Identifier: AGPL-3.0-only
//! Provider-specific proof of exact index/manifest and config discovery.
//! Tickets are short lived, actor bound, non-replayable across providers.
use ironcell_client::public_quay::{self, PublicRegistry};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use std::sync::OnceLock;

const TTL: i64 = 300;
static KEY: OnceLock<Option<hmac::Key>> = OnceLock::new();
fn key() -> Option<&'static hmac::Key> {
    KEY.get_or_init(|| {
        let mut bytes = [0u8; 32];
        SystemRandom::new().fill(&mut bytes).ok()?;
        Some(hmac::Key::new(hmac::HMAC_SHA256, &bytes))
    })
    .as_ref()
}
#[derive(Clone, Copy)]
pub(super) struct Identity<'a> {
    pub registry: PublicRegistry,
    pub actor: &'a str,
    pub repo: &'a str,
    pub tag: &'a str,
    pub manifest: &'a str,
}
#[derive(Clone, Copy)]
pub(super) struct Proof<'a> {
    pub expiry: i64,
    pub index: &'a str,          // canonical hex, no prefix
    pub config: Option<&'a str>, // canonical hex, no prefix
}
fn hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn payload(id: Identity<'_>, proof: Proof<'_>) -> Option<Vec<u8>> {
    if id.actor.is_empty()
        || id.actor.len() > 128
        || !id.actor.bytes().all(|b| (0x21..=0x7e).contains(&b))
        || !public_quay::valid_repository(id.repo)
        || !public_quay::valid_tag(id.tag)
        || !public_quay::valid_digest(id.manifest)
        || !hex64(proof.index)
        || proof.config.is_some_and(|s| !hex64(s))
        || proof.expiry <= 0
    {
        return None;
    }
    serde_json::to_vec(&(
        "ironcell.provider-catalog",
        id.registry.host(),
        if proof.config.is_some() {
            "install.v2"
        } else {
            "resolution.v1"
        },
        id.actor,
        id.repo,
        id.tag,
        "linux/amd64",
        proof.index,
        id.manifest,
        proof.config,
        if proof.config.is_some() {
            Some("none_declared")
        } else {
            None
        },
        proof.expiry,
    ))
    .ok()
}
fn sign(key: &hmac::Key, id: Identity<'_>, proof: Proof<'_>) -> Option<String> {
    let mac = hex::encode(hmac::sign(key, &payload(id, proof)?).as_ref());
    Some(match proof.config {
        Some(config) => format!("v2.{}.{}.{config}.{mac}", proof.expiry, proof.index),
        None => format!("v1.{}.{}.{mac}", proof.expiry, proof.index),
    })
}
fn verify_at<'a>(
    key: &hmac::Key,
    now: i64,
    id: Identity<'_>,
    ticket: &'a str,
    install: bool,
) -> Option<Proof<'a>> {
    if ticket.len() > 217 {
        return None;
    }
    let mut parts = ticket.split('.');
    let version = parts.next()?;
    if version != if install { "v2" } else { "v1" } {
        return None;
    }
    let time = parts.next()?;
    let expiry = time.parse::<i64>().ok()?;
    let index = parts.next()?;
    let config = if install { Some(parts.next()?) } else { None };
    let mac = parts.next()?;
    if parts.next().is_some()
        || expiry.to_string() != time
        || expiry <= now
        || expiry > now.checked_add(TTL)?
        || !hex64(mac)
    {
        return None;
    }
    let proof = Proof {
        expiry,
        index,
        config,
    };
    hmac::verify(key, &payload(id, proof)?, &hex::decode(mac).ok()?).ok()?;
    Some(proof)
}
pub(super) fn issue_resolution(id: Identity<'_>, index: &str) -> Option<String> {
    let expiry = chrono::Utc::now().timestamp().checked_add(TTL)?;
    sign(
        key()?,
        id,
        Proof {
            expiry,
            index: index.strip_prefix("sha256:")?,
            config: None,
        },
    )
}
pub(super) fn verify_resolution<'a>(id: Identity<'_>, ticket: &'a str) -> Option<Proof<'a>> {
    verify_at(key()?, chrono::Utc::now().timestamp(), id, ticket, false)
}
pub(super) fn issue_install(id: Identity<'_>, resolution: &str, config: &str) -> Option<String> {
    let proof = verify_resolution(id, resolution)?;
    sign(
        key()?,
        id,
        Proof {
            config: Some(config.strip_prefix("sha256:")?),
            ..proof
        },
    )
}
pub(super) fn verify_install(id: Identity<'_>, ticket: &str) -> bool {
    key().is_some_and(|key| {
        verify_at(key, chrono::Utc::now().timestamp(), id, ticket, true).is_some()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_parent_child_config_expiry_and_provider_domain() {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &[8; 32]);
        let now = 1_800_000_000;
        let manifest = format!("sha256:{}", "a".repeat(64));
        let index = "b".repeat(64);
        let config = "c".repeat(64);
        let quay = Identity {
            registry: PublicRegistry::Quay,
            actor: "credential:a",
            repo: "nginx/nginx-unprivileged",
            tag: "1.28.0-alpine",
            manifest: &manifest,
        };
        let ghcr = Identity {
            registry: PublicRegistry::Ghcr,
            ..quay
        };
        let proof = Proof {
            expiry: now + 120,
            index: &index,
            config: None,
        };
        let resolution = sign(&key, quay, proof).unwrap();
        assert!(verify_at(&key, now, quay, &resolution, false).is_some());
        assert!(verify_at(&key, now, ghcr, &resolution, false).is_none());
        assert!(verify_at(&key, now, quay, &resolution, true).is_none());
        let installed = sign(
            &key,
            quay,
            Proof {
                config: Some(&config),
                ..proof
            },
        )
        .unwrap();
        assert!(verify_at(&key, now, quay, &installed, true).is_some());
        assert!(verify_at(&key, now, ghcr, &installed, true).is_none());
        assert!(verify_at(&key, now + 120, quay, &installed, true).is_none());
        assert!(verify_at(
            &key,
            now,
            Identity {
                actor: "credential:b",
                ..quay
            },
            &installed,
            true
        )
        .is_none());
        assert!(verify_at(
            &key,
            now,
            Identity {
                tag: "latest",
                ..quay
            },
            &installed,
            true
        )
        .is_none());
        for altered in [
            installed.replace(&index, &"d".repeat(64)),
            installed.replace(&config, &"e".repeat(64)),
            format!("{installed}.foo"),
        ] {
            assert!(verify_at(&key, now, quay, &altered, true).is_none());
        }
    }
}

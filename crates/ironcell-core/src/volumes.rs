// SPDX-License-Identifier: AGPL-3.0-only
//! Workload-local guest named volume claims. No caller-supplied host
//! sources, drivers, options or bind-mount modes.
use crate::validate::{validate_cell_name, validate_container_name, ValidationError};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub const MAX_VOLUME_CLAIMS: usize = 8;
pub const NAMED_VOLUME_CAPABILITY: u64 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeMount {
    claim: String,
    target: String,
}

impl VolumeMount {
    pub fn claim(&self) -> &str {
        &self.claim
    }
    pub fn target(&self) -> &str {
        &self.target
    }

    /// The namespace is confined to this guest/cell's own Podman storage.
    /// Both independently validated names are delimited and domain
    /// separated before hashing, eliminating concatenation collisions.
    pub fn storage_name(&self, workload: &str) -> Result<String, ValidationError> {
        validate_container_name(workload)?;
        let mut hash = Sha256::new();
        hash.update(b"ironcell-workload-volume-v1\0");
        hash.update(workload.as_bytes());
        hash.update(b"\0");
        hash.update(self.claim.as_bytes());
        Ok(format!("ironcell-vol-{}", hex::encode(hash.finalize())))
    }
}

fn inside(path: &str, parent: &str) -> bool {
    path == parent
        || path
            .strip_prefix(parent)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

fn valid_target(target: &str) -> bool {
    if !target.starts_with('/') || target.len() > 256 || target.len() < 2 {
        return false;
    }
    // A canonical, ASCII container path without shell/Podman option
    // delimiters, dot segments, empty components or trailing slash.
    if !target[1..].split('/').all(|segment| {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    }) {
        return false;
    }
    // Never let even a guest-local named volume overlay container
    // kernel/control namespace, OS binaries or runtime management trees.
    const RESERVED: &[&str] = &[
        "/proc",
        "/sys",
        "/dev",
        "/run",
        "/etc",
        "/boot",
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/var/run",
        "/var/lock",
        "/var/lib/containers",
        "/var/lib/ironcell",
    ];
    !RESERVED
        .iter()
        .any(|prefix| inside(target, prefix) || inside(prefix, target))
}

pub fn parse_volume_claims(claims: &[String]) -> Result<Vec<VolumeMount>, ValidationError> {
    let invalid = || {
        ValidationError::InvalidWorkload(
            "invalid named volume claim; expected unique NAME:/canonical/container/data path",
        )
    };
    if claims.len() > MAX_VOLUME_CLAIMS {
        return Err(ValidationError::InvalidWorkload(
            "at most eight named volume claims are supported",
        ));
    }
    let mut names = BTreeSet::new();
    let mut mounts: Vec<VolumeMount> = Vec::new();
    for entry in claims {
        let (claim, target) = entry.split_once(':').ok_or_else(invalid)?;
        if validate_cell_name(claim).is_err()
            || !valid_target(target)
            || !names.insert(claim)
            || mounts.iter().any(|previous| {
                inside(target, &previous.target) || inside(&previous.target, target)
            })
        {
            return Err(invalid());
        }
        mounts.push(VolumeMount {
            claim: claim.into(),
            target: target.into(),
        });
    }
    Ok(mounts)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parse(values: &[&str]) -> Result<Vec<VolumeMount>, ValidationError> {
        parse_volume_claims(
            &values
                .iter()
                .map(|value| (*value).into())
                .collect::<Vec<_>>(),
        )
    }
    #[test]
    fn canonical_named_mounts_and_namespaces() {
        let mounts = parse(&["app-data:/data", "db:/var/lib/postgresql/data"]).unwrap();
        assert_eq!(mounts[0].target(), "/data");
        let a = mounts[0].storage_name("ab").unwrap();
        let b = mounts[0].storage_name("a").unwrap();
        assert_ne!(a, b);
        assert_ne!(a, mounts[1].storage_name("ab").unwrap());
        assert_eq!(
            a,
            parse(&["app-data:/other"]).unwrap()[0]
                .storage_name("ab")
                .unwrap()
        );
        assert_ne!(
            parse(&["c:/data"]).unwrap()[0].storage_name("ab").unwrap(),
            parse(&["bc:/data"]).unwrap()[0].storage_name("a").unwrap()
        );
    }

    #[test]
    fn unsafe_source_target_flags_overlap_and_limits() {
        for entry in [
            "x",
            "/tmp:/data",
            "./x:/data",
            "-x:/data",
            "x:relative",
            "x:/",
            "x:/data/",
            "x:/data//nested",
            "x:/data/../secret",
            "x:/data/./secret",
            "x:/data:ro",
            "x:/data,bind",
            "x:/proc",
            "x:/sys/abc",
            "x:/dev/shm",
            "x:/run",
            "x:/etc/foo",
            "x:/usr/bin",
            "x:/var",
            "x:/var/lib",
            "x:/var/lib/containers/storage",
            "x:/var/run",
            "x:/d ata",
            "x:/foo\n",
        ] {
            assert!(parse(&[entry]).is_err(), "{entry:?}");
        }
        assert!(parse(&["a:/data", "a:/other"]).is_err());
        assert!(parse(&["a:/data", "b:/data"]).is_err());
        assert!(parse(&["a:/data", "b:/data/nested"]).is_err());
        assert!(parse(&["a:/data/nested", "b:/data"]).is_err());
        let too_many = (0..9)
            .map(|i| format!("claim{i}:/data{i}"))
            .collect::<Vec<_>>();
        assert!(parse_volume_claims(&too_many).is_err());
    }
}

/// Separate health capability for the read-only metadata observation RPC.
/// The existing mount capability alone cannot authorize this request.
pub const VOLUME_OBSERVATION_CAPABILITY: u64 = 1;

#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestVolumeObservationRequest {
    pub volumes: Vec<String>,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestVolumeObservation {
    pub verified_metadata: bool,
}

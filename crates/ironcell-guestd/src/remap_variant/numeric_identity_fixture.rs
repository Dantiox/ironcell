// SPDX-License-Identifier: AGPL-3.0-only
//! Test-only pure prospective disjoint-numeric identity proof. No admission,
//! runtime profile, receipt, state migration, or deployed root-remap changes.
use super::{exact_map, exact_outer_map, field, MAX_MAP};
use anyhow::{ensure, Result};

mod lifecycle_fixture;

const CHILD_BASE: u32 = 65536;
const CHILD_COUNT: u32 = 65536;
const MAX_STATUS: usize = 65536;

#[derive(Debug, PartialEq, Eq)]
struct MappedIdentity {
    guest_uid: u32,
    guest_gid: u32,
}

fn positive_child_id(id: u32) -> Result<u32> {
    ensure!(
        (1..CHILD_COUNT).contains(&id),
        "positive child identity required"
    );
    // Explicit range makes the sum representable; no wrap or clipping.
    Ok(CHILD_BASE + id)
}

fn canonical_decimal(value: &str) -> Result<u32> {
    ensure!(
        !value.is_empty()
            && value.bytes().all(|b| b.is_ascii_digit())
            && (value == "0" || !value.starts_with('0')),
        "invalid decimal kernel identity"
    );
    Ok(value.parse()?)
}

// Inputs are already selected private kernel observations in the *outer
// guest* viewpoint. This pure check cannot establish their provenance,
// stable PID/object identity, namespace inode or cgroup membership. Future
// runtime integration must compose it with those existing independent gates.
fn verify_numeric_mapping(
    expected_uid: u32,
    expected_gid: u32,
    outer_uid_map: &[u8],
    outer_gid_map: &[u8],
    child_uid_map: &[u8],
    child_gid_map: &[u8],
    status: &str,
) -> Result<MappedIdentity> {
    let identity = MappedIdentity {
        guest_uid: positive_child_id(expected_uid)?,
        guest_gid: positive_child_id(expected_gid)?,
    };
    for bytes in [outer_uid_map, outer_gid_map, child_uid_map, child_gid_map] {
        ensure!(bytes.len() as u64 <= MAX_MAP, "oversized map");
    }
    ensure!(
        exact_outer_map(outer_uid_map) && exact_outer_map(outer_gid_map),
        "outer map mismatch"
    );
    ensure!(
        exact_map(child_uid_map, "65536", "65536") && exact_map(child_gid_map, "65536", "65536"),
        "child map mismatch"
    );
    ensure!(
        status.len() <= MAX_STATUS && status.ends_with('\n') && !status.contains(['\0', '\r']),
        "invalid bounded status"
    );
    for (key, expected) in [("Uid:", identity.guest_uid), ("Gid:", identity.guest_gid)] {
        let expected = expected.to_string();
        ensure!(
            field(status, key)?
                .split_ascii_whitespace()
                .eq([expected.as_str(); 4]),
            "mapped real/effective/saved/filesystem identity mismatch"
        );
    }
    for value in field(status, "Groups:")?.split_ascii_whitespace() {
        let id = canonical_decimal(value)?;
        // Child GID 0 (guest 65536) is excluded even when the primary
        // identity is positive, as are all IDs outside the child mapping.
        ensure!(
            (CHILD_BASE + 1..CHILD_BASE + CHILD_COUNT).contains(&id),
            "root or unmapped supplementary group"
        );
    }
    for key in ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"] {
        ensure!(
            field(status, key)? == "0000000000000000",
            "capability mask not zero"
        );
    }
    ensure!(
        field(status, "NoNewPrivs:")? == "1"
            && field(status, "Seccomp:")? == "2"
            && canonical_decimal(field(status, "Seccomp_filters:")?)? > 0,
        "security contract mismatch"
    );
    Ok(identity)
}

const OUTER: &[u8] = b"         0          0     131072\n";
const CHILD: &[u8] = b"         0      65536      65536\n";

fn status(uid: u32, gid: u32, groups: &str) -> String {
    format!("Name:\tfixture\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t{gid}\t{gid}\t{gid}\t{gid}\nGroups:\t{groups}\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n")
}

fn verify(uid: u32, gid: u32, value: &str) -> Result<MappedIdentity> {
    verify_numeric_mapping(uid, gid, OUTER, OUTER, CHILD, CHILD, value)
}

#[test]
fn positive_descriptor_identities_and_boundaries() {
    // Candidate identities only; there is no image/profile allowlist or
    // runtime admission here. Unequal IDs prove they are checked separately.
    for (uid, gid) in [(1000, 1000), (101, 101), (1, 65535), (65535, 1)] {
        let guest_uid = CHILD_BASE + uid;
        let guest_gid = CHILD_BASE + gid;
        for groups in ["", "65537 66536 131071"] {
            assert_eq!(
                verify(uid, gid, &status(guest_uid, guest_gid, groups)).unwrap(),
                MappedIdentity {
                    guest_uid,
                    guest_gid
                }
            );
        }
    }
    for invalid in [0, 65536, u32::MAX] {
        let value = status(66536, 66536, "");
        assert!(verify(invalid, 1000, &value).is_err());
        assert!(verify(1000, invalid, &value).is_err());
    }
}

#[test]
fn exact_outer_and_child_maps_independently_required() {
    let value = status(66536, 65637, "");
    for wrong in [
        b"0 0 65536\n".as_slice(),
        b"0 65536 65536\n",
        b"0 0 131072\n1 1 1\n",
        b"0 0 131072",
        b"0 0 0131072\n",
        b"0 0 131072\r\n",
    ] {
        assert!(verify_numeric_mapping(1000, 101, wrong, OUTER, CHILD, CHILD, &value).is_err());
        assert!(verify_numeric_mapping(1000, 101, OUTER, wrong, CHILD, CHILD, &value).is_err());
    }
    for wrong in [
        b"0 0 65536\n".as_slice(),
        b"0 65537 65536\n",
        b"0 65536 65535\n",
        b"1 65537 65535\n",
        b"0 65536 65536\n0 0 1\n",
        b"0 65536 65536",
    ] {
        assert!(verify_numeric_mapping(1000, 101, OUTER, OUTER, wrong, CHILD, &value).is_err());
        assert!(verify_numeric_mapping(1000, 101, OUTER, OUTER, CHILD, wrong, &value).is_err());
    }
    let oversized = format!("{}0 0 131072\n", " ".repeat(128));
    assert!(
        verify_numeric_mapping(1000, 101, oversized.as_bytes(), OUTER, CHILD, CHILD, &value)
            .is_err()
    );
}

#[test]
fn rejects_each_changed_identity_slot_and_invalid_supplementary_group() {
    let value = status(66536, 65637, "");
    for (key, expected) in [("Uid:", "66536"), ("Gid:", "65637")] {
        let original = format!("{key}\t{expected}\t{expected}\t{expected}\t{expected}");
        for slot in 0..4 {
            for bad in ["0", "65536", "131072", "066536", "+66536", "4294967295"] {
                let mut ids = [expected; 4];
                ids[slot] = bad;
                let altered = value.replace(&original, &format!("{key}\t{}", ids.join("\t")));
                assert!(verify(1000, 101, &altered).is_err());
            }
        }
        assert!(verify(
            1000,
            101,
            &value.replace(&original, &format!("{key}\t{expected}"))
        )
        .is_err());
    }
    for groups in [
        "0",
        "65535",
        "65536",
        "65537 65536",
        "131072",
        "4294967296",
        "+65537",
        "065537",
        "65537 x",
    ] {
        assert!(verify(1000, 101, &status(66536, 65637, groups)).is_err());
    }
}

#[test]
fn malformed_status_and_each_security_field_fail_closed() {
    let value = status(66536, 65637, "");
    for key in [
        "Uid:",
        "Gid:",
        "Groups:",
        "CapInh:",
        "CapPrm:",
        "CapEff:",
        "CapBnd:",
        "CapAmb:",
        "NoNewPrivs:",
        "Seccomp:",
        "Seccomp_filters:",
    ] {
        let row = value.lines().find(|line| line.starts_with(key)).unwrap();
        assert!(verify(1000, 101, &value.replace(&format!("{row}\n"), "")).is_err());
        assert!(verify(1000, 101, &format!("{value}{row}\n")).is_err());
        if key.starts_with("Cap") {
            for bad in ["0000000000000001", "0", "00000000000000000", "not-a-mask"] {
                assert!(verify(1000, 101, &value.replace(row, &format!("{key}\t{bad}"))).is_err());
            }
        }
    }
    for (key, bad) in [
        ("NoNewPrivs:", "0"),
        ("Seccomp:", "0"),
        ("Seccomp:", "1"),
        ("Seccomp_filters:", "0"),
        ("Seccomp_filters:", "+1"),
        ("Seccomp_filters:", "4294967296"),
    ] {
        let row = value.lines().find(|line| line.starts_with(key)).unwrap();
        assert!(verify(1000, 101, &value.replace(row, &format!("{key}\t{bad}"))).is_err());
    }
    for malformed in [
        value.trim_end_matches('\n').to_owned(),
        format!("{value}\0\n"),
        value.replace('\n', "\r\n"),
        format!("{value}{}\n", " ".repeat(MAX_STATUS)),
    ] {
        assert!(verify(1000, 101, &malformed).is_err());
    }
}

// SPDX-License-Identifier: AGPL-3.0-only
//! Inert production persistence only. There is deliberately no constructor,
//! transition or runtime selector; any populated ledger blocks daemon startup.
use super::{PersistedState, canonical_guest_ip, rule_targets_guest_ip};
use anyhow::{Result, ensure};
use ironcell_core::{
    CellKind, CellState, DeployContainerRequest, GuestBundlePin, GuestVariant,
    HTTP_ECHO_REMAP_CONFIG_DIGEST, HTTP_ECHO_REMAP_IMAGE, HTTP_ECHO_REMAP_MANIFEST_DIGEST,
};
use serde::de::{Error, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Default, Serialize)]
#[serde(transparent)]
pub(super) struct Ledger(BTreeMap<String, Record>);
impl Ledger {
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
pub(super) fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Ledger>, D::Error> {
    // Exact JSON object: absent is handled by serde default; explicit null
    // and sequence are invalid. Do not silently collapse duplicate keys.
    struct Unique;
    impl<'de> Visitor<'de> for Unique {
        type Value = Option<Ledger>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a unique-key numeric ledger object")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut rows = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<String, Record>()? {
                if rows.insert(key, value).is_some() {
                    return Err(A::Error::custom("duplicate numeric ledger cell"));
                }
            }
            Ok(Some(Ledger(rows)))
        }
    }
    d.deserialize_map(Unique)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case", deny_unknown_fields)]
enum Phase {
    Reserved {},
    Posting {},
    Registered { stable_object_sha256: String },
    Starting { stable_object_sha256: String },
    Stopping { stable_object_sha256: String },
    Retiring { stable_object_sha256: String },
    Retired { stable_object_sha256: String },
}
impl Phase {
    fn stable(&self) -> Option<&str> {
        match self {
            Self::Reserved {} | Self::Posting {} => None,
            Self::Registered {
                stable_object_sha256,
            }
            | Self::Starting {
                stable_object_sha256,
            }
            | Self::Stopping {
                stable_object_sha256,
            }
            | Self::Retiring {
                stable_object_sha256,
            }
            | Self::Retired {
                stable_object_sha256,
            } => Some(stable_object_sha256),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourcePin {
    source_commit: String,
    init_sha256: String,
    agent_sha256: String,
    bundle: GuestBundlePin,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u32,
    owner: String,
    cell: String,
    target_ip: String,
    variant: GuestVariant,
    vcpus: u32,
    memory_mib: u64,
    disk_gib: u64,
    image: String,
    manifest_digest: String,
    config_digest: String,
    descriptor_sha256: String,
    mapping_version: u32,
    outer_uid_count: u32,
    outer_gid_count: u32,
    child_uid_base: u32,
    child_gid_base: u32,
    child_uid_count: u32,
    child_gid_count: u32,
    uid: u32,
    gid: u32,
    guest_uid: u32,
    guest_gid: u32,
    source: SourcePin,
    state: Phase,
}
fn hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && s.bytes().any(|b| b != b'0')
}
fn descriptor(owner: &str) -> Result<String> {
    // Same exact fixed typed request and domain as the reviewed oracle.
    // No request/selector is exposed. This hashes a known constant shape.
    let request: DeployContainerRequest = serde_json::from_value(serde_json::json!({
        "name":owner,"image":HTTP_ECHO_REMAP_IMAGE,"user":"1000:1000","identity_policy":"non_root_numeric",
        "placement":"isolated","sensitive":true,"memory_mib":128,"vcpus":1
    }))?;
    let mut hash = Sha256::new();
    hash.update(b"ironcell-disjoint-numeric-v1-descriptor\0");
    hash.update(serde_json::to_vec(&request)?);
    Ok(hex::encode(hash.finalize()))
}

fn valid_pin(pin: &SourcePin) -> bool {
    hex(&pin.source_commit, 40)
        && hex(&pin.init_sha256, 64)
        && hex(&pin.agent_sha256, 64)
        && [
            &pin.bundle.manifest_sha256,
            &pin.bundle.kernel_sha256,
            &pin.bundle.rootfs_sha256,
        ]
        .iter()
        .all(|v| hex(v, 64))
}

pub(super) fn validate(state: &PersistedState) -> Result<()> {
    let empty = Ledger::default();
    let ledger = state.numeric_remap_ledger.as_ref().unwrap_or(&empty);
    if !ledger.is_empty() {
        ensure!(
            state.schema_version == super::NUMERIC_REMAP_STATE_SCHEMA_VERSION,
            "numeric ledger requires exact schema"
        );
    }
    // No unmarked numeric variant, even on historical schema readers/writers.
    for (key, cell) in &state.cells {
        ensure!(
            (cell.guest_variant == GuestVariant::DisjointNumericEchoReleaseV1)
                == ledger.0.contains_key(key),
            "numeric variant ledger mismatch"
        );
    }
    let mut owners = BTreeSet::new();
    let mut objects = BTreeSet::new();
    for (key, r) in &ledger.0 {
        ensure!(
            r.version == 1
                && r.variant == GuestVariant::DisjointNumericEchoReleaseV1
                && ironcell_core::validate_container_name(&r.owner).is_ok()
                && ironcell_core::validate_cell_name(key).is_ok()
                && key == &r.cell
                && key == &ironcell_core::placement::isolated_cell_name(&r.owner)
                && owners.insert(&r.owner)
                && r.image == HTTP_ECHO_REMAP_IMAGE
                && r.manifest_digest == HTTP_ECHO_REMAP_MANIFEST_DIGEST
                && r.config_digest == HTTP_ECHO_REMAP_CONFIG_DIGEST
                && r.descriptor_sha256 == descriptor(&r.owner)?
                && r.mapping_version == 1
                && r.outer_uid_count == 131072
                && r.outer_gid_count == 131072
                && r.child_uid_base == 65536
                && r.child_gid_base == 65536
                && r.child_uid_count == 65536
                && r.child_gid_count == 65536
                && r.uid == 1000
                && r.gid == 1000
                && r.guest_uid == 66536
                && r.guest_gid == 66536
                && valid_pin(&r.source)
                && r.state
                    .stable()
                    .is_none_or(|id| hex(id, 64) && objects.insert(id))
                && ironcell_core::capacity::CellAllocation::new(r.vcpus, r.memory_mib, r.disk_gib)
                    .is_ok(),
            "invalid numeric immutable ledger binding"
        );
        let cell = state
            .cells
            .get(key)
            .ok_or_else(|| anyhow::anyhow!("numeric cell missing"))?;
        let ip = canonical_guest_ip(cell)
            .ok_or_else(|| anyhow::anyhow!("invalid numeric IPv4 identity"))?;
        let token = state
            .guest_tokens
            .get(key)
            .ok_or_else(|| anyhow::anyhow!("numeric token missing"))?;
        ensure!(
            cell.name == *key
                && cell.guest_variant == r.variant
                && cell.kind == CellKind::Isolated
                && cell.guest_bundle_pin.as_ref() == Some(&r.source.bundle)
                && cell.remap_owner.is_none()
                && cell.volume_owner.is_none()
                && (cell.vcpus, cell.memory_mib, cell.disk_gib)
                    == (r.vcpus, r.memory_mib, r.disk_gib)
                && r.target_ip == ip.to_string()
                && token.strip_prefix("ic_").is_some_and(|id| hex(id, 64))
                && !state
                    .guest_tokens
                    .iter()
                    .any(|(other, t)| other != key && t == token)
                && !state.cells.iter().any(|(other, c)| other != key
                    && (c.name == *key
                        || canonical_guest_ip(c) == Some(ip)
                        || c.remap_owner.as_ref() == Some(&r.owner)
                        || c.volume_owner.as_ref() == Some(&r.owner)))
                && !state.guest_only_owners.contains_key(key)
                && !state.guest_only_owners.values().any(|o| o == &r.owner)
                && !state.remap_container_ids.contains_key(&r.owner)
                && !state
                    .remap_container_ids
                    .values()
                    .any(|id| r.state.stable() == Some(id.as_str()))
                && cell.pid.is_some() == cell.process_identity.is_some()
                && cell.pid.is_none_or(|pid| pid > 1 && pid <= i32::MAX as u32)
                && cell
                    .process_identity
                    .as_ref()
                    .is_none_or(|identity| identity.start_ticks > 0
                        && uuid::Uuid::parse_str(&identity.boot_id)
                            .ok()
                            .is_some_and(|id| !id.is_nil() && id.to_string() == identity.boot_id))
                && (cell.state != CellState::Running || cell.pid.is_some())
                && !state.desired_cells.contains(key)
                && !state.desired_containers.contains(&r.owner)
                && !state
                    .port_forwards
                    .iter()
                    .chain(
                        state
                            .pending_deployments
                            .values()
                            .flat_map(|p| &p.port_intents)
                    )
                    .any(|rule| rule.cell_name == *key
                        || rule.container_name == r.owner
                        || rule_targets_guest_ip(rule, ip)),
            "numeric cell, ownership, intent or publication overlap"
        );
        // Cross-map aliases must not masquerade as an ordinary exact match.
        ensure!(
            !state.containers.iter().any(|(name, item)| {
                (name == &r.owner || item.name == r.owner || item.cell_name == *key)
                    && !(name == &r.owner && item.name == r.owner && item.cell_name == *key)
            }) && !state
                .pending_deployments
                .iter()
                .any(|(name, p)| (name == &r.owner || p.cell_name == *key)
                    && !(name == &r.owner && p.cell_name == *key)),
            "numeric registry owner alias"
        );
        let item = state.containers.get(&r.owner);
        let pending = state.pending_deployments.get(&r.owner);
        let spec = state.spec_hashes.get(&r.owner);
        match &r.state {
            Phase::Reserved {} | Phase::Retired { .. } => {
                ensure!(
                    item.is_none()
                        && pending.is_none()
                        && spec.is_none()
                        && cell.container_count == 0
                        && cell.reserved_memory_mib == 0
                        && cell.pending_deployments.is_empty(),
                    "numeric inactive phase has registered rows"
                );
            }
            Phase::Posting {} => {
                let p = pending.ok_or_else(|| anyhow::anyhow!("numeric posting marker missing"))?;
                ensure!(
                    item.is_none()
                        && spec.is_none()
                        && cell.container_count == 0
                        && cell.reserved_memory_mib == 0
                        && p.runtime_profile.is_none()
                        && p.publication_scope.is_none()
                        && !p.named_volumes
                        && p.port_intents.is_empty()
                        && p.vmm_identity.is_some()
                        && cell.process_identity == p.vmm_identity
                        && cell.pid.is_some()
                        && cell.state == CellState::Running
                        && (cell.pending_deployments.is_empty()
                            || cell.pending_deployments == [r.owner.clone()]),
                    "invalid numeric posting reservation"
                );
            }
            Phase::Registered { .. }
            | Phase::Starting { .. }
            | Phase::Stopping { .. }
            | Phase::Retiring { .. } => {
                let i = item.ok_or_else(|| anyhow::anyhow!("numeric registered row missing"))?;
                ensure!(
                    pending.is_none()
                        && spec == Some(&r.descriptor_sha256)
                        && cell.container_count == 1
                        && cell.reserved_memory_mib == 128
                        && cell.pending_deployments.is_empty()
                        && i.image == r.image
                        && i.memory_mib == 128
                        && i.vcpus == Some(1)
                        && i.ports.is_empty()
                        && i.volumes.is_empty()
                        && i.stack.is_none()
                        && i.runtime_profile.is_none()
                        && i.publication_scope.is_none()
                        && !i.colocation_verified
                        && i.placement.cell_name == *key
                        && i.placement.cell_kind == CellKind::Isolated
                        && i.placement.create_new_cell
                        && (i.state != "running" || cell.state == CellState::Running)
                        && if matches!(r.state, Phase::Registered { .. }) {
                            matches!(i.state.as_str(), "running" | "stopped" | "unknown")
                        } else {
                            i.state == "unknown"
                        },
                    "invalid numeric registered/uncertain row"
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
fn fixture(phase: Phase) -> PersistedState {
    use ironcell_core::{CellInfo, ContainerInfo, ProcessIdentity};
    let owner = "echo--fixture".to_string();
    let cell_name = ironcell_core::placement::isolated_cell_name(&owner);
    let source = SourcePin {
        source_commit: "1".repeat(40),
        init_sha256: "2".repeat(64),
        agent_sha256: "3".repeat(64),
        bundle: GuestBundlePin {
            manifest_sha256: "4".repeat(64),
            kernel_sha256: "5".repeat(64),
            rootfs_sha256: "6".repeat(64),
        },
    };
    let binding = descriptor(&owner).unwrap();
    let r = Record {
        version: 1,
        owner: owner.clone(),
        cell: cell_name.clone(),
        target_ip: "10.77.0.10".into(),
        variant: GuestVariant::DisjointNumericEchoReleaseV1,
        vcpus: 2,
        memory_mib: 512,
        disk_gib: 8,
        image: HTTP_ECHO_REMAP_IMAGE.into(),
        manifest_digest: HTTP_ECHO_REMAP_MANIFEST_DIGEST.into(),
        config_digest: HTTP_ECHO_REMAP_CONFIG_DIGEST.into(),
        descriptor_sha256: binding.clone(),
        mapping_version: 1,
        outer_uid_count: 131072,
        outer_gid_count: 131072,
        child_uid_base: 65536,
        child_gid_base: 65536,
        child_uid_count: 65536,
        child_gid_count: 65536,
        uid: 1000,
        gid: 1000,
        guest_uid: 66536,
        guest_gid: 66536,
        source: source.clone(),
        state: phase.clone(),
    };
    let registered = matches!(
        phase,
        Phase::Registered { .. }
            | Phase::Starting { .. }
            | Phase::Stopping { .. }
            | Phase::Retiring { .. }
    );
    let posting = matches!(phase, Phase::Posting {});
    let process = ProcessIdentity {
        boot_id: "12345678-1234-1234-1234-123456789abc".into(),
        start_ticks: 123,
    };
    let now = chrono::Utc::now();
    let c = CellInfo {
        guest_variant: r.variant,
        guest_bundle_pin: Some(source.bundle),
        remap_owner: None,
        name: cell_name.clone(),
        kind: CellKind::Isolated,
        state: if posting {
            CellState::Running
        } else {
            CellState::Stopped
        },
        vcpus: r.vcpus,
        memory_mib: r.memory_mib,
        reserved_memory_mib: if registered { 128 } else { 0 },
        disk_gib: r.disk_gib,
        ip_address: Some(r.target_ip.clone()),
        socket_path: "fixture.sock".into(),
        pid: posting.then_some(123),
        process_identity: posting.then_some(process.clone()),
        container_count: usize::from(registered),
        pending_deployments: vec![],
        volume_owner: None,
        created_at: now,
        last_error: None,
    };
    let mut store = PersistedState {
        schema_version: 10,
        numeric_remap_ledger: Some(Ledger(BTreeMap::from([(cell_name.clone(), r)]))),
        ..Default::default()
    };
    store.cells.insert(cell_name.clone(), c);
    store
        .guest_tokens
        .insert(cell_name.clone(), format!("ic_{}", "a".repeat(64)));
    if posting {
        store.pending_deployments.insert(
            owner.clone(),
            super::workload_admission::PendingDeployment {
                publication_scope: None,
                cell_name: cell_name.clone(),
                vmm_identity: Some(process),
                port_intents: vec![],
                named_volumes: false,
                runtime_profile: None,
            },
        );
    }
    if registered {
        let req: DeployContainerRequest = serde_json::from_value(
            serde_json::json!({"name":owner,"image":HTTP_ECHO_REMAP_IMAGE,
            "placement":"isolated","sensitive":true,"vcpus":1,"memory_mib":128}),
        )
        .unwrap();
        let decision = ironcell_core::placement::decide_placement(
            &req,
            &[],
            &ironcell_core::Config::default().placement,
        );
        assert_eq!(decision.cell_name, cell_name);
        store.containers.insert(
            owner.clone(),
            ContainerInfo {
                publication_scope: None,
                colocation_verified: false,
                runtime_profile: None,
                name: owner.clone(),
                image: HTTP_ECHO_REMAP_IMAGE.into(),
                cell_name,
                state: if matches!(phase, Phase::Registered { .. }) {
                    "stopped".into()
                } else {
                    "unknown".into()
                },
                ports: vec![],
                volumes: vec![],
                stack: None,
                memory_mib: 128,
                vcpus: Some(1),
                placement: decision,
                created_at: now,
                last_error: None,
            },
        );
        store.spec_hashes.insert(owner, binding);
    }
    store
}

#[cfg(test)]
pub(super) fn reserved_fixture() -> PersistedState {
    fixture(Phase::Reserved {})
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Scratch(std::path::PathBuf);
    impl Scratch {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "ironcell-numeric-persist-test-{}",
                uuid::Uuid::new_v4()
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn actual_persisted_phases_are_closed_and_startup_refuses_every_populated_ledger() {
        let scratch = Scratch::new();
        let path = scratch.0.join("state.json");
        let cfg = ironcell_core::Config {
            state_dir: scratch.0.clone(),
            ..Default::default()
        };
        let id = "b".repeat(64);
        for phase in [
            Phase::Reserved {},
            Phase::Posting {},
            Phase::Registered {
                stable_object_sha256: id.clone(),
            },
            Phase::Starting {
                stable_object_sha256: id.clone(),
            },
            Phase::Stopping {
                stable_object_sha256: id.clone(),
            },
            Phase::Retiring {
                stable_object_sha256: id.clone(),
            },
            Phase::Retired {
                stable_object_sha256: id.clone(),
            },
        ] {
            let state = fixture(phase);
            super::super::write_state(&path, &state).unwrap();
            let before = std::fs::read(&path).unwrap();
            let loaded = super::super::read_state(&path).unwrap();
            assert_eq!(
                serde_json::to_value(&loaded).unwrap(),
                serde_json::to_value(&state).unwrap()
            );
            assert!(super::super::AppState::load_state(&cfg).is_err());
            assert_eq!(std::fs::read(&path).unwrap(), before);
            assert!(
                super::super::write_state_with_limit(&path, &loaded, before.len() - 1).is_err()
            );
            assert_eq!(std::fs::read(&path).unwrap(), before);
            let mut lowered = loaded;
            lowered.schema_version = 9;
            assert!(super::super::write_state(&path, &lowered).is_err());
            assert_eq!(std::fs::read(&path).unwrap(), before);
        }
    }
    #[test]
    fn actual_reader_writer_refuse_aliases_malformed_phase_and_publication() {
        let scratch = Scratch::new();
        let path = scratch.0.join("state.json");
        let state = fixture(Phase::Registered {
            stable_object_sha256: "b".repeat(64),
        });
        super::super::write_state(&path, &state).unwrap();
        let good = std::fs::read(&path).unwrap();
        let value = serde_json::to_value(&state).unwrap();
        let key = state.cells.keys().next().unwrap();
        let owner = "echo--fixture";
        for mutate in 0..14 {
            let mut raw = value.clone();
            match mutate {
                0 => raw["numeric_remap_ledger"][key]["owner"] = "foreign".into(),
                1 => raw["numeric_remap_ledger"][key]["guest_uid"] = 65536.into(),
                2 => {
                    raw["numeric_remap_ledger"][key]["source"]["source_commit"] =
                        "x".repeat(40).into()
                }
                3 => {
                    raw["numeric_remap_ledger"][key]["state"]["stable_object_sha256"] =
                        "0".repeat(64).into()
                }
                4 => raw["numeric_remap_ledger"][key]["state"]["phase"] = "unknown".into(),
                5 => raw["desired_containers"] = serde_json::json!([owner]),
                6 => raw["cells"][key]["guest_variant"] = "standard".into(),
                7 => raw["containers"][owner]["cell_name"] = "foreign".into(),
                8 => raw["numeric_remap_ledger"][key]["target_ip"] = "10.77.0.11".into(),
                9 => {
                    raw["port_forwards"] = serde_json::json!([{"host_port":20000,"container_port":80,"protocol":"tcp","cell_name":"foreign",
                    "target_ip":"10.77.0.10","container_name":"foreign","active":false}])
                }
                10 => {
                    let mut alias = raw["cells"][key].clone();
                    alias["name"] = "foreign".into();
                    alias["guest_variant"] = "standard".into();
                    raw["cells"]["foreign"] = alias;
                }
                11 => raw["guest_only_owners"] = serde_json::json!({key:owner}),
                12 => {
                    raw["containers"][owner]["ports"] = serde_json::json!([{"host_port":20000,"container_port":80,"protocol":"tcp"}])
                }
                13 => raw["numeric_remap_ledger"][key]["future"] = true.into(),
                _ => unreachable!(),
            }
            let bytes = serde_json::to_vec(&raw).unwrap();
            super::super::write_private_file(&path, &bytes).unwrap();
            assert!(
                super::super::read_state(&path).is_err(),
                "mutation {mutate}"
            );
            if let Ok(typed) = serde_json::from_slice::<PersistedState>(&bytes) {
                // Unknown discarded data is rejected specifically by the
                // raw canonical reader; typed writer must reject bad invariants.
                assert!(
                    super::super::write_state(&path, &typed).is_err(),
                    "typed mutation {mutate}"
                );
                assert_eq!(std::fs::read(&path).unwrap(), bytes);
            }
        }
        for schema in [1, 2, 3, 4, 5, 6, 7, 8, 9, 10] {
            let mut raw = value.clone();
            raw["schema_version"] = schema.into();
            if schema == 10 {
                raw["numeric_remap_ledger"] = serde_json::json!({});
            } else {
                raw.as_object_mut().unwrap().remove("numeric_remap_ledger");
            }
            super::super::write_private_file(&path, &serde_json::to_vec(&raw).unwrap()).unwrap();
            assert!(super::super::read_state(&path).is_err());
        }
        let text = serde_json::to_string(&value).unwrap();
        let record = serde_json::to_string(&value["numeric_remap_ledger"][key]).unwrap();
        let single = format!("\"{key}\":{record}");
        let duplicate = text.replace(&single, &format!("{single},{single}"));
        assert_ne!(duplicate, text);
        super::super::write_private_file(&path, duplicate.as_bytes()).unwrap();
        assert!(super::super::read_state(&path).is_err());
        super::super::write_private_file(&path, &good).unwrap();
        assert!(super::super::read_state(&path).is_ok());
    }
}

#[cfg(test)]
mod transaction;

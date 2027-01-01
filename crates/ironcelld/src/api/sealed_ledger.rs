// SPDX-License-Identifier: AGPL-3.0-only
//! Schema-11 sealed Echo format, inert parser/writer only. A populated
//! ledger must be refused before all host effects. No runtime constructor.
use super::{PersistedState, canonical_guest_ip, rule_targets_guest_ip};
use anyhow::{Result, ensure};
use ironcell_core::{
    CellKind, CellState, DeployContainerRequest, GuestBundlePin, GuestVariant,
    HTTP_ECHO_REMAP_CONFIG_DIGEST, HTTP_ECHO_REMAP_IMAGE, HTTP_ECHO_REMAP_MANIFEST_DIGEST,
    ProcessIdentity,
};
use serde::de::{Error, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
};

#[derive(Debug, Clone, Default, Serialize)]
#[serde(transparent)]
pub(super) struct Ledger(BTreeMap<String, Record>);
impl Ledger {
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
pub(super) fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Ledger>, D::Error> {
    struct Unique;
    impl<'de> Visitor<'de> for Unique {
        type Value = Option<Ledger>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a unique-key sealed numeric ledger object")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut rows = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<String, Record>()? {
                if rows.insert(key, value).is_some() {
                    return Err(A::Error::custom("duplicate sealed ledger cell"));
                }
            }
            Ok(Some(Ledger(rows)))
        }
    }
    d.deserialize_map(Unique)
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cache {
    cache_receipt_sha256: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Revoked {
    cache: Cache,
    closed_readback_sha256: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Object {
    revoked: Revoked,
    stable_object_sha256: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case", deny_unknown_fields)]
enum Phase {
    Reserved {},
    ClosedFenceInstalled {},
    LeaseOpening {},
    Acquiring {},
    Acquired { cache: Cache },
    LeaseRevocationUncertain { cache: Option<Cache> },
    LeaseRevokedVerified { revoked: Revoked },
    RunPosted { revoked: Revoked },
    Registered { object: Object },
    Starting { object: Object },
    Stopping { object: Object },
    Retiring { object: Object },
    Retired { object: Object },
}
impl Phase {
    fn cache(&self) -> Option<&Cache> {
        match self {
            Self::Acquired { cache } => Some(cache),
            Self::LeaseRevocationUncertain { cache } => cache.as_ref(),
            Self::LeaseRevokedVerified { revoked } | Self::RunPosted { revoked } => {
                Some(&revoked.cache)
            }
            Self::Registered { object }
            | Self::Starting { object }
            | Self::Stopping { object }
            | Self::Retiring { object }
            | Self::Retired { object } => Some(&object.revoked.cache),
            _ => None,
        }
    }
    fn revoked(&self) -> Option<&Revoked> {
        match self {
            Self::LeaseRevokedVerified { revoked } | Self::RunPosted { revoked } => Some(revoked),
            Self::Registered { object }
            | Self::Starting { object }
            | Self::Stopping { object }
            | Self::Retiring { object }
            | Self::Retired { object } => Some(&object.revoked),
            _ => None,
        }
    }
    fn object(&self) -> Option<&Object> {
        match self {
            Self::Registered { object }
            | Self::Starting { object }
            | Self::Stopping { object }
            | Self::Retiring { object }
            | Self::Retired { object } => Some(object),
            _ => None,
        }
    }
    fn needs_network(&self) -> bool {
        !matches!(self, Self::Reserved {})
    }
    fn needs_lease(&self) -> bool {
        !matches!(self, Self::Reserved {} | Self::ClosedFenceInstalled {})
    }
    fn pending(&self) -> bool {
        matches!(
            self,
            Self::LeaseOpening {}
                | Self::Acquiring {}
                | Self::Acquired { .. }
                | Self::LeaseRevocationUncertain { .. }
                | Self::LeaseRevokedVerified { .. }
                | Self::RunPosted { .. }
        )
    }
    fn registered(&self) -> bool {
        matches!(
            self,
            Self::Registered { .. }
                | Self::Starting { .. }
                | Self::Stopping { .. }
                | Self::Retiring { .. }
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourcePin {
    build_schema: u32,
    source_commit: String,
    init_sha256: String,
    agent_sha256: String,
    bundle: GuestBundlePin,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PhysicalBinding {
    table: String,
    bridge: String,
    bridge_index: u32,
    tap: String,
    tap_index: u32,
    mac: String,
    uplink: String,
    uplink_index: u32,
    guest_subnet: String,
    lease_mark: u32,
    installed_guard_sha256: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolvedAuthority {
    addresses: Vec<String>,
    ttl_seconds: u32,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LeaseBinding {
    generation_sha256: String,
    host_boot_id: String,
    // Planned start/deadline in same boot clock; not a current expiry proof.
    opening_boottime_ms: u64,
    deadline_boottime_ms: u64,
    auth_docker_io: ResolvedAuthority,
    registry_1_docker_io: ResolvedAuthority,
    production_cloudfront_docker_com: ResolvedAuthority,
    vmm_pid: u32,
    vmm_identity: ProcessIdentity,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u32,
    owner: String,
    cell: String,
    target_ip: String,
    guest_subnet: String,
    gateway: String,
    allocation_first_octet: u8,
    allocation_last_octet: u8,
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
    token_sha256: String,
    session_sha256: String,
    network: Option<PhysicalBinding>,
    lease: Option<LeaseBinding>,
    state: Phase,
}
fn hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && s.bytes().any(|b| b != b'0')
}
fn uuid(s: &str) -> bool {
    uuid::Uuid::parse_str(s)
        .ok()
        .is_some_and(|id| !id.is_nil() && id.to_string() == s)
}
fn process(p: &ProcessIdentity) -> bool {
    p.start_ticks > 0 && uuid(&p.boot_id)
}
fn pid(v: u32) -> bool {
    v > 1 && v <= i32::MAX as u32
}
fn identifier(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}
fn descriptor(owner: &str) -> Result<String> {
    let request: DeployContainerRequest = serde_json::from_value(
        serde_json::json!({"name":owner,"image":HTTP_ECHO_REMAP_IMAGE,
        "user":"1000:1000","identity_policy":"non_root_numeric","placement":"isolated","sensitive":true,"memory_mib":128,"vcpus":1}),
    )?;
    let mut sha = Sha256::new();
    sha.update(b"ironcell-disjoint-numeric-echo-sealed-v1-descriptor\0");
    sha.update(serde_json::to_vec(&request)?);
    Ok(hex::encode(sha.finalize()))
}
fn subnet(text: &str, ip: Ipv4Addr) -> Option<(u32, u32)> {
    let (network, bits) = text.split_once('/')?;
    let address = network.parse::<Ipv4Addr>().ok()?;
    let prefix = bits.parse::<u32>().ok()?;
    if prefix != 24 || format!("{address}/{prefix}") != text {
        return None;
    }
    let mask = u32::MAX << (32 - prefix);
    let base = u32::from(address);
    let guest = u32::from(ip);
    (base & mask == base && guest & mask == base && guest != base && guest != (base | !mask))
        .then_some((base, mask))
}
// Exact conservative exclusions of the pure registry-acquisition planner.
// This is schema validation only, not a DNS/public-routing witness.
fn public_ipv4(text: &str) -> Option<Ipv4Addr> {
    let ip = text.parse::<Ipv4Addr>().ok()?;
    if ip.to_string() != text {
        return None;
    }
    let value = u32::from(ip);
    for (a, b) in [
        ([0, 0, 0, 0], 8),
        ([10, 0, 0, 0], 8),
        ([100, 64, 0, 0], 10),
        ([127, 0, 0, 0], 8),
        ([169, 254, 0, 0], 16),
        ([172, 16, 0, 0], 12),
        ([192, 0, 0, 0], 24),
        ([192, 0, 2, 0], 24),
        ([192, 31, 196, 0], 24),
        ([192, 52, 193, 0], 24),
        ([192, 88, 99, 0], 24),
        ([192, 168, 0, 0], 16),
        ([192, 175, 48, 0], 24),
        ([198, 18, 0, 0], 15),
        ([198, 51, 100, 0], 24),
        ([203, 0, 113, 0], 24),
        ([224, 0, 0, 0], 4),
        ([240, 0, 0, 0], 4),
    ] {
        let mask = u32::MAX << (32 - b);
        if value & mask == u32::from(Ipv4Addr::from(a)) & mask {
            return None;
        }
    }
    Some(ip)
}
fn valid_allocation(r: &Record, ip: Ipv4Addr) -> bool {
    let Ok(gateway) = r.gateway.parse::<Ipv4Addr>() else {
        return false;
    };
    gateway.to_string() == r.gateway
        && subnet(&r.guest_subnet, ip).is_some()
        && subnet(&r.guest_subnet, gateway).is_some()
        && r.allocation_first_octet > 0
        && r.allocation_last_octet < 255
        && r.allocation_first_octet <= r.allocation_last_octet
        && (r.allocation_first_octet..=r.allocation_last_octet).contains(&ip.octets()[3])
        && !(r.allocation_first_octet..=r.allocation_last_octet).contains(&gateway.octets()[3])
}
fn valid_network(r: &Record, n: &PhysicalBinding, ip: Ipv4Addr) -> bool {
    !n.table.is_empty()
        && n.table.len() <= 64
        && n.table.as_bytes()[0].is_ascii_alphabetic()
        && n.table
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && identifier(&n.bridge, 15)
        && identifier(&n.uplink, 15)
        && n.tap == crate::network::tap_name_for_cell(&r.cell)
        && n.mac == crate::network::mac_for_cell(&r.cell)
        && n.bridge != n.tap
        && n.bridge != n.uplink
        && n.tap != n.uplink
        && BTreeSet::from([n.bridge_index, n.tap_index, n.uplink_index]).len() == 3
        && [n.bridge_index, n.tap_index, n.uplink_index]
            .into_iter()
            .all(|v| v > 0)
        && n.lease_mark > 0
        && hex(&n.installed_guard_sha256, 64)
        && n.guest_subnet == r.guest_subnet
        && subnet(&n.guest_subnet, ip).is_some()
}
fn valid_lease(l: &LeaseBinding, n: &PhysicalBinding, ip: Ipv4Addr) -> bool {
    let Some(duration) = l.deadline_boottime_ms.checked_sub(l.opening_boottime_ms) else {
        return false;
    };
    let Some((base, mask)) = subnet(&n.guest_subnet, ip) else {
        return false;
    };
    if l.opening_boottime_ms == 0
        || !(1..=120000).contains(&duration)
        || !hex(&l.generation_sha256, 64)
        || !pid(l.vmm_pid)
        || !process(&l.vmm_identity)
        || l.host_boot_id != l.vmm_identity.boot_id
    {
        return false;
    }
    let mut count = 0usize;
    for authority in [
        &l.auth_docker_io,
        &l.registry_1_docker_io,
        &l.production_cloudfront_docker_com,
    ] {
        if !(1..=16).contains(&authority.addresses.len())
            || authority.ttl_seconds == 0
            || duration > u64::from(authority.ttl_seconds) * 1000
        {
            return false;
        }
        let mut distinct = BTreeSet::new();
        for address in &authority.addresses {
            let Some(v) = public_ipv4(address) else {
                return false;
            };
            if u32::from(v) & mask == base || !distinct.insert(v) {
                return false;
            }
        }
        count += authority.addresses.len();
    }
    count <= 48
}

pub(super) fn validate(state: &PersistedState) -> Result<()> {
    let empty = Ledger::default();
    let ledger = state.sealed_numeric_echo_ledger.as_ref().unwrap_or(&empty);
    if !ledger.is_empty() {
        ensure!(
            state.schema_version == super::SEALED_NUMERIC_STATE_SCHEMA_VERSION,
            "sealed ledger requires exact schema11"
        );
    }
    for (key, cell) in &state.cells {
        ensure!(
            (cell.guest_variant == GuestVariant::DisjointNumericEchoSealedV1)
                == ledger.0.contains_key(key),
            "sealed variant ledger mismatch"
        );
    }
    let (mut owners, mut objects, mut sessions, mut generations, mut marks, mut taps) = (
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
    );
    let mut receipts = BTreeSet::new();
    let mut shared_network: Option<(&str, u32, &str, u32, &str, &str)> = None;
    for (key, r) in &ledger.0 {
        ensure!(
            r.version == 1
                && r.owner != "acquire"
                && ironcell_core::validate_container_name(&r.owner).is_ok()
                && ironcell_core::validate_cell_name(key).is_ok()
                && key == &r.cell
                && key == &ironcell_core::placement::isolated_cell_name(&r.owner)
                && owners.insert(&r.owner)
                && r.variant == GuestVariant::DisjointNumericEchoSealedV1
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
                && r.source.build_schema == 5
                && hex(&r.source.source_commit, 40)
                && hex(&r.source.init_sha256, 64)
                && hex(&r.source.agent_sha256, 64)
                && [
                    &r.source.bundle.manifest_sha256,
                    &r.source.bundle.kernel_sha256,
                    &r.source.bundle.rootfs_sha256
                ]
                .iter()
                .all(|s| hex(s, 64))
                && hex(&r.token_sha256, 64)
                && hex(&r.session_sha256, 64)
                && sessions.insert(&r.session_sha256)
                && ironcell_core::capacity::CellAllocation::new(r.vcpus, r.memory_mib, r.disk_gib)
                    .is_ok()
                && r.state
                    .cache()
                    .is_none_or(|c| hex(&c.cache_receipt_sha256, 64)
                        && receipts.insert(&c.cache_receipt_sha256))
                && r.state
                    .revoked()
                    .is_none_or(|v| hex(&v.closed_readback_sha256, 64))
                && r.state
                    .object()
                    .is_none_or(|v| hex(&v.stable_object_sha256, 64)
                        && objects.insert(&v.stable_object_sha256)
                        && !state
                            .remap_container_ids
                            .values()
                            .any(|x| x == &v.stable_object_sha256)),
            "invalid immutable sealed ledger binding"
        );
        let cell = state
            .cells
            .get(key)
            .ok_or_else(|| anyhow::anyhow!("sealed cell missing"))?;
        let ip = canonical_guest_ip(cell).ok_or_else(|| anyhow::anyhow!("sealed IPv4 invalid"))?;
        let token = state
            .guest_tokens
            .get(key)
            .ok_or_else(|| anyhow::anyhow!("sealed token missing"))?;
        ensure!(
            r.state.needs_network() == r.network.is_some()
                && r.state.needs_lease() == r.lease.is_some(),
            "sealed phase physical or lease shape mismatch"
        );
        if let Some(n) = &r.network {
            let shared = (
                n.bridge.as_str(),
                n.bridge_index,
                n.uplink.as_str(),
                n.uplink_index,
                n.table.as_str(),
                n.guest_subnet.as_str(),
            );
            ensure!(
                shared_network.is_none_or(|previous| previous == shared),
                "sealed network generation overlap"
            );
            shared_network = Some(shared);
            ensure!(
                valid_network(r, n, ip)
                    && marks.insert(n.lease_mark)
                    && taps.insert(n.tap_index)
                    && !state.cells.iter().any(|(other, c)| other != key
                        && (crate::network::tap_name_for_cell(&c.name) == n.tap
                            || crate::network::mac_for_cell(&c.name) == n.mac)),
                "sealed physical identity overlap"
            );
            if let Some(l) = &r.lease {
                ensure!(
                    valid_lease(l, n, ip) && generations.insert(&l.generation_sha256),
                    "sealed lease binding invalid"
                );
            }
        }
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
                && valid_allocation(r, ip)
                && token.strip_prefix("ic_").is_some_and(|id| hex(id, 64))
                && r.token_sha256 == ironcell_core::hash_token(token)
                && !state
                    .guest_tokens
                    .iter()
                    .any(|(other, t)| other != key && t == token)
                && cell.pid.is_some() == cell.process_identity.is_some()
                && cell.pid.is_none_or(pid)
                && cell.process_identity.as_ref().is_none_or(process)
                && (cell.state != CellState::Running || cell.pid.is_some())
                && !state.cells.iter().any(|(other, c)| other != key
                    && (c.name == *key
                        || canonical_guest_ip(c) == Some(ip)
                        || c.remap_owner.as_ref() == Some(&r.owner)
                        || c.volume_owner.as_ref() == Some(&r.owner)))
                && !state.guest_only_owners.contains_key(key)
                && !state.guest_only_owners.values().any(|o| o == &r.owner)
                && !state.remap_container_ids.contains_key(&r.owner)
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
            "sealed cell, ownership, intent or publication overlap"
        );
        ensure!(
            !state.containers.iter().any(|(name, item)| (name == &r.owner
                || item.name == r.owner
                || item.cell_name == *key)
                && !(name == &r.owner && item.name == r.owner && item.cell_name == *key))
                && !state
                    .pending_deployments
                    .iter()
                    .any(|(name, p)| (name == &r.owner || p.cell_name == *key)
                        && !(name == &r.owner && p.cell_name == *key)),
            "sealed owner alias"
        );
        let item = state.containers.get(&r.owner);
        let pending = state.pending_deployments.get(&r.owner);
        let spec = state.spec_hashes.get(&r.owner);
        if matches!(r.state, Phase::Reserved {}) {
            ensure!(
                cell.pid.is_none()
                    && cell.process_identity.is_none()
                    && cell.state != CellState::Running,
                "sealed reservation cannot have active VM"
            );
        }
        if r.state.pending() {
            let l = r
                .lease
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("sealed lease missing"))?;
            let p = pending.ok_or_else(|| anyhow::anyhow!("sealed pending row missing"))?;
            ensure!(
                item.is_none()
                    && spec.is_none()
                    && cell.container_count == 0
                    && cell.reserved_memory_mib == 0
                    && p.runtime_profile.is_none()
                    && p.publication_scope.is_none()
                    && !p.named_volumes
                    && p.port_intents.is_empty()
                    && p.vmm_identity.as_ref() == Some(&l.vmm_identity)
                    && (if matches!(r.state, Phase::LeaseRevocationUncertain { .. })
                        && cell.pid.is_none()
                    {
                        cell.state != CellState::Running
                    } else {
                        cell.state == CellState::Running
                            && cell.pid == Some(l.vmm_pid)
                            && cell.process_identity.as_ref() == Some(&l.vmm_identity)
                    })
                    && (cell.pending_deployments.is_empty()
                        || cell.pending_deployments == [r.owner.clone()]),
                "invalid sealed pending acquisition/run"
            );
        } else if r.state.registered() {
            let i = item.ok_or_else(|| anyhow::anyhow!("sealed registered row missing"))?;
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
                "invalid sealed registered state"
            );
        } else {
            ensure!(
                item.is_none()
                    && pending.is_none()
                    && spec.is_none()
                    && cell.container_count == 0
                    && cell.reserved_memory_mib == 0
                    && cell.pending_deployments.is_empty(),
                "sealed inactive phase has registered state"
            );
        }
    }
    Ok(())
}

#[cfg(test)]
fn fixture(phase: Phase) -> PersistedState {
    use ironcell_core::ContainerInfo;
    let mut state = super::numeric_ledger::reserved_fixture();
    let owner = "echo--fixture".to_string();
    let key = ironcell_core::placement::isolated_cell_name(&owner);
    let cell = state.cells.get_mut(&key).unwrap();
    cell.guest_variant = GuestVariant::DisjointNumericEchoSealedV1;
    let source = SourcePin {
        build_schema: 5,
        source_commit: "1".repeat(40),
        init_sha256: "2".repeat(64),
        agent_sha256: "3".repeat(64),
        bundle: cell.guest_bundle_pin.clone().unwrap(),
    };
    let binding = descriptor(&owner).unwrap();
    let process = ProcessIdentity {
        boot_id: "12345678-1234-1234-1234-123456789abc".into(),
        start_ticks: 123,
    };
    let auth = |address: &str| ResolvedAuthority {
        addresses: vec![address.into()],
        ttl_seconds: 120,
    };
    let r = Record {
        version: 1,
        owner: owner.clone(),
        cell: key.clone(),
        target_ip: cell.ip_address.clone().unwrap(),
        guest_subnet: "10.77.0.0/24".into(),
        gateway: "10.77.0.1".into(),
        allocation_first_octet: 10,
        allocation_last_octet: 250,
        variant: cell.guest_variant,
        vcpus: cell.vcpus,
        memory_mib: cell.memory_mib,
        disk_gib: cell.disk_gib,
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
        source,
        token_sha256: ironcell_core::hash_token(&state.guest_tokens[&key]),
        session_sha256: "7".repeat(64),
        network: phase.needs_network().then(|| PhysicalBinding {
            table: "ironcell".into(),
            bridge: "icbr0".into(),
            bridge_index: 2,
            tap: crate::network::tap_name_for_cell(&key),
            tap_index: 3,
            mac: crate::network::mac_for_cell(&key),
            uplink: "eth0".into(),
            uplink_index: 4,
            guest_subnet: "10.77.0.0/24".into(),
            lease_mark: 42,
            installed_guard_sha256: "8".repeat(64),
        }),
        lease: phase.needs_lease().then(|| LeaseBinding {
            generation_sha256: "9".repeat(64),
            host_boot_id: process.boot_id.clone(),
            opening_boottime_ms: 1000,
            deadline_boottime_ms: 101000,
            auth_docker_io: auth("1.2.3.4"),
            registry_1_docker_io: auth("5.6.7.8"),
            production_cloudfront_docker_com: auth("9.10.11.12"),
            vmm_pid: 123,
            vmm_identity: process.clone(),
        }),
        state: phase.clone(),
    };
    state.schema_version = 11;
    state.numeric_remap_ledger = Some(super::numeric_ledger::Ledger::default());
    state.sealed_numeric_echo_ledger = Some(Ledger(BTreeMap::from([(key.clone(), r)])));
    if phase.pending() {
        cell.state = CellState::Running;
        cell.pid = Some(123);
        cell.process_identity = Some(process.clone());
        state.pending_deployments.insert(
            owner.clone(),
            super::workload_admission::PendingDeployment {
                publication_scope: None,
                cell_name: key.clone(),
                vmm_identity: Some(process),
                port_intents: vec![],
                named_volumes: false,
                runtime_profile: None,
            },
        );
    }
    if phase.registered() {
        let req:DeployContainerRequest=serde_json::from_value(serde_json::json!({"name":owner,"image":HTTP_ECHO_REMAP_IMAGE,"placement":"isolated","sensitive":true,"memory_mib":128,"vcpus":1})).unwrap();
        let decision = ironcell_core::placement::decide_placement(
            &req,
            &[],
            &ironcell_core::Config::default().placement,
        );
        state.containers.insert(
            owner.clone(),
            ContainerInfo {
                publication_scope: None,
                colocation_verified: false,
                runtime_profile: None,
                name: owner.clone(),
                image: HTTP_ECHO_REMAP_IMAGE.into(),
                cell_name: key,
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
                created_at: chrono::Utc::now(),
                last_error: None,
            },
        );
        state.spec_hashes.insert(owner, binding);
        cell.container_count = 1;
        cell.reserved_memory_mib = 128;
    }
    state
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
            let p = std::env::temp_dir()
                .join(format!("ironcell-sealed-state-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn cache() -> Cache {
        Cache {
            cache_receipt_sha256: "a".repeat(64),
        }
    }
    fn revoked() -> Revoked {
        Revoked {
            cache: cache(),
            closed_readback_sha256: "b".repeat(64),
        }
    }
    fn object() -> Object {
        Object {
            revoked: revoked(),
            stable_object_sha256: "c".repeat(64),
        }
    }
    #[test]
    fn actual_sealed_all_phases_roundtrip_and_restart_refused() {
        let d = Scratch::new();
        let path = d.0.join("state.json");
        let cfg = ironcell_core::Config {
            state_dir: d.0.clone(),
            ..Default::default()
        };
        for phase in [
            Phase::Reserved {},
            Phase::ClosedFenceInstalled {},
            Phase::LeaseOpening {},
            Phase::Acquiring {},
            Phase::Acquired { cache: cache() },
            Phase::LeaseRevocationUncertain { cache: None },
            Phase::LeaseRevocationUncertain {
                cache: Some(cache()),
            },
            Phase::LeaseRevokedVerified { revoked: revoked() },
            Phase::RunPosted { revoked: revoked() },
            Phase::Registered { object: object() },
            Phase::Starting { object: object() },
            Phase::Stopping { object: object() },
            Phase::Retiring { object: object() },
            Phase::Retired { object: object() },
        ] {
            let s = fixture(phase);
            super::super::write_state(&path, &s).unwrap();
            let bytes = std::fs::read(&path).unwrap();
            let restored = super::super::read_state(&path).unwrap();
            assert_eq!(
                serde_json::to_value(&restored).unwrap(),
                serde_json::to_value(&s).unwrap()
            );
            assert!(super::super::AppState::load_state(&cfg).is_err());
            assert!(
                super::super::write_state_with_limit(&path, &restored, bytes.len() - 1).is_err()
            );
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
        }
    }
    #[test]
    fn sealed_marker_exact_floor_and_no_old_populated_coexistence() {
        let d = Scratch::new();
        let path = d.0.join("state.json");
        let cfg = ironcell_core::Config {
            state_dir: d.0.clone(),
            ..Default::default()
        };
        let mut empty = PersistedState {
            schema_version: 11,
            numeric_remap_ledger: Some(super::super::numeric_ledger::Ledger::default()),
            sealed_numeric_echo_ledger: Some(Ledger::default()),
            ..Default::default()
        };
        super::super::write_state(&path, &empty).unwrap();
        assert_eq!(
            super::super::AppState::load_state(&cfg)
                .unwrap()
                .schema_version,
            11
        );
        let before = std::fs::read(&path).unwrap();
        for v in [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12] {
            empty.schema_version = v;
            assert!(super::super::write_state(&path, &empty).is_err());
        }
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let mut old = super::super::numeric_ledger::reserved_fixture();
        old.schema_version = 11;
        old.sealed_numeric_echo_ledger = Some(Ledger::default());
        assert!(super::super::write_state(&path, &old).is_err());
        let sealed = reserved_fixture();
        let raw = serde_json::to_value(&sealed).unwrap();
        for version in [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12] {
            let mut bad = raw.clone();
            bad["schema_version"] = version.into();
            bad.as_object_mut()
                .unwrap()
                .remove("sealed_numeric_echo_ledger");
            if version < 10 {
                bad.as_object_mut().unwrap().remove("numeric_remap_ledger");
            }
            super::super::write_private_file(&path, &serde_json::to_vec(&bad).unwrap()).unwrap();
            assert!(super::super::read_state(&path).is_err());
        }
    }
    #[test]
    fn sealed_actual_reader_writer_refuse_bad_physical_lease_receipt_aliases() {
        let d = Scratch::new();
        let path = d.0.join("state.json");
        let s = fixture(Phase::RunPosted { revoked: revoked() });
        let key = s.cells.keys().next().unwrap();
        let raw = serde_json::to_value(&s).unwrap();
        for i in 0..19 {
            let mut bad = raw.clone();
            let row = &mut bad["sealed_numeric_echo_ledger"][key];
            match i {
                0 => row["owner"] = "acquire".into(),
                1 => row["source"]["build_schema"] = 4.into(),
                2 => row["session_sha256"] = "0".repeat(64).into(),
                3 => row["token_sha256"] = "a".repeat(64).into(),
                4 => row["network"]["tap_index"] = 2.into(),
                5 => row["network"]["lease_mark"] = 0.into(),
                6 => row["lease"]["deadline_boottime_ms"] = 200000.into(),
                7 => {
                    row["lease"]["auth_docker_io"]["addresses"] =
                        serde_json::json!(["169.254.169.254"])
                }
                8 => {
                    row["lease"]["registry_1_docker_io"]["addresses"] =
                        serde_json::json!(["1.2.3.4", "1.2.3.4"])
                }
                9 => row["lease"]["production_cloudfront_docker_com"]["ttl_seconds"] = 1.into(),
                10 => row["state"]["revoked"]["cache"]["cache_receipt_sha256"] = "wrong".into(),
                11 => row["state"]["revoked"]["closed_readback_sha256"] = "0".repeat(64).into(),
                12 => row["state"]["phase"] = "registered".into(),
                13 => row["network"] = serde_json::Value::Null,
                14 => row["lease"] = serde_json::Value::Null,
                15 => row["lease"]["vmm_identity"]["start_ticks"] = 999.into(),
                16 => {
                    bad["port_forwards"] = serde_json::json!([{"host_port":20000,"container_port":80,"protocol":"tcp","cell_name":"foreign","container_name":"foreign","target_ip":"10.77.0.10","active":false}])
                }
                17 => bad["desired_cells"] = serde_json::json!([key]),
                18 => row["unknown"] = true.into(),
                _ => unreachable!(),
            }
            let bytes = serde_json::to_vec(&bad).unwrap();
            super::super::write_private_file(&path, &bytes).unwrap();
            assert!(super::super::read_state(&path).is_err(), "mutation {i}");
            if let Ok(typed) = serde_json::from_slice::<PersistedState>(&bytes) {
                assert!(
                    super::super::write_state(&path, &typed).is_err(),
                    "typed mutation {i}"
                );
            }
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
        }
        let text = serde_json::to_string(&raw).unwrap();
        let row = serde_json::to_string(&raw["sealed_numeric_echo_ledger"][key]).unwrap();
        let item = format!("\"{key}\":{row}");
        let duplicate = text.replace(&item, &format!("{item},{item}"));
        assert_ne!(text, duplicate);
        super::super::write_private_file(&path, duplicate.as_bytes()).unwrap();
        assert!(super::super::read_state(&path).is_err());
    }
}

#[cfg(test)]
mod transaction;

// SPDX-License-Identifier: AGPL-3.0-only
//! REST JSON API router, Bearer auth middleware, rate limiter, and state orchestration.

use crate::audit::{AuditLog, AuditPageError};
use crate::network::{allocate_guest_ip, apply_port_forward, remove_port_forward};
use crate::vmm::{delete_cell_storage, probe_host_checks, start_microvm, stop_microvm};
use axum::body::Body;
use axum::extract::{ConnectInfo, MatchedPath, Path, Query, State};
use axum::http::{header, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::Utc;
use ironcell_client::ApiClient;
use ironcell_core::auth::{generate_token, hash_token};
use ironcell_core::capacity::{AllocationUsage, CellAllocation};
use ironcell_core::validate::{
    validate_cell_name, validate_container_name, validate_deploy_request,
};
use ironcell_core::{
    ApiErrorBody, AuditEvent, AuditOutcome, BatchDeployError, BatchDeployRequest,
    BatchDeployResponse, CellInfo, CellState, Config, ContainerInfo, CreateCellRequest,
    DeployContainerRequest, GuestLogsResponse, GuestRunRequest, HealthResponse, NodeStatus,
    PortForwardRule, TokenRotateResponse,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
use std::time::Instant;
use tokio::sync::{Mutex, RwLock};
use tower_http::limit::RequestBodyLimitLayer;
use tracing::{info, warn};

mod credentials;
mod diagnostics;
mod web;
pub use credentials::CredentialStore;
use credentials::{authenticate_bearer, required_role, Identity, IdentityKind, Role, WhoAmI};
mod maintenance;
mod os_update;
mod metrics;
mod cell_metrics;
mod projects;
mod request_metrics;
pub use request_metrics::RequestMetrics;
mod host_telemetry;
pub use maintenance::MaintenanceStore;
mod snapshots;
mod recovery;
mod checked_start;
mod workload_admission;
mod volume_observation;
mod security_observation;
mod stack_plan;
mod inert_schema;
mod numeric_ledger;
mod sealed_ledger;
mod public_hub;
mod public_quay;
mod quay_search;
pub use recovery::restore_on_startup;
// Keep the legacy schema for nodes that have never admitted named volumes.
// A v2 fence is sticky: older daemons reject this version rather than
// deserialize away ownership metadata while the data survives on disk.
const STATE_SCHEMA_VERSION: u32 = 1;
const VOLUME_STATE_SCHEMA_VERSION: u32 = 2;
// v3 is sticky on the first typed-profile reservation. Older readers must
// reject it, not silently lose the policy from pending/registered records.
const RUNTIME_PROFILE_STATE_SCHEMA_VERSION: u32 = 3;
const REMAP_STATE_SCHEMA_VERSION: u32 = 4;
const COLOCATION_STATE_SCHEMA_VERSION:u32=5;
const WHOAMI_PROFILE_STATE_SCHEMA_VERSION:u32=6;
const REMAP_PROFILE_STATE_SCHEMA_VERSION:u32=7;
const CYBERCHEF_PROFILE_STATE_SCHEMA_VERSION:u32=8;
const GUEST_ONLY_STATE_SCHEMA_VERSION:u32=9;
// Parser/writer foundation only. Populated ledgers are refused at startup
// before recovery or network effects. No path creates a numeric record.
const NUMERIC_REMAP_STATE_SCHEMA_VERSION:u32=10;
const SEALED_NUMERIC_STATE_SCHEMA_VERSION:u32=11;
fn supported_state_schema(version:u32)->bool{
    version==STATE_SCHEMA_VERSION || schema_allows_named_volumes(version)
}
fn schema_allows_active_remap(version:u32)->bool{
    matches!(version,REMAP_PROFILE_STATE_SCHEMA_VERSION|CYBERCHEF_PROFILE_STATE_SCHEMA_VERSION|GUEST_ONLY_STATE_SCHEMA_VERSION|NUMERIC_REMAP_STATE_SCHEMA_VERSION|SEALED_NUMERIC_STATE_SCHEMA_VERSION)
}
/// Exact supported schemas with the durable named-volume downgrade fence.
/// Do not infer support from a numerically higher unknown version.
fn schema_allows_named_volumes(version: u32) -> bool {
    matches!(version, VOLUME_STATE_SCHEMA_VERSION | RUNTIME_PROFILE_STATE_SCHEMA_VERSION
        | REMAP_STATE_SCHEMA_VERSION | COLOCATION_STATE_SCHEMA_VERSION | WHOAMI_PROFILE_STATE_SCHEMA_VERSION | REMAP_PROFILE_STATE_SCHEMA_VERSION | CYBERCHEF_PROFILE_STATE_SCHEMA_VERSION | GUEST_ONLY_STATE_SCHEMA_VERSION|NUMERIC_REMAP_STATE_SCHEMA_VERSION|SEALED_NUMERIC_STATE_SCHEMA_VERSION)
}


// Bound secret-bearing registry input and output identically. This is a
// file-format safety limit, not a physical node capacity guarantee.
const MAX_PERSISTED_STATE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Serialize, Deserialize)]
pub struct PersistedState {
    #[serde(default = "state_schema_version")]
    pub schema_version: u32,
    #[serde(default,skip_serializing_if="Option::is_none",deserialize_with="numeric_ledger::present")]
    numeric_remap_ledger: Option<numeric_ledger::Ledger>,
    #[serde(default,skip_serializing_if="Option::is_none",deserialize_with="sealed_ledger::present")]
    sealed_numeric_echo_ledger: Option<sealed_ledger::Ledger>,
    pub cells: BTreeMap<String, CellInfo>,
    pub containers: BTreeMap<String, ContainerInfo>,
    pub port_forwards: Vec<PortForwardRule>,
    /// Sticky owner fence survives workload deletion until cell deletion.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    guest_only_owners: BTreeMap<String,String>,
    /// Per-VM CSPRNG tokens kept strictly in daemon memory/root-only state (0600).
    pub guest_tokens: BTreeMap<String, String>,
    /// Intent survives a reboot, unlike observed process state. A cell stop
    /// suspends its workloads without clearing their individual intent.
    #[serde(default)]
    desired_cells: BTreeSet<String>,
    #[serde(default)]
    desired_containers: BTreeSet<String>,
    /// Hash the typed request, never store plaintext environment variables.
    #[serde(default)]
    spec_hashes: BTreeMap<String, String>,
    /// A private stable container identity, never returned by the public API.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    remap_container_ids: BTreeMap<String,String>,
    /// Name reservations across uncertain guest creation requests. Keep
    /// private and fail closed until explicit reconciliation/deletion.
    #[serde(default)]
    pending_deployments: BTreeMap<String, workload_admission::PendingDeployment>,
}

fn state_schema_version() -> u32 {
    STATE_SCHEMA_VERSION
}

impl Default for PersistedState {
    fn default() -> Self {
        Self {
            schema_version: STATE_SCHEMA_VERSION,
            numeric_remap_ledger:None,
            sealed_numeric_echo_ledger:None,
            cells: BTreeMap::new(),
            containers: BTreeMap::new(),
            port_forwards: Vec::new(),
            guest_only_owners:BTreeMap::new(),
            guest_tokens: BTreeMap::new(),
            desired_cells: BTreeSet::new(),
            desired_containers: BTreeSet::new(),
            spec_hashes: BTreeMap::new(),
            remap_container_ids: BTreeMap::new(),
            pending_deployments: BTreeMap::new(),
        }
    }
}

impl PersistedState {
    fn validate_schema_marker(&self)->anyhow::Result<()> {
        anyhow::ensure!(supported_state_schema(self.schema_version),"unsupported persisted state schema");
        anyhow::ensure!(matches!(self.schema_version,NUMERIC_REMAP_STATE_SCHEMA_VERSION|SEALED_NUMERIC_STATE_SCHEMA_VERSION)==self.numeric_remap_ledger.is_some(),
            "numeric remap ledger requires exact schema and explicit marker");
        anyhow::ensure!((self.schema_version==SEALED_NUMERIC_STATE_SCHEMA_VERSION)==self.sealed_numeric_echo_ledger.is_some(),
            "sealed numeric ledger requires exact schema and explicit marker");
        anyhow::ensure!(self.schema_version!=SEALED_NUMERIC_STATE_SCHEMA_VERSION || self.numeric_remap_ledger.as_ref().is_some_and(numeric_ledger::Ledger::is_empty),
            "sealed schema cannot migrate or coexist with unsealed numeric records");
        Ok(())
    }

    fn validate_startup_numeric_inert(&self)->anyhow::Result<()> {
        self.validate_schema_marker()?;
        anyhow::ensure!(self.numeric_remap_ledger.as_ref().is_none_or(numeric_ledger::Ledger::is_empty)
            && self.sealed_numeric_echo_ledger.as_ref().is_none_or(sealed_ledger::Ledger::is_empty),
            "numeric workload ledger is reserved; host lifecycle not supported");
        Ok(())
    }

    fn has_named_volume_state(&self) -> bool {
        self.cells.values().any(|cell| cell.volume_owner.is_some())
            || self.containers.values().any(|item| !item.volumes.is_empty())
            || self.pending_deployments.values().any(|pending| pending.named_volumes)
    }
}

#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<Config>,
    pub started_at: Instant,
    pub tls_fingerprint: Arc<Option<String>>,
    pub token_hash: Arc<RwLock<String>>,
    pub credentials: Arc<RwLock<CredentialStore>>,
    pub maintenance: Arc<RwLock<MaintenanceStore>>,
    pub audit: Arc<AuditLog>,
    pub store: Arc<RwLock<PersistedState>>,
    pub rate_limiter: Arc<RwLock<HashMap<String, (Instant, u32)>>>,
    pub request_metrics: Arc<RequestMetrics>,
    /// Serializes mutating API calls, including allocation and external side effects.
    pub mutation_lock: Arc<Mutex<()>>,
    /// Refuse further writes after durable storage failure; require operator recovery.
    pub persistence_failed: Arc<AtomicBool>,
}

fn state_owner_uid() -> u32 {
    // SAFETY: geteuid has no pointer arguments.
    unsafe { libc::geteuid() }
}

fn persistent_directory(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new().read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

fn state_fd_path(file: &std::fs::File) -> std::path::PathBuf {
    use std::os::fd::AsRawFd;
    std::path::PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

fn is_private_writer_temp(name: &std::ffi::OsStr) -> bool {
    let Some(raw) = name.to_str()
        .and_then(|name| name.strip_prefix(".ironcell-"))
        .and_then(|name| name.strip_suffix(".tmp"))
    else { return false; };
    uuid::Uuid::parse_str(raw).is_ok_and(|id|
        id.get_version_num() == 4 && id.get_variant() == uuid::Variant::RFC4122
            && id.hyphenated().to_string() == raw)
}

fn check_missing_state_storage(parent: &std::fs::File) -> anyhow::Result<()> {
    use anyhow::Context;
    use std::os::unix::fs::MetadataExt;
    // The atomic private writer uses exactly .ironcell-<UUIDv4>.tmp in
    // the destination directory. It is shared by several private stores;
    // without state.json a leftover is ambiguous, not a blank-node signal.
    // Inspect names only, boundedly; never open, promote or remove content.
    let entries = std::fs::read_dir(state_fd_path(parent))
        .context("state.json missing and temporary-write inspection failed; operator recovery required")?;
    for (index, entry) in entries.enumerate() {
        anyhow::ensure!(index < 4096,
            "state.json missing and temporary-write inspection limit exceeded; operator recovery required");
        let entry = entry.context("state.json missing and temporary-write inspection failed; operator recovery required")?;
        anyhow::ensure!(!is_private_writer_temp(&entry.file_name()),
            "state.json missing with an interrupted private-write temporary file; operator recovery required");
    }
    // Empty pre-created directories are legitimate on a fresh node. Any
    // retained or uninspectable child is not safe evidence of a blank node.
    // Open each directory relative to the already-open state directory;
    // do not traverse a symbolic link or an unexpected file.
    for name in ["vms", "snapshots"] {
        let path = state_fd_path(parent).join(name);
        let dir = match persistent_directory(&path) {
            Ok(dir) => dir,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error).context("state.json missing and retained storage inspection failed; operator recovery required"),
        };
        let metadata = dir.metadata()?;
        anyhow::ensure!(metadata.uid() == state_owner_uid() && metadata.mode() & 0o022 == 0,
            "state.json missing and retained storage directory is unsafe; operator recovery required");
        let mut entries = std::fs::read_dir(state_fd_path(&dir))
            .context("state.json missing and retained storage inspection failed; operator recovery required")?;
        anyhow::ensure!(entries.next().transpose()?.is_none(),
            "state.json missing with retained VM/snapshot storage; operator recovery required");
    }
    Ok(())
}

fn same_state_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino() && a.len() == b.len()
        && a.uid() == b.uid() && a.gid() == b.gid() && a.mode() == b.mode()
        && a.nlink() == b.nlink() && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec() && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
}

fn check_state_metadata(metadata: &std::fs::Metadata) -> anyhow::Result<()> {
    use std::os::unix::fs::MetadataExt;
    anyhow::ensure!(metadata.is_file() && metadata.nlink() == 1
        && metadata.uid() == state_owner_uid() && metadata.mode() & 0o7077 == 0,
        "persisted IronCell state must be a private, singly linked, daemon-owned regular file");
    anyhow::ensure!(metadata.len() <= MAX_PERSISTED_STATE_BYTES as u64,
        "persisted IronCell state exceeds 64 MiB limit");
    Ok(())
}

fn read_state(path: &std::path::Path) -> anyhow::Result<PersistedState> {
    use anyhow::Context;
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let parent_path = path.parent().context("state file has no parent")?;
    let parent = match persistent_directory(parent_path) {
        Ok(dir) => dir,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(PersistedState::default()),
        Err(error) => return Err(error).context("inspect persisted state directory; operator recovery required"),
    };
    let parent_metadata = parent.metadata()?;
    anyhow::ensure!(parent_metadata.uid() == state_owner_uid() && parent_metadata.mode() & 0o022 == 0,
        "persisted state directory must be daemon-owned and not writable by others");
    let leaf = state_fd_path(&parent).join(path.file_name().context("state file has no name")?);
    let initial = match std::fs::symlink_metadata(&leaf) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            check_missing_state_storage(&parent)?;
            // No established-state marker yet: preserve genuinely empty
            // startup, without treating known retained storage as empty.
            let current_parent = std::fs::symlink_metadata(parent_path)?;
            anyhow::ensure!(current_parent.dev() == parent_metadata.dev()
                && current_parent.ino() == parent_metadata.ino()
                && matches!(std::fs::symlink_metadata(&leaf), Err(ref e) if e.kind() == std::io::ErrorKind::NotFound),
                "state directory changed during initial inspection; operator recovery required");
            return Ok(PersistedState::default());
        }
        Err(error) => return Err(error).context("inspect persisted IronCell state"),
    };
    check_state_metadata(&initial)?;
    let mut file = std::fs::OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&leaf).context("open persisted IronCell state without following links")?;
    let opened = file.metadata()?;
    check_state_metadata(&opened)?;
    anyhow::ensure!(same_state_file(&initial, &opened),
        "persisted IronCell state changed before reading; operator recovery required");
    let mut bytes = Vec::new();
    (&mut file).take(MAX_PERSISTED_STATE_BYTES as u64 + 1).read_to_end(&mut bytes)
        .context("read bounded persisted IronCell state")?;
    anyhow::ensure!(bytes.len() <= MAX_PERSISTED_STATE_BYTES,
        "persisted IronCell state exceeds 64 MiB limit");
    let current_parent = std::fs::symlink_metadata(parent_path)?;
    anyhow::ensure!(bytes.len() as u64 == opened.len()
        && same_state_file(&opened, &file.metadata()?)
        && same_state_file(&opened, &std::fs::symlink_metadata(&leaf)?)
        && current_parent.dev() == parent_metadata.dev()
        && current_parent.ino() == parent_metadata.ino(),
        "persisted IronCell state changed while reading; operator recovery required");
    let state: PersistedState = serde_json::from_slice(&bytes)
        .context("invalid persisted IronCell state; refusing to initialize empty state")?;
    state.validate_schema_marker()?;
    if matches!(state.schema_version,NUMERIC_REMAP_STATE_SCHEMA_VERSION|SEALED_NUMERIC_STATE_SCHEMA_VERSION) {
        // Match semantic canonical typed JSON, not whitespace/key ordering.
        // This rejects repeated keys and ignored future metadata without
        // making the historical schemas' deserialization stricter.
        inert_schema::check_canonical(&bytes,&state)?;
    }
    numeric_ledger::validate(&state)?;
    sealed_ledger::validate(&state)?;
    validate_guest_only(&state)?;
    validate_runtime_profiles(&state)?;
    validate_remap_reservations(&state)?;
    validate_colocation_markers(&state)?;
    for cell in state.cells.values() {
        if let Some(owner) = &cell.volume_owner {
            anyhow::ensure!(
                workload_admission::check_volume_owner(cell, owner).is_ok()
                    && state.containers.values().filter(|item| item.cell_name == cell.name).all(|item| &item.name == owner)
                    && state.pending_deployments.iter().filter(|(_, pending)| pending.cell_name == cell.name).all(|(name, _)| name == owner),
                "invalid retained volume ownership; operator reconciliation required"
            );
        }
    }
    for item in state.containers.values().filter(|item| !item.volumes.is_empty()) {
        anyhow::ensure!(
            ironcell_core::volumes::parse_volume_claims(&item.volumes).is_ok()
                && state.cells.get(&item.cell_name).is_some_and(|cell| cell.volume_owner.as_ref() == Some(&item.name)
                    && workload_admission::check_volume_owner(cell, &item.name).is_ok()),
            "named volume workload lacks verified cell ownership; operator reconciliation required"
        );
    }
    let mut reserved_ports = state.port_forwards.iter()
        .map(|rule| (rule.host_port, rule.protocol.as_str())).collect::<BTreeSet<_>>();
    for (name, pending) in &state.pending_deployments {
        anyhow::ensure!(
            validate_container_name(name).is_ok()
                && validate_cell_name(&pending.cell_name).is_ok()
                && state.cells.contains_key(&pending.cell_name)
                && !state.containers.contains_key(name)
                && pending.port_intents.len() <= workload_admission::MAX_PENDING_PORT_INTENTS,
            "invalid pending deployment reservation; operator reconciliation required"
        );
        let cell = &state.cells[&pending.cell_name];

        anyhow::ensure!(
            !pending.named_volumes || (cell.volume_owner.as_ref() == Some(name)
                && workload_admission::check_volume_owner(cell, name).is_ok()),
            "pending named volume workload lacks verified cell ownership; operator reconciliation required"
        );
        for rule in &pending.port_intents {
            anyhow::ensure!(
                rule.cell_name == pending.cell_name && &rule.container_name == name
                    && !rule.active && cell.ip_address.as_deref() == Some(rule.target_ip.as_str())
                    && rule.target_ip.parse::<std::net::Ipv4Addr>().is_ok()
                    && ironcell_core::validate_port_mapping(&ironcell_core::PortMapping {
                        host_port: rule.host_port, container_port: rule.container_port,
                        protocol: rule.protocol.clone(),
                    }, ironcell_core::DEFAULT_API_PORT).is_ok()
                    && reserved_ports.insert((rule.host_port, rule.protocol.as_str())),
                "invalid or overlapping pending port reservation; operator reconciliation required"
            );
        }
    }
    Ok(state)
}

fn canonical_guest_ip(cell:&CellInfo)->Option<std::net::Ipv4Addr>{
    let raw=cell.ip_address.as_deref()?;
    let parsed=raw.parse::<std::net::Ipv4Addr>().ok()?;
    (parsed.to_string()==raw).then_some(parsed)
}

fn rule_targets_guest_ip(rule:&PortForwardRule,ip:std::net::Ipv4Addr)->bool{
    // Match the exact numeric IPv4 destination, not caller labels. The
    // nft admission path independently rejects unparseable addresses.
    rule.target_ip.parse::<std::net::Ipv4Addr>().is_ok_and(|target|target==ip)
}

fn rule_conflicts_guest_only(store:&PersistedState,rule:&PortForwardRule)->bool{
    store.guest_only_owners.iter().any(|(key,owner)|{
        key==&rule.cell_name || owner==&rule.container_name
            || store.cells.get(key).and_then(canonical_guest_ip)
                .is_none_or(|ip|rule_targets_guest_ip(rule,ip))
    })
}

fn check_guest_only_new_ip(store:&PersistedState,scope:Option<ironcell_core::PublicationScope>,ip:&str)->Result<(),(StatusCode,String)>{
    if scope.is_some(){
        let parsed=ip.parse::<std::net::Ipv4Addr>().map_err(|_|(StatusCode::CONFLICT,"guest-only allocation has invalid IPv4".into()))?;
        if store.port_forwards.iter().chain(store.pending_deployments.values().flat_map(|p|&p.port_intents))
            .any(|rule|rule_targets_guest_ip(rule,parsed)){
            return Err((StatusCode::CONFLICT,"guest-only publication requires exclusive cell without any host DNAT intent".into()));
        }
    }
    Ok(())
}

fn check_guest_only_selection(store:&PersistedState,name:&str,scope:Option<ironcell_core::PublicationScope>,selected:Option<&str>)->Result<(),(StatusCode,String)>{
    let canonical=scope.map(|_|ironcell_core::placement::isolated_cell_name(name));
    let conflict=||(StatusCode::CONFLICT,"guest-only cell retained by its canonical owner; public promotion or alternate cell is unsupported".into());
    // Global owner lookup is required even if placement would select a new
    // cell. Refuse a noncanonical retained record before any VM allocation.
    if store.guest_only_owners.iter().any(|(key,owner)|owner==name &&
        (canonical.as_deref()!=Some(key.as_str()) || selected.is_some_and(|s|s!=key)
            || store.cells.get(key).is_none_or(|cell|cell.name!=*key || canonical_guest_ip(cell).is_none()))){
        return Err(conflict());
    }
    // A legacy orphaned DNAT intent can exist without a selected cell.
    // Refuse the exact workload or canonical target before VM creation.
    let rules=||store.port_forwards.iter().chain(store.pending_deployments.values().flat_map(|p|&p.port_intents));
    if (!store.guest_only_owners.is_empty() && rules().any(|rule|rule_conflicts_guest_only(store,rule)))
        || canonical.as_deref().is_some_and(|key|{
            let cell=store.cells.get(key);
            let ip=cell.and_then(canonical_guest_ip);
            cell.is_some() && ip.is_none() || rules().any(|rule|rule.container_name==name || rule.cell_name==key
                || ip.is_some_and(|ip|rule_targets_guest_ip(rule,ip)))
        }){
        return Err((StatusCode::CONFLICT,"guest-only publication requires exclusive cell without any host DNAT intent".into()));
    }
    if let Some(selected)=selected{
        if canonical.as_deref().is_some_and(|key|key!=selected)
            || store.guest_only_owners.get(selected).is_some_and(|owner|owner!=name || scope.is_none())
            || ((scope.is_some() || store.guest_only_owners.contains_key(selected))
                && store.cells.get(selected).is_some_and(|cell|cell.name!=selected))
            || store.cells.get(selected).and_then(canonical_guest_ip).is_some_and(|ip|
                store.guest_only_owners.keys().any(|key|key!=selected &&
                    store.cells.get(key).and_then(canonical_guest_ip)==Some(ip))){
            return Err(conflict());
        }
    }
    Ok(())
}

fn check_guest_only_owner(store:&PersistedState,cell:&CellInfo,name:&str,scope:Option<ironcell_core::PublicationScope>)->Result<(),(StatusCode,String)>{
    check_guest_only_selection(store,name,scope,Some(&cell.name))?;
    if scope.is_some() && (cell.kind!=ironcell_core::CellKind::Isolated || !cell.guest_variant.is_standard()){
        return Err((StatusCode::CONFLICT,"guest-only publication requires exclusive cell without any host DNAT intent".into()));
    }
    Ok(())
}

fn validate_guest_only(state:&PersistedState)->anyhow::Result<()>{
    let marked=state.containers.values().any(|i|i.publication_scope.is_some())
        || state.pending_deployments.values().any(|p|p.publication_scope.is_some()) || !state.guest_only_owners.is_empty();
    anyhow::ensure!(!marked || matches!(state.schema_version,GUEST_ONLY_STATE_SCHEMA_VERSION|NUMERIC_REMAP_STATE_SCHEMA_VERSION|SEALED_NUMERIC_STATE_SCHEMA_VERSION),"guest-only scope requires durable schema fence");
    let mut owners=BTreeSet::new();
    for (cell_name,owner) in &state.guest_only_owners{
        let cell=state.cells.get(cell_name).ok_or_else(||anyhow::anyhow!("guest-only cell missing"))?;
        let ip=canonical_guest_ip(cell).ok_or_else(||anyhow::anyhow!("invalid guest-only owner IP"))?;
        anyhow::ensure!(owners.insert(owner) && validate_container_name(owner).is_ok()
            && cell_name==&ironcell_core::placement::isolated_cell_name(owner) && &cell.name==cell_name
            && cell.kind==ironcell_core::CellKind::Isolated
            && cell.guest_variant.is_standard() && cell.volume_owner.as_ref().is_none_or(|v|v==owner)
            && state.containers.get(owner).is_none_or(|i|&i.cell_name==cell_name)
            && state.pending_deployments.get(owner).is_none_or(|p|&p.cell_name==cell_name)
            && !state.port_forwards.iter().any(|r|&r.cell_name==cell_name || &r.container_name==owner || rule_targets_guest_ip(r,ip))
            && state.containers.values().filter(|i|&i.cell_name==cell_name).all(|i|&i.name==owner && i.publication_scope.is_some())
            && state.pending_deployments.iter().filter(|(_,p)|&p.cell_name==cell_name).all(|(n,p)|n==owner && p.publication_scope.is_some())
            && !state.pending_deployments.values().flat_map(|p|&p.port_intents).any(|r|&r.cell_name==cell_name || &r.container_name==owner || rule_targets_guest_ip(r,ip)),
            "invalid guest-only owner or publication intent");
    }
    for i in state.containers.values().filter(|i|i.publication_scope.is_some()){
        anyhow::ensure!(state.guest_only_owners.get(&i.cell_name)==Some(&i.name) && i.runtime_profile.is_none()
            && i.ports.len()==1 && i.ports[0].protocol=="tcp" && ironcell_core::validate_port_mapping(&i.ports[0],ironcell_core::DEFAULT_API_PORT).is_ok(),
            "invalid guest-only workload ownership");
    }
    for (name,p) in state.pending_deployments.iter().filter(|(_,p)|p.publication_scope.is_some()){
        anyhow::ensure!(state.guest_only_owners.get(&p.cell_name)==Some(name) && p.port_intents.is_empty() && p.runtime_profile.is_none(),
            "invalid pending guest-only ownership");
    }
    Ok(())
}

fn profile_schema_allowed(version:u32,profile:ironcell_core::RuntimeProfile)->bool {
    match profile {
        ironcell_core::RuntimeProfile::NginxReadonlyV1=>matches!(version,RUNTIME_PROFILE_STATE_SCHEMA_VERSION|REMAP_STATE_SCHEMA_VERSION|COLOCATION_STATE_SCHEMA_VERSION|WHOAMI_PROFILE_STATE_SCHEMA_VERSION|REMAP_PROFILE_STATE_SCHEMA_VERSION|CYBERCHEF_PROFILE_STATE_SCHEMA_VERSION|GUEST_ONLY_STATE_SCHEMA_VERSION|NUMERIC_REMAP_STATE_SCHEMA_VERSION|SEALED_NUMERIC_STATE_SCHEMA_VERSION),
        ironcell_core::RuntimeProfile::WhoamiReadonlyV1=>matches!(version,WHOAMI_PROFILE_STATE_SCHEMA_VERSION|REMAP_PROFILE_STATE_SCHEMA_VERSION|CYBERCHEF_PROFILE_STATE_SCHEMA_VERSION|GUEST_ONLY_STATE_SCHEMA_VERSION|NUMERIC_REMAP_STATE_SCHEMA_VERSION|SEALED_NUMERIC_STATE_SCHEMA_VERSION),
        ironcell_core::RuntimeProfile::HttpEchoRemapV1=>schema_allows_active_remap(version),
        ironcell_core::RuntimeProfile::CyberchefReadonlyV1=>matches!(version,CYBERCHEF_PROFILE_STATE_SCHEMA_VERSION|GUEST_ONLY_STATE_SCHEMA_VERSION|NUMERIC_REMAP_STATE_SCHEMA_VERSION|SEALED_NUMERIC_STATE_SCHEMA_VERSION),
    }
}
fn validate_runtime_profiles(state:&PersistedState)->anyhow::Result<()> {
    for item in state.containers.values(){
        let Some(profile)=item.runtime_profile else{continue};
        let spec=profile.spec();
        anyhow::ensure!(profile_schema_allowed(state.schema_version,profile)
            && item.image==spec.image && item.volumes.is_empty() && !item.colocation_verified
            && item.memory_mib==spec.memory_mib && item.vcpus==Some(spec.vcpus) && item.stack.is_none()
            && (profile==ironcell_core::RuntimeProfile::NginxReadonlyV1
                || (item.placement.cell_name==item.cell_name
                    && item.placement.cell_kind==ironcell_core::CellKind::Isolated
                    && item.placement.create_new_cell))
            && item.ports.len()<=1 && item.ports.iter().all(|p|p.protocol=="tcp" && p.container_port==spec.container_port
                && (profile==ironcell_core::RuntimeProfile::NginxReadonlyV1||p.host_port!=0)
                && (profile!=ironcell_core::RuntimeProfile::HttpEchoRemapV1||p.host_port>=1024))
            && state.cells.get(&item.cell_name).is_some_and(|cell|cell.kind==ironcell_core::CellKind::Isolated
                && cell.volume_owner.is_none() && if profile==ironcell_core::RuntimeProfile::HttpEchoRemapV1 {
                    cell.guest_variant==ironcell_core::GuestVariant::WorkloadRootRemapV1 && cell.remap_owner.as_ref()==Some(&item.name)
                } else {cell.guest_variant.is_standard()})
            && state.containers.values().filter(|record|record.cell_name==item.cell_name).count()==1
            && !state.pending_deployments.values().any(|pending|pending.cell_name==item.cell_name),
            "invalid retained runtime profile or downgrade fence; operator reconciliation required");
    }
    for (name,pending) in &state.pending_deployments{
        let Some(profile)=pending.runtime_profile else{continue};
        let spec=profile.spec();
        anyhow::ensure!(profile_schema_allowed(state.schema_version,profile)
            && !pending.named_volumes && state.cells.get(&pending.cell_name).is_some_and(|cell|
                cell.kind==ironcell_core::CellKind::Isolated && cell.volume_owner.is_none()
                && if profile==ironcell_core::RuntimeProfile::HttpEchoRemapV1 {cell.guest_variant==ironcell_core::GuestVariant::WorkloadRootRemapV1 && cell.remap_owner.as_ref()==Some(name)} else {cell.guest_variant.is_standard()})
            && pending.port_intents.len()<=1 && pending.port_intents.iter().all(|p|p.protocol=="tcp"&&p.container_port==spec.container_port && (profile!=ironcell_core::RuntimeProfile::HttpEchoRemapV1||p.host_port>=1024)
                && (profile!=ironcell_core::RuntimeProfile::CyberchefReadonlyV1||p.host_port!=0))
            && !state.containers.values().any(|record|record.cell_name==pending.cell_name)
            && state.pending_deployments.values().filter(|other|other.cell_name==pending.cell_name).count()==1,
            "invalid pending runtime profile or downgrade fence; operator reconciliation required");
    }
    Ok(())
}

/// A remap cell is permanently dedicated to the exact owner and variant.
fn validate_remap_reservations(state:&PersistedState)->anyhow::Result<()> {
    use ironcell_core::RuntimeProfile::HttpEchoRemapV1;
    for cell in state.cells.values() {
        if matches!(cell.guest_variant,ironcell_core::GuestVariant::DisjointNumericEchoReleaseV1|ironcell_core::GuestVariant::DisjointNumericEchoSealedV1) {
            // Independent closed ledger validator owns this variant.
            continue;
        }
        if cell.guest_variant.is_standard() {
            anyhow::ensure!(cell.guest_bundle_pin.is_none() && cell.remap_owner.is_none(),"standard cell carries unexpected remap metadata");
            continue;
        }
        let owner=cell.remap_owner.as_ref().filter(|owner|validate_container_name(owner).is_ok())
            .ok_or_else(||anyhow::anyhow!("invalid remap owner"))?;
        anyhow::ensure!(matches!(state.schema_version,REMAP_STATE_SCHEMA_VERSION|COLOCATION_STATE_SCHEMA_VERSION|WHOAMI_PROFILE_STATE_SCHEMA_VERSION|REMAP_PROFILE_STATE_SCHEMA_VERSION|CYBERCHEF_PROFILE_STATE_SCHEMA_VERSION|GUEST_ONLY_STATE_SCHEMA_VERSION|NUMERIC_REMAP_STATE_SCHEMA_VERSION|SEALED_NUMERIC_STATE_SCHEMA_VERSION)
            && cell.kind==ironcell_core::CellKind::Isolated
            && cell.guest_bundle_pin.as_ref().is_some_and(ironcell_core::GuestBundlePin::valid)
            && cell.volume_owner.is_none(),"invalid remap reservation");
        let records:Vec<_>=state.containers.values().filter(|item|item.cell_name==cell.name).collect();
        let pending:Vec<_>=state.pending_deployments.iter().filter(|(_,item)|item.cell_name==cell.name).collect();
        if state.schema_version<REMAP_PROFILE_STATE_SCHEMA_VERSION {
            anyhow::ensure!(matches!(cell.state,CellState::Stopped|CellState::Degraded|CellState::RecoveryRequired)
                && cell.pid.is_none() && cell.process_identity.is_none()
                && cell.container_count==0 && cell.reserved_memory_mib==0
                && cell.pending_deployments.is_empty() && !state.desired_cells.contains(&cell.name)
                && records.is_empty() && pending.is_empty()
                && !state.port_forwards.iter().any(|item|item.cell_name==cell.name),
                "unsupported active remap reservation; operator reconciliation required");
            continue;
        }
        anyhow::ensure!(cell.name==ironcell_core::placement::isolated_cell_name(owner) && records.len()+pending.len()<=1
            && cell.container_count==records.len()
            && cell.reserved_memory_mib==records.iter().map(|item|item.memory_mib).sum::<u64>()
            && records.iter().all(|item|state.port_forwards.iter().filter(|rule|rule.container_name==item.name).all(|rule|rule.cell_name==cell.name))
            && records.iter().all(|item|item.name==*owner && item.runtime_profile==Some(HttpEchoRemapV1)
                && state.remap_container_ids.contains_key(owner))
            && pending.iter().all(|(name,item)|*name==owner && item.runtime_profile==Some(HttpEchoRemapV1))
            && state.port_forwards.iter().filter(|rule|rule.cell_name==cell.name).all(|rule|
                records.first().is_some_and(|item|rule.container_name==item.name
                    && item.ports.iter().any(|p|p.host_port==rule.host_port && p.container_port==rule.container_port && p.protocol==rule.protocol)
                    && cell.ip_address.as_deref()==Some(&rule.target_ip))),
            "invalid active remap ownership or workload identity");
    }
    for (name,hash) in &state.remap_container_ids {
        anyhow::ensure!(schema_allows_active_remap(state.schema_version) && hash.len()==64
            && hash.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))
            && (state.containers.get(name).is_some_and(|item|item.runtime_profile==Some(HttpEchoRemapV1))
                ||state.pending_deployments.get(name).is_some_and(|item|item.runtime_profile==Some(HttpEchoRemapV1))),
            "invalid remap evidence binding");
    }
    Ok(())
}

fn validate_colocation_markers(state:&PersistedState)->anyhow::Result<()>{
    for item in state.containers.values().filter(|item|item.colocation_verified){
        anyhow::ensure!(matches!(state.schema_version,COLOCATION_STATE_SCHEMA_VERSION|WHOAMI_PROFILE_STATE_SCHEMA_VERSION|REMAP_PROFILE_STATE_SCHEMA_VERSION|CYBERCHEF_PROFILE_STATE_SCHEMA_VERSION|GUEST_ONLY_STATE_SCHEMA_VERSION|NUMERIC_REMAP_STATE_SCHEMA_VERSION|SEALED_NUMERIC_STATE_SCHEMA_VERSION)
            && item.runtime_profile.is_none() && item.volumes.is_empty()
            && state.cells.get(&item.cell_name).is_some_and(|cell|cell.guest_variant.is_standard()
                && matches!(cell.kind,ironcell_core::CellKind::Shared|ironcell_core::CellKind::Stack)),
            "invalid co-location admission marker or missing durable v5 downgrade fence");
    }
    Ok(())
}

struct BoundedStateBuffer {
    bytes: Vec<u8>,
    limit: usize,
}

impl std::io::Write for BoundedStateBuffer {
    fn write(&mut self, input: &[u8]) -> std::io::Result<usize> {
        if input.len() > self.limit.saturating_sub(self.bytes.len()) {
            return Err(std::io::Error::other("persisted IronCell state exceeds file size limit"));
        }
        self.bytes.extend_from_slice(input);
        Ok(input.len())
    }

    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}

fn write_state_with_limit(path: &std::path::Path, state: &PersistedState, limit: usize) -> anyhow::Result<()> {
    state.validate_schema_marker()?;
    numeric_ledger::validate(state)?;
    sealed_ledger::validate(state)?;
    validate_remap_reservations(state)?;
    validate_colocation_markers(state)?;
    anyhow::ensure!(!state.has_named_volume_state() || schema_allows_named_volumes(state.schema_version),
        "named volume state requires the durable v2 downgrade fence");
    validate_guest_only(state)?;
    validate_runtime_profiles(state)?;
    let mut buffer = BoundedStateBuffer { bytes: Vec::new(), limit };
    serde_json::to_writer_pretty(&mut buffer, state)?;
    write_private_file(path, &buffer.bytes)
}

fn write_state(path: &std::path::Path, state: &PersistedState) -> anyhow::Result<()> {
    write_state_with_limit(path, state, MAX_PERSISTED_STATE_BYTES)
}

fn write_private_file(path: &std::path::Path, bytes: &[u8]) -> anyhow::Result<()> {
    use anyhow::Context;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let parent = path.parent().context("private file has no parent")?;
    std::fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(".ironcell-{}.tmp", uuid::Uuid::new_v4()));
    let result = (|| -> anyhow::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true).create_new(true).mode(0o600).open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)?;
        std::fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() { let _ = std::fs::remove_file(&tmp); }
    result.context("durably publish private file")
}

impl AppState {
    pub async fn save_state(&self) -> Result<(), (StatusCode, String)> {
        let state_path = self.cfg.state_dir.join("state.json");
        // Mutations hold mutation_lock. Do not retain the store guard across
        // asynchronous work or let another request publish stale state.
        let guard = self.store.read().await;
        let result = guard.validate_startup_numeric_inert().and_then(|_|write_state(&state_path, &guard));
        if let Err(e) = result {
            self.persistence_failed.store(true, Ordering::Release);
            tracing::error!(error = %e, "state persistence failed: mutations disabled");
            return Err((StatusCode::SERVICE_UNAVAILABLE, "state persistence failed; mutations disabled until operator recovery".to_string()));
        }
        Ok(())
    }

    pub fn load_state(cfg: &Config) -> anyhow::Result<PersistedState> {
        let path = cfg.state_dir.join("state.json");
        let mut state = read_state(&path)?;
        state.validate_startup_numeric_inert()?;
        // Development builds could persist valid named-volume fields as
        // schema v1. Upgrade the fence durably before any guest recovery or
        // network/API initialization. Never silently initialize empty state
        // or proceed after a failed migration write.
        if state.schema_version == STATE_SCHEMA_VERSION && state.has_named_volume_state() {
            use anyhow::Context;
            state.schema_version = VOLUME_STATE_SCHEMA_VERSION;
            write_state(&path, &state).context("persist named-volume downgrade fence before startup")?;
        }
        Ok(state)
    }
}

pub fn build_router(state: AppState, is_unix: bool) -> Router {
    let max_body = state.cfg.api.max_body_bytes;
    let protected = Router::new()
        .route("/v1/status", get(get_status))
        .route("/v1/metrics", get(metrics::json))
        .route("/v1/cell-metrics", get(cell_metrics::get))
        .route("/v1/projects", get(projects::get))
        .route("/v1/metrics/prometheus", get(metrics::prometheus))
        .route("/v1/diagnostics", get(diagnostics::get))
        .route("/v1/maintenance", get(maintenance::status).post(maintenance::change))
        .route("/v1/os-update", get(os_update::status))
        .route("/v1/os-update/check", post(os_update::check))
        .route("/v1/os-update/stage", post(os_update::stage))
        .route("/v1/os-update/rollback", post(os_update::rollback))
        .route("/v1/cells", get(list_cells).post(create_cell))
        .route("/v1/cells/{name}/start", post(start_cell))
        .route("/v1/cells/{name}/stop", post(stop_cell))
        .route("/v1/snapshots/inventory", get(snapshots::inventory::get))
        .route("/v1/cells/{name}/snapshots", get(snapshots::list))
        .route("/v1/cells/{name}/snapshots/{snapshot}", post(snapshots::create).delete(snapshots::delete))
        .route("/v1/cells/{name}/snapshots/{snapshot}/restore", post(snapshots::restore))
        .route("/v1/cells/{name}/snapshots/{snapshot}/import", post(snapshots::import))
        .route("/v1/cells/{name}", delete(delete_cell))
        .route("/v1/containers", get(list_containers).post(deploy_container))
        .route("/v1/containers/batch", post(deploy_batch))
        .route("/v1/containers/plan", post(stack_plan::preview))
        .route("/v1/containers/apply", post(stack_plan::apply))
        .route("/v1/catalog/uptime-kuma/plan", post(stack_plan::catalog_preview))
        .route("/v1/catalog/uptime-kuma/apply", post(stack_plan::catalog_apply))
        .route("/v1/catalog/memos/plan", post(stack_plan::memos_preview))
        .route("/v1/catalog/memos/apply", post(stack_plan::memos_apply))
        .route("/v1/catalog/vikunja/plan", post(stack_plan::vikunja_preview))
        .route("/v1/catalog/vikunja/apply", post(stack_plan::vikunja_apply))
        .route("/v1/catalog/public/search", get(public_hub::search))
        .route("/v1/catalog/public/resolve", get(public_hub::resolve))
        .route("/v1/catalog/quay/resolve", get(public_quay::resolve))
        .route("/v1/catalog/quay/search", get(quay_search::search))
        .route("/v1/catalog/ghcr/resolve", get(public_quay::resolve_ghcr))
        .route("/v1/catalog/quay/inspect", post(public_quay::inspect))
        .route("/v1/catalog/ghcr/inspect", post(public_quay::inspect_ghcr))
        .route("/v1/catalog/quay/plan", post(stack_plan::quay_preview))
        .route("/v1/catalog/ghcr/plan", post(stack_plan::ghcr_preview))
        .route("/v1/catalog/quay/apply", post(stack_plan::quay_apply))
        .route("/v1/catalog/ghcr/apply", post(stack_plan::ghcr_apply))
        .route("/v1/catalog/public/inspect", post(public_hub::inspect))
        .route("/v1/catalog/public/plan", post(stack_plan::public_preview))
        .route("/v1/catalog/public/apply", post(stack_plan::public_apply))
        .route("/v1/containers/{name}/stop", post(stop_container))
        .route("/v1/containers/{name}/start", post(checked_start::start))
        .route("/v1/containers/{name}", delete(delete_container))
        .route("/v1/containers/{name}/logs", get(container_logs))
        .route("/v1/containers/{name}/volumes", get(volume_observation::observe))
        .route("/v1/containers/{name}/security", get(security_observation::observe))
        .route("/v1/ports", get(list_ports))
        .route("/v1/audit", get(get_audit))
        .route("/v1/audit/page", get(get_audit_page))
        .route("/v1/auth/whoami", get(credentials::whoami))
        .route("/v1/auth/rotate", post(rotate_token))
        .route("/v1/auth/credentials", get(credentials::list).post(credentials::issue))
        .route("/v1/auth/credentials/{id}", delete(credentials::revoke))
        // Authenticate matched API routes, not the router's 404 fallback.
        // Uninstalled admin paths stay absent instead of being mistaken
        // for protected endpoints.
        .route_layer(middleware::from_fn_with_state(
            (state.clone(), is_unix),
            auth_and_ratelimit,
        ));

    let router = Router::new()
        .route("/v1/health", get(health))
        .merge(protected);
    // The TCP router is mounted only behind the existing rustls listener.
    // The static browser shell has no node data; every protected API request
    // remains authenticated by the unmodified middleware above.
    let router = if !is_unix && state.cfg.api.listen_tcp && state.cfg.api.web_ui_enabled {
        router.merge(web::routes())
    } else {
        router
    };
    router
        .layer(RequestBodyLimitLayer::new(max_body))
        .layer(middleware::from_fn_with_state(
            state.request_metrics.clone(),
            request_metrics::observe,
        ))
        .layer(middleware::from_fn(snapshots::inventory::no_store))
        .layer(middleware::from_fn(projects::no_store))
        .layer(middleware::from_fn(public_hub::no_store))
        .layer(middleware::from_fn(stack_plan::memos_no_store))
        .layer(middleware::from_fn(security_observation::no_store))
        .layer(middleware::from_fn(public_quay::no_store))
        .with_state(state)
}

#[derive(Clone)]
struct RequestMeta {
    request_id: String,
    source: String,
    actor: String,
}

const MAX_RATE_SOURCES: usize = 4096;
const RATE_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);

fn rate_limit_allows(entries: &mut HashMap<String, (Instant, u32)>, source: &str, now: Instant, max: u32) -> bool {
    if !entries.contains_key(source) && entries.len() >= MAX_RATE_SOURCES {
        entries.retain(|_, entry| now.saturating_duration_since(entry.0) < RATE_WINDOW);
        if entries.len() >= MAX_RATE_SOURCES { return false; }
    }
    let entry = entries.entry(source.to_owned()).or_insert((now, 0));
    if now.saturating_duration_since(entry.0) >= RATE_WINDOW { *entry = (now, 0); }
    if entry.1 >= max { return false; }
    entry.1 = entry.1.saturating_add(1);
    true
}

async fn auth_and_ratelimit(
    State((state, is_unix)): State<(AppState, bool)>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    let request_id = AuditEvent::fresh_request_id();
    let source = if is_unix {
        "unix".to_string()
    } else {
        req.extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip().to_string())
            .unwrap_or_else(|| "tcp".to_string())
    };

    // Basic per-IP sliding minute rate limit on TCP API (NIST SC-5 / AC-7).
    if !is_unix {
        let mut rl = state.rate_limiter.write().await;
        let now = Instant::now();
        let allowed = rate_limit_allows(&mut rl, &source, now, state.cfg.api.rate_limit_per_min);
        drop(rl);
        if !allowed {
            state
                .audit
                .record(&AuditEvent::new(
                    &request_id,
                    "anonymous",
                    &source,
                    format!("{} {}", req.method(), req.uri().path()),
                    req.uri().path(),
                    AuditOutcome::Denied,
                    Some("rate limit exceeded".to_string()),
                ))
                .await;
            return json_err(
                StatusCode::TOO_MANY_REQUESTS,
                "rate limit exceeded",
                &request_id,
            );
        }
    }

    // A bearer explicitly supplied over a trusted Unix socket retains its
    // scope; only an absent Authorization header can use the configured
    // local administrative bypass.
    let trusted_unix = is_unix && state.cfg.auth.trust_unix_socket &&
        !req.headers().contains_key(header::AUTHORIZATION);
    let bearer = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));

    let mut identity = if trusted_unix {
        Some(Identity { actor: "local-unix".into(), role: Role::Admin, kind: IdentityKind::LocalUnix, expires_at: None })
    } else if let Some(tok) = bearer {
        authenticate_bearer(&state, tok).await
    } else {
        None
    };

    // This POST is a read-only preview: the JSON manifest can be large and
    // sensitive, so it is never put into the URL. It does not enter the
    // mutation lock or maintenance gate.
    let preview = *req.method() == axum::http::Method::POST &&
        req.extensions().get::<MatchedPath>().is_some_and(|p| matches!(p.as_str(), "/v1/containers/plan" | "/v1/catalog/uptime-kuma/plan" | "/v1/catalog/memos/plan" | "/v1/catalog/vikunja/plan" | "/v1/catalog/public/plan" | "/v1/catalog/public/inspect" | "/v1/catalog/quay/plan" | "/v1/catalog/ghcr/plan" | "/v1/catalog/quay/inspect" | "/v1/catalog/ghcr/inspect"));
    let mutation = !preview && !matches!(*req.method(), axum::http::Method::GET | axum::http::Method::HEAD);
    let required = req.extensions().get::<MatchedPath>()
        .and_then(|path| required_role(req.method(), path.as_str()));
    // Reject invalid credentials and insufficient privileges before queuing
    // behind potentially long-running workload mutations.
    if let Some(actor) = &identity {
        if required.is_none_or(|role| actor.role < role) {
            state.audit.record(&AuditEvent::new(&request_id, &actor.actor, &source,
                format!("{} {}", req.method(), req.uri().path()), req.uri().path(),
                AuditOutcome::Denied, Some("insufficient role".into()))).await;
            return json_err(StatusCode::FORBIDDEN, "insufficient role", &request_id);
        }
    }

    let _mutation_guard = if mutation && identity.is_some() {
        Some(state.mutation_lock.lock().await)
    } else {
        None
    };

    // A queued request must not retain an expired/revoked/rotated token or
    // permissions that changed while waiting for the mutation lock.
    if mutation && !trusted_unix && identity.is_some() {
        identity = match bearer {
            Some(tok) => authenticate_bearer(&state, tok).await,
            None => None,
        };
    }

    let Some(identity) = identity else {
        state.audit.record(&AuditEvent::new(&request_id, "anonymous", &source,
            format!("{} {}", req.method(), req.uri().path()), req.uri().path(),
            AuditOutcome::Denied, Some("missing or invalid bearer token".into()))).await;
        return json_err(StatusCode::UNAUTHORIZED, "missing or invalid bearer token", &request_id);
    };
    if required.is_none_or(|role| identity.role < role) {
        state.audit.record(&AuditEvent::new(&request_id, &identity.actor, &source,
            format!("{} {}", req.method(), req.uri().path()), req.uri().path(),
            AuditOutcome::Denied, Some("insufficient role".into()))).await;
        return json_err(StatusCode::FORBIDDEN, "insufficient role", &request_id);
    }
    if mutation && state.persistence_failed.load(Ordering::Acquire) {
        return json_err(StatusCode::SERVICE_UNAVAILABLE, "persistent state unavailable; operator recovery required", &request_id);
    }

    // Check admission only after acquiring mutation_lock and revalidating
    // credentials so a request queued before entering maintenance cannot
    // start a workload after the durable freeze has been activated.
    if mutation && state.maintenance.read().await.enabled() &&
        !req.extensions().get::<MatchedPath>()
            .is_some_and(|path| maintenance::allows_while_frozen(req.method(), path.as_str()))
    {
        state.audit.record(&AuditEvent::new(&request_id, &identity.actor, &source,
            format!("{} {}", req.method(), req.uri().path()), req.uri().path(),
            AuditOutcome::Denied, Some("maintenance admission freeze".into()))).await;
        return json_err(StatusCode::SERVICE_UNAVAILABLE, "maintenance mode: workload admission frozen", &request_id);
    }

    req.extensions_mut().insert(WhoAmI {
        role: identity.role,
        kind: identity.kind,
        expires_at: identity.expires_at,
    });
    let actor = identity.actor;
    req.extensions_mut().insert(RequestMeta {
        request_id,
        source,
        actor,
    });
    next.run(req).await
}

fn meta_of(req_ext: &axum::http::Extensions) -> RequestMeta {
    req_ext.get::<RequestMeta>().cloned().unwrap_or(RequestMeta {
        request_id: AuditEvent::fresh_request_id(),
        source: "unknown".to_string(),
        actor: "unknown".to_string(),
    })
}

async fn health() -> impl IntoResponse {
    Json(HealthResponse {
        status: "ok".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
    })
}

async fn get_status(State(state): State<AppState>) -> Json<NodeStatus> {
    let store = state.store.read().await;
    let cells_running = store
        .cells
        .values()
        .filter(|c| c.state == CellState::Running)
        .count();
    let api_tcp_addr = if state.cfg.api.listen_tcp {
        Some(state.cfg.api.tcp_addr.clone())
    } else {
        None
    };
    Json(NodeStatus {
        node_name: state.cfg.node_name.clone(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        uptime_secs: state.started_at.elapsed().as_secs(),
        api_tcp_addr,
        api_unix_socket: state.cfg.api.unix_socket.display().to_string(),
        tls_fingerprint_sha256: (*state.tls_fingerprint).clone(),
        cells_total: store.cells.len(),
        cells_running,
        containers_total: store.containers.len(),
        port_forwards_total: store.port_forwards.len(),
        checks: probe_host_checks(&state.cfg),
    })
}

async fn list_cells(State(state): State<AppState>) -> Json<Vec<CellInfo>> {
    let store = state.store.read().await;
    Json(store.cells.values().cloned().map(|mut cell| {
        cell.pending_deployments = store.pending_deployments.iter()
            .filter(|(_, pending)| pending.cell_name == cell.name)
            .map(|(name, _)| name.clone()).collect();
        cell
    }).collect())
}

/// Account for all durable cell reservations while the caller holds the
/// store lock. Never infer allocations from observed process state or count
/// reserved workload memory again. Invalid inventory must fail closed.
fn checked_node_usage(cfg: &Config, store: &PersistedState) -> Result<AllocationUsage, (StatusCode, String)> {
    let usage = AllocationUsage::from_cells(store.cells.values())
        .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, format!("invalid node allocation inventory: {e}")))?;
    usage.check(&cfg.capacity)
        .map_err(|e| (StatusCode::CONFLICT, e.to_string()))?;
    Ok(usage)
}

async fn create_cell(
    State(state): State<AppState>,
    req: axum::extract::Request,
) -> Response {
    let meta = meta_of(req.extensions());
    let Ok(bytes) = axum::body::to_bytes(req.into_body(), state.cfg.api.max_body_bytes).await else {
        return json_err(StatusCode::BAD_REQUEST, "failed to read request body", &meta.request_id);
    };
    let body: CreateCellRequest = match serde_json::from_slice(&bytes) {
        Ok(b) => b,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, &format!("invalid JSON: {e}"), &meta.request_id),
    };
    if let Err(e) = validate_cell_name(&body.name) {
        return json_err(StatusCode::BAD_REQUEST, &e.to_string(), &meta.request_id);
    }

    let cell = match ensure_cell_exists_and_start(&state, &body.name, body.kind, body.vcpus, body.memory_mib, body.disk_gib, None).await {
        Ok(c) => c,
        Err((code, message)) => {
            state.audit.record(&AuditEvent::new(
                &meta.request_id, &meta.actor, &meta.source, "cell.create", &body.name,
                AuditOutcome::Failure, Some(message.clone()),
            )).await;
            return json_err(code, &message, &meta.request_id);
        }
    };

    state.audit.record(&AuditEvent::new(
        &meta.request_id, &meta.actor, &meta.source, "cell.create", &cell.name,
        if cell.state == CellState::Running && cell.last_error.is_none() { AuditOutcome::Success } else { AuditOutcome::Failure },
        Some(format!("state={:?} ip={:?}", cell.state, cell.ip_address)),
    )).await;
    if let Some(error) = &cell.last_error {
        return json_err(StatusCode::SERVICE_UNAVAILABLE, error, &meta.request_id);
    }
    (StatusCode::CREATED, Json(cell)).into_response()
}

async fn boot_existing(state: &AppState, name: &str) -> Result<CellInfo, (StatusCode, String)> {
    let (mut cell, token, allow_disk_initialization) = {
        let mut store = state.store.write().await;
        let existing = store.cells.get(name)
            .ok_or_else(|| (StatusCode::NOT_FOUND, "cell not found".into()))?;
        if existing.state == CellState::RecoveryRequired {
            return Err((StatusCode::CONFLICT, "interrupted VM launch; operator reconciliation required".into()));
        }
        if !existing.guest_variant.is_standard() && (!schema_allows_active_remap(store.schema_version)
            || (!store.containers.values().any(|item|item.cell_name==name)
                && !store.pending_deployments.values().any(|item|item.cell_name==name))) {
            return Err((StatusCode::CONFLICT,"unadmitted remap reservation; delete the reserved cell".into()));
        }
        // Starting an existing reservation does not allocate another cell,
        // but a lowered cap blocks new boot side effects until reconciled.
        checked_node_usage(&state.cfg, &store)?;
        let token = store.guest_tokens.get(name).cloned();
        // An owner pin outlives its workload record. A pending admission
        // may also have already created persistent guest state. Neither
        // permits fresh disk initialization when the established disk is lost.
        let allow_disk_initialization = existing.guest_variant.is_standard() && existing.volume_owner.is_none()
            && !store.containers.values().any(|c| c.cell_name == name)
            && !store.pending_deployments.values().any(|pending| pending.cell_name == name);
        if !allow_disk_initialization
            && !crate::vmm::cell_disk_path(&state.cfg, name).is_file()
        {
            return Err((StatusCode::SERVICE_UNAVAILABLE, "existing cell disk missing; refusing reinitialization".into()));
        }
        let cell = store.cells.get_mut(name)
            .ok_or_else(|| (StatusCode::NOT_FOUND, "cell not found".into()))?;
        if cell.pid.is_some() || matches!(cell.state, CellState::Running | CellState::Starting) {
            return Err((StatusCode::CONFLICT, "stop the active cell first".into()));
        }
        snapshots::ensure_no_interrupted_restore(&state.cfg, name)
            .map_err(|e| (StatusCode::CONFLICT, e.to_string()))?;
        let token = token.ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "missing guest token".into()))?;
        cell.state = CellState::Starting;
        (cell.clone(), token, allow_disk_initialization)
    };
    state.save_state().await?;
    if let Err(e) = start_microvm(&state.cfg, &mut cell, &token, allow_disk_initialization).await {
        cell.state = CellState::Degraded;
        cell.last_error = Some(e.to_string());
    }
    if cell.state == CellState::Running {
        state.store.write().await.desired_cells.insert(name.to_owned());
        if let Err(message) = recovery::restore_workloads(state, &cell, &token).await {
            // The VM itself is healthy. Surface workload failures separately.
            cell.last_error = Some(message);
        }
    }
    {
        let mut store=state.store.write().await;
        if !cell.guest_variant.is_standard() && (cell.state!=CellState::Running || cell.last_error.is_some()){
            store.quarantine_remap(name,"remap boot or recovery uncertain; explicit reconciliation required");
        }
        store.cells.insert(name.to_owned(),cell.clone());
    }
    state.save_state().await?;
    Ok(cell)
}

async fn start_cell(
    State(state): State<AppState>,
    Path(name): Path<String>,
    req: axum::extract::Request,
) -> Response {
    let meta = meta_of(req.extensions());
    if let Err(e) = validate_cell_name(&name) {
        return json_err(StatusCode::BAD_REQUEST, &e.to_string(), &meta.request_id);
    }
    let cell = match boot_existing(&state, &name).await {
        Ok(cell) => cell,
        Err((code, message)) => return json_err(code, &message, &meta.request_id),
    };
    state.audit.record(&AuditEvent::new(
        &meta.request_id, &meta.actor, &meta.source, "cell.start", &name,
        if cell.state == CellState::Running && cell.last_error.is_none() { AuditOutcome::Success } else { AuditOutcome::Failure },
        cell.last_error.clone(),
    )).await;
    if let Some(error) = &cell.last_error {
        return json_err(StatusCode::SERVICE_UNAVAILABLE, error, &meta.request_id);
    }
    Json(cell).into_response()
}

async fn quiesce(state: &AppState, cell: &CellInfo) -> anyhow::Result<()> {
    if !crate::vmm::recover_process_identity(&state.cfg, cell)? {
        return Ok(());
    }
    let store = state.store.read().await;
    if !store.containers.values().any(|c| c.cell_name == cell.name) {
        return Ok(());
    }
    let token = store.guest_tokens.get(&cell.name).cloned()
        .ok_or_else(|| anyhow::anyhow!("missing guest credentials"))?;
    drop(store);
    let ip = cell.ip_address.as_deref().ok_or_else(|| anyhow::anyhow!("missing guest IP"))?;
    let client = ApiClient::new(
        &format!("http://{ip}:{}", state.cfg.runtime.guest_agent_port), Some(token), None, None,
    )?;
    let reply = tokio::time::timeout(std::time::Duration::from_secs(30),
        client.request::<(), serde_json::Value>("POST", "/guest/v1/quiesce", None)).await??;
    anyhow::ensure!(reply["synced"] == true, "guest did not confirm sync");
    Ok(())
}

pub async fn shutdown(state: &AppState) {
    let _guard = state.mutation_lock.lock().await;
    let mut tasks = tokio::task::JoinSet::new();
    for mut cell in state.store.read().await.cells.values().cloned() {
        let state = state.clone();
        tasks.spawn(async move {
            if let Err(e) = quiesce(&state, &cell).await {
                warn!(cell = %cell.name, error = %e, "guest shutdown incomplete");
            }
            if let Err(e) = stop_microvm(&state.cfg, &mut cell).await {
                warn!(cell = %cell.name, error = %e, "VMM shutdown incomplete");
            }
        });
    }
    while let Some(result) = tasks.join_next().await {
        if let Err(e) = result { warn!(error = %e, "shutdown task failed"); }
    }
}

async fn stop_cell(
    State(state): State<AppState>,
    Path(name): Path<String>,
    req: axum::extract::Request,
) -> Response {
    let meta = meta_of(req.extensions());
    if let Err(e) = validate_cell_name(&name) {
        return json_err(StatusCode::BAD_REQUEST, &e.to_string(), &meta.request_id);
    }
    let mut cell = {
        let store = state.store.read().await;
        let Some(c) = store.cells.get(&name).cloned() else {
            return json_err(StatusCode::NOT_FOUND, "cell not found", &meta.request_id);
        };
        c
    };
    if cell.state == CellState::RecoveryRequired {
        return json_err(StatusCode::CONFLICT,"interrupted VM launch; operator reconciliation required",&meta.request_id);
    }
    if let Err(e) = quiesce(&state, &cell).await {
        if cell.guest_variant.is_standard(){return json_err(StatusCode::SERVICE_UNAVAILABLE, &format!("guest sync failed: {e}"), &meta.request_id);}
    }
    if let Err(e) = stop_microvm(&state.cfg, &mut cell).await {
        return json_err(StatusCode::CONFLICT, &e.to_string(), &meta.request_id);
    }
    let rules = {
        let mut store = state.store.write().await;
        store.desired_cells.remove(&name);
        for container in store.containers.values_mut().filter(|c| c.cell_name == name) {
            container.state = "stopped".into();
        }
        let mut rules = store.port_forwards.iter_mut().filter(|r| r.cell_name == name)
            .map(|r| { r.active = false; r.clone() }).collect::<Vec<_>>();
        rules.extend(store.pending_deployments.values()
            .filter(|pending| pending.cell_name == name)
            .flat_map(|pending| pending.port_intents.iter().cloned()));
        rules
    };
    let mut network_error = None;
    for rule in rules {
        if let Err(e) = remove_port_forward(&state.cfg.network, &rule).await {
            network_error = Some(e.to_string());
            if let Some(record) = state.store.write().await.port_forwards.iter_mut().find(|r| r.host_port == rule.host_port && r.protocol == rule.protocol) {
                record.active = true;
            }
        }
    }
    {
        let mut store = state.store.write().await;
        store.cells.insert(name.clone(), cell.clone());
    }
    if let Err((status, message)) = state.save_state().await {
        return json_err(status, &message, &meta.request_id);
    }
    if let Some(message) = network_error {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &message, &meta.request_id);
    }
    state.audit.record(&AuditEvent::new(
        &meta.request_id, &meta.actor, &meta.source, "cell.stop", &name,
        AuditOutcome::Success, None,
    )).await;
    Json(cell).into_response()
}

async fn delete_cell(
    State(state): State<AppState>,
    Path(name): Path<String>,
    req: axum::extract::Request,
) -> Response {
    let meta = meta_of(req.extensions());
    if let Err(e) = validate_cell_name(&name) {
        return json_err(StatusCode::BAD_REQUEST, &e.to_string(), &meta.request_id);
    }
    let (mut cell, rules_to_remove) = {
        let store = state.store.read().await;
        let Some(c) = store.cells.get(&name).cloned() else {
            return json_err(StatusCode::NOT_FOUND, "cell not found", &meta.request_id);
        };
        let mut rules: Vec<PortForwardRule> = store
            .port_forwards
            .iter()
            .filter(|r| r.cell_name == name)
            .cloned()
            .collect();
        rules.extend(store.pending_deployments.values()
            .filter(|pending| pending.cell_name == name)
            .flat_map(|pending| pending.port_intents.iter().cloned()));
        (c, rules)
    };
    if let Err(e) = stop_microvm(&state.cfg, &mut cell).await {
        return json_err(StatusCode::CONFLICT, &e.to_string(), &meta.request_id);
    }
    for r in &rules_to_remove {
        if let Err(e) = remove_port_forward(&state.cfg.network, r).await {
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string(), &meta.request_id);
        }
    }
    if let Err(e) = delete_cell_storage(&state.cfg, &name).await {
        // Keep metadata, credentials and observed stop state if disk cleanup
        // fails, so a later repair/retry does not operate on a phantom cell.
        state.store.write().await.cells.insert(name.clone(), cell);
        if let Err((code, message)) = state.save_state().await {
            return json_err(code, &message, &meta.request_id);
        }
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string(), &meta.request_id);
    }
    {
        let mut store = state.store.write().await;
        store.cells.remove(&name);
        store.guest_only_owners.remove(&name);
        store.guest_tokens.remove(&name);
        store.desired_cells.remove(&name);
        let pending_names:Vec<_>=store.pending_deployments.iter().filter(|(_,p)|p.cell_name==name).map(|(n,_)|n.clone()).collect();
        for n in pending_names{store.remap_container_ids.remove(&n);}
        store.pending_deployments.retain(|_, pending| pending.cell_name != name);
        let removed: Vec<_> = store.containers.values().filter(|c| c.cell_name == name)
            .map(|c| c.name.clone()).collect();
        for container in removed {
            store.forget_container(&container);
        }
        store.port_forwards.retain(|r| r.cell_name != name);
    }
    if let Err((status, message)) = state.save_state().await {
        return json_err(status, &message, &meta.request_id);
    }
    state.audit.record(&AuditEvent::new(
        &meta.request_id, &meta.actor, &meta.source, "cell.delete", &name,
        AuditOutcome::Success, None,
    )).await;
    Json(serde_json::json!({"status": "deleted", "name": name})).into_response()
}

async fn list_containers(State(state): State<AppState>) -> Json<Vec<ContainerInfo>> {
    let store = state.store.read().await;
    Json(store.containers.values().cloned().collect())
}

async fn deploy_container(
    State(state): State<AppState>,
    req: axum::extract::Request,
) -> Response {
    let meta = meta_of(req.extensions());
    let Ok(bytes) = axum::body::to_bytes(req.into_body(), state.cfg.api.max_body_bytes).await else {
        return json_err(StatusCode::BAD_REQUEST, "failed to read body", &meta.request_id);
    };
    let body: DeployContainerRequest = match serde_json::from_slice(&bytes) {
        Ok(b) => b,
        Err(_) => return json_err(StatusCode::BAD_REQUEST, "invalid workload JSON; values omitted", &meta.request_id),
    };
    match deploy_one(&state, body, &meta).await {
        Ok(info) => (StatusCode::CREATED, Json(info)).into_response(),
        Err((status, msg)) => json_err(status, &msg, &meta.request_id),
    }
}

async fn deploy_batch(
    State(state): State<AppState>,
    req: axum::extract::Request,
) -> Response {
    let meta = meta_of(req.extensions());
    let Ok(bytes) = axum::body::to_bytes(req.into_body(), state.cfg.api.max_body_bytes).await else {
        return json_err(StatusCode::BAD_REQUEST, "failed to read body", &meta.request_id);
    };
    let body: BatchDeployRequest = match serde_json::from_slice(&bytes) {
        Ok(b) => b,
        Err(_) => return json_err(StatusCode::BAD_REQUEST, "invalid workload JSON; values omitted", &meta.request_id),
    };
    let mut deployed = Vec::new();
    let mut errors = Vec::new();
    for item in body.containers {
        let name = item.name.clone();
        match deploy_one(&state, item, &meta).await {
            Ok(info) => deployed.push(info),
            Err((_, msg)) => errors.push(BatchDeployError { name, error: msg }),
        }
    }
    Json(BatchDeployResponse { deployed, errors }).into_response()
}

async fn deploy_one(
    state: &AppState,
    body: DeployContainerRequest,
    meta: &RequestMeta,
) -> std::result::Result<ContainerInfo, (StatusCode, String)> {
    let name = body.name.clone();
    let result = deploy_checked(state, body, meta,false).await;
    if let Err((_, message)) = &result {
        state.audit.record(&AuditEvent::new(
            &meta.request_id, &meta.actor, &meta.source, "container.deploy", &name,
            AuditOutcome::Failure, Some(message.clone()),
        )).await;
    }
    result
}

async fn deploy_checked(
    state: &AppState,
    body: DeployContainerRequest,
    meta: &RequestMeta,
    reviewed_stack:bool,
) -> std::result::Result<ContainerInfo, (StatusCode, String)> {
    if state.persistence_failed.load(Ordering::Acquire) {
        return Err((StatusCode::SERVICE_UNAVAILABLE, "persistent state unavailable; operator recovery required".to_string()));
    }
    let reserved_port = state.cfg.api.tcp_addr.rsplit(':').next()
        .and_then(|p| p.parse::<u16>().ok()).unwrap_or(9443);
    validate_deploy_request(&body, &state.cfg.placement, reserved_port, state.cfg.runtime.guest_agent_port)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    // Check node allocation and host port conflicts before mutating anything.
    // Reusing an existing cell is allowed at exact capacity: the cell's full
    // reservation already includes workload memory and CPU.
    {
        let store = state.store.read().await;
        checked_node_usage(&state.cfg, &store)?;
        if store.pending_deployments.contains_key(&body.name) {
            return Err((StatusCode::CONFLICT, "workload has an unfinished deployment; explicitly reconcile before retrying".into()));
        }
        check_guest_only_selection(&store,&body.name,body.publication_scope,None)?;
        let mut ports = BTreeSet::new();
        for p in &body.ports {
            if !ports.insert((p.host_port, &p.protocol)) ||
                (p.host_port == state.cfg.runtime.guest_agent_port && p.protocol == "tcp") {
                return Err((StatusCode::BAD_REQUEST, "duplicate or reserved guest port".into()));
            }
            if body.publication_scope.is_some(){continue;}
            if store.pending_deployments.values().flat_map(|pending| &pending.port_intents)
                .any(|rule| rule.host_port == p.host_port && rule.protocol == p.protocol)
            {
                return Err((StatusCode::CONFLICT, "host port is held by an unfinished deployment; explicitly reconcile before reuse".into()));
            }
            if let Some(conflict) = store.port_forwards.iter().find(|r| {
                r.host_port == p.host_port
                    && r.protocol == p.protocol
                    && r.container_name != body.name
            }) {
                return Err((
                    StatusCode::CONFLICT,
                    format!(
                        "host port {}/{} already forwarded to container '{}'",
                        p.host_port, p.protocol, conflict.container_name
                    ),
                ));
            }
        }
    }

    let digest = recovery::spec_hash(&body)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let existing = state.store.read().await.containers.get(&body.name).cloned();
    if let Some(info) = existing {
        if let Some(profile)=body.runtime_profile {
            return Err((StatusCode::CONFLICT, format!("{} requires a fresh workload; use lifecycle management for existing containers",profile.spec().name)));
        }
        let result = recovery::reapply(state, info, &digest).await?;
        state.audit.record(&AuditEvent::new(
            &meta.request_id, &meta.actor, &meta.source, "container.reapply", &body.name,
            AuditOutcome::Success, None,
        )).await;
        return Ok(result);
    }

    ironcell_core::validate::validate_new_placement(&body,&state.cfg.placement)
        .map_err(|e|(StatusCode::BAD_REQUEST,e.to_string()))?;
    ironcell_core::validate::validate_new_workload_identity(&body)
        .map_err(|e| (StatusCode::BAD_REQUEST,e.to_string()))?;
    if state.cfg.network.auto_port_forward && body.ports.len() > workload_admission::MAX_PENDING_PORT_INTENTS {
        return Err((StatusCode::BAD_REQUEST, "too many port publication intents".into()));
    }

    // Run automatic placement decision engine.
    let decision = {
        let store = state.store.read().await;
        let existing: Vec<CellInfo> = store.cells.values().cloned().collect();
        ironcell_core::placement::decide_placement_with_context(&body, &existing, &state.cfg.placement,reviewed_stack, |cell| {
            workload_admission::check_existing(&store, cell, body.memory_mib.unwrap_or(128), body.vcpus.unwrap_or(1), state.cfg.placement.shared_max_containers).is_ok()
        })
    };
    validate_cell_name(&decision.cell_name).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    ironcell_core::validate::validate_selected_placement(&body,&state.cfg.placement,decision.cell_kind)
        .map_err(|e|(StatusCode::BAD_REQUEST,e.to_string()))?;
    if let Some(profile)=body.runtime_profile.filter(|_|!decision.create_new_cell || !stack_plan::fresh_cell_paths(&state.cfg,&decision.cell_name)) {
        return Err((StatusCode::CONFLICT, format!("{} requires a fresh isolated cell; retained data recovery is manual",profile.spec().name)));
    }

    {
        let store = state.store.read().await;
        check_guest_only_selection(&store,&body.name,body.publication_scope,Some(&decision.cell_name))?;
        if let Some(cell) = store.cells.get(&decision.cell_name) {
            workload_admission::check_volume_owner(cell, &body.name)?;
            check_guest_only_owner(&store,cell,&body.name,body.publication_scope)?;
            if cell.kind != decision.cell_kind || !matches!(cell.state, CellState::Running | CellState::Stopped) {
                return Err((StatusCode::CONFLICT, "selected cell has incompatible type or is not ready".to_string()));
            }
            workload_admission::check_existing(&store, cell, body.memory_mib.unwrap_or(128), body.vcpus.unwrap_or(1), state.cfg.placement.shared_max_containers)?;
        } else {
            if body.publication_scope.is_some(){
                // Same pure allocator and inventory as ensure_cell_exists_and_start;
                // the global mutation lock prevents a different allocation
                // between this check and the durable cell reservation.
                let used_ips=store.cells.values().filter_map(|cell|cell.ip_address.clone()).collect();
                let ip=allocate_guest_ip(&state.cfg.network,&used_ips).map_err(|e|(StatusCode::CONFLICT,e.to_string()))?;
                check_guest_only_new_ip(&store,body.publication_scope,&ip)?;
            }
            ironcell_core::workload_capacity::WorkloadUsage::admit_new(
                decision.cell_kind, decision.memory_mib, decision.vcpus,
                body.memory_mib.unwrap_or(128), body.vcpus.unwrap_or(1), state.cfg.placement.shared_max_containers,
            ).map_err(|e| (StatusCode::CONFLICT, e.to_string()))?;
        }
    }
    info!(
        container = %body.name,
        cell = %decision.cell_name,
        reason = ?decision.reason,
        explanation = %decision.explanation,
        "placement decision"
    );

    validate_cell_name(&decision.cell_name).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    let remap_pin=if body.runtime_profile==Some(ironcell_core::RuntimeProfile::HttpEchoRemapV1) {
        let bundle=crate::guest_assets::verify_for_variant(&state.cfg.runtime,ironcell_core::GuestVariant::WorkloadRootRemapV1)
            .await.map_err(|_|(StatusCode::SERVICE_UNAVAILABLE,"verified remap guest bundle unavailable".into()))?;
        Some((body.name.clone(),bundle.pin().map_err(|_|(StatusCode::SERVICE_UNAVAILABLE,"verified remap guest bundle unavailable".into()))?))
    } else {None};
    // Ensure target Cloud Hypervisor microVM exists and attempt to boot it if needed.
    let cell = if decision.create_new_cell {
        ensure_cell_exists_and_start(
            state,
            &decision.cell_name,
            decision.cell_kind,
            decision.vcpus,
            decision.memory_mib,
            state.cfg.placement.default_disk_gib,
            remap_pin,
        )
        .await?
    } else {
        let store = state.store.read().await;
        store
            .cells
            .get(&decision.cell_name)
            .cloned()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "selected cell vanished".to_string()))?
    };

    let cell = if cell.state == CellState::Stopped {
        boot_existing(state, &cell.name).await?
    } else {
        cell
    };
    let target_ip = cell
        .ip_address
        .clone()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "cell has no IP address".to_string()))?;
    let guest_token = {
        let store = state.store.read().await;
        store.guest_tokens.get(&cell.name).cloned().unwrap_or_default()
    };

    if cell.state != CellState::Running {
        return Err((StatusCode::SERVICE_UNAVAILABLE, format!(
            "cell '{}' is {:?}: {}", cell.name, cell.state,
            cell.last_error.as_deref().unwrap_or("start the cell before deploying")
        )));
    }
    let url = format!("http://{target_ip}:{}", state.cfg.runtime.guest_agent_port);
    let client = ApiClient::new(&url, Some(guest_token), None, None)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    // Durable reservation before the guest POST and any possible DNAT
    // publication. The exact rule identities remain recoverable on cancel.
    let mut new_rules: Vec<PortForwardRule> = body.ports.iter()
        .filter(|_| state.cfg.network.auto_port_forward && body.publication_scope.is_none())
        .map(|p| PortForwardRule {
            host_port: p.host_port,
            container_port: p.container_port,
            protocol: p.protocol.clone(),
            cell_name: cell.name.clone(),
            target_ip: target_ip.clone(),
            container_name: body.name.clone(),
            active: false,
        }).collect();
    if !body.volumes.is_empty() {
        workload_admission::require_named_volumes(&client).await?;
    }
    let projected = workload_admission::reserve(
        state, &cell, &client, &body, &new_rules,
    ).await?;
    let guest_req = GuestRunRequest {
        identity_policy: body.identity_policy,
        runtime_profile: body.runtime_profile,
        name: body.name.clone(),
        image: body.image.clone(),
        command: body.command,
        env: body.env,
        ports: body.ports.clone(),
        volumes: body.volumes.clone(),
        memory_mib: Some(body.memory_mib.unwrap_or(128)),
        vcpus: Some(body.vcpus.unwrap_or(1)),
        user: body.user,
        cap_add: body.cap_add,
        privileged: body.privileged,
    };
    let observed = workload_admission::create_guest_workload(&client, &guest_req).await?;
    let last_error=confirm_and_publish_guest(state,&client,&body.name,&body.image,body.runtime_profile,&observed,&mut new_rules).await?;

    let req_mem = body.memory_mib.unwrap_or(128);
    let info = ContainerInfo { publication_scope:body.publication_scope,
        colocation_verified: decision.cell_kind!=ironcell_core::CellKind::Isolated,
        runtime_profile: body.runtime_profile,
        name: body.name.clone(),
        image: body.image,
        cell_name: cell.name.clone(),
        state: "running".to_string(),
        ports: body.ports,
        volumes: body.volumes,
        stack: body.stack,
        memory_mib: req_mem,
        vcpus: Some(body.vcpus.unwrap_or(1)),
        placement: decision.clone(),
        created_at: Utc::now(),
        last_error: last_error.clone(),
    };

    {
        let mut store = state.store.write().await;
        store.spec_hashes.insert(body.name.clone(), digest);
        store.desired_containers.insert(body.name.clone());
        if !cell.guest_variant.is_standard(){store.desired_cells.insert(cell.name.clone());}
        store.containers.insert(body.name.clone(), info.clone());
        store.pending_deployments.remove(&body.name);
        if let Some(c) = store.cells.get_mut(&cell.name) {
            c.container_count = projected.count;
            c.reserved_memory_mib = projected.memory_mib;
        }
        store.port_forwards.retain(|r| r.container_name != body.name);
        store.port_forwards.extend(new_rules);
    }
    state.save_state().await?;

    state
        .audit
        .record(&AuditEvent::new(
            &meta.request_id,
            &meta.actor,
            &meta.source,
            "container.deploy",
            &body.name,
            if last_error.is_none() {
                AuditOutcome::Success
            } else {
                AuditOutcome::Failure
            },
            Some(format!(
                "cell={} state=running reason={}",
                cell.name, decision.explanation
            )),
        ))
        .await;

    if let Some(error) = last_error {
        return Err((StatusCode::BAD_GATEWAY, error));
    }
    Ok(info)
}

// Only after guest confirmation (and durable stable remap proof) may a
// new workload's reserved managed ports be published.
async fn confirm_and_publish_guest(
    state:&AppState,client:&ApiClient,name:&str,image:&str,profile:Option<ironcell_core::RuntimeProfile>,
    observed:&ironcell_core::GuestContainerSummary,rules:&mut [PortForwardRule],
)->Result<Option<String>,(StatusCode,String)>{
    if observed.name!=name || observed.status!="running"
        || (profile==Some(ironcell_core::RuntimeProfile::HttpEchoRemapV1) && observed.image!=image){
        #[cfg(debug_assertions)]
        let _=std::io::Write::write_all(&mut std::io::stderr(),b"IronCell host admission failed at guest-receipt-identity\n");
        return Err((StatusCode::BAD_GATEWAY,"guest did not confirm the requested running workload; pending admission retained".into()));
    }
    if profile==Some(ironcell_core::RuntimeProfile::HttpEchoRemapV1){
        let proof=workload_admission::remap_proof(client,name).await?;
        state.store.write().await.remap_container_ids.insert(name.into(),proof.container_id_sha256);
        state.save_state().await?;
    }
    let mut last_error=None;
    for rule in rules{
        match publish_workload_port(state,rule).await{
            Ok(())=>rule.active=true,
            Err(e)=>{
                warn!(port=rule.host_port,error=%e,"nftables port forward failed");
                if last_error.is_none(){last_error=Some(format!("port forward {} failed: {e}",rule.host_port));}
            }
        }
    }
    Ok(last_error)
}

// The test seam counts requested network side effects, never touching the
// laptop firewall. It is not compiled into production.
#[cfg(test)]
tokio::task_local!{
    static TEST_WORKLOAD_PORT_CALLS: std::sync::Arc<(std::sync::atomic::AtomicUsize,std::sync::atomic::AtomicUsize)>;
}
async fn ensure_not_guest_only_port(state:&AppState,rule:&PortForwardRule)->anyhow::Result<()>{
    let store=state.store.read().await;
    anyhow::ensure!(!rule_conflicts_guest_only(&store,rule)
        && !store.containers.get(&rule.container_name).is_some_and(|c|c.publication_scope.is_some())
        && !store.pending_deployments.get(&rule.container_name).is_some_and(|p|p.publication_scope.is_some()),
        "guest-only publication refuses host DNAT");
    Ok(())
}
async fn publish_workload_port(state:&AppState,rule:&PortForwardRule)->anyhow::Result<()>{
    ensure_not_guest_only_port(state,rule).await?;
    anyhow::ensure!(!state.store.read().await.cells.get(&rule.cell_name)
        .is_some_and(|cell|cell.state==CellState::RecoveryRequired),
        "interrupted VM launch; operator reconciliation required");
    #[cfg(test)]
    if TEST_WORKLOAD_PORT_CALLS.try_with(|calls|calls.0.fetch_add(1,Ordering::SeqCst)).is_ok(){
        let durable=read_state(&state.cfg.state_dir.join("state.json"))?;
        assert!(durable.remap_container_ids.contains_key(&rule.container_name),
            "remap stable identity must already be durable before requesting publication");
        return Ok(());
    }
    apply_port_forward(&state.cfg.network,rule).await
}
async fn withdraw_workload_port(state:&AppState,rule:&PortForwardRule)->anyhow::Result<()>{
    #[cfg(test)]
    if TEST_WORKLOAD_PORT_CALLS.try_with(|calls|calls.1.fetch_add(1,Ordering::SeqCst)).is_ok(){return Ok(());}
    remove_port_forward(&state.cfg.network,rule).await
}

async fn stop_container(
    State(state): State<AppState>,
    Path(name): Path<String>,
    req: axum::extract::Request,
) -> Response {
    let meta = meta_of(req.extensions());
    if let Err(e) = validate_container_name(&name) {
        return json_err(StatusCode::BAD_REQUEST, &e.to_string(), &meta.request_id);
    }
    let (mut info, cell, guest_token) = {
        let store = state.store.read().await;
        let Some(c) = store.containers.get(&name).cloned() else {
            return json_err(StatusCode::NOT_FOUND, "container not found", &meta.request_id);
        };
        let cell = store.cells.get(&c.cell_name).cloned();
        let tok = store.guest_tokens.get(&c.cell_name).cloned().unwrap_or_default();
        (c, cell, tok)
    };
    if cell.as_ref().is_some_and(|cell|cell.state==CellState::RecoveryRequired) {
        return json_err(StatusCode::CONFLICT,"interrupted VM launch; operator reconciliation required",&meta.request_id);
    }
    let checked_quarantined=checked_start::fenced(&info);
    let offline = state.maintenance.read().await.enabled() &&
        cell.as_ref().is_some_and(|cell| cell.state == CellState::Stopped && cell.pid.is_none());
    if offline {
        // A deferred container can be explicitly held stopped even if its
        // VM has not been started. Verify absence of VMM runtime resources;
        // never suppress an unresolved running guest's intent silently.
        if let Some(mut cell) = cell {
            if let Err(error) = stop_microvm(&state.cfg, &mut cell).await {
                return json_err(StatusCode::CONFLICT, &error.to_string(), &meta.request_id);
            }
        }
    } else {
        if checked_quarantined && !cell.as_ref().is_some_and(|c|c.state==CellState::Running
            && crate::vmm::recover_process_identity(&state.cfg,c).unwrap_or(false)){
            return json_err(StatusCode::CONFLICT,"checked-start reconciliation requires a verified live guest",&meta.request_id);
        }
        let Some(ip) = cell.as_ref().and_then(|cell| cell.ip_address.clone()) else {
            return json_err(StatusCode::SERVICE_UNAVAILABLE, "cell IP unavailable", &meta.request_id);
        };
        let Ok(client) = ApiClient::new(
            &format!("http://{ip}:{}", state.cfg.runtime.guest_agent_port),
            Some(guest_token), None, None,
        ) else {
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, "invalid guest endpoint", &meta.request_id);
        };
        if checked_quarantined {
            let stopped=tokio::time::timeout(std::time::Duration::from_secs(30),
                client.request_with_response_limit::<(),serde_json::Value>("POST",&format!("/guest/v1/containers/{name}/stop"),None,4096)).await;
            if !matches!(stopped,Ok(Ok(ref receipt)) if receipt["name"]==name && receipt["status"]=="stopped")
                || !cell.as_ref().is_some_and(|c|crate::vmm::recover_process_identity(&state.cfg,c).unwrap_or(false)){
                return json_err(StatusCode::BAD_GATEWAY,"checked-start reconciliation stop not confirmed",&meta.request_id);
            }
        } else if let Err(e) = client.guest_stop(&name).await {
            return json_err(StatusCode::BAD_GATEWAY, &e.to_string(), &meta.request_id);
        }
    }
    info.state = "stopped".to_string();
    let rules = {
        let mut store = state.store.write().await;
        store.desired_containers.remove(&name);
        store.containers.insert(name.clone(), info.clone());
        store.port_forwards.iter_mut().filter(|r| r.container_name == name)
            .map(|r| { r.active = false; r.clone() }).collect::<Vec<_>>()
    };
    let mut network_error = None;
    for rule in rules {
        let withdrawn=if checked_quarantined{checked_start::withdraw(&state,&rule).await}else{remove_port_forward(&state.cfg.network,&rule).await};
        if let Err(e) = withdrawn {
            network_error = Some(e.to_string());
            if let Some(record) = state.store.write().await.port_forwards.iter_mut().find(|r| r.host_port == rule.host_port && r.protocol == rule.protocol) {
                record.active = true;
            }
        }
    }
    // An uncertain checked start is cleared only after an authenticated live
    // guest stop and all recognized forwarding identities were withdrawn.
    if checked_quarantined && !offline && network_error.is_none(){
        info.last_error=None;
        if let Some(item)=state.store.write().await.containers.get_mut(&name){item.last_error=None;}
    } else if checked_quarantined && network_error.is_some(){
        info.state="unknown".into();
        if let Some(item)=state.store.write().await.containers.get_mut(&name){item.state="unknown".into();}
    }
    if let Err((status, message)) = state.save_state().await {
        return json_err(status, &message, &meta.request_id);
    }
    if let Some(message) = network_error {
        if checked_quarantined{state.persistence_failed.store(true,Ordering::Release);return json_err(StatusCode::SERVICE_UNAVAILABLE,"checked-start port withdrawal uncertain; operator recovery required",&meta.request_id);}
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &message, &meta.request_id);
    }
    state.audit.record(&AuditEvent::new(
        &meta.request_id, &meta.actor, &meta.source, "container.stop", &name,
        AuditOutcome::Success, None,
    )).await;
    Json(info).into_response()
}

async fn delete_container(
    State(state): State<AppState>,
    Path(name): Path<String>,
    req: axum::extract::Request,
) -> Response {
    let meta = meta_of(req.extensions());
    if let Err(e) = validate_container_name(&name) {
        return json_err(StatusCode::BAD_REQUEST, &e.to_string(), &meta.request_id);
    }
    let is_pending = {
        let store = state.store.read().await;
        store.pending_deployments.contains_key(&name) && !store.containers.contains_key(&name)
    };
    if is_pending {
        return workload_admission::cleanup_pending(&state, &name, req).await;
    }
    let (info, target_ip, guest_token, rules, remaining_usage) = {
        let store = state.store.read().await;
        let Some(c) = store.containers.get(&name).cloned() else {
            return json_err(StatusCode::NOT_FOUND, "container not found", &meta.request_id);
        };
        if store.cells.get(&c.cell_name).is_some_and(|cell|cell.state==CellState::RecoveryRequired) {
            return json_err(StatusCode::CONFLICT,"interrupted VM launch; operator reconciliation required",&meta.request_id);
        }
        let ip = store.cells.get(&c.cell_name).and_then(|cell| cell.ip_address.clone());
        let tok = store.guest_tokens.get(&c.cell_name).cloned().unwrap_or_default();
        let rules: Vec<PortForwardRule> = store
            .port_forwards
            .iter()
            .filter(|r| r.container_name == name)
            .cloned()
            .collect();
        let remaining_usage = match ironcell_core::workload_capacity::WorkloadUsage::from_records(
            store.containers.values().filter(|other| other.cell_name == c.cell_name && other.name != name)
        ) {
            Ok(usage) => usage,
            Err(error) => return json_err(StatusCode::CONFLICT, &error.to_string(), &meta.request_id),
        };
        (c, ip, tok, rules, remaining_usage)
    };
    let Some(ip) = target_ip else {
        return json_err(StatusCode::SERVICE_UNAVAILABLE, "cell IP unavailable", &meta.request_id);
    };
    let Ok(client) = ApiClient::new(
        &format!("http://{ip}:{}", state.cfg.runtime.guest_agent_port),
        Some(guest_token), None, None,
    ) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "invalid guest endpoint", &meta.request_id);
    };
    if let Err(e) = client.guest_remove(&name).await {
        return json_err(StatusCode::BAD_GATEWAY, &e.to_string(), &meta.request_id);
    }
    for r in &rules {
        if let Err(e) = remove_port_forward(&state.cfg.network, r).await {
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string(), &meta.request_id);
        }
    }
    {
        let mut store = state.store.write().await;
        store.forget_container(&name);
        store.port_forwards.retain(|r| r.container_name != name);
        if let Some(c) = store.cells.get_mut(&info.cell_name) {
            c.container_count = remaining_usage.count;
            c.reserved_memory_mib = remaining_usage.memory_mib;
        }
    }
    if let Err((status, message)) = state.save_state().await {
        return json_err(status, &message, &meta.request_id);
    }
    state.audit.record(&AuditEvent::new(
        &meta.request_id, &meta.actor, &meta.source, "container.delete", &name,
        AuditOutcome::Success, None,
    )).await;
    Json(serde_json::json!({"status": "deleted", "name": name})).into_response()
}

async fn container_logs(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Response {
    let (info, target_ip, guest_token) = {
        let store = state.store.read().await;
        let Some(c) = store.containers.get(&name).cloned() else {
            return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "container not found"}))).into_response();
        };
        let ip = store.cells.get(&c.cell_name).filter(|cell|cell.state!=CellState::RecoveryRequired)
            .and_then(|cell| cell.ip_address.clone());
        let tok = store.guest_tokens.get(&c.cell_name).cloned().unwrap_or_default();
        (c, ip, tok)
    };
    if let Some(ip) = target_ip {
        if let Ok(client) = ApiClient::new(
            &format!("http://{ip}:{}", state.cfg.runtime.guest_agent_port),
            Some(guest_token),
            None,
            None,
        ) {
            if let Ok(logs) = client.guest_logs(&name).await {
                return Json(logs).into_response();
            }
        }
    }
    Json(GuestLogsResponse {
        name,
        logs: format!(
            "container state: {}\nlast_error: {}",
            info.state,
            info.last_error.unwrap_or_else(|| "none".to_string())
        ),
    })
    .into_response()
}

async fn list_ports(State(state): State<AppState>) -> Json<Vec<PortForwardRule>> {
    let store = state.store.read().await;
    Json(store.port_forwards.clone())
}

#[derive(Deserialize)]
struct AuditQuery {
    #[serde(default = "default_audit_limit")]
    limit: usize,
}
fn default_audit_limit() -> usize {
    50
}

async fn get_audit(
    State(state): State<AppState>,
    Query(q): Query<AuditQuery>,
) -> Json<Vec<AuditEvent>> {
    Json(state.audit.tail(q.limit).await)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditPageQuery {
    #[serde(default = "default_audit_page_limit")]
    limit: usize,
    before: Option<String>,
}

fn default_audit_page_limit() -> usize { 100 }

async fn get_audit_page(
    State(state): State<AppState>,
    query: Result<Query<AuditPageQuery>, axum::extract::rejection::QueryRejection>,
    req: axum::extract::Request,
) -> Response {
    let meta = meta_of(req.extensions());
    let response = match query {
        Err(_) => json_err(StatusCode::BAD_REQUEST, "invalid audit page query", &meta.request_id),
        Ok(Query(q)) => match state.audit.page(q.limit, q.before.as_deref()).await {
            Ok(page) => Json(page).into_response(),
            Err(AuditPageError::InvalidLimit) => json_err(
                StatusCode::BAD_REQUEST, "audit page limit must be 1..=200", &meta.request_id),
            Err(AuditPageError::InvalidCursor) => json_err(
                StatusCode::BAD_REQUEST, "invalid audit cursor", &meta.request_id),
            Err(AuditPageError::ExpiredCursor) => json_err(
                StatusCode::GONE, "audit cursor expired; start from newest events", &meta.request_id),
            Err(AuditPageError::ScanLimit) => json_err(
                StatusCode::SERVICE_UNAVAILABLE, "audit scan budget exhausted; operator attention required", &meta.request_id),
            Err(AuditPageError::Read(error)) => {
                warn!(kind = ?error.kind(), os_error = ?error.raw_os_error(),
                    "audit page unavailable; operator attention required");
                json_err(StatusCode::SERVICE_UNAVAILABLE, "audit storage unavailable", &meta.request_id)
            }
        },
    };
    ([(header::CACHE_CONTROL, "no-store")], response).into_response()
}

async fn rotate_token(
    State(state): State<AppState>,
    req: axum::extract::Request,
) -> Response {
    let meta = meta_of(req.extensions());
    let new_token = match generate_token() {
        Ok(t) => t,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string(), &meta.request_id),
    };
    let new_hash = hash_token(&new_token);
    if let Some(parent) = state.cfg.auth.token_hash_file.parent() {
        let _ = tokio::fs::create_dir_all(parent).await;
    }
    if let Err(e) = write_secret_file(&state.cfg.auth.token_hash_file, &format!("{new_hash}\n")).await {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e, &meta.request_id);
    }
    // Remove stale bootstrap token file once rotated.
    let _ = tokio::fs::remove_file(&state.cfg.auth.bootstrap_token_file).await;
    *state.token_hash.write().await = new_hash;

    state.audit.record(&AuditEvent::new(
        &meta.request_id, &meta.actor, &meta.source, "auth.rotate_token", "api-token",
        AuditOutcome::Success, Some("previous token invalidated".to_string()),
    )).await;

    ([(header::CACHE_CONTROL, "no-store")], Json(TokenRotateResponse {
        token: new_token,
        note: "Store this token securely; only its SHA-256 hash is kept on disk.".to_string(),
    })).into_response()
}

async fn ensure_cell_exists_and_start(
    state: &AppState,
    name: &str,
    kind: ironcell_core::CellKind,
    vcpus: u32,
    memory_mib: u64,
    disk_gib: u64,
    remap:Option<(String,ironcell_core::GuestBundlePin)>,
) -> std::result::Result<CellInfo, (StatusCode, String)> {
    let (mut cell, guest_token) = {
        let mut store = state.store.write().await;
        if let Some(existing) = store.cells.get(name) {
            return Err((StatusCode::CONFLICT, format!("cell '{name}' already exists (state={:?})", existing.state)));
        }
        // The global mutation lock plus this write guard serializes checking
        // and recording the reservation. Persist before any VMM side effects.
        let allocation = CellAllocation::new(vcpus, memory_mib, disk_gib)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        checked_node_usage(&state.cfg, &store)?
            .with_cell(allocation)
            .and_then(|usage| usage.check(&state.cfg.capacity))
            .map_err(|e| (StatusCode::CONFLICT, e.to_string()))?;
        let used_ips: BTreeSet<String> = store
            .cells
            .values()
            .filter_map(|c| c.ip_address.clone())
            .collect();
        let ip = allocate_guest_ip(&state.cfg.network, &used_ips)
            .map_err(|e| (StatusCode::CONFLICT, e.to_string()))?;
        let tok = generate_token().map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let (guest_variant,remap_owner,guest_bundle_pin)=match remap {
            Some((owner,pin))=>{
                store.schema_version=store.schema_version.max(REMAP_PROFILE_STATE_SCHEMA_VERSION);
                (ironcell_core::GuestVariant::WorkloadRootRemapV1,Some(owner),Some(pin))
            },
            None=>(Default::default(),None,None),
        };
        let cell = CellInfo {
            guest_variant, guest_bundle_pin, remap_owner,
            name: name.to_string(),
            kind,
            state: CellState::Starting,
            vcpus: allocation.vcpus,
            memory_mib: allocation.memory_mib,
            reserved_memory_mib: 0,
            disk_gib: allocation.disk_gib,
            ip_address: Some(ip),
            socket_path: state.cfg.runtime.run_dir.join(format!("{name}.sock")).display().to_string(),
            pid: None,
            process_identity: None,
            container_count: 0,
            pending_deployments: Vec::new(),
            volume_owner: None,
            created_at: Utc::now(),
            last_error: None,
        };
        store.guest_tokens.insert(name.to_string(), tok.clone());
        store.cells.insert(name.to_string(), cell.clone());
        (cell, tok)
    };

    state.save_state().await?;
    if let Err(e) = start_microvm(&state.cfg, &mut cell, &guest_token, true).await {
        cell.state = CellState::Degraded;
        cell.last_error = Some(e.to_string());
    }
    {
        let mut store = state.store.write().await;
        if cell.state == CellState::Running && cell.guest_variant.is_standard() {
            store.desired_cells.insert(name.to_string());
        }
        store.cells.insert(name.to_string(), cell.clone());
    }
    state.save_state().await?;
    Ok(cell)
}

pub async fn write_secret_file(path: &std::path::Path, contents: &str) -> std::result::Result<(), String> {
    let path = path.to_path_buf();
    let bytes = contents.as_bytes().to_vec();
    tokio::task::spawn_blocking(move || write_private_file(&path, &bytes))
        .await.map_err(|e| format!("secret write task failed: {e}"))?
        .map_err(|e| e.to_string())
}

fn json_err(status: StatusCode, msg: &str, request_id: &str) -> Response {
    (
        status,
        Json(ApiErrorBody {
            error: msg.to_string(),
            request_id: request_id.to_string(),
        }),
    )
        .into_response()
}


#[cfg(test)]
mod persistence_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    // Distinct test AppState values share the process-wide production plan
    // epoch. Hold this fixture-only lock over preview/apply sequences, not
    // individual requests, so another test cannot invalidate the preview.
    // All checked-plan router tests must hold it; production is unchanged.
    pub(super) static CHECKED_PLAN_FIXTURE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    struct TestDir(std::path::PathBuf);
    impl TestDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("ironcell-state-test-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }

    fn fixture_state(dir: &TestDir) -> AppState {
        let cfg = Config {
            state_dir: dir.0.join("state"),
            audit_log_path: dir.0.join("audit.jsonl"),
            ..Config::default()
        };
        AppState {
            audit: Arc::new(AuditLog::new(cfg.audit_log_path.clone())),
            cfg: Arc::new(cfg),
            started_at: Instant::now(),
            tls_fingerprint: Arc::new(None),
            token_hash: Arc::new(RwLock::new(hash_token("fixture"))),
            credentials: Default::default(),
            maintenance: Default::default(),
            store: Arc::new(RwLock::new(PersistedState::default())),
            rate_limiter: Arc::new(RwLock::new(HashMap::new())),
            request_metrics: Default::default(),
            mutation_lock: Arc::new(Mutex::new(())),
            persistence_failed: Arc::new(AtomicBool::new(false)),
        }
    }

    async fn call(app: Router, method: &str, path: &str, token: Option<&str>, body: &str) -> Response {
        use tower::ServiceExt;
        let mut builder = Request::builder().method(method).uri(path)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = token { builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}")); }
        app.oneshot(builder.body(Body::from(body.to_owned())).unwrap()).await.unwrap()
    }

    #[tokio::test]
    async fn explicit_identity_new_admission_and_legacy_match_are_distinct() {
        let _fixture_epoch=CHECKED_PLAN_FIXTURE.lock().await;
        let dir=TestDir::new();
        let mut state=fixture_state(&dir);
        Arc::make_mut(&mut state.cfg).runtime.run_dir=dir.0.join("run");
        let body=serde_json::json!({"name":"legacy-user","image":"alpine","placement":"isolated"});
        let req:DeployContainerRequest=serde_json::from_value(body.clone()).unwrap();
        let initial=serde_json::to_vec(&*state.store.read().await).unwrap();
        let app=build_router(state.clone(),false);
        async fn plan(app:Router,body:&serde_json::Value)->serde_json::Value {
            let response=call(app,"POST","/v1/containers/plan",Some("fixture"),&serde_json::json!({"containers":[body]}).to_string()).await;
            assert_eq!(response.status(),StatusCode::OK);
            serde_json::from_slice(&axum::body::to_bytes(response.into_body(),8192).await.unwrap()).unwrap()
        }
        assert_eq!(call(app.clone(),"POST","/v1/containers",Some("fixture"),&body.to_string()).await.status(),StatusCode::BAD_REQUEST);
        let blocked=plan(app.clone(),&body).await;
        assert_eq!(blocked["entries"][0]["action"],"conflict");
        let blocked_apply=serde_json::json!({"containers":[body.clone()],"plan_digest":blocked["plan_digest"]});
        assert_eq!(call(app.clone(),"POST","/v1/containers/apply",Some("fixture"),&blocked_apply.to_string()).await.status(),StatusCode::CONFLICT);
        let mut nonroot=body.clone();nonroot["user"]=serde_json::json!("101:101");
        assert_eq!(plan(app.clone(),&nonroot).await["entries"][0]["action"],"create");
        let mut compatibility=body.clone();compatibility["identity_policy"]=serde_json::json!("image_user_acknowledged");
        assert_eq!(plan(app.clone(),&compatibility).await["entries"][0]["action"],"create");
        compatibility["placement"]=serde_json::json!("auto");
        assert_eq!(plan(app.clone(),&compatibility).await["entries"][0]["action"],"conflict");
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(),initial);
        assert!(!state.cfg.runtime.run_dir.exists());
        let decision=ironcell_core::placement::decide_placement(&req,&[],&state.cfg.placement);
        let cell=decision.cell_name.clone();
        {
            let mut store=state.store.write().await;
            store.cells.insert(cell.clone(),CellInfo{guest_variant:Default::default(),guest_bundle_pin:None,remap_owner:None,
                name:cell.clone(),kind:decision.cell_kind,state:CellState::Stopped,vcpus:2,memory_mib:1024,reserved_memory_mib:128,disk_gib:8,
                ip_address:Some("10.77.0.10".into()),socket_path:"unused".into(),pid:None,process_identity:None,container_count:1,pending_deployments:vec![],volume_owner:None,
                created_at:Utc::now(),last_error:None});
            store.containers.insert(req.name.clone(),ContainerInfo{ publication_scope:None,runtime_profile:None,colocation_verified:false,name:req.name.clone(),image:req.image.clone(),cell_name:cell,
                state:"stopped".into(),ports:vec![],volumes:vec![],stack:None,memory_mib:128,vcpus:Some(1),placement:decision,created_at:Utc::now(),last_error:None});
            store.spec_hashes.insert(req.name.clone(),recovery::spec_hash(&req).unwrap());
        }
        let legacy=plan(app.clone(),&body).await;
        assert_eq!(legacy["entries"][0]["action"],"match");
        let apply=serde_json::json!({"containers":[body.clone()],"plan_digest":legacy["plan_digest"]});
        let before=serde_json::to_vec(&*state.store.read().await).unwrap();
        let response=call(app.clone(),"POST","/v1/containers/apply",Some("fixture"),&apply.to_string()).await;
        assert_eq!(response.status(),StatusCode::OK);
        let reply:serde_json::Value=serde_json::from_slice(&axum::body::to_bytes(response.into_body(),8192).await.unwrap()).unwrap();
        assert_eq!(reply["entries"][0]["action"],"matched");
        // Missing synthetic guest token proves exact reapply reaches legacy
        // recovery rather than failing the new-identity gate or creating a VM.
        assert_eq!(call(app,"POST","/v1/containers",Some("fixture"),&body.to_string()).await.status(),StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(),before);
        assert!(!state.cfg.runtime.run_dir.exists());
    }

    #[tokio::test]
    async fn remap_publication_and_recovery_require_valid_stable_proof(){
        use ironcell_core::{GuestVariant,GuestBundlePin,RuntimeProfile};
        use axum::{routing::{get,post},http::HeaderMap};
        let dir=TestDir::new();
        let state=fixture_state(&dir);
        let req:DeployContainerRequest=serde_json::from_value(serde_json::json!({
            "name":"echo","image":ironcell_core::HTTP_ECHO_REMAP_IMAGE,"placement":"isolated",
            "identity_policy":"remapped_root_acknowledged","runtime_profile":"http_echo_remap_v1",
            "user":"0:0","vcpus":1,"memory_mib":128,
            "ports":[{"host_port":23007,"container_port":5678,"protocol":"tcp"}]
        })).unwrap();
        let decision=ironcell_core::placement::decide_placement(&req,&[],&state.cfg.placement);
        let name=decision.cell_name.clone();
        let mut cell=CellInfo{guest_variant:GuestVariant::WorkloadRootRemapV1,
            guest_bundle_pin:Some(GuestBundlePin{manifest_sha256:"a".repeat(64),kernel_sha256:"b".repeat(64),rootfs_sha256:"c".repeat(64)}),
            remap_owner:Some(req.name.clone()),name:name.clone(),kind:ironcell_core::CellKind::Isolated,state:CellState::Running,
            vcpus:2,memory_mib:1024,reserved_memory_mib:0,disk_gib:8,ip_address:Some("10.77.0.10".into()),
            socket_path:"unused".into(),pid:None,process_identity:None,container_count:0,pending_deployments:vec![],volume_owner:None,
            created_at:Utc::now(),last_error:None};
        let rule=PortForwardRule{host_port:23007,container_port:5678,protocol:"tcp".into(),
            cell_name:name.clone(),target_ip:"10.77.0.10".into(),container_name:req.name.clone(),active:false};
        {
            let mut store=state.store.write().await;
            store.schema_version=REMAP_PROFILE_STATE_SCHEMA_VERSION;
            store.cells.insert(name.clone(),cell.clone());
            store.pending_deployments.insert(req.name.clone(),workload_admission::PendingDeployment{ publication_scope:None,
                cell_name:name.clone(),vmm_identity:None,port_intents:vec![rule.clone()],named_volumes:false,
                runtime_profile:req.runtime_profile,
            });
        }
        state.save_state().await.unwrap();
        let proof=serde_json::json!({"profile":"http_echo_remap_v1","version":1,"container_id_sha256":"a".repeat(64),
            "manifest_digest":ironcell_core::HTTP_ECHO_REMAP_MANIFEST_DIGEST,"config_digest":ironcell_core::HTTP_ECHO_REMAP_CONFIG_DIGEST,
            "outer_uid_count":131072,"outer_gid_count":131072,"child_uid_base":65536,"child_gid_base":65536,
            "child_uid_count":65536,"child_gid_count":65536,"guest_uid":65536,"guest_gid":65536,
            "distinct_user_namespace":true,"zero_capabilities":true,"no_new_privileges":true,"seccomp_filter":true,"pids_limit":512});
        let mut bad=proof.clone();bad["zero_capabilities"]=false.into();
        let reply=Arc::new(Mutex::new(bad));
        let server=Router::new()
            .route("/guest/v1/containers/echo/start",post(|headers:HeaderMap|async move{
                assert_eq!(headers.get("authorization").unwrap(),"Bearer guest-fixture");
                Json(serde_json::json!({"name":"echo","status":"running"}))
            }))
            .route("/guest/v1/containers/echo/remap-proof",get({
                let reply=reply.clone();
                move |headers:HeaderMap|{let reply=reply.clone();async move{
                    assert_eq!(headers.get("authorization").unwrap(),"Bearer guest-fixture");
                    Json(reply.lock().await.clone())
                }}
            }));
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr=listener.local_addr().unwrap();
        let handle=tokio::spawn(async move{axum::serve(listener,server).await.unwrap()});
        let client=ApiClient::new(&format!("http://{addr}"),Some("guest-fixture".into()),None,None).unwrap();
        let calls=Arc::new((std::sync::atomic::AtomicUsize::new(0),std::sync::atomic::AtomicUsize::new(0)));
        let observed=ironcell_core::GuestContainerSummary{name:req.name.clone(),image:req.image.clone(),status:"running".into()};
        let mut rules=vec![rule.clone()];
        let path=state.cfg.state_dir.join("state.json");
        TEST_WORKLOAD_PORT_CALLS.scope(calls.clone(),async{
            let before=std::fs::read(&path).unwrap();
            assert_eq!(confirm_and_publish_guest(&state,&client,&req.name,&req.image,req.runtime_profile,&observed,&mut rules).await.unwrap_err().0,StatusCode::BAD_GATEWAY);
            assert_eq!(calls.0.load(Ordering::SeqCst),0);
            assert!(!rules[0].active);
            assert_eq!(std::fs::read(&path).unwrap(),before);
            let durable=read_state(&path).unwrap();
            assert!(durable.pending_deployments.contains_key(&req.name));
            assert!(durable.remap_container_ids.is_empty());
            assert!(durable.containers.is_empty());
            *reply.lock().await=proof.clone();
            assert_eq!(confirm_and_publish_guest(&state,&client,&req.name,&req.image,req.runtime_profile,&observed,&mut rules).await.unwrap(),None);
            assert_eq!(calls.0.load(Ordering::SeqCst),1);
            assert!(rules[0].active);
            assert_eq!(read_state(&path).unwrap().remap_container_ids["echo"],"a".repeat(64));
            // Transition the already-proven reservation into a registered
            // fixture, as the real deploy path does after publication.
            {
                let mut store=state.store.write().await;
                cell.container_count=1;cell.reserved_memory_mib=128;
                store.cells.insert(name.clone(),cell.clone());
                store.pending_deployments.remove("echo");
                store.containers.insert(req.name.clone(),ContainerInfo{ publication_scope:None,runtime_profile:Some(RuntimeProfile::HttpEchoRemapV1),
                    colocation_verified:false,name:req.name.clone(),image:req.image.clone(),cell_name:name.clone(),state:"running".into(),
                    ports:req.ports.clone(),volumes:vec![],stack:None,memory_mib:128,vcpus:Some(1),placement:decision,created_at:Utc::now(),last_error:None});
                store.desired_cells.insert(name.clone());
                store.desired_containers.insert(req.name.clone());
                store.port_forwards=rules.clone();
            }
            state.save_state().await.unwrap();
            let mut foreign=proof.clone();foreign["container_id_sha256"]="b".repeat(64).into();*reply.lock().await=foreign;
            let result=recovery::resume_verified_bundle(&state,&cell,"echo",&client,true).await;
            assert_eq!(result.unwrap_err(),"remap stable identity mismatch");
            assert_eq!(calls.0.load(Ordering::SeqCst),1);
            assert_eq!(calls.1.load(Ordering::SeqCst),1);
            state.save_state().await.unwrap();
            let durable=read_state(&path).unwrap();
            assert_eq!(durable.containers["echo"].state,"unknown");
            assert!(!durable.port_forwards[0].active);
            assert!(!durable.desired_containers.contains("echo"));
            assert!(!durable.desired_cells.contains(&name));
            assert_eq!(durable.remap_container_ids["echo"],"a".repeat(64));
            assert_eq!(durable.cells[&name].remap_owner.as_deref(),Some("echo"));
            let mut invalid=proof;invalid["guest_gid"]=0.into();*reply.lock().await=invalid;
            assert!(recovery::resume_verified_bundle(&state,&cell,"echo",&client,true).await.is_err());
            assert_eq!(calls.0.load(Ordering::SeqCst),1);
            assert_eq!(calls.1.load(Ordering::SeqCst),1);
            assert!(!state.store.read().await.desired_containers.contains("echo"));
        }).await;
        handle.abort();
    }

    #[tokio::test]
    async fn remap_missing_variant_denied_before_durable_reservation(){
        let _fixture=CHECKED_PLAN_FIXTURE.lock().await;
        let dir=TestDir::new();
        let mut state=fixture_state(&dir);
        Arc::make_mut(&mut state.cfg).runtime.run_dir=dir.0.join("run");
        state.save_state().await.unwrap();
        let before=std::fs::read(state.cfg.state_dir.join("state.json")).unwrap();
        let app=build_router(state.clone(),false);
        for owner in ["echo".into(),"echo--next".into(),"a".repeat(48)]{
            let body=serde_json::json!({"name":owner,"image":ironcell_core::HTTP_ECHO_REMAP_IMAGE,
                "placement":"isolated","runtime_profile":"http_echo_remap_v1","identity_policy":"remapped_root_acknowledged",
                "user":"0:0","vcpus":1,"memory_mib":128});
            let plan=serde_json::json!({"containers":[body.clone()]});
            let preview=call(app.clone(),"POST","/v1/containers/plan",Some("fixture"),&plan.to_string()).await;
            let parsed:serde_json::Value=serde_json::from_slice(&axum::body::to_bytes(preview.into_body(),8192).await.unwrap()).unwrap();
            let cell_name=ironcell_core::placement::isolated_cell_name(&owner);
            assert_eq!(parsed["entries"][0]["action"],"create");
            assert_eq!(parsed["entries"][0]["proposed_cell"],cell_name);
            let response=crate::guest_assets::REMAP_BUNDLE_UNAVAILABLE.scope(true,
                call(app.clone(),"POST","/v1/containers",Some("fixture"),&body.to_string())).await;
            assert_eq!(response.status(),StatusCode::SERVICE_UNAVAILABLE);
            assert!(state.store.read().await.cells.is_empty());
            assert!(state.store.read().await.pending_deployments.is_empty());
            assert_eq!(std::fs::read(state.cfg.state_dir.join("state.json")).unwrap(),before);
            assert!(!state.persistence_failed.load(Ordering::Acquire));
            let mut projected=PersistedState{schema_version:REMAP_PROFILE_STATE_SCHEMA_VERSION,..Default::default()};
            projected.cells.insert(cell_name.clone(),CellInfo{guest_variant:ironcell_core::GuestVariant::WorkloadRootRemapV1,
                guest_bundle_pin:Some(ironcell_core::GuestBundlePin{manifest_sha256:"a".repeat(64),kernel_sha256:"b".repeat(64),rootfs_sha256:"c".repeat(64)}),
                remap_owner:Some(owner),name:cell_name.clone(),kind:ironcell_core::CellKind::Isolated,state:CellState::Starting,
                vcpus:2,memory_mib:1024,reserved_memory_mib:0,disk_gib:8,ip_address:Some("10.77.0.10".into()),socket_path:"unused".into(),
                pid:None,process_identity:None,container_count:0,pending_deployments:vec![],volume_owner:None,created_at:Utc::now(),last_error:None});
            let path=dir.0.join("projection.json");
            write_state(&path,&projected).unwrap();
            assert!(read_state(&path).unwrap().cells.contains_key(&cell_name));
        }
        assert!(!state.cfg.runtime.run_dir.exists());
        assert!(!state.cfg.state_dir.join("vms").exists());
    }

    #[test]
    fn remap_schema7_binds_private_evidence_to_exact_owner(){
        use ironcell_core::{GuestVariant,GuestBundlePin,RuntimeProfile};
        let mut state=PersistedState::default();
        let req:DeployContainerRequest=serde_json::from_value(serde_json::json!({
            "name":"echo","image":ironcell_core::HTTP_ECHO_REMAP_IMAGE,"placement":"isolated",
            "identity_policy":"remapped_root_acknowledged","runtime_profile":"http_echo_remap_v1","vcpus":1,"memory_mib":128,"user":"0:0"
        })).unwrap();
        let decision=ironcell_core::placement::decide_placement(&req,&[],&Config::default().placement);
        let name=decision.cell_name.clone();
        let cell=CellInfo{guest_variant:GuestVariant::WorkloadRootRemapV1,
            guest_bundle_pin:Some(GuestBundlePin{manifest_sha256:"a".repeat(64),kernel_sha256:"b".repeat(64),rootfs_sha256:"c".repeat(64)}),
            remap_owner:Some(req.name.clone()),name:name.clone(),kind:ironcell_core::CellKind::Isolated,state:CellState::Stopped,
            vcpus:2,memory_mib:1024,reserved_memory_mib:128,disk_gib:8,ip_address:Some("10.77.0.10".into()),
            socket_path:"unused".into(),pid:None,process_identity:None,container_count:1,pending_deployments:vec![],volume_owner:None,
            created_at:Utc::now(),last_error:None};
        let record=ContainerInfo{ publication_scope:None,runtime_profile:Some(RuntimeProfile::HttpEchoRemapV1),colocation_verified:false,
            name:req.name.clone(),image:req.image.clone(),cell_name:name.clone(),state:"stopped".into(),ports:vec![],volumes:vec![],stack:None,
            memory_mib:128,vcpus:Some(1),placement:decision,created_at:Utc::now(),last_error:None};
        state.cells.insert(name.clone(),cell);
        state.containers.insert(req.name.clone(),record);
        state.schema_version=REMAP_PROFILE_STATE_SCHEMA_VERSION;
        assert!(validate_remap_reservations(&state).is_err());
        state.remap_container_ids.insert(req.name.clone(),"a".repeat(64));
        assert!(validate_remap_reservations(&state).is_ok());
        assert!(validate_runtime_profiles(&state).is_ok());
        state.schema_version=CYBERCHEF_PROFILE_STATE_SCHEMA_VERSION;
        assert!(validate_remap_reservations(&state).is_ok());
        assert!(validate_runtime_profiles(&state).is_ok());
        let serialized=serde_json::to_value(&state.containers["echo"]).unwrap();
        assert!(serialized.get("remap_container_ids").is_none());
        state.schema_version=WHOAMI_PROFILE_STATE_SCHEMA_VERSION;
        assert!(validate_remap_reservations(&state).is_err());
        assert!(validate_runtime_profiles(&state).is_err());
        state.schema_version=REMAP_PROFILE_STATE_SCHEMA_VERSION;
        state.cells.get_mut(&name).unwrap().remap_owner=Some("foreign".into());
        assert!(validate_remap_reservations(&state).is_err());
        assert!(validate_runtime_profiles(&state).is_err());
        state.cells.get_mut(&name).unwrap().remap_owner=Some("echo".into());
        state.desired_cells.insert(name.clone());
        state.desired_containers.insert("echo".into());
        state.quarantine_remap(&name,"fixture uncertain proof");
        assert!(!state.desired_cells.contains(&name));
        assert!(!state.desired_containers.contains("echo"));
        assert_eq!(state.containers["echo"].state,"unknown");
        state.cells.get_mut(&name).unwrap().state=CellState::Running;
        state.prepare_recovery(&Config::default(),false);
        assert!(!state.desired_cells.contains(&name));
        assert!(!state.desired_containers.contains("echo"));
        assert_eq!(state.containers["echo"].state,"unknown");
        state.forget_container("echo");
        assert!(state.remap_container_ids.is_empty());
        state.cells.get_mut(&name).unwrap().container_count=0;
        state.cells.get_mut(&name).unwrap().reserved_memory_mib=0;
        assert!(validate_remap_reservations(&state).is_ok());
        assert!(workload_admission::check_existing(&state,&state.cells[&name],128,1,1).is_err());
    }

    #[tokio::test]
    async fn inert_remap_reservation_schema_and_real_route_denials() {
        use ironcell_core::{GuestVariant,GuestBundlePin};
        let dir=TestDir::new();
        let mut state=fixture_state(&dir);
        Arc::make_mut(&mut state.cfg).runtime.run_dir=dir.0.join("run");
        let name="iso-remap-test";
        let cell=CellInfo{guest_variant:GuestVariant::WorkloadRootRemapV1,
            guest_bundle_pin:Some(GuestBundlePin{manifest_sha256:"a".repeat(64),kernel_sha256:"b".repeat(64),rootfs_sha256:"c".repeat(64)}),
            remap_owner:Some("remap-test".into()),
            name:name.into(),kind:ironcell_core::CellKind::Isolated,state:CellState::Stopped,
            vcpus:2,memory_mib:1024,reserved_memory_mib:0,disk_gib:8,ip_address:Some("10.77.0.10".into()),
            socket_path:state.cfg.runtime.run_dir.join(format!("{name}.sock")).display().to_string(),
            pid:None,process_identity:None,container_count:0,pending_deployments:vec![],volume_owner:None,
            created_at:Utc::now(),last_error:None};
        {
            let mut store=state.store.write().await;
            store.cells.insert(name.into(),cell.clone());
            assert!(validate_remap_reservations(&store).is_err());
            store.schema_version=REMAP_STATE_SCHEMA_VERSION;
            assert!(validate_remap_reservations(&store).is_ok());
            let mut malformed:PersistedState=serde_json::from_slice(&serde_json::to_vec(&*store).unwrap()).unwrap();
            malformed.cells.get_mut(name).unwrap().guest_bundle_pin=None;
            assert!(validate_remap_reservations(&malformed).is_err());
            malformed=serde_json::from_slice(&serde_json::to_vec(&*store).unwrap()).unwrap();malformed.cells.get_mut(name).unwrap().guest_variant=GuestVariant::Standard;
            assert!(validate_remap_reservations(&malformed).is_err());
            malformed=serde_json::from_slice(&serde_json::to_vec(&*store).unwrap()).unwrap();malformed.desired_cells.insert(name.into());
            assert!(validate_remap_reservations(&malformed).is_err());
        }
        state.save_state().await.unwrap();
        let disk=read_state(&state.cfg.state_dir.join("state.json")).unwrap();
        assert_eq!(disk.schema_version,4);
        assert_eq!(disk.cells[name].guest_variant,GuestVariant::WorkloadRootRemapV1);
        let before=serde_json::to_vec(&*state.store.read().await).unwrap();
        let app=build_router(state.clone(),false);
        for (path,body,status) in [
            ("/v1/cells/iso-remap-test/start","{}",StatusCode::CONFLICT),
            ("/v1/cells/iso-remap-test/snapshots/fixture","{}",StatusCode::CONFLICT),
            ("/v1/cells/iso-remap-test/snapshots/fixture/restore","{}",StatusCode::CONFLICT),
            ("/v1/containers",r#"{"name":"remap-test","image":"alpine","placement":{"named":"iso-remap-test"},"user":"101:101"}"#,StatusCode::CONFLICT),
            ("/v1/cells",r#"{"name":"new","guest_variant":"workload_root_remap_v1"}"#,StatusCode::BAD_REQUEST),
            ("/v1/containers",r#"{"name":"new","image":"alpine","runtime_profile":"http_echo_remap_v1"}"#,StatusCode::BAD_REQUEST),
        ] {let response=call(app.clone(),"POST",path,Some("fixture"),body).await;assert_eq!(response.status(),status,"{path}");}
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(),before);
        assert!(!state.cfg.runtime.run_dir.exists());
        assert!(!crate::vmm::cell_disk_path(&state.cfg,name).exists());
        assert!(!state.cfg.state_dir.join("snapshots").exists());
        // Sticky schema4 survives deletion and old standard schema shape.
        let mut store=state.store.write().await;
        store.cells.clear();
        write_state(&state.cfg.state_dir.join("state.json"),&store).unwrap();
        assert_eq!(read_state(&state.cfg.state_dir.join("state.json")).unwrap().schema_version,4);
        let ordinary=CellInfo{guest_variant:GuestVariant::Standard,guest_bundle_pin:None,remap_owner:None,..cell};
        let ordinary=serde_json::to_value(ordinary).unwrap();
        for field in ["guest_variant","guest_bundle_pin","remap_owner"]{assert!(ordinary.get(field).is_none());}
    }

    #[tokio::test]
    async fn router_auth_and_workload_policy_precede_side_effects() {
        let dir = TestDir::new();
        let state = fixture_state(&dir);
        let app = build_router(state.clone(), true);
        let body = r#"{"name":"test","image":"alpine","privileged":true}"#;
        assert_eq!(call(app.clone(), "GET", "/v1/health", None, "").await.status(), StatusCode::OK);
        assert_eq!(call(app.clone(), "GET", "/v1/cells", None, "").await.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(call(app.clone(), "GET", "/v1/cells", Some("fixture"), "").await.status(), StatusCode::OK);
        assert_eq!(call(app.clone(), "POST", "/v1/containers", None, body).await.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(call(app, "POST", "/v1/containers", Some("fixture"), body).await.status(), StatusCode::BAD_REQUEST);
        assert!(state.store.read().await.cells.is_empty());
        assert!(!state.cfg.state_dir.exists());
    }

    #[tokio::test]
    async fn persistence_failure_blocks_real_mutating_routes_but_preserves_reads() {
        let dir = TestDir::new();
        let state = fixture_state(&dir);
        std::fs::write(&state.cfg.state_dir, "not a directory").unwrap();
        assert!(state.save_state().await.is_err());
        assert!(state.persistence_failed.load(Ordering::Acquire));
        let app = build_router(state, true);
        assert_eq!(call(app.clone(), "GET", "/v1/cells", Some("fixture"), "").await.status(), StatusCode::OK);
        assert_eq!(call(app, "POST", "/v1/containers",
            Some("fixture"), r#"{"name":"test","image":"alpine"}"#).await.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn lost_disk_with_retained_owner_or_pending_admission_refuses_before_boot() {
        // Owner-only models a deleted workload whose volumes still belong to
        // the surviving cell. Pending variants cover an ambiguous guest POST.
        for (owner, pending, named_volumes) in [
            (true, false, false),
            (true, true, true),
            (false, true, false),
        ] {
            let dir = TestDir::new();
            let mut state = fixture_state(&dir);
            let cfg = Arc::make_mut(&mut state.cfg);
            cfg.runtime.run_dir = dir.0.join("fixture-run");
            cfg.runtime.guest_kernel = dir.0.join("missing-kernel");
            cfg.runtime.guest_rootfs = dir.0.join("missing-rootfs");
            let name = "fixture-cell";
            {
                let mut store = state.store.write().await;
                if owner {
                    store.schema_version = VOLUME_STATE_SCHEMA_VERSION;
                }
                store.cells.insert(name.into(), CellInfo {
                    guest_variant: Default::default(), guest_bundle_pin: None, remap_owner: None,
                    name: name.into(), kind: ironcell_core::CellKind::Isolated,
                    state: CellState::Stopped, vcpus: 2, memory_mib: 1024,
                    reserved_memory_mib: 0, disk_gib: 8,
                    ip_address: Some("10.77.0.10".into()),
                    socket_path: "unused".into(), pid: None, process_identity: None,
                    container_count: 0, pending_deployments: vec![],
                    volume_owner: owner.then(|| "owner".into()),
                    created_at: Utc::now(), last_error: None,
                });
                store.guest_tokens.insert(name.into(), "fixture-guest-token".into());
                if pending {
                    store.pending_deployments.insert("owner".into(), workload_admission::PendingDeployment { publication_scope:None,
                        runtime_profile: None,
                        cell_name: name.into(), vmm_identity: None,
                        named_volumes, port_intents: vec![],
                    });
                }
            }
            state.save_state().await.unwrap();
            let state_path = state.cfg.state_dir.join("state.json");
            let disk_path = crate::vmm::cell_disk_path(&state.cfg, name);
            let durable_before = std::fs::read(&state_path).unwrap();
            let before = serde_json::to_vec(&*state.store.read().await).unwrap();
            let response = call(build_router(state.clone(), true), "POST",
                "/v1/cells/fixture-cell/start", Some("fixture"), "").await;
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            let body = axum::body::to_bytes(response.into_body(), 4096).await.unwrap();
            let error: ApiErrorBody = serde_json::from_slice(&body).unwrap();
            assert_eq!(error.error, "existing cell disk missing; refusing reinitialization");
            assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(), before);
            assert_eq!(std::fs::read(&state_path).unwrap(), durable_before);
            assert!(!state.cfg.runtime.run_dir.exists());
            assert!(!disk_path.parent().unwrap().exists());
            assert!(!state.persistence_failed.load(Ordering::Acquire));

            // Independently exercise the lower-level launch gate: callers
            // cannot fall through to a fresh image when the disk has been lost.
            let mut cell = state.store.read().await.cells[name].clone();
            let failure = start_microvm(&state.cfg, &mut cell, "fixture", false)
                .await.unwrap_err();
            assert!(failure.to_string().contains("existing cell disk missing"));
            assert!(!state.cfg.runtime.run_dir.exists());
            assert!(!disk_path.parent().unwrap().exists());
        }
    }

    async fn issue_scoped(app: Router, issuer: &str, role: &str, ttl_seconds: u64) -> (String, String) {
        let response = call(app, "POST", "/v1/auth/credentials", Some(issuer),
            &serde_json::json!({"label": role, "role": role, "ttl_seconds": ttl_seconds}).to_string()
        ).await;
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 1024 * 1024).await.unwrap()
        ).unwrap();
        (body["credential"]["id"].as_str().unwrap().to_string(), body["token"].as_str().unwrap().to_string())
    }

    #[tokio::test]
    async fn whoami_projects_only_authenticated_role_kind_and_own_expiry() {
        let dir = TestDir::new();
        let mut state = fixture_state(&dir);
        Arc::make_mut(&mut state.cfg).auth.trust_unix_socket = true;
        let local = build_router(state.clone(), true);
        let remote = build_router(state, false);
        let path = "/v1/auth/whoami";
        async fn read(app: Router, token: Option<&str>) -> serde_json::Value {
            let response = call(app, "GET", "/v1/auth/whoami", token, "").await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            serde_json::from_slice(&axum::body::to_bytes(response.into_body(), 4096).await.unwrap()).unwrap()
        }
        assert_eq!(read(local.clone(), None).await, serde_json::json!({"role":"admin","kind":"local_unix","expires_at":null}));
        assert_eq!(read(remote.clone(), Some("fixture")).await, serde_json::json!({"role":"admin","kind":"bootstrap","expires_at":null}));
        for token in [None, Some("invalid")] {
            assert_eq!(call(remote.clone(), "GET", path, token, "").await.status(), StatusCode::UNAUTHORIZED);
        }
        assert_eq!(call(local.clone(), "GET", path, Some("invalid"), "").await.status(), StatusCode::UNAUTHORIZED);
        for (role, ttl) in [("viewer", 3600), ("operator", 7200), ("admin", 10800)] {
            let response = call(remote.clone(), "POST", "/v1/auth/credentials", Some("fixture"),
                &serde_json::json!({"label":"private-label","role":role,"ttl_seconds":ttl}).to_string()).await;
            assert_eq!(response.status(), StatusCode::CREATED);
            let issued: serde_json::Value = serde_json::from_slice(&axum::body::to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
            let token = issued["token"].as_str().unwrap();
            let id = issued["credential"]["id"].as_str().unwrap();
            let expected = serde_json::json!({"role":role,"kind":"scoped","expires_at":issued["credential"]["expires_at"]});
            assert_eq!(read(remote.clone(), Some(token)).await, expected);
            assert_eq!(read(local.clone(), Some(token)).await, expected);
            let head = call(remote.clone(), "HEAD", path, Some(token), "").await;
            assert_eq!(head.status(), StatusCode::OK);
            assert_eq!(head.headers()[header::CACHE_CONTROL], "no-store");
            assert!(axum::body::to_bytes(head.into_body(), 4096).await.unwrap().is_empty());
            assert_eq!(call(remote.clone(), "DELETE", &format!("/v1/auth/credentials/{id}"), Some("fixture"), "").await.status(), StatusCode::NO_CONTENT);
            assert_eq!(call(remote.clone(), "GET", path, Some(token), "").await.status(), StatusCode::UNAUTHORIZED);
        }
        let (_, short) = issue_scoped(remote.clone(), "fixture", "viewer", 1).await;
        assert_eq!(read(remote.clone(), Some(&short)).await["role"], "viewer");
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        assert_eq!(call(remote, "GET", path, Some(&short), "").await.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn host_update_router_is_admin_only_disabled_and_recovery_blocks_exit() {
        let dir = TestDir::new();
        let state = fixture_state(&dir);
        assert!(!state.cfg.api.host_update_enabled);
        let app = build_router(state.clone(), true);
        let (_, viewer) = issue_scoped(app.clone(), "fixture", "viewer", 3600).await;
        let (_, operator) = issue_scoped(app.clone(), "fixture", "operator", 3600).await;
        for (method, path, body) in [
            ("GET", "/v1/os-update", ""),
            ("POST", "/v1/os-update/check", "{}"),
            ("POST", "/v1/os-update/stage", r#"{"confirm":true}"#),
            ("POST", "/v1/os-update/rollback", r#"{"confirm":true}"#),
        ] {
            assert_eq!(call(app.clone(), method, path, None, body).await.status(), StatusCode::UNAUTHORIZED);
            for token in [&viewer, &operator] {
                assert_eq!(call(app.clone(), method, path, Some(token), body).await.status(), StatusCode::FORBIDDEN);
            }
            let response = call(app.clone(), method, path, Some("fixture"), body).await;
            if method == "GET" {
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
                let report: ironcell_core::management::HostUpdateStatus = serde_json::from_slice(
                    &axum::body::to_bytes(response.into_body(), 16 * 1024).await.unwrap()).unwrap();
                assert_eq!(report.state, "unavailable");
                assert_eq!(report.reason, "disabled");
                assert!(!report.can_check && !report.can_stage && !report.can_rollback);
                assert!(report.booted.is_none() && report.reboot_required.is_none());
            } else {
                assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            }
        }
        for body in ["{}", r#"{"confirm":false}"#, r#"{"confirm":true,"image":"bad"}"#] {
            assert_eq!(call(app.clone(), "POST", "/v1/os-update/stage", Some("fixture"), body).await.status(), StatusCode::BAD_REQUEST);
        }
        assert_eq!(call(app.clone(), "POST", "/v1/maintenance", Some("fixture"), r#"{"enabled":true}"#).await.status(), StatusCode::OK);
        // Durable marker is independent of the current config opt-in.
        write_private_file(&state.cfg.state_dir.join("os-update-request.pending"), b"stage").unwrap();
        assert_eq!(call(app.clone(), "POST", "/v1/maintenance", Some("fixture"), r#"{"enabled":false}"#).await.status(), StatusCode::CONFLICT);
        assert!(state.maintenance.read().await.enabled());
        assert_eq!(call(app, "POST", "/v1/os-update/check", Some("fixture"), "{}").await.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn quay_search_route_public_candidates_no_ticket_or_resolution() {
        let dir = TestDir::new();
        let state = fixture_state(&dir);
        let app = build_router(state.clone(), false);
        let (_, viewer) = issue_scoped(app.clone(), "fixture", "viewer", 3600).await;
        let before = serde_json::to_vec(&*state.store.read().await).unwrap();
        for path in [
            "/v1/catalog/quay/search?q=x",
            "/v1/catalog/quay/search?q=nginx&page=6",
            "/v1/catalog/quay/search?q=nginx&url=https%3A%2F%2Fexample.com",
            "/v1/catalog/quay/search?q=nginx&q=redis",
        ] {
            let unauthorized = call(app.clone(), "GET", path, None, "").await;
            assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(unauthorized.headers()[header::CACHE_CONTROL], "no-store");
            let invalid = call(app.clone(), "GET", path, Some(&viewer), "").await;
            assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
            assert_eq!(invalid.headers()[header::CACHE_CONTROL], "no-store");
            let body: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(invalid.into_body(), 4096).await.unwrap()).unwrap();
            assert_eq!(body["code"], "quay_registry_invalid");
            assert!(!body.to_string().contains("example.com"));
        }
        quay_search::seed_test_cache();
        let response = call(app.clone(), "GET", "/v1/catalog/quay/search?q=IRONCELL%20%20fixture&page=1", Some(&viewer), "").await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["registry"], "quay.io");
        assert_eq!(body["query"], "ironcell fixture");
        assert_eq!(body["verification"],"public_repository_candidates_unverified");
        assert_eq!(body["results"][0]["repository"],"fixture/ironcell-quay");
        assert_eq!(body["results"][0]["kind"],"repository");
        assert!(body.get("resolution_ticket").is_none());
        assert!(body.get("image_reference").is_none());
        assert!(body.get("manifest_digest").is_none());
        assert_eq!(call(app,"GET","/v1/catalog/ghcr/search?q=prometheus",Some(&viewer),"").await.status(),StatusCode::NOT_FOUND);
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(), before);
    }

    #[tokio::test]
    async fn public_quay_route_is_authenticated_and_no_store() {
        let dir = TestDir::new();
        let state = fixture_state(&dir);
        let app = build_router(state.clone(), false);
        let (_, viewer) = issue_scoped(app.clone(), "fixture", "viewer", 3600).await;
        let before = serde_json::to_vec(&*state.store.read().await).unwrap();
        for path in [
            "/v1/catalog/quay/resolve?repository=fixture%2F..%2Fbad&tag=test",
            "/v1/catalog/quay/resolve?repository=fixture%2Fironcell-quay&tag=bad%2Ftag",
            "/v1/catalog/quay/resolve?repository=fixture%2Fironcell-quay&tag=test&url=https%3A%2F%2Fexample.com",
        ] {
            let unauthorized = call(app.clone(), "GET", path, None, "").await;
            assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(unauthorized.headers()[header::CACHE_CONTROL], "no-store");
            let invalid = call(app.clone(), "GET", path, Some(&viewer), "").await;
            assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
            assert_eq!(invalid.headers()[header::CACHE_CONTROL], "no-store");
            let body: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(invalid.into_body(), 4096).await.unwrap()).unwrap();
            assert_eq!(body["code"], "quay_registry_invalid");
            assert!(!body.to_string().contains("example.com"));
        }
        public_quay::seed_test_cache();
        let response = call(app.clone(), "GET", "/v1/catalog/quay/resolve?repository=fixture%2Fironcell-quay&tag=test", Some(&viewer), "").await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["registry"], "quay.io");
        assert_eq!(body["image_reference"],format!("quay.io/fixture/ironcell-quay@sha256:{}","a".repeat(64)));
        assert!(body["resolution_ticket"].as_str().is_some_and(|ticket|ticket.starts_with("v1.")));
        assert_eq!(call(app.clone(),"POST","/v1/catalog/quay/plan",Some("fixture"),"{}").await.status(),StatusCode::BAD_REQUEST);
        assert_eq!(call(app,"POST","/v1/catalog/quay/apply",Some("fixture"),"{}").await.status(),StatusCode::BAD_REQUEST);
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(), before);
    }

    #[tokio::test]
    async fn public_ghcr_known_repo_no_cross_registry_cache() {
        let dir = TestDir::new();
        let state = fixture_state(&dir);
        let app = build_router(state.clone(), false);
        let (_, viewer) = issue_scoped(app.clone(), "fixture", "viewer", 3600).await;
        let before = serde_json::to_vec(&*state.store.read().await).unwrap();
        for path in [
            "/v1/catalog/ghcr/resolve?repository=fixture%2F..%2Fbad&tag=test",
            "/v1/catalog/ghcr/resolve?repository=fixture%2Fironcell-quay&tag=bad%2Ftag",
            "/v1/catalog/ghcr/resolve?repository=fixture%2Fironcell-quay&tag=test&scope=repository%3Aother%2Fimage%3Apush",
        ] {
            let unauthorized = call(app.clone(), "GET", path, None, "").await;
            assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(unauthorized.headers()[header::CACHE_CONTROL], "no-store");
            let invalid = call(app.clone(), "GET", path, Some(&viewer), "").await;
            assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
            assert_eq!(invalid.headers()[header::CACHE_CONTROL], "no-store");
            let body: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(invalid.into_body(), 4096).await.unwrap()).unwrap();
            assert_eq!(body["code"], "ghcr_registry_invalid");
            assert!(!body.to_string().contains("other/image"));
        }
        public_quay::seed_test_cache();
        public_quay::seed_test_ghcr_cache();
        for (endpoint, registry, digest) in [("quay","quay.io","a"),("ghcr","ghcr.io","c")] {
            let path=format!("/v1/catalog/{endpoint}/resolve?repository=fixture%2Fironcell-quay&tag=test");
            let response = call(app.clone(), "GET", &path, Some(&viewer), "").await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            let body: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
            assert_eq!(body["registry"], registry);
            assert_eq!(body["image_reference"],format!("{registry}/fixture/ironcell-quay@sha256:{}",digest.repeat(64)));
            assert!(body["resolution_ticket"].as_str().is_some_and(|ticket|ticket.starts_with("v1.")));
        }
        assert_eq!(call(app.clone(),"POST","/v1/catalog/ghcr/plan",Some("fixture"),"{}").await.status(),StatusCode::BAD_REQUEST);
        assert_eq!(call(app,"POST","/v1/catalog/ghcr/apply",Some("fixture"),"{}").await.status(),StatusCode::BAD_REQUEST);
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(), before);
    }

    #[tokio::test]
    async fn provider_catalog_cross_domain_same_digest_no_side_effects() {
        use ironcell_client::public_quay::PublicRegistry::{Quay,Ghcr};
        let dir=TestDir::new();
        let state=fixture_state(&dir);
        let app=build_router(state.clone(),false);
        let (_,viewer)=issue_scoped(app.clone(),"fixture","viewer",3600).await;
        let (_,operator)=issue_scoped(app.clone(),"fixture","operator",3600).await;
        let repo="fixture/ironcell-quay";
        let tag="test";
        let manifest=format!("sha256:{}","a".repeat(64));
        let paths=["public","quay","ghcr"];
        let tickets=[
            public_hub::fixture_install_ticket("bearer-admin",repo,tag,&manifest),
            public_quay::fixture_install_ticket(Quay,"bearer-admin",repo,tag,&manifest),
            public_quay::fixture_install_ticket(Ghcr,"bearer-admin",repo,tag,&manifest),
        ];
        let before=serde_json::to_vec(&*state.store.read().await).unwrap();
        let descriptor=|ticket:&str|serde_json::json!({"repository":repo,"tag":tag,"manifest_digest":manifest,
            "resolution_ticket":ticket,"name":"provider-test","user_mode":"non_root_default","port":null,"publish_acknowledged":false});
        let mut plans=Vec::new();
        for (i,p) in paths.iter().enumerate(){
            let path=format!("/v1/catalog/{p}/plan");
            let body=descriptor(&tickets[i]).to_string();
            for (actor,status) in [(None,StatusCode::UNAUTHORIZED),(Some(viewer.as_str()),StatusCode::FORBIDDEN),(Some(operator.as_str()),StatusCode::CONFLICT)]{
                let response=call(app.clone(),"POST",&path,actor,&body).await;
                assert_eq!(response.status(),status);
                assert_eq!(response.headers()[header::CACHE_CONTROL],"no-store");
            }
            // Preview is read-only and must not wait behind the mutation lock.
            let lock=state.mutation_lock.lock().await;
            let response=tokio::time::timeout(std::time::Duration::from_secs(2),call(app.clone(),"POST",&path,Some("fixture"),&body)).await.unwrap();
            drop(lock);
            assert_eq!(response.status(),StatusCode::OK);
            let plan:serde_json::Value=serde_json::from_slice(&axum::body::to_bytes(response.into_body(),65536).await.unwrap()).unwrap();
            assert_eq!(plan["entries"][0]["action"],"create");
            assert_eq!(plan["entries"][0]["proposed_cell"],"iso-provider-test");
            assert_eq!(plan["entries"][0]["creates_cell"],true);
            assert!(!plan.to_string().contains(&tickets[i]));
            plans.push(plan["plan_digest"].as_str().unwrap().to_owned());
            for (j,foreign) in tickets.iter().enumerate(){if i!=j{
                let response=call(app.clone(),"POST",&path,Some("fixture"),&descriptor(foreign).to_string()).await;
                assert_eq!(response.status(),StatusCode::CONFLICT);
                assert_eq!(response.headers()[header::CACHE_CONTROL],"no-store");
            }}
            let mut unknown=descriptor(&tickets[i]); unknown["registry"]="evil.invalid".into();
            assert_eq!(call(app.clone(),"POST",&path,Some("fixture"),&unknown.to_string()).await.status(),StatusCode::BAD_REQUEST);
        }
        assert!(plans[0]!=plans[1]&&plans[1]!=plans[2]&&plans[2]!=plans[0]);
        for (i,p) in paths.iter().enumerate(){
            let path=format!("/v1/catalog/{p}/apply");
            for (j,foreign) in tickets.iter().enumerate(){if i!=j{
                let mut body=descriptor(foreign);body["plan_digest"]=plans[i].clone().into();
                assert_eq!(call(app.clone(),"POST",&path,Some("fixture"),&body.to_string()).await.status(),StatusCode::CONFLICT);
                let mut body=descriptor(&tickets[i]);body["plan_digest"]=plans[j].clone().into();
                assert_eq!(call(app.clone(),"POST",&path,Some("fixture"),&body.to_string()).await.status(),StatusCode::CONFLICT);
            }}
            let mut body=descriptor(&tickets[i]); body["plan_digest"]=plans[i].clone().into(); body["name"]="changed".into();
            assert_eq!(call(app.clone(),"POST",&path,Some("fixture"),&body.to_string()).await.status(),StatusCode::CONFLICT);
        }
        public_quay::seed_test_cache();
        // A provider cache entry is not itself an authorization;
        // the provider binding still rejects the other's v1 before network.
        public_quay::seed_test_ghcr_cache();
        for (p,foreign) in [("quay","ghcr"),("ghcr","quay")]{
            let path=format!("/v1/catalog/{foreign}/resolve?repository=fixture%2Fironcell-quay&tag=test");
            let response=call(app.clone(),"GET",&path,Some("fixture"),"").await;
            let receipt:serde_json::Value=serde_json::from_slice(&axum::body::to_bytes(response.into_body(),4096).await.unwrap()).unwrap();
            let body=serde_json::json!({"repository":repo,"tag":tag,"manifest_digest":receipt["manifest_digest"],"resolution_ticket":receipt["resolution_ticket"]});
            let path=format!("/v1/catalog/{p}/inspect");
            let lock=state.mutation_lock.lock().await;
            let response=tokio::time::timeout(std::time::Duration::from_secs(2),call(app.clone(),"POST",&path,Some("fixture"),&body.to_string())).await.unwrap();
            drop(lock);
            assert_eq!(response.status(),StatusCode::CONFLICT);
            assert_eq!(response.headers()[header::CACHE_CONTROL],"no-store");
            let response=call(app.clone(),"POST",&path,None,&body.to_string()).await;
            assert_eq!(response.status(),StatusCode::UNAUTHORIZED);
            assert_eq!(response.headers()[header::CACHE_CONTROL],"no-store");
        }
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(),before);
        assert!(state.store.read().await.cells.is_empty());
    }

    #[tokio::test]
    #[ignore="explicit anonymous provider exact metadata and read-only router plan; no layers or deployment"]
    async fn live_provider_catalog_nginx_inspection_plan() {
        let dir=TestDir::new();
        let state=fixture_state(&dir);
        let app=build_router(state.clone(),false);
        let repo="nginx/nginx-unprivileged";
        let tag="1.28.0-alpine";
        let index="sha256:c97ff0bf7cbae369953c6da1232ec14ad9f971d66360c5698db0856a4cd657a0";
        let child="sha256:a6bd0e0995ab4723fb65068665f8016decb67dc6a6a32eddc415c7d1229cada6";
        let config="sha256:4a0915357175dbe21d4a8a05fd0438580f6dbb950011b8f3e6495551ab22408f";
        let before=serde_json::to_vec(&*state.store.read().await).unwrap();
        for provider in ["quay","ghcr"]{
            let path=format!("/v1/catalog/{provider}/resolve?repository=nginx%2Fnginx-unprivileged&tag={tag}");
            let result=call(app.clone(),"GET",&path,Some("fixture"),"").await;
            assert_eq!(result.status(),StatusCode::OK);
            let resolution:serde_json::Value=serde_json::from_slice(&axum::body::to_bytes(result.into_body(),4096).await.unwrap()).unwrap();
            assert_eq!(resolution["index_digest"],index); assert_eq!(resolution["manifest_digest"],child);
            let inspect=serde_json::json!({"repository":repo,"tag":tag,"manifest_digest":child,"resolution_ticket":resolution["resolution_ticket"]});
            let path=format!("/v1/catalog/{provider}/inspect");
            let result=call(app.clone(),"POST",&path,Some("fixture"),&inspect.to_string()).await;
            assert_eq!(result.status(),StatusCode::OK);
            let inspection:serde_json::Value=serde_json::from_slice(&axum::body::to_bytes(result.into_body(),4096).await.unwrap()).unwrap();
            assert_eq!(inspection["index_digest"],index); assert_eq!(inspection["manifest_digest"],child);
            assert_eq!(inspection["config_digest"],config); assert_eq!(inspection["volumes"],"none_declared");
            let descriptor=serde_json::json!({"repository":repo,"tag":tag,"manifest_digest":child,"resolution_ticket":inspection["install_ticket"],"name":"provider-live-preview","port":null,"publish_acknowledged":false});
            let path=format!("/v1/catalog/{provider}/plan");
            let result=call(app.clone(),"POST",&path,Some("fixture"),&descriptor.to_string()).await;
            assert_eq!(result.status(),StatusCode::OK);
            let plan:serde_json::Value=serde_json::from_slice(&axum::body::to_bytes(result.into_body(),4096).await.unwrap()).unwrap();
            assert_eq!(plan["entries"][0]["action"],"create");
            assert!(plan["plan_digest"].as_str().is_some());
        }
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(),before);
    }

    #[tokio::test]
    async fn public_hub_routes_auth_and_invalid_input_never_fetch() {
        let dir = TestDir::new();
        let state = fixture_state(&dir);
        let app = build_router(state.clone(), false);
        let (_, viewer) = issue_scoped(app.clone(), "fixture", "viewer", 3600).await;
        let before = serde_json::to_vec(&*state.store.read().await).unwrap();
        for path in [
            "/v1/catalog/public/search?q=x",
            "/v1/catalog/public/search?q=nginx&page=0",
            "/v1/catalog/public/search?q=nginx&url=https%3A%2F%2Fexample.com",
            "/v1/catalog/public/resolve?repository=library%2F..%2Fnginx&tag=latest",
            "/v1/catalog/public/resolve?repository=library%2Fnginx&tag=bad%2Ftag",
            "/v1/catalog/public/resolve?repository=library%2Fnginx&tag=latest&tag=alpine",
        ] {
            let unauthorized = call(app.clone(), "GET", path, None, "").await;
            assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(unauthorized.headers()[header::CACHE_CONTROL], "no-store");
            let invalid = call(app.clone(), "GET", path, Some(&viewer), "").await;
            assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
            assert_eq!(invalid.headers()[header::CACHE_CONTROL], "no-store");
            let body: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(invalid.into_body(), 4096).await.unwrap()).unwrap();
            assert_eq!(body["code"], "public_registry_invalid");
            assert!(!body.to_string().contains("example.com"));
        }
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(), before);
    }

    #[tokio::test]
    async fn public_hub_cached_resolution_tickets_are_per_actor_not_cached() {
        let dir = TestDir::new();
        let state = fixture_state(&dir);
        let app = build_router(state.clone(), false);
        let (id_a, viewer_a) = issue_scoped(app.clone(), "fixture", "viewer", 3600).await;
        let (id_b, viewer_b) = issue_scoped(app.clone(), "fixture", "viewer", 3600).await;
        let before = serde_json::to_vec(&*state.store.read().await).unwrap();
        let digest = format!("sha256:{}", "a".repeat(64));
        public_hub::seed_test_cache("/v2/namespaces/library/repositories/ironcell-fixture/tags/test", serde_json::json!({
            "registry":"docker.io","source":"docker_hub_tag_metadata","repository":"library/ironcell-fixture",
            "tag":"test","platform":"linux/amd64","manifest_digest":digest,
            "image_reference":format!("docker.io/library/ironcell-fixture@{digest}"),"verification":"registry_reported_unverified",
            "observed_at":"2026-01-01T00:00:00Z"
        }));
        async fn read(app: Router, token: &str) -> serde_json::Value {
            let response = call(app, "GET", "/v1/catalog/public/resolve?repository=library%2Fironcell-fixture&tag=test", Some(token), "").await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            serde_json::from_slice(&axum::body::to_bytes(response.into_body(), 4096).await.unwrap()).unwrap()
        }
        let a = read(app.clone(), &viewer_a).await;
        let b = read(app, &viewer_b).await;
        let ta = a["resolution_ticket"].as_str().unwrap();
        let tb = b["resolution_ticket"].as_str().unwrap();
        assert_ne!(ta, tb);
        let actor_a = format!("credential:{id_a}");
        let actor_b = format!("credential:{id_b}");
        assert!(public_hub::verify_resolution_ticket(&actor_a, "library/ironcell-fixture", "test", &digest, ta));
        assert!(public_hub::verify_resolution_ticket(&actor_b, "library/ironcell-fixture", "test", &digest, tb));
        assert!(!public_hub::verify_resolution_ticket(&actor_b, "library/ironcell-fixture", "test", &digest, ta));
        assert!(!a.to_string().contains(&actor_a) && !b.to_string().contains(&actor_b));
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(), before);
    }

    #[tokio::test]
    async fn public_catalog_ticket_domain_and_fresh_create_guards() {
        let _fixture_epoch = CHECKED_PLAN_FIXTURE.lock().await;
        use ironcell_core::{catalog::PublicCatalogRequest, stack_plan::{PlanAction, StackPlan}};
        let dir = TestDir::new();
        let mut state = fixture_state(&dir);
        Arc::make_mut(&mut state.cfg).runtime.run_dir = dir.0.join("fixture-run");
        let app = build_router(state.clone(), false);
        let (_, viewer) = issue_scoped(app.clone(), "fixture", "viewer", 3600).await;
        let (op_id, operator) = issue_scoped(app.clone(), "fixture", "operator", 3600).await;
        let repository = "library/busybox";
        let tag = "1.36.1";
        let manifest_digest = format!("sha256:{}", "a".repeat(64));
        let ticket = public_hub::fixture_install_ticket("bearer-admin", repository, tag, &manifest_digest);
        let body = serde_json::json!({"repository":repository,"tag":tag,"manifest_digest":manifest_digest,
            "resolution_ticket":ticket,"name":"public-test","user_mode":"non_root_default",
            "port":null,"publish_acknowledged":false});
        let preview_path = "/v1/catalog/public/plan";
        let apply_path = "/v1/catalog/public/apply";
        async fn plan(app: Router, path: &str, body: &serde_json::Value, actor: &str) -> StackPlan {
            let response = call(app, "POST", path, Some(actor), &body.to_string()).await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            let bytes = axum::body::to_bytes(response.into_body(), 65536).await.unwrap();
            let text = String::from_utf8_lossy(&bytes);
            if let Some(ticket) = body["resolution_ticket"].as_str() { assert!(!text.contains(ticket)); }
            assert!(!text.contains("resolution_ticket"));
            serde_json::from_slice(&bytes).unwrap()
        }
        let initial = serde_json::to_vec(&*state.store.read().await).unwrap();
        assert_eq!(call(app.clone(), "POST", preview_path, None, &body.to_string()).await.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(call(app.clone(), "POST", preview_path, Some(&viewer), &body.to_string()).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(call(app.clone(), "POST", preview_path, Some(&operator), &body.to_string()).await.status(), StatusCode::CONFLICT);
        let mut old = body.clone();
        let resolution=public_hub::fixture_resolution_ticket("bearer-admin",repository,tag,&manifest_digest);
        old["resolution_ticket"]=serde_json::json!(resolution);
        assert_eq!(call(app.clone(),"POST",preview_path,Some("fixture"),&old.to_string()).await.status(),StatusCode::CONFLICT);
        let inspect=serde_json::json!({"repository":repository,"tag":tag,"manifest_digest":manifest_digest,"resolution_ticket":"invalid"});
        for (actor,status) in [(None,StatusCode::UNAUTHORIZED),(Some(viewer.as_str()),StatusCode::CONFLICT),(Some("fixture"),StatusCode::CONFLICT)] {
            let response=call(app.clone(),"POST","/v1/catalog/public/inspect",actor,&inspect.to_string()).await;
            assert_eq!(response.status(),status);
            assert_eq!(response.headers()[header::CACHE_CONTROL],"no-store");
        }
        let mut op_body = body.clone();
        op_body["resolution_ticket"] = serde_json::json!(public_hub::fixture_install_ticket(&format!("credential:{op_id}"), repository, tag, &manifest_digest));
        assert_eq!(plan(app.clone(), preview_path, &op_body, &operator).await.entries[0].action, PlanAction::Create);
        for (key, changed, status) in [
            ("resolution_ticket", serde_json::json!("wrong"), StatusCode::CONFLICT),
            ("repository", serde_json::json!("library/alpine"), StatusCode::CONFLICT),
            ("tag", serde_json::json!("latest"), StatusCode::CONFLICT),
            ("manifest_digest", serde_json::json!(format!("sha256:{}", "b".repeat(64))), StatusCode::CONFLICT),
            ("image", serde_json::json!("alpine"), StatusCode::BAD_REQUEST),
            ("cap_add", serde_json::json!(["NET_BIND_SERVICE"]), StatusCode::BAD_REQUEST),
            ("volumes", serde_json::json!(["data:/data"]), StatusCode::BAD_REQUEST),
            ("publish_acknowledged", serde_json::json!(true), StatusCode::BAD_REQUEST),
            ("user_mode", serde_json::json!("root"), StatusCode::BAD_REQUEST),
        ] {
            let mut bad = body.clone(); bad[key] = changed;
            let response = call(app.clone(), "POST", preview_path, Some("fixture"), &bad.to_string()).await;
            assert_eq!(response.status(), status, "{key}");
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        }
        let fresh = plan(app.clone(), preview_path, &body, "fixture").await;
        assert_eq!(fresh.entries[0].action, PlanAction::Create);
        assert_eq!(fresh.entries[0].creates_cell, Some(true));
        assert_eq!(fresh.entries[0].proposed_cell.as_deref(), Some("iso-public-test"));
        let digest = fresh.plan_digest.unwrap();
        let mut apply = body.clone();
        apply["plan_digest"] = serde_json::json!(digest);
        assert_eq!(call(app.clone(), "POST", apply_path, Some(&viewer), &apply.to_string()).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(call(app.clone(), "POST", apply_path, Some(&operator), &apply.to_string()).await.status(), StatusCode::CONFLICT);
        for (key, value) in [("user_mode", serde_json::json!("image_user_acknowledged")), ("name", serde_json::json!("different"))] {
            let mut changed = apply.clone(); changed[key] = value;
            assert_eq!(call(app.clone(), "POST", apply_path, Some("fixture"), &changed.to_string()).await.status(), StatusCode::CONFLICT);
        }
        let mut changed = apply.clone();
        changed["port"] = serde_json::json!({"host_port":18080,"container_port":8080,"protocol":"tcp"});
        changed["publish_acknowledged"] = serde_json::json!(true);
        assert_eq!(call(app.clone(), "POST", apply_path, Some("fixture"), &changed.to_string()).await.status(), StatusCode::CONFLICT);
        changed.as_object_mut().unwrap().remove("plan_digest");
        assert_ne!(plan(app.clone(), preview_path, &changed, "fixture").await.plan_digest.as_deref(), Some(digest.as_str()));
        let workload = serde_json::from_value::<PublicCatalogRequest>(body.clone()).unwrap().workload().unwrap();
        let generic = serde_json::json!({"containers":[workload.clone()]});
        let generic_plan = plan(app.clone(), "/v1/containers/plan", &generic, "fixture").await;
        let mut foreign = body.clone(); foreign["plan_digest"] = serde_json::json!(generic_plan.plan_digest);
        assert_eq!(call(app.clone(), "POST", apply_path, Some("fixture"), &foreign.to_string()).await.status(), StatusCode::CONFLICT);
        let foreign = serde_json::json!({"containers":[workload],"plan_digest":digest});
        assert_eq!(call(app.clone(), "POST", "/v1/containers/apply", Some("fixture"), &foreign.to_string()).await.status(), StatusCode::CONFLICT);
        let orphan = state.cfg.state_dir.join("vms/iso-public-test");
        std::fs::create_dir_all(&orphan).unwrap();
        std::fs::write(orphan.join("rootfs.ext4"), b"retained").unwrap();
        assert_eq!(call(app.clone(), "POST", apply_path, Some("fixture"), &apply.to_string()).await.status(), StatusCode::CONFLICT);
        let blocked = plan(app, preview_path, &body, "fixture").await;
        assert_eq!(blocked.entries[0].action, PlanAction::Conflict);
        assert!(blocked.plan_digest.is_none());
        assert_eq!(std::fs::read(orphan.join("rootfs.ext4")).unwrap(), b"retained");
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(), initial);
        assert!(!state.cfg.runtime.run_dir.exists());
    }

    #[tokio::test]
    async fn public_catalog_exact_apply_attempt_is_typed_and_consumed_without_guest_assets() {
        let _fixture_epoch = CHECKED_PLAN_FIXTURE.lock().await;
        use ironcell_core::stack_plan::{ApplyAction, CheckedStackApply, StackPlan};
        let dir = TestDir::new();
        let mut state = fixture_state(&dir);
        let cfg = Arc::make_mut(&mut state.cfg);
        cfg.runtime.guest_kernel = dir.0.join("missing-kernel");
        cfg.runtime.guest_rootfs = dir.0.join("missing-rootfs");
        cfg.runtime.run_dir = dir.0.join("fixture-run");
        let app = build_router(state.clone(), false);
        let repository = "library/busybox";
        let tag = "1.36.1";
        let manifest_digest = format!("sha256:{}", "a".repeat(64));
        let ticket = public_hub::fixture_install_ticket("bearer-admin", repository, tag, &manifest_digest);
        let body = serde_json::json!({"repository":repository,"tag":tag,"manifest_digest":manifest_digest,
            "resolution_ticket":ticket,"name":"public-test","user_mode":"non_root_default",
            "port":null,"publish_acknowledged":false});
        let mut accepted = None;
        // The global per-process apply epoch may be advanced by other
        // parallel router unit tests. Only if the attempt was rejected *before*
        // execution, acquire a fresh fixture plan. No production auto-retry.
        for _ in 0..4 {
            let response = call(app.clone(), "POST", "/v1/catalog/public/plan", Some("fixture"), &body.to_string()).await;
            assert_eq!(response.status(), StatusCode::OK);
            let plan: StackPlan = serde_json::from_slice(&axum::body::to_bytes(response.into_body(), 65536).await.unwrap()).unwrap();
            let mut apply = body.clone();
            apply["plan_digest"] = serde_json::json!(plan.plan_digest.unwrap());
            let response = call(app.clone(), "POST", "/v1/catalog/public/apply", Some("fixture"), &apply.to_string()).await;
            if response.status() == StatusCode::CONFLICT {
                assert!(state.store.read().await.cells.is_empty());
                continue;
            }
            assert_eq!(response.status(), StatusCode::OK);
            let report: CheckedStackApply = serde_json::from_slice(&axum::body::to_bytes(response.into_body(), 65536).await.unwrap()).unwrap();
            assert!(!report.complete && !report.live_guest_checked);
            assert_eq!(report.entries.len(), 1);
            assert_eq!(report.entries[0].action, ApplyAction::Failed);
            assert_eq!(report.entries[0].reason, "deployment_failed_or_uncertain");
            assert!(report.entries[0].registered_cell.is_none());
            accepted = Some(apply);
            break;
        }
        let apply = accepted.expect("a fresh public catalog fixture attempted its exact reviewed plan");
        let store = state.store.read().await;
        assert_eq!(store.cells.len(), 1);
        assert!(store.cells.contains_key("iso-public-test"));
        assert!(store.containers.is_empty() && store.pending_deployments.is_empty() && store.port_forwards.is_empty());
        drop(store);
        assert!(!state.cfg.runtime.run_dir.exists());
        assert_eq!(call(app, "POST", "/v1/catalog/public/apply", Some("fixture"), &apply.to_string()).await.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn kuma_catalog_actor_domain_fresh_and_orphan_guards() {
        let _fixture_epoch = CHECKED_PLAN_FIXTURE.lock().await;
        use ironcell_core::{catalog::KumaCatalogRequest, stack_plan::{PlanAction, StackPlan}};
        let dir = TestDir::new();
        let mut state = fixture_state(&dir);
        Arc::make_mut(&mut state.cfg).runtime.run_dir = dir.0.join("fixture-run");
        let app = build_router(state.clone(), false);
        let (_, viewer) = issue_scoped(app.clone(), "fixture", "viewer", 3600).await;
        let (_, operator) = issue_scoped(app.clone(), "fixture", "operator", 3600).await;
        let body = r#"{"name":"uptime-kuma","host_port":null}"#;
        let preview_path = "/v1/catalog/uptime-kuma/plan";
        let apply_path = "/v1/catalog/uptime-kuma/apply";
        async fn plan(app: Router, path: &str, body: &str) -> StackPlan {
            let response = call(app, "POST", path, Some("fixture"), body).await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            serde_json::from_slice(&axum::body::to_bytes(response.into_body(), 65536).await.unwrap()).unwrap()
        }
        let initial = serde_json::to_vec(&*state.store.read().await).unwrap();
        assert_eq!(call(app.clone(), "POST", preview_path, None, body).await.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(call(app.clone(), "POST", preview_path, Some(&viewer), body).await.status(), StatusCode::FORBIDDEN);
        for bad in [r#"{"name":"x","image":"alpine"}"#, r#"{"name":"x","volumes":[]}"#, r#"{"name":"x","user":"0"}"#, r#"{"name":"x","host_port":3001,"host_port":null}"#] {
            assert_eq!(call(app.clone(), "POST", preview_path, Some("fixture"), bad).await.status(), StatusCode::BAD_REQUEST);
        }
        let fresh = plan(app.clone(), preview_path, body).await;
        assert_eq!(fresh.entries[0].action, PlanAction::Create);
        assert_eq!(fresh.entries[0].creates_cell, Some(true));
        let digest = fresh.plan_digest.unwrap();
        let apply_body = serde_json::json!({"name":"uptime-kuma","host_port":null,"plan_digest":digest}).to_string();
        assert_eq!(call(app.clone(), "POST", apply_path, Some(&viewer), &apply_body).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(call(app.clone(), "POST", apply_path, Some(&operator), &apply_body).await.status(), StatusCode::CONFLICT);
        let changed = serde_json::json!({"name":"uptime-kuma","host_port":23001,"plan_digest":digest}).to_string();
        assert_eq!(call(app.clone(), "POST", apply_path, Some("fixture"), &changed).await.status(), StatusCode::CONFLICT);
        let workload = KumaCatalogRequest { name: "uptime-kuma".into(), host_port: None }.workload().unwrap();
        let generic = serde_json::json!({"containers":[workload.clone()]}).to_string();
        let generic_plan = plan(app.clone(), "/v1/containers/plan", &generic).await;
        let generic_digest = generic_plan.plan_digest.unwrap();
        assert_ne!(generic_digest, digest);
        let foreign = serde_json::json!({"name":"uptime-kuma","host_port":null,"plan_digest":generic_digest}).to_string();
        assert_eq!(call(app.clone(), "POST", apply_path, Some("fixture"), &foreign).await.status(), StatusCode::CONFLICT);
        let foreign = serde_json::json!({"containers":[workload.clone()],"plan_digest":digest}).to_string();
        assert_eq!(call(app.clone(), "POST", "/v1/containers/apply", Some("fixture"), &foreign).await.status(), StatusCode::CONFLICT);
        let orphan = state.cfg.state_dir.join("vms/iso-uptime-kuma");
        std::fs::create_dir_all(&orphan).unwrap();
        std::fs::write(orphan.join("rootfs.ext4"), b"retained").unwrap();
        assert_eq!(call(app.clone(), "POST", apply_path, Some("fixture"), &apply_body).await.status(), StatusCode::CONFLICT);
        let blocked = plan(app.clone(), preview_path, body).await;
        assert_eq!(blocked.entries[0].action, PlanAction::Conflict);
        assert!(blocked.plan_digest.is_none());
        assert_eq!(std::fs::read(orphan.join("rootfs.ext4")).unwrap(), b"retained");
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(), initial);
        assert!(!state.cfg.runtime.run_dir.exists());
        // Retained registered cell: same-owner manual stack plan may reuse
        // the pinned data; dedicated catalog refuses even an eligible reuse.
        {
            let mut store = state.store.write().await;
            store.schema_version = VOLUME_STATE_SCHEMA_VERSION;
            store.cells.insert("iso-uptime-kuma".into(), CellInfo {
                guest_variant: Default::default(), guest_bundle_pin: None, remap_owner: None,
                name: "iso-uptime-kuma".into(), kind: ironcell_core::CellKind::Isolated, state: CellState::Stopped,
                vcpus: 2, memory_mib: 2048, reserved_memory_mib: 0, disk_gib: 8,
                ip_address: Some("10.77.0.10".into()), socket_path: "unused".into(), pid: None, process_identity: None,
                container_count: 0, pending_deployments: vec![], volume_owner: Some("uptime-kuma".into()), created_at: Utc::now(), last_error: None,
            });
        }
        let manual = plan(app.clone(), "/v1/containers/plan", &generic).await;
        assert_eq!(manual.entries[0].action, PlanAction::Create);
        assert_eq!(manual.entries[0].creates_cell, Some(false));
        let retained = plan(app.clone(), preview_path, body).await;
        assert_eq!(retained.entries[0].action, PlanAction::Conflict);
        assert_eq!(retained.entries[0].reason, "catalog requires a fresh isolated cell; retained data recovery is manual");
        assert!(retained.plan_digest.is_none());
        let forged = serde_json::json!({"name":"uptime-kuma","host_port":null,"plan_digest":manual.plan_digest}).to_string();
        assert_eq!(call(app, "POST", apply_path, Some("fixture"), &forged).await.status(), StatusCode::CONFLICT);
        assert_eq!(std::fs::read(orphan.join("rootfs.ext4")).unwrap(), b"retained");
    }

    #[tokio::test]
    async fn memos_catalog_admin_ack_domain_fresh_and_orphan_guards() {
        let _fixture_epoch = CHECKED_PLAN_FIXTURE.lock().await;
        use ironcell_core::{catalog::MemosCatalogRequest, stack_plan::{PlanAction, StackPlan}};
        let dir = TestDir::new();
        let mut state = fixture_state(&dir);
        Arc::make_mut(&mut state.cfg).runtime.run_dir = dir.0.join("fixture-run");
        let app = build_router(state.clone(), false);
        let (_, viewer) = issue_scoped(app.clone(), "fixture", "viewer", 3600).await;
        let (_, operator) = issue_scoped(app.clone(), "fixture", "operator", 3600).await;
        let (_, other_admin) = issue_scoped(app.clone(), "fixture", "admin", 3600).await;
        let preview_path = "/v1/catalog/memos/plan";
        let apply_path = "/v1/catalog/memos/apply";
        let body = serde_json::json!({"name":"memos-test","trusted_host_access_acknowledged":true});
        async fn plan(app: Router, path: &str, body: &serde_json::Value) -> StackPlan {
            let response = call(app, "POST", path, Some("fixture"), &body.to_string()).await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            serde_json::from_slice(&axum::body::to_bytes(response.into_body(),65536).await.unwrap()).unwrap()
        }
        let initial = serde_json::to_vec(&*state.store.read().await).unwrap();
        for path in [preview_path,apply_path] {
            for (token,status) in [(None,StatusCode::UNAUTHORIZED),(Some(viewer.as_str()),StatusCode::FORBIDDEN),(Some(operator.as_str()),StatusCode::FORBIDDEN)] {
                let response=call(app.clone(),"POST",path,token,&body.to_string()).await;
                assert_eq!(response.status(),status);
                assert_eq!(response.headers()[header::CACHE_CONTROL],"no-store");
            }
        }
        for bad in [
            r#"{"name":"memos-test"}"#, r#"{"name":"memos-test","trusted_host_access_acknowledged":false}"#,
            r#"{"name":"memos-test","trusted_host_access_acknowledged":"true"}"#,
            r#"{"name":"memos-test","trusted_host_access_acknowledged":true,"trusted_host_access_acknowledged":false}"#,
            r#"{"name":"memos-test","trusted_host_access_acknowledged":true,"host_port":5230}"#,
        ] {
            let response=call(app.clone(),"POST",preview_path,Some("fixture"),bad).await;
            assert_eq!(response.status(),StatusCode::BAD_REQUEST);
            assert_eq!(response.headers()[header::CACHE_CONTROL],"no-store");
        }
        let fresh=plan(app.clone(),preview_path,&body).await;
        assert_eq!(fresh.entries[0].action,PlanAction::Create);
        assert_eq!(fresh.entries[0].creates_cell,Some(true));
        assert_eq!(fresh.entries[0].proposed_cell.as_deref(),Some("iso-memos-test"));
        let digest=fresh.plan_digest.unwrap();
        let mut apply=body.clone();
        apply["plan_digest"]=serde_json::json!(digest);
        for bad in [
            serde_json::json!({"name":"memos-test","plan_digest":digest}),
            serde_json::json!({"name":"memos-test","trusted_host_access_acknowledged":false,"plan_digest":digest}),
            serde_json::json!({"name":"memos-test","trusted_host_access_acknowledged":true,"plan_digest":digest,"publication_scope":null}),
        ] {
            assert_eq!(call(app.clone(),"POST",apply_path,Some("fixture"),&bad.to_string()).await.status(),StatusCode::BAD_REQUEST);
        }
        assert_eq!(call(app.clone(),"POST",apply_path,Some(&other_admin),&apply.to_string()).await.status(),StatusCode::CONFLICT);
        let mut changed=apply.clone(); changed["name"]=serde_json::json!("another-name");
        assert_eq!(call(app.clone(),"POST",apply_path,Some("fixture"),&changed.to_string()).await.status(),StatusCode::CONFLICT);
        let workload=MemosCatalogRequest{name:"memos-test".into(),trusted_host_access_acknowledged:true}.workload().unwrap();
        let generic=serde_json::json!({"containers":[workload.clone()]});
        let generic_digest=plan(app.clone(),"/v1/containers/plan",&generic).await.plan_digest.unwrap();
        assert_ne!(generic_digest,digest);
        let mut foreign=apply.clone(); foreign["plan_digest"]=serde_json::json!(generic_digest);
        assert_eq!(call(app.clone(),"POST",apply_path,Some("fixture"),&foreign.to_string()).await.status(),StatusCode::CONFLICT);
        let foreign=serde_json::json!({"containers":[workload],"plan_digest":digest});
        assert_eq!(call(app.clone(),"POST","/v1/containers/apply",Some("fixture"),&foreign.to_string()).await.status(),StatusCode::CONFLICT);
        let orphan=state.cfg.state_dir.join("vms/iso-memos-test");
        std::fs::create_dir_all(&orphan).unwrap();
        std::fs::write(orphan.join("rootfs.ext4"),b"retained").unwrap();
        assert_eq!(call(app.clone(),"POST",apply_path,Some("fixture"),&apply.to_string()).await.status(),StatusCode::CONFLICT);
        let blocked=plan(app.clone(),preview_path,&body).await;
        assert_eq!(blocked.entries[0].action,PlanAction::Conflict);
        assert!(blocked.plan_digest.is_none());
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(),initial);
        assert!(!state.cfg.runtime.run_dir.exists());
        // A registered retained owner has an explicit manual recovery path;
        // the catalog must not reuse it, even with exact descriptor and actor.
        {
            let mut store=state.store.write().await;
            store.schema_version=9;
            store.guest_only_owners.insert("iso-memos-test".into(),"memos-test".into());
            store.cells.insert("iso-memos-test".into(),CellInfo {
                guest_variant:Default::default(),guest_bundle_pin:None,remap_owner:None,
                name:"iso-memos-test".into(),kind:ironcell_core::CellKind::Isolated,state:CellState::Stopped,
                vcpus:1,memory_mib:512,reserved_memory_mib:0,disk_gib:8,
                ip_address:Some("10.77.0.10".into()),socket_path:"unused".into(),pid:None,process_identity:None,
                container_count:0,pending_deployments:vec![],volume_owner:Some("memos-test".into()),created_at:Utc::now(),last_error:None,
            });
        }
        let retained_before=serde_json::to_vec(&*state.store.read().await).unwrap();
        let manual=plan(app.clone(),"/v1/containers/plan",&generic).await;
        assert_eq!(manual.entries[0].action,PlanAction::Create);
        assert_eq!(manual.entries[0].creates_cell,Some(false));
        let retained=plan(app.clone(),preview_path,&body).await;
        assert_eq!(retained.entries[0].action,PlanAction::Conflict);
        assert!(retained.plan_digest.is_none());
        let mut forged=apply;forged["plan_digest"]=serde_json::json!(manual.plan_digest.unwrap());
        assert_eq!(call(app,"POST",apply_path,Some("fixture"),&forged.to_string()).await.status(),StatusCode::CONFLICT);
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(),retained_before);
        assert_eq!(std::fs::read(orphan.join("rootfs.ext4")).unwrap(),b"retained");
    }

    #[tokio::test]
    async fn memos_catalog_maintenance_and_consumed_failed_apply_no_publication() {
        let _fixture_epoch=CHECKED_PLAN_FIXTURE.lock().await;
        use ironcell_core::stack_plan::{ApplyAction,CheckedStackApply,StackPlan};
        let dir=TestDir::new();
        let mut state=fixture_state(&dir);
        let cfg=Arc::make_mut(&mut state.cfg);
        // Missing exact guest assets fail before any disk clone, VM or TAP
        // operation; do not touch the live host or a real guest.
        cfg.runtime.guest_kernel=dir.0.join("missing-kernel");
        cfg.runtime.guest_rootfs=dir.0.join("missing-rootfs");
        cfg.runtime.run_dir=dir.0.join("fixture-run");
        let app=build_router(state.clone(),false);
        let body=serde_json::json!({"name":"private-memos","trusted_host_access_acknowledged":true});
        async fn plan(app:Router,body:&serde_json::Value)->StackPlan{
            let reply=call(app,"POST","/v1/catalog/memos/plan",Some("fixture"),&body.to_string()).await;
            assert_eq!(reply.status(),StatusCode::OK);
            serde_json::from_slice(&axum::body::to_bytes(reply.into_body(),65536).await.unwrap()).unwrap()
        }
        let mut apply=body.clone();
        let initial=serde_json::to_vec(&*state.store.read().await).unwrap();
        apply["plan_digest"]=serde_json::json!(plan(app.clone(),&body).await.plan_digest.unwrap());
        assert_eq!(call(app.clone(),"POST","/v1/maintenance",Some("fixture"),r#"{"enabled":true}"#).await.status(),StatusCode::OK);
        let frozen=plan(app.clone(),&body).await;
        assert!(frozen.maintenance_enabled && frozen.plan_digest.is_none());
        assert_eq!(call(app.clone(),"POST","/v1/catalog/memos/apply",Some("fixture"),&apply.to_string()).await.status(),StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(),initial);
        assert_eq!(call(app.clone(),"POST","/v1/maintenance",Some("fixture"),r#"{"enabled":false}"#).await.status(),StatusCode::OK);
        let mut accepted=None;
        // A shared test-only epoch can be advanced by other router fixtures;
        // refresh only a conflict before any entry is attempted. Production
        // still never automatically retries an apply.
        for _ in 0..4 {
            apply["plan_digest"]=serde_json::json!(plan(app.clone(),&body).await.plan_digest.unwrap());
            let response=call(app.clone(),"POST","/v1/catalog/memos/apply",Some("fixture"),&apply.to_string()).await;
            if response.status()==StatusCode::CONFLICT {
                assert!(state.store.read().await.cells.is_empty());
                continue;
            }
            assert_eq!(response.status(),StatusCode::OK);
            let report:CheckedStackApply=serde_json::from_slice(&axum::body::to_bytes(response.into_body(),65536).await.unwrap()).unwrap();
            assert!(!report.complete && !report.live_guest_checked);
            assert_eq!(report.entries.len(),1);
            assert_eq!(report.entries[0].action,ApplyAction::Failed);
            accepted=Some(apply.clone());break;
        }
        let accepted=accepted.expect("an exact reviewed plan reached the offline missing-asset admission gate");
        let retained={
            let store=state.store.read().await;
            assert!(store.cells.contains_key("iso-private-memos"));
            assert!(store.containers.is_empty() && store.pending_deployments.is_empty() && store.port_forwards.is_empty());
            serde_json::to_vec(&*store).unwrap()
        };
        assert!(!state.cfg.runtime.run_dir.exists());
        assert_eq!(call(app.clone(),"POST","/v1/catalog/memos/apply",Some("fixture"),&accepted.to_string()).await.status(),StatusCode::CONFLICT);
        assert!(plan(app,&body).await.plan_digest.is_none());
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(),retained);
    }

    #[tokio::test]
    async fn vikunja_catalog_admin_ack_domain_fresh_and_orphan_guards() {
        let _fixture_epoch = CHECKED_PLAN_FIXTURE.lock().await;
        use ironcell_core::{catalog::VikunjaCatalogRequest, stack_plan::{PlanAction, StackPlan}};
        let dir = TestDir::new();
        let mut state = fixture_state(&dir);
        Arc::make_mut(&mut state.cfg).runtime.run_dir = dir.0.join("fixture-run");
        let denied_app=build_router(state.clone(),false);
        let denied_body=serde_json::json!({"name":"vikunja-test","trusted_host_access_acknowledged":true,"private_registration_setup_acknowledged":true});
        for path in ["/v1/catalog/vikunja/plan","/v1/catalog/vikunja/apply"] {
            let mut denied=denied_body.clone();
            if path.ends_with("/apply"){denied["plan_digest"]=serde_json::json!("a".repeat(64));}
            let response=call(denied_app.clone(),"POST",path,Some("fixture"),&denied.to_string()).await;
            assert_eq!(response.status(),StatusCode::CONFLICT);
            assert_eq!(response.headers()[header::CACHE_CONTROL],"no-store");
        }
        assert!(state.store.read().await.cells.is_empty());
        Arc::make_mut(&mut state.cfg).network.egress_policy=ironcell_core::config::EgressPolicy::InternetOnly;
        let app = build_router(state.clone(), false);
        let (_, viewer) = issue_scoped(app.clone(), "fixture", "viewer", 3600).await;
        let (_, operator) = issue_scoped(app.clone(), "fixture", "operator", 3600).await;
        let (_, other_admin) = issue_scoped(app.clone(), "fixture", "admin", 3600).await;
        let preview_path = "/v1/catalog/vikunja/plan";
        let apply_path = "/v1/catalog/vikunja/apply";
        let body = serde_json::json!({"name":"vikunja-test","trusted_host_access_acknowledged":true,"private_registration_setup_acknowledged":true});
        async fn plan(app: Router, path: &str, body: &serde_json::Value) -> StackPlan {
            let response = call(app, "POST", path, Some("fixture"), &body.to_string()).await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            serde_json::from_slice(&axum::body::to_bytes(response.into_body(),65536).await.unwrap()).unwrap()
        }
        let initial = serde_json::to_vec(&*state.store.read().await).unwrap();
        for path in [preview_path,apply_path] {
            for (token,status) in [(None,StatusCode::UNAUTHORIZED),(Some(viewer.as_str()),StatusCode::FORBIDDEN),(Some(operator.as_str()),StatusCode::FORBIDDEN)] {
                let response=call(app.clone(),"POST",path,token,&body.to_string()).await;
                assert_eq!(response.status(),status);
                assert_eq!(response.headers()[header::CACHE_CONTROL],"no-store");
            }
        }
        for bad in [
            r#"{"name":"vikunja-test"}"#, r#"{"name":"vikunja-test","trusted_host_access_acknowledged":false}"#,
            r#"{"name":"vikunja-test","trusted_host_access_acknowledged":"true"}"#,
            r#"{"name":"vikunja-test","trusted_host_access_acknowledged":true,"trusted_host_access_acknowledged":false}"#,
            r#"{"name":"vikunja-test","trusted_host_access_acknowledged":true,"host_port":3456}"#,
        ] {
            let response=call(app.clone(),"POST",preview_path,Some("fixture"),bad).await;
            assert_eq!(response.status(),StatusCode::BAD_REQUEST);
            assert_eq!(response.headers()[header::CACHE_CONTROL],"no-store");
        }
        let fresh=plan(app.clone(),preview_path,&body).await;
        assert_eq!(fresh.entries[0].action,PlanAction::Create);
        assert_eq!(fresh.entries[0].creates_cell,Some(true));
        assert_eq!(fresh.entries[0].proposed_cell.as_deref(),Some("iso-vikunja-test"));
        let digest=fresh.plan_digest.unwrap();
        let mut apply=body.clone();
        apply["plan_digest"]=serde_json::json!(digest);
        for bad in [
            serde_json::json!({"name":"vikunja-test","plan_digest":digest}),
            serde_json::json!({"name":"vikunja-test","trusted_host_access_acknowledged":false,"plan_digest":digest}),
            serde_json::json!({"name":"vikunja-test","trusted_host_access_acknowledged":true,"private_registration_setup_acknowledged":true,"plan_digest":digest,"publication_scope":null}),
        ] {
            assert_eq!(call(app.clone(),"POST",apply_path,Some("fixture"),&bad.to_string()).await.status(),StatusCode::BAD_REQUEST);
        }
        assert_eq!(call(app.clone(),"POST",apply_path,Some(&other_admin),&apply.to_string()).await.status(),StatusCode::CONFLICT);
        let mut changed=apply.clone(); changed["name"]=serde_json::json!("another-name");
        assert_eq!(call(app.clone(),"POST",apply_path,Some("fixture"),&changed.to_string()).await.status(),StatusCode::CONFLICT);
        let workload=VikunjaCatalogRequest{name:"vikunja-test".into(),trusted_host_access_acknowledged:true,private_registration_setup_acknowledged:true}.workload().unwrap();
        let generic=serde_json::json!({"containers":[workload.clone()]});
        let generic_digest=plan(app.clone(),"/v1/containers/plan",&generic).await.plan_digest.unwrap();
        assert_ne!(generic_digest,digest);
        let mut foreign=apply.clone(); foreign["plan_digest"]=serde_json::json!(generic_digest);
        assert_eq!(call(app.clone(),"POST",apply_path,Some("fixture"),&foreign.to_string()).await.status(),StatusCode::CONFLICT);
        let foreign=serde_json::json!({"containers":[workload],"plan_digest":digest});
        assert_eq!(call(app.clone(),"POST","/v1/containers/apply",Some("fixture"),&foreign.to_string()).await.status(),StatusCode::CONFLICT);
        let orphan=state.cfg.state_dir.join("vms/iso-vikunja-test");
        std::fs::create_dir_all(&orphan).unwrap();
        std::fs::write(orphan.join("rootfs.ext4"),b"retained").unwrap();
        assert_eq!(call(app.clone(),"POST",apply_path,Some("fixture"),&apply.to_string()).await.status(),StatusCode::CONFLICT);
        let blocked=plan(app.clone(),preview_path,&body).await;
        assert_eq!(blocked.entries[0].action,PlanAction::Conflict);
        assert!(blocked.plan_digest.is_none());
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(),initial);
        assert!(!state.cfg.runtime.run_dir.exists());
        // A registered retained owner has an explicit manual recovery path;
        // the catalog must not reuse it, even with exact descriptor and actor.
        {
            let mut store=state.store.write().await;
            store.schema_version=9;
            store.guest_only_owners.insert("iso-vikunja-test".into(),"vikunja-test".into());
            store.cells.insert("iso-vikunja-test".into(),CellInfo {
                guest_variant:Default::default(),guest_bundle_pin:None,remap_owner:None,
                name:"iso-vikunja-test".into(),kind:ironcell_core::CellKind::Isolated,state:CellState::Stopped,
                vcpus:1,memory_mib:512,reserved_memory_mib:0,disk_gib:8,
                ip_address:Some("10.77.0.10".into()),socket_path:"unused".into(),pid:None,process_identity:None,
                container_count:0,pending_deployments:vec![],volume_owner:Some("vikunja-test".into()),created_at:Utc::now(),last_error:None,
            });
        }
        let retained_before=serde_json::to_vec(&*state.store.read().await).unwrap();
        let manual=plan(app.clone(),"/v1/containers/plan",&generic).await;
        assert_eq!(manual.entries[0].action,PlanAction::Create);
        assert_eq!(manual.entries[0].creates_cell,Some(false));
        let retained=plan(app.clone(),preview_path,&body).await;
        assert_eq!(retained.entries[0].action,PlanAction::Conflict);
        assert!(retained.plan_digest.is_none());
        let mut forged=apply;forged["plan_digest"]=serde_json::json!(manual.plan_digest.unwrap());
        assert_eq!(call(app,"POST",apply_path,Some("fixture"),&forged.to_string()).await.status(),StatusCode::CONFLICT);
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(),retained_before);
        assert_eq!(std::fs::read(orphan.join("rootfs.ext4")).unwrap(),b"retained");
    }

    #[tokio::test]
    async fn vikunja_catalog_maintenance_and_consumed_failed_apply_no_publication() {
        let _fixture_epoch=CHECKED_PLAN_FIXTURE.lock().await;
        use ironcell_core::stack_plan::{ApplyAction,CheckedStackApply,StackPlan};
        let dir=TestDir::new();
        let mut state=fixture_state(&dir);
        let cfg=Arc::make_mut(&mut state.cfg);
        // Missing exact guest assets fail before any disk clone, VM or TAP
        // operation; do not touch the live host or a real guest.
        cfg.network.egress_policy=ironcell_core::config::EgressPolicy::InternetOnly;
        cfg.runtime.guest_kernel=dir.0.join("missing-kernel");
        cfg.runtime.guest_rootfs=dir.0.join("missing-rootfs");
        cfg.runtime.run_dir=dir.0.join("fixture-run");
        let app=build_router(state.clone(),false);
        let body=serde_json::json!({"name":"private-vikunja","trusted_host_access_acknowledged":true,"private_registration_setup_acknowledged":true});
        async fn plan(app:Router,body:&serde_json::Value)->StackPlan{
            let reply=call(app,"POST","/v1/catalog/vikunja/plan",Some("fixture"),&body.to_string()).await;
            assert_eq!(reply.status(),StatusCode::OK);
            serde_json::from_slice(&axum::body::to_bytes(reply.into_body(),65536).await.unwrap()).unwrap()
        }
        let mut apply=body.clone();
        let initial=serde_json::to_vec(&*state.store.read().await).unwrap();
        apply["plan_digest"]=serde_json::json!(plan(app.clone(),&body).await.plan_digest.unwrap());
        assert_eq!(call(app.clone(),"POST","/v1/maintenance",Some("fixture"),r#"{"enabled":true}"#).await.status(),StatusCode::OK);
        let frozen=plan(app.clone(),&body).await;
        assert!(frozen.maintenance_enabled && frozen.plan_digest.is_none());
        assert_eq!(call(app.clone(),"POST","/v1/catalog/vikunja/apply",Some("fixture"),&apply.to_string()).await.status(),StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(),initial);
        assert_eq!(call(app.clone(),"POST","/v1/maintenance",Some("fixture"),r#"{"enabled":false}"#).await.status(),StatusCode::OK);
        let mut accepted=None;
        // A shared test-only epoch can be advanced by other router fixtures;
        // refresh only a conflict before any entry is attempted. Production
        // still never automatically retries an apply.
        for _ in 0..4 {
            apply["plan_digest"]=serde_json::json!(plan(app.clone(),&body).await.plan_digest.unwrap());
            let response=call(app.clone(),"POST","/v1/catalog/vikunja/apply",Some("fixture"),&apply.to_string()).await;
            if response.status()==StatusCode::CONFLICT {
                assert!(state.store.read().await.cells.is_empty());
                continue;
            }
            assert_eq!(response.status(),StatusCode::OK);
            let report:CheckedStackApply=serde_json::from_slice(&axum::body::to_bytes(response.into_body(),65536).await.unwrap()).unwrap();
            assert!(!report.complete && !report.live_guest_checked);
            assert_eq!(report.entries.len(),1);
            assert_eq!(report.entries[0].action,ApplyAction::Failed);
            accepted=Some(apply.clone());break;
        }
        let accepted=accepted.expect("an exact reviewed plan reached the offline missing-asset admission gate");
        let retained={
            let store=state.store.read().await;
            assert!(store.cells.contains_key("iso-private-vikunja"));
            assert!(store.containers.is_empty() && store.pending_deployments.is_empty() && store.port_forwards.is_empty());
            serde_json::to_vec(&*store).unwrap()
        };
        assert!(!state.cfg.runtime.run_dir.exists());
        assert_eq!(call(app.clone(),"POST","/v1/catalog/vikunja/apply",Some("fixture"),&accepted.to_string()).await.status(),StatusCode::CONFLICT);
        assert!(plan(app,&body).await.plan_digest.is_none());
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(),retained);
    }

    #[tokio::test]
    async fn whoami_readonly_plan_exact_pin_and_fresh_only_before_any_effect(){
        let _fixture_epoch=CHECKED_PLAN_FIXTURE.lock().await;
        let dir=TestDir::new();
        let mut state=fixture_state(&dir);
        Arc::make_mut(&mut state.cfg).runtime.run_dir=dir.0.join("run");
        let body=serde_json::json!({"name":"whoami-demo","image":ironcell_core::WHOAMI_READONLY_IMAGE,
            "runtime_profile":"whoami_readonly_v1","identity_policy":"non_root_numeric","user":"65534:65534",
            "command":["--port=8080"],"placement":"isolated","vcpus":1,"memory_mib":128,
            "ports":[{"host_port":23007,"container_port":8080,"protocol":"tcp"}]});
        let input=serde_json::json!({"containers":[body.clone()]});
        let app=build_router(state.clone(),false);
        let before=serde_json::to_vec(&*state.store.read().await).unwrap();
        async fn plan(app:Router,input:&serde_json::Value)->serde_json::Value{
            let response=call(app,"POST","/v1/containers/plan",Some("fixture"),&input.to_string()).await;
            assert_eq!(response.status(),StatusCode::OK);
            serde_json::from_slice(&axum::body::to_bytes(response.into_body(),8192).await.unwrap()).unwrap()
        }
        let ready=plan(app.clone(),&input).await;
        assert_eq!(ready["entries"][0]["action"],"create");
        assert_eq!(ready["entries"][0]["proposed_cell"],"iso-whoami-demo");
        assert_eq!(ready["entries"][0]["creates_cell"],true);
        for (field,value) in [("image",serde_json::json!(ironcell_core::NGINX_READONLY_IMAGE)),
            ("command",serde_json::json!([])),("runtime_profile",serde_json::json!("nginx_readonly_v1")),
            ("user",serde_json::json!("0:0")),("identity_policy",serde_json::json!(null))]{
            let mut altered=input.clone();altered["containers"][0][field]=value.clone();
            let response=call(app.clone(),"POST","/v1/containers/plan",Some("fixture"),&altered.to_string()).await;
            if response.status()==StatusCode::OK {
                let denied:serde_json::Value=serde_json::from_slice(&axum::body::to_bytes(response.into_body(),8192).await.unwrap()).unwrap();
                assert_eq!(denied["entries"][0]["action"],"conflict");
            }else{assert_eq!(response.status(),StatusCode::BAD_REQUEST);}
            altered["plan_digest"]=ready["plan_digest"].clone();
            assert!(matches!(call(app.clone(),"POST","/v1/containers/apply",Some("fixture"),&altered.to_string()).await.status(),StatusCode::CONFLICT|StatusCode::BAD_REQUEST));
            let mut direct=body.clone();direct[field]=value;
            assert_eq!(call(app.clone(),"POST","/v1/containers",Some("fixture"),&direct.to_string()).await.status(),StatusCode::BAD_REQUEST);
        }
        let retained=state.cfg.state_dir.join("vms/iso-whoami-demo");
        std::fs::create_dir_all(&retained).unwrap();
        std::fs::write(retained.join("rootfs.ext4"),b"retained").unwrap();
        let denied=plan(app.clone(),&input).await;
        assert_eq!(denied["entries"][0]["action"],"conflict");
        let apply=serde_json::json!({"containers":[body],"plan_digest":ready["plan_digest"]});
        assert_eq!(call(app,"POST","/v1/containers/apply",Some("fixture"),&apply.to_string()).await.status(),StatusCode::CONFLICT);
        assert_eq!(std::fs::read(retained.join("rootfs.ext4")).unwrap(),b"retained");
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(),before);
        assert!(!state.cfg.runtime.run_dir.exists());
    }

    #[tokio::test]
    async fn cyberchef_readonly_plan_exact_pin_and_fresh_only_before_any_effect(){
        let _fixture_epoch=CHECKED_PLAN_FIXTURE.lock().await;
        let dir=TestDir::new();
        let mut state=fixture_state(&dir);
        Arc::make_mut(&mut state.cfg).runtime.run_dir=dir.0.join("run");
        let body=serde_json::json!({"name":"cyberchef-demo","image":ironcell_core::CYBERCHEF_READONLY_IMAGE,
            "runtime_profile":"cyberchef_readonly_v1","identity_policy":"non_root_numeric","user":"101:101",
            "placement":"isolated","vcpus":1,"memory_mib":128,
            "ports":[{"host_port":23011,"container_port":8080,"protocol":"tcp"}]});
        let input=serde_json::json!({"containers":[body.clone()]});
        let app=build_router(state.clone(),false);
        let before=serde_json::to_vec(&*state.store.read().await).unwrap();
        async fn plan(app:Router,input:&serde_json::Value)->serde_json::Value{
            let response=call(app,"POST","/v1/containers/plan",Some("fixture"),&input.to_string()).await;
            assert_eq!(response.status(),StatusCode::OK);
            serde_json::from_slice(&axum::body::to_bytes(response.into_body(),8192).await.unwrap()).unwrap()
        }
        let ready=plan(app.clone(),&input).await;
        assert_eq!(ready["entries"][0]["action"],"create");
        assert_eq!(ready["entries"][0]["proposed_cell"],"iso-cyberchef-demo");
        assert_eq!(ready["entries"][0]["creates_cell"],true);
        for (field,value) in [("image",serde_json::json!(ironcell_core::NGINX_READONLY_IMAGE)),
            ("command",serde_json::json!(["nginx"])),("runtime_profile",serde_json::json!("nginx_readonly_v1")),
            ("user",serde_json::json!("0:0")),("identity_policy",serde_json::json!(null))]{
            let mut altered=input.clone();altered["containers"][0][field]=value.clone();
            let response=call(app.clone(),"POST","/v1/containers/plan",Some("fixture"),&altered.to_string()).await;
            if response.status()==StatusCode::OK {
                let denied:serde_json::Value=serde_json::from_slice(&axum::body::to_bytes(response.into_body(),8192).await.unwrap()).unwrap();
                assert_eq!(denied["entries"][0]["action"],"conflict");
            }else{assert_eq!(response.status(),StatusCode::BAD_REQUEST);}
            altered["plan_digest"]=ready["plan_digest"].clone();
            assert!(matches!(call(app.clone(),"POST","/v1/containers/apply",Some("fixture"),&altered.to_string()).await.status(),StatusCode::CONFLICT|StatusCode::BAD_REQUEST));
            let mut direct=body.clone();direct[field]=value;
            assert_eq!(call(app.clone(),"POST","/v1/containers",Some("fixture"),&direct.to_string()).await.status(),StatusCode::BAD_REQUEST);
        }
        let retained=state.cfg.state_dir.join("vms/iso-cyberchef-demo");
        std::fs::create_dir_all(&retained).unwrap();
        std::fs::write(retained.join("rootfs.ext4"),b"retained").unwrap();
        let denied=plan(app.clone(),&input).await;
        assert_eq!(denied["entries"][0]["action"],"conflict");
        let apply=serde_json::json!({"containers":[body],"plan_digest":ready["plan_digest"]});
        assert_eq!(call(app,"POST","/v1/containers/apply",Some("fixture"),&apply.to_string()).await.status(),StatusCode::CONFLICT);
        assert_eq!(std::fs::read(retained.join("rootfs.ext4")).unwrap(),b"retained");
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(),before);
        assert!(!state.cfg.runtime.run_dir.exists());
    }

    #[tokio::test]
    async fn nginx_readonly_profile_plan_refuses_retained_storage_before_any_effect() {
        let _fixture_epoch = CHECKED_PLAN_FIXTURE.lock().await;
        let dir = TestDir::new();
        let mut state = fixture_state(&dir);
        Arc::make_mut(&mut state.cfg).runtime.run_dir=dir.0.join("fixture-run");
        let body=serde_json::json!({"name":"readonly-demo","image":ironcell_core::NGINX_READONLY_IMAGE,
            "runtime_profile":"nginx_readonly_v1","placement":"isolated","vcpus":1,"memory_mib":128});
        let input=serde_json::json!({"containers":[body.clone()]});
        let app=build_router(state.clone(),false);
        let (_, viewer) = issue_scoped(app.clone(), "fixture", "viewer", 3600).await;
        assert_eq!(call(app.clone(), "POST", "/v1/containers/plan", Some(&viewer), &input.to_string()).await.status(), StatusCode::FORBIDDEN);
        async fn plan(app:Router,input:&serde_json::Value)->serde_json::Value {
            let response=call(app,"POST","/v1/containers/plan",Some("fixture"),&input.to_string()).await;
            assert_eq!(response.status(),StatusCode::OK);
            serde_json::from_slice(&axum::body::to_bytes(response.into_body(),8192).await.unwrap()).unwrap()
        }
        let initial=serde_json::to_vec(&*state.store.read().await).unwrap();
        let ready=plan(app.clone(),&input).await;
        assert_eq!(ready["entries"][0]["action"],"create");
        assert_eq!(ready["entries"][0]["creates_cell"], true);
        let mut reviewed = input.clone();
        reviewed["plan_digest"] = ready["plan_digest"].clone();
        assert_eq!(call(app.clone(), "POST", "/v1/containers/apply", Some(&viewer), &reviewed.to_string()).await.status(), StatusCode::FORBIDDEN);
        reviewed["containers"][0]["ports"] = serde_json::json!([{"host_port":23005,"container_port":8080,"protocol":"tcp"}]);
        assert_eq!(call(app.clone(), "POST", "/v1/containers/apply", Some("fixture"), &reviewed.to_string()).await.status(), StatusCode::CONFLICT);
        for (field, value) in [
            ("image", serde_json::json!("docker.io/nginx/nginx-unprivileged:stable-alpine")),
            ("memory_mib", serde_json::json!(256)),
            ("command", serde_json::json!(["sh"])),
            ("env", serde_json::json!({"X":"fixture"})),
            ("volumes", serde_json::json!(["data:/tmp"])),
            ("user", serde_json::json!("0")),
            ("cap_add", serde_json::json!(["NET_BIND_SERVICE"])),
        ] {
            let mut altered = input.clone();
            altered["containers"][0][field] = value;
            let response = call(app.clone(), "POST", "/v1/containers/plan", Some("fixture"), &altered.to_string()).await;
            if response.status() == StatusCode::OK {
                let rejected: serde_json::Value = serde_json::from_slice(&axum::body::to_bytes(response.into_body(),8192).await.unwrap()).unwrap();
                assert_ne!(rejected["entries"][0]["action"], "create", "{field}");
                if rejected["plan_digest"].is_string() {
                    altered["plan_digest"] = rejected["plan_digest"].clone();
                    assert_eq!(call(app.clone(), "POST", "/v1/containers/apply", Some("fixture"), &altered.to_string()).await.status(), StatusCode::CONFLICT, "{field}");
                }
            } else {
                assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{field}");
            }
        }
        let mut legacy=input.clone();
        legacy["containers"][0].as_object_mut().unwrap().remove("runtime_profile");
        assert_ne!(ready["plan_digest"],plan(app.clone(),&legacy).await["plan_digest"]);
        let retained=state.cfg.state_dir.join("vms/iso-readonly-demo");
        std::fs::create_dir_all(&retained).unwrap();
        std::fs::write(retained.join("rootfs.ext4"),b"retained").unwrap();
        let blocked=plan(app.clone(),&input).await;
        assert_eq!(blocked["entries"][0]["action"],"conflict");
        assert_eq!(call(app.clone(),"POST","/v1/containers",Some("fixture"),&body.to_string()).await.status(),StatusCode::CONFLICT);
        let mut apply=input;
        apply["plan_digest"]=ready["plan_digest"].clone();
        assert_eq!(call(app,"POST","/v1/containers/apply",Some("fixture"),&apply.to_string()).await.status(),StatusCode::CONFLICT);
        assert_eq!(std::fs::read(retained.join("rootfs.ext4")).unwrap(),b"retained");
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(),initial);
        assert!(!state.cfg.runtime.run_dir.exists());
    }

    #[tokio::test]
    async fn checked_stack_apply_is_actor_bound_stale_safe_noop_and_stops_after_failure() {
        let _fixture_epoch = CHECKED_PLAN_FIXTURE.lock().await;
        use ironcell_core::stack_plan::{ApplyAction, CheckedStackApply, StackPlan};
        let dir = TestDir::new();
        let mut state = fixture_state(&dir);
        // Missing assets trigger the real spawn gate before any VM, disk,
        // host interface or guest operation. Only isolated fixture state is written.
        let cfg = Arc::make_mut(&mut state.cfg);
        cfg.runtime.guest_kernel = dir.0.join("missing-kernel");
        cfg.runtime.guest_rootfs = dir.0.join("missing-rootfs");
        cfg.runtime.run_dir = dir.0.join("fixture-run");
        let req: DeployContainerRequest = serde_json::from_str(
            r#"{"name":"existing","image":"alpine","env":{"SECRET_KEY":"SECRET_VALUE"},"placement":{"named":"fixture-cell"}}"#).unwrap();
        let mut decision = ironcell_core::placement::decide_placement(&req, &[], &state.cfg.placement);
        decision.cell_kind = ironcell_core::CellKind::Shared;
        {
            let mut store = state.store.write().await;
            store.cells.insert("fixture-cell".into(), CellInfo {
                guest_variant: Default::default(), guest_bundle_pin: None, remap_owner: None,
                name: "fixture-cell".into(), kind: decision.cell_kind, state: CellState::Stopped,
                vcpus: 2, memory_mib: 1024, reserved_memory_mib: 128, disk_gib: 8,
                ip_address: Some("10.77.0.10".into()), socket_path: "unused".into(), pid: None, process_identity: None,
                container_count: 1, pending_deployments: Vec::new(), volume_owner: None, created_at: Utc::now(), last_error: None,
            });
            store.containers.insert(req.name.clone(), ContainerInfo { publication_scope:None,
                colocation_verified: false,
                runtime_profile: None,
                name: req.name.clone(), image: req.image.clone(), cell_name: "fixture-cell".into(),
                state:"stopped".into(), ports:Vec::new(), stack:None, memory_mib:128, vcpus:Some(1),
                placement:decision, volumes: vec![], created_at:Utc::now(), last_error:None,
            });
            store.spec_hashes.insert(req.name.clone(), recovery::spec_hash(&req).unwrap());
        }
        let app = build_router(state.clone(), true);
        let (_, viewer) = issue_scoped(app.clone(), "fixture", "viewer", 3600).await;
        let (_, operator) = issue_scoped(app.clone(), "fixture", "operator", 3600).await;
        let path = "/v1/containers/apply";
        let manifest = serde_json::json!({"containers":[req.clone()]});
        async fn preview(app: Router, token: &str, body: &serde_json::Value) -> StackPlan {
            let response = call(app, "POST", "/v1/containers/plan", Some(token), &body.to_string()).await;
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024).await.unwrap();
            assert!(!String::from_utf8_lossy(&bytes).contains("SECRET_"));
            serde_json::from_slice(&bytes).unwrap()
        }
        let plan = preview(app.clone(), "fixture", &manifest).await;
        let digest = plan.plan_digest.unwrap();
        assert_eq!(digest.len(),64);
        let apply_body = serde_json::json!({"containers":[req.clone()],"plan_digest":digest}).to_string();
        let initial = serde_json::to_vec(&*state.store.read().await).unwrap();
        assert_eq!(call(app.clone(), "POST", path, None, &apply_body).await.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(call(app.clone(), "POST", path, Some(&viewer), &apply_body).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(call(app.clone(), "POST", path, Some(&operator), &apply_body).await.status(), StatusCode::CONFLICT);
        let mut modified = req.clone();
        modified.env.insert("SECRET_KEY".into(), "OTHER_SECRET".into());
        let modified_body = serde_json::json!({"containers":[modified],"plan_digest":digest}).to_string();
        assert_eq!(call(app.clone(), "POST", path, Some("fixture"), &modified_body).await.status(), StatusCode::CONFLICT);
        state.store.write().await.desired_cells.insert("fixture-cell".into());
        assert_eq!(call(app.clone(), "POST", path, Some("fixture"), &apply_body).await.status(), StatusCode::CONFLICT);
        state.store.write().await.desired_cells.clear();
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(), initial);
        assert!(!state.cfg.runtime.run_dir.exists());

        // Obtain current preview; a matching stopped workload is a no-op,
        // even though normal single deploy reapply would boot/resume it.
        let plan = preview(app.clone(), "fixture", &manifest).await;
        let apply_body = serde_json::json!({"containers":[req.clone()],"plan_digest":plan.plan_digest}).to_string();
        let response = call(app.clone(), "POST", path, Some("fixture"), &apply_body).await;
        assert_eq!(response.status(), StatusCode::OK);
        let response: CheckedStackApply = serde_json::from_slice(&axum::body::to_bytes(response.into_body(),8192).await.unwrap()).unwrap();
        assert!(response.complete);
        assert_eq!(response.entries[0].action, ApplyAction::Matched);
        assert_eq!(response.entries[0].registered_state.as_deref(), Some("stopped"));
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(), initial);
        assert_eq!(call(app.clone(), "POST", path, Some("fixture"), &apply_body).await.status(), StatusCode::CONFLICT);
        assert!(!state.cfg.runtime.run_dir.exists());

        // A whole-plan conflict prevents even the valid first entry.
        let conflicting = serde_json::json!({"containers":[{"name":"new","image":"alpine","placement":"isolated","user":"101:101"},{"name":"invalid","image":"alpine","privileged":true}]});
        let conflict = preview(app.clone(), "fixture", &conflicting).await;
        let body = serde_json::json!({"containers":conflicting["containers"],"plan_digest":conflict.plan_digest}).to_string();
        assert_eq!(call(app.clone(), "POST", path, Some("fixture"), &body).await.status(), StatusCode::CONFLICT);
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(), initial);

        // A real first creation failure persists its isolated fixture
        // reservation and skips the remaining creates. No rollback or retry.
        let partial = serde_json::json!({"containers":[req,
            {"name":"failure","image":"alpine","placement":"isolated","user":"101:101"},
            {"name":"never-run","image":"alpine","placement":"isolated","user":"101:101"}]});
        let plan = preview(app.clone(), "fixture", &partial).await;
        let body = serde_json::json!({"containers":partial["containers"],"plan_digest":plan.plan_digest}).to_string();
        let response = call(app.clone(), "POST", path, Some("fixture"), &body).await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(),8192).await.unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("SECRET_"));
        assert!(!String::from_utf8_lossy(&bytes).contains("missing-kernel"));
        let response: CheckedStackApply = serde_json::from_slice(&bytes).unwrap();
        assert!(!response.complete);
        assert_eq!(response.entries.iter().map(|r| r.action).collect::<Vec<_>>(), [ApplyAction::Matched, ApplyAction::Failed, ApplyAction::Skipped]);
        assert!(state.store.read().await.cells.contains_key("iso-failure"));
        assert!(!state.store.read().await.cells.contains_key("iso-never-run"));
        assert!(!state.cfg.runtime.run_dir.exists());
        assert_eq!(call(app, "POST", path, Some("fixture"), &body).await.status(), StatusCode::CONFLICT);
        let audit = std::fs::read_to_string(&state.cfg.audit_log_path).unwrap();
        assert!(!audit.contains("SECRET_") && !audit.contains("missing-kernel"));
    }

    #[tokio::test]
    async fn stack_plan_auth_capacity_freeze_and_no_mutation() {
        let _fixture_epoch = CHECKED_PLAN_FIXTURE.lock().await;
        let dir = TestDir::new();
        let mut state = fixture_state(&dir);
        Arc::make_mut(&mut state.cfg).capacity.max_cells = 1;
        let app = build_router(state.clone(), true);
        let (_, viewer) = issue_scoped(app.clone(), "fixture", "viewer", 3600).await;
        let (_, operator) = issue_scoped(app.clone(), "fixture", "operator", 3600).await;
        let path = "/v1/containers/plan";
        let body = r#"{"containers":[{"name":"first","image":"alpine","placement":"isolated","user":"101:101","command":["SECRET_COMMAND"],"env":{"SECRET_KEY":"SECRET_VALUE"}},{"name":"second","image":"alpine","placement":"isolated","user":"101:101"}]}"#;
        assert_eq!(call(app.clone(), "POST", path, None, "{").await.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(call(app.clone(), "POST", path, Some(&viewer), "{").await.status(), StatusCode::FORBIDDEN);
        for invalid in [r#"{"containers":[]}"#, r#"{"containers":[{"name":"same","image":"alpine"},{"name":"same","image":"alpine"}]}"#, r#"{"containers":[{"name":"first","image":"alpine","env":{"SECRET_KEY":123}}]}"#] {
            let response = call(app.clone(), "POST", path, Some(&operator), invalid).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let bytes = axum::body::to_bytes(response.into_body(), 8192).await.unwrap();
            assert!(!String::from_utf8_lossy(&bytes).contains("SECRET_KEY"));
        }
        let freeze = call(app.clone(), "POST", "/v1/maintenance", Some("fixture"), r#"{"enabled":true}"#).await;
        assert_eq!(freeze.status(), StatusCode::OK);
        let before = serde_json::to_vec(&*state.store.read().await).unwrap();
        state.persistence_failed.store(true, Ordering::Release);
        let _guard = state.mutation_lock.lock().await;
        let response = tokio::time::timeout(std::time::Duration::from_secs(2),
            call(app, "POST", path, Some(&operator), body)).await.expect("read-only plan must not acquire mutation lock");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let bytes = axum::body::to_bytes(response.into_body(), 8192).await.unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("SECRET_"));
        let plan: ironcell_core::stack_plan::StackPlan = serde_json::from_slice(&bytes).unwrap();
        assert!(plan.maintenance_enabled);
        assert!(!plan.persistence_healthy);
        assert!(!plan.live_guest_checked);
        use ironcell_core::stack_plan::PlanAction::*;
        assert_eq!(plan.entries[0].action, Create);
        assert_eq!(plan.entries[0].creates_cell, Some(true));
        assert_eq!(plan.entries[1].action, Conflict);
        assert!(plan.entries[1].reason.contains("node capacity exceeded"));
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(), before);
        assert!(state.store.read().await.cells.is_empty());
    }

    #[tokio::test]
    async fn checked_stack_groups_only_reviewed_low_risk_and_direct_auto_isolated(){
        let _fixture_epoch=CHECKED_PLAN_FIXTURE.lock().await;
        let dir=TestDir::new();
        let mut state=fixture_state(&dir);
        let cfg=Arc::make_mut(&mut state.cfg);
        cfg.runtime.guest_kernel=dir.0.join("missing-kernel");
        cfg.runtime.guest_rootfs=dir.0.join("missing-rootfs");
        cfg.runtime.run_dir=dir.0.join("run");
        cfg.placement.shared_vcpus=3;
        let app=build_router(state.clone(),false);
        let good=serde_json::json!({"name":"first","image":"alpine","stack":"reviewed","user":"1000:1000"});
        let second=serde_json::json!({"name":"second","image":"alpine","stack":"reviewed","user":"1000:1000"});
        let unknown=serde_json::json!({"name":"unknown","image":"alpine","stack":"reviewed","placement":"isolated","identity_policy":"image_user_acknowledged"});
        let cap=serde_json::json!({"name":"cap","image":"alpine","stack":"reviewed","user":"1000:1000","cap_add":["NET_BIND_SERVICE"]});
        let secret=serde_json::json!({"name":"secret","image":"alpine","stack":"reviewed","user":"1000:1000","env":{"A":"secret"}});
        let shared=serde_json::json!({"name":"unsafe","image":"alpine","placement":"shared"});
        let body=serde_json::json!({"containers":[good.clone(),second,unknown,cap,secret,shared]});
        let response=call(app.clone(),"POST","/v1/containers/plan",Some("fixture"),&body.to_string()).await;
        assert_eq!(response.status(),StatusCode::OK);
        let plan:serde_json::Value=serde_json::from_slice(&axum::body::to_bytes(response.into_body(),65536).await.unwrap()).unwrap();
        for (i,cell) in ["stack-reviewed","stack-reviewed","iso-unknown","iso-cap","iso-secret"].into_iter().enumerate(){
            assert_eq!(plan["entries"][i]["action"],"create");
            assert_eq!(plan["entries"][i]["proposed_cell"],cell);
        }
        assert_eq!(plan["entries"][1]["creates_cell"],false);
        assert_eq!(plan["entries"][5]["action"],"conflict");
        let before=serde_json::to_vec(&*state.store.read().await).unwrap();
        let apply=serde_json::json!({"containers":body["containers"],"plan_digest":plan["plan_digest"]});
        assert_eq!(call(app.clone(),"POST","/v1/containers/apply",Some("fixture"),&apply.to_string()).await.status(),StatusCode::CONFLICT);
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(),before);
        for bad in [serde_json::json!({"name":"bad","image":"alpine","placement":"shared","user":"0:0"}),
            serde_json::json!({"name":"bad","image":"alpine","placement":{"named":"target"},"cap_add":["CHOWN"]})]{
            assert_eq!(call(app.clone(),"POST","/v1/containers",Some("fixture"),&bad.to_string()).await.status(),StatusCode::BAD_REQUEST);
        }
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(),before);
        // Missing assets safely stop the real create path after durable cell
        // allocation; direct Auto does not honor checked composition grouping.
        assert_eq!(call(app,"POST","/v1/containers",Some("fixture"),&good.to_string()).await.status(),StatusCode::SERVICE_UNAVAILABLE);
        let store=state.store.read().await;
        assert!(store.cells.contains_key("iso-first"));
        assert!(!store.cells.contains_key("stack-reviewed"));
        assert!(store.containers.is_empty());
    }

    #[tokio::test]
    async fn stack_plan_registered_exact_digest_legacy_pending_ports_and_workload_projection() {
        let _fixture_epoch = CHECKED_PLAN_FIXTURE.lock().await;
        let dir = TestDir::new();
        let mut state = fixture_state(&dir);
        Arc::make_mut(&mut state.cfg).placement.shared_vcpus = 2;
        let req: DeployContainerRequest = serde_json::from_str(r#"{"name":"existing","image":"alpine","env":{"SECRET_KEY":"SECRET_VALUE"},"placement":{"named":"fixture-cell"}}"#).unwrap();
        let mut decision = ironcell_core::placement::decide_placement(&req, &[], &state.cfg.placement);
        decision.cell_kind = ironcell_core::CellKind::Shared;
        let mut store = state.store.write().await;
        store.cells.insert("fixture-cell".into(), CellInfo {
            guest_variant: Default::default(), guest_bundle_pin: None, remap_owner: None,
            name: "fixture-cell".into(), kind: decision.cell_kind, state: CellState::Running,
            vcpus: 2, memory_mib: 1024, reserved_memory_mib: 128, disk_gib: 8,
            ip_address: Some("10.77.0.10".into()), socket_path: "unused".into(), pid: None, process_identity: None,
            container_count: 1, pending_deployments: Vec::new(), volume_owner: None, created_at: Utc::now(), last_error: None,
        });
        store.containers.insert(req.name.clone(), ContainerInfo { publication_scope:None,
            colocation_verified: false,
            runtime_profile: None,
            name: req.name.clone(), image: req.image.clone(), cell_name: "fixture-cell".into(),
            state: "running".into(), ports: Vec::new(), volumes: vec![], stack: None, memory_mib: 128, vcpus: Some(1),
            placement: decision, created_at: Utc::now(), last_error: None,
        });
        store.spec_hashes.insert(req.name.clone(), recovery::spec_hash(&req).unwrap());
        store.pending_deployments.insert("pending".into(), workload_admission::PendingDeployment { publication_scope:None,
            runtime_profile: None,
            cell_name: "other-cell".into(), vmm_identity: None,
            named_volumes: false,
            port_intents: vec![PortForwardRule { host_port: 18080, container_port: 8080, protocol: "tcp".into(),
                cell_name: "other-cell".into(), target_ip: "10.77.0.11".into(), container_name: "pending".into(), active: false }],
        });
        let before = serde_json::to_vec(&*store).unwrap();
        drop(store);
        let app = build_router(state.clone(), true);
        let body = serde_json::json!({"containers":[req.clone(),
            {"name":"pending","image":"alpine"},
            {"name":"port-clash","image":"alpine","ports":[{"host_port":18080,"container_port":8080}]},
            {"name":"fits","image":"alpine","user":"1000:1000","placement":{"named":"fixture-cell"}},
            {"name":"over","image":"alpine","user":"1000:1000","placement":{"named":"fixture-cell"}}
        ]}).to_string();
        let response = call(app.clone(), "POST", "/v1/containers/plan", Some("fixture"), &body).await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 8192).await.unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("SECRET_"));
        let plan: ironcell_core::stack_plan::StackPlan = serde_json::from_slice(&bytes).unwrap();
        use ironcell_core::stack_plan::PlanAction::*;
        assert_eq!(plan.entries.iter().map(|e| e.action).collect::<Vec<_>>(), [Match, Conflict, Conflict, Conflict, Conflict]);
        assert_eq!(plan.entries[0].registered_cell.as_deref(), Some("fixture-cell"));
        assert_eq!(plan.entries[1].pending_cell.as_deref(), Some("other-cell"));
        assert!(plan.entries[2].reason.contains("held by unfinished deployment"));
        assert_eq!(plan.entries[3].creates_cell, Some(false));
        assert!(plan.entries[3].reason.contains("unverified co-residents"));
        assert!(plan.entries[4].reason.contains("unverified co-residents"));
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(), before);
        let mut changed = req.clone();
        changed.env.insert("SECRET_KEY".into(), "OTHER_SECRET".into());
        let response = call(app.clone(), "POST", "/v1/containers/plan", Some("fixture"), &serde_json::json!({"containers":[changed]}).to_string()).await;
        let plan: ironcell_core::stack_plan::StackPlan = serde_json::from_slice(&axum::body::to_bytes(response.into_body(), 8192).await.unwrap()).unwrap();
        assert_eq!(plan.entries[0].action, Conflict);
        state.store.write().await.spec_hashes.clear();
        let response = call(app, "POST", "/v1/containers/plan", Some("fixture"), &serde_json::json!({"containers":[req]}).to_string()).await;
        let plan: ironcell_core::stack_plan::StackPlan = serde_json::from_slice(&axum::body::to_bytes(response.into_body(), 8192).await.unwrap()).unwrap();
        assert_eq!(plan.entries[0].action, Unknown);
    }

    #[tokio::test]
    async fn real_router_audit_page_admin_only_bounds_and_cursor_errors() {
        let dir = TestDir::new();
        let state = fixture_state(&dir);
        let app = build_router(state.clone(), true);
        let (_, viewer) = issue_scoped(app.clone(), "fixture", "viewer", 3600).await;
        let (_, operator) = issue_scoped(app.clone(), "fixture", "operator", 3600).await;
        let (_, admin) = issue_scoped(app.clone(), "fixture", "admin", 3600).await;
        for token in [&viewer, &operator] {
            assert_eq!(call(app.clone(), "GET", "/v1/audit/page", Some(token), "").await.status(), StatusCode::FORBIDDEN);
        }
        assert_eq!(call(app.clone(), "GET", "/v1/audit/page", None, "").await.status(), StatusCode::UNAUTHORIZED);

        state.audit.record(&AuditEvent::new(AuditEvent::fresh_request_id(), "system", "local",
            "cell.start", "page-marker", AuditOutcome::Failure, Some("PRIVATE_DETAIL".into()))).await;
        let response = call(app.clone(), "GET", "/v1/audit/page?limit=1", Some(&admin), "").await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        assert!(!std::str::from_utf8(&bytes).unwrap().contains("PRIVATE_DETAIL"));
        let first: ironcell_core::AuditPage = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(first.events.len(), 1);
        assert_eq!(first.events[0].target, "page-marker");
        let before = first.next_cursor.unwrap();
        let response = call(app.clone(), "GET", &format!("/v1/audit/page?limit=1&before={before}"), Some(&admin), "").await;
        assert_eq!(response.status(), StatusCode::OK);
        let older: ironcell_core::AuditPage = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 1024 * 1024).await.unwrap()
        ).unwrap();
        assert_eq!(older.events.len(), 1);
        assert_ne!(older.events[0].request_id, first.events[0].request_id);

        for query in ["limit=0", "limit=201", "limit=SECRET_QUERY", "before=bad", "unexpected=SECRET_QUERY"] {
            let response = call(app.clone(), "GET", &format!("/v1/audit/page?{query}"), Some(&admin), "").await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            let body = axum::body::to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
            assert!(!std::str::from_utf8(&body).unwrap().contains("SECRET_QUERY"));
        }
        let missing = format!("v1.{}.{}.{}", "0".repeat(64), "0".repeat(16), "0".repeat(64));
        assert_eq!(call(app.clone(), "GET", &format!("/v1/audit/page?before={missing}"), Some(&admin), "").await.status(), StatusCode::GONE);
        std::fs::set_permissions(&state.cfg.audit_log_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(call(app, "GET", "/v1/audit/page", Some(&admin), "").await.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn security_observation_viewer_exact_actual_rpc_and_fail_closed_registry() {
        use axum::routing::get;
        use std::sync::atomic::AtomicUsize;
        let dir=TestDir::new();
        let mut state=fixture_state(&dir);
        // Loopback only, no guest/VMM spawned. Registration deliberately
        // uses the test process's exact read-only pidfd identity as an
        // injected fixture for the host's normal liveness check.
        let listener=tokio::net::TcpListener::bind("127.0.0.10:0").await.unwrap();
        let guest_port=listener.local_addr().unwrap().port();
        let cfg=Arc::make_mut(&mut state.cfg);
        cfg.network.subnet_prefix="127.0.0".into();
        cfg.network.bridge_cidr="127.0.0.1/24".into();
        cfg.runtime.guest_agent_port=guest_port;
        cfg.runtime.run_dir=dir.0.join("fixture-run");
        let guest_token=format!("ic_{}","a".repeat(64));
        let auth_value=format!("Bearer {guest_token}");
        let wire=serde_json::json!({"version":1,"configured_numeric_identity":"not_numeric",
            "guest_uid_nonzero":false,"guest_gid_nonzero":true,"root_supplementary_group":true,
            "all_capability_sets_zero":false,"no_new_privileges":true,"seccomp_filter":true,"pids_limit_512":false});
        let seen=Arc::new(AtomicUsize::new(0));
        let count=seen.clone();
        let persistence=state.persistence_failed.clone();
        let reply_wire=wire.clone();
        let guest=Router::new().route("/guest/v1/health",get(||async {
            Json(serde_json::json!({"status":"ok","agent":"ironcell-guestd","init_security_observation":1}))
        })).route("/guest/v1/containers/owner/security/observe",get(move |headers:axum::http::HeaderMap| {
            let count=count.clone();let expected=auth_value.clone();let wire=reply_wire.clone();
            let persistence=persistence.clone();
            async move {
                assert_eq!(headers["authorization"],expected);
                if count.fetch_add(1,Ordering::SeqCst)==1 { persistence.store(true,Ordering::Release); }
                Json(wire)
            }
        }));
        let task=tokio::spawn(async move { axum::serve(listener,guest).await.unwrap(); });
        let request:DeployContainerRequest=serde_json::from_value(serde_json::json!({"name":"owner","image":"alpine","placement":"isolated","user":"1000:1000"})).unwrap();
        let decision=ironcell_core::placement::decide_placement(&request,&[],&state.cfg.placement);
        let cell_name=decision.cell_name.clone();
        let pid=std::process::id();
        let stat=std::fs::read_to_string("/proc/self/stat").unwrap();
        let start_ticks=stat.rsplit_once(')').unwrap().1.split_whitespace().nth(19).unwrap().parse().unwrap();
        let boot_id=std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap().trim().to_owned();
        {
            let mut store=state.store.write().await;
            store.cells.insert(cell_name.clone(),CellInfo {
                guest_variant:Default::default(),guest_bundle_pin:None,remap_owner:None,
                name:cell_name.clone(),kind:decision.cell_kind,state:CellState::Running,
                vcpus:2,memory_mib:1024,reserved_memory_mib:128,disk_gib:8,
                ip_address:Some("127.0.0.10".into()),
                socket_path:crate::vmm::cell_socket_path(&state.cfg,&cell_name).to_string_lossy().into(),
                pid:Some(pid),process_identity:Some(ironcell_core::ProcessIdentity{boot_id,start_ticks}),container_count:1,
                pending_deployments:vec![],volume_owner:None,created_at:Utc::now(),last_error:None,
            });
            store.guest_tokens.insert(cell_name.clone(),guest_token.clone());
            store.containers.insert("owner".into(),ContainerInfo{
                publication_scope:None,colocation_verified:false,runtime_profile:None,
                name:"owner".into(),image:"private-image".into(),cell_name:cell_name.clone(),state:"running".into(),
                ports:vec![],volumes:vec![],stack:None,memory_mib:128,vcpus:Some(1),placement:decision,
                created_at:Utc::now(),last_error:None,
            });
        }
        let app=build_router(state.clone(),false);
        let (_,viewer)=issue_scoped(app.clone(),"fixture","viewer",3600).await;
        let path="/v1/containers/owner/security";
        let denied=call(app.clone(),"GET",path,None,"").await;
        assert_eq!(denied.status(),StatusCode::UNAUTHORIZED);
        assert_eq!(denied.headers()[header::CACHE_CONTROL],"no-store");
        let missing=call(app.clone(),"GET","/v1/containers/missing/security",Some(&viewer),"").await;
        assert_eq!(missing.status(),StatusCode::NOT_FOUND);
        assert_eq!(seen.load(Ordering::SeqCst),0);
        async fn read(app:Router,token:&str)->serde_json::Value{
            let response=call(app,"GET","/v1/containers/owner/security",Some(token),"").await;
            assert_eq!(response.status(),StatusCode::OK);
            assert_eq!(response.headers()[header::CACHE_CONTROL],"no-store");
            let bytes=axum::body::to_bytes(response.into_body(),4096).await.unwrap();
            let text=std::str::from_utf8(&bytes).unwrap();
            for private in ["127.0.0","fixture-run","private-image","ic_aaaa","start_ticks","\"pid\":"] {
                assert!(!text.contains(private));
            }
            serde_json::from_slice(&bytes).unwrap()
        }
        let before=serde_json::to_vec(&*state.store.read().await).unwrap();
        assert_eq!(read(app.clone(),&viewer).await,serde_json::json!({"name":"owner","status":"observed",
            "reason":"init_process_observed","observation":wire}));
        assert_eq!(seen.load(Ordering::SeqCst),1);
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(),before);
        // Persistence changed during a successful private RPC; discard the
        // typed receipt on the final health recheck.
        assert_eq!(read(app.clone(),&viewer).await,serde_json::json!({"name":"owner","status":"unknown",
            "reason":"persistence_unhealthy","observation":null}));
        assert_eq!(seen.load(Ordering::SeqCst),2);
        state.persistence_failed.store(false,Ordering::Release);
        let guard=state.mutation_lock.lock().await;
        assert_eq!(read(app.clone(),&viewer).await["reason"],"node_busy");
        drop(guard);
        state.persistence_failed.store(true,Ordering::Release);
        assert_eq!(read(app.clone(),&viewer).await["reason"],"persistence_unhealthy");
        state.persistence_failed.store(false,Ordering::Release);
        state.store.write().await.cells.get_mut(&cell_name).unwrap().state=CellState::Stopped;
        assert_eq!(read(app.clone(),&viewer).await["reason"],"workload_not_running");
        state.store.write().await.schema_version=NUMERIC_REMAP_STATE_SCHEMA_VERSION;
        assert_eq!(read(app.clone(),&viewer).await["reason"],"invalid_registry");
        state.store.write().await.numeric_remap_ledger=Some(numeric_ledger::Ledger::default());
        assert_eq!(read(app.clone(),&viewer).await["reason"],"workload_not_running");
        {let mut guard=state.store.write().await;guard.schema_version=11;}
        assert_eq!(read(app.clone(),&viewer).await["reason"],"invalid_registry");
        {let mut guard=state.store.write().await;guard.schema_version=STATE_SCHEMA_VERSION;guard.numeric_remap_ledger=None;}
        state.store.write().await.cells.get_mut(&cell_name).unwrap().state=CellState::Running;
        state.store.write().await.cells.get_mut(&cell_name).unwrap().remap_owner=Some("owner".into());
        assert_eq!(read(app.clone(),&viewer).await["reason"],"unsupported_guest_variant");
        state.store.write().await.cells.get_mut(&cell_name).unwrap().remap_owner=None;
        state.store.write().await.cells.get_mut(&cell_name).unwrap().pending_deployments=vec!["other".into()];
        assert_eq!(read(app.clone(),&viewer).await["reason"],"pending_deployment");
        state.store.write().await.cells.get_mut(&cell_name).unwrap().pending_deployments.clear();
        state.store.write().await.cells.get_mut(&cell_name).unwrap().process_identity=None;
        assert_eq!(read(app.clone(),&viewer).await["reason"],"vmm_unverified");
        assert_eq!(seen.load(Ordering::SeqCst),2);
        task.abort();

        // Existing Axum host route, real production TLS builder and Hyper
        // connection adapter, with only disposable loopback and temp keys.
        // This verifies the actual API response framing is accepted by the
        // new strict client; it performs no VM/guest/host mutation.
        let mut tls_cfg=(*state.cfg).clone();
        tls_cfg.api.tls_cert=dir.0.join("strict-fixture-cert.pem");
        tls_cfg.api.tls_key=dir.0.join("strict-fixture-key.pem");
        let (acceptor,fingerprint)=crate::load_or_generate_tls(&tls_cfg).await.unwrap();
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address=listener.local_addr().unwrap();
        let handler=app.clone();
        let serve=tokio::spawn(async move {
            use hyper_util::{rt::{TokioExecutor,TokioIo},server::conn::auto::Builder,service::TowerToHyperService};
            let (stream,_)=listener.accept().await.unwrap();
            let tls=acceptor.accept(stream).await.unwrap();
            Builder::new(TokioExecutor::new()).serve_connection(TokioIo::new(tls),TowerToHyperService::new(handler)).await.unwrap();
        });
        let client=ApiClient::new(&format!("https://{address}"),Some(viewer),None,Some(&fingerprint)).unwrap();
        let observation:serde_json::Value=tokio::time::timeout(std::time::Duration::from_secs(8),
            client.get_strict_json_200(path,4096)).await.unwrap().unwrap();
        assert_eq!(observation,serde_json::json!({"name":"owner","status":"unknown","reason":"vmm_unverified","observation":null}));
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn projects_viewer_no_store_read_only_and_invalid_projection() {
        let dir = TestDir::new();
        let state = fixture_state(&dir);
        let app = build_router(state.clone(), false);
        let (_, viewer) = issue_scoped(app.clone(), "fixture", "viewer", 3600).await;
        let path = "/v1/projects";
        let before = serde_json::to_vec(&*state.store.read().await).unwrap();
        let denied = call(app.clone(), "GET", path, None, "").await;
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(denied.headers()[header::CACHE_CONTROL], "no-store");
        let reply = call(app.clone(), "GET", path, Some(&viewer), "").await;
        assert_eq!(reply.status(), StatusCode::OK);
        assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
        let data = axum::body::to_bytes(reply.into_body(),4096).await.unwrap();
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&data).unwrap(), serde_json::json!({
            "version":1,"groups":[],"pending":[],"retained_volume_owners":[]
        }));
        let mutation = call(app.clone(), "POST", path, Some(&viewer), "{}").await;
        assert!(!mutation.status().is_success());
        assert_eq!(before, serde_json::to_vec(&*state.store.read().await).unwrap());
        state.store.write().await.pending_deployments.insert("bad".into(),
            serde_json::from_value(serde_json::json!({"cell_name":"private-invalid","vmm_identity":null})).unwrap());
        let error = call(app, "GET", path, Some(&viewer), "").await;
        assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(error.headers()[header::CACHE_CONTROL], "no-store");
        let data = axum::body::to_bytes(error.into_body(),4096).await.unwrap();
        assert!(!String::from_utf8_lossy(&data).contains("private-invalid"));
    }

    #[tokio::test]
    async fn security_observation_uses_existing_rate_limit_and_no_store() {
        let dir=TestDir::new();
        let mut state=fixture_state(&dir);
        Arc::make_mut(&mut state.cfg).api.rate_limit_per_min=1;
        let app=build_router(state,false);
        let path="/v1/containers/unknown/security";
        let first=call(app.clone(),"GET",path,None,"").await;
        assert_eq!(first.status(),StatusCode::UNAUTHORIZED);
        assert_eq!(first.headers()[header::CACHE_CONTROL],"no-store");
        let next=call(app,"GET",path,Some("fixture"),"").await;
        assert_eq!(next.status(),StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(next.headers()[header::CACHE_CONTROL],"no-store");
    }

    #[tokio::test]
    async fn volume_observation_registry_fails_closed_without_guest_or_writes() {
        let dir = TestDir::new();
        let state = fixture_state(&dir);
        let req: DeployContainerRequest = serde_json::from_str(
            r#"{"name":"owner","image":"alpine","placement":"isolated","volumes":["claim:/private-target"]}"#).unwrap();
        let decision = ironcell_core::placement::decide_placement(&req, &[], &state.cfg.placement);
        let cell_name = decision.cell_name.clone();
        {
            let mut store = state.store.write().await;
            store.schema_version = VOLUME_STATE_SCHEMA_VERSION;
            store.cells.insert(cell_name.clone(), CellInfo {
                guest_variant: Default::default(), guest_bundle_pin: None, remap_owner: None,
                name: cell_name.clone(), kind: decision.cell_kind, state: CellState::Stopped,
                vcpus: 2, memory_mib: 1024, reserved_memory_mib: 128, disk_gib: 8,
                ip_address: Some("10.77.0.10".into()), socket_path: "private-socket".into(),
                pid: None, process_identity: None, container_count: 1, pending_deployments: vec![],
                volume_owner: Some(req.name.clone()), created_at: Utc::now(), last_error: None,
            });
            store.containers.insert(req.name.clone(), ContainerInfo { publication_scope:None,
                colocation_verified: false,
                runtime_profile: None,
                name: req.name.clone(), image: req.image.clone(), cell_name: cell_name.clone(),
                state:"stopped".into(), ports:vec![], stack:None, memory_mib:128, vcpus:Some(1),
                placement:decision, volumes: req.volumes.clone(), created_at:Utc::now(), last_error:None,
            });
            store.guest_tokens.insert(cell_name.clone(), "private-token".into());
        }
        let app = build_router(state.clone(), false);
        async fn read(app: Router) -> serde_json::Value {
            let response = call(app, "GET", "/v1/containers/owner/volumes", Some("fixture"), "").await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            let bytes = axum::body::to_bytes(response.into_body(), 4096).await.unwrap();
            let text = std::str::from_utf8(&bytes).unwrap();
            assert!(!text.contains("private-") && !text.contains("10.77") && !text.contains("ironcell-vol-"));
            serde_json::from_slice(&bytes).unwrap()
        }
        let before = serde_json::to_vec(&*state.store.read().await).unwrap();
        let observed = read(app.clone()).await;
        assert_eq!(observed, serde_json::json!({"name":"owner","declared_claims":["claim"],"status":"unknown","reason":"workload_not_running"}));
        assert_eq!(before, serde_json::to_vec(&*state.store.read().await).unwrap());
        for version in [VOLUME_STATE_SCHEMA_VERSION, RUNTIME_PROFILE_STATE_SCHEMA_VERSION,
            REMAP_STATE_SCHEMA_VERSION, COLOCATION_STATE_SCHEMA_VERSION, WHOAMI_PROFILE_STATE_SCHEMA_VERSION, REMAP_PROFILE_STATE_SCHEMA_VERSION, CYBERCHEF_PROFILE_STATE_SCHEMA_VERSION,GUEST_ONLY_STATE_SCHEMA_VERSION,NUMERIC_REMAP_STATE_SCHEMA_VERSION] {
            {let mut guard=state.store.write().await;
            guard.schema_version=version;
            guard.numeric_remap_ledger=(version==NUMERIC_REMAP_STATE_SCHEMA_VERSION).then_some(numeric_ledger::Ledger::default());}
            let before = serde_json::to_vec(&*state.store.read().await).unwrap();
            assert_eq!(read(app.clone()).await, observed);
            assert_eq!(before, serde_json::to_vec(&*state.store.read().await).unwrap());
        }
        for version in [0, STATE_SCHEMA_VERSION, NUMERIC_REMAP_STATE_SCHEMA_VERSION + 1, u32::MAX] {
            state.store.write().await.schema_version = version;
            assert_eq!(read(app.clone()).await["reason"], "invalid_registry");
        }
        {let mut guard=state.store.write().await;guard.schema_version=COLOCATION_STATE_SCHEMA_VERSION;guard.numeric_remap_ledger=None;}
        // A named-volume workload must never masquerade as co-location or
        // live remap metadata, even if an inconsistent in-memory marker exists.
        state.store.write().await.containers.get_mut("owner").unwrap().colocation_verified = true;
        assert_eq!(read(app.clone()).await["reason"], "invalid_registry");
        state.store.write().await.containers.get_mut("owner").unwrap().colocation_verified = false;
        state.store.write().await.cells.get_mut(&cell_name).unwrap().remap_owner = Some("owner".into());
        assert_eq!(read(app.clone()).await["reason"], "invalid_registry");
        state.store.write().await.cells.get_mut(&cell_name).unwrap().remap_owner = None;
        {
            let mut store = state.store.write().await;
            let mut ambiguous = store.containers["owner"].clone();
            ambiguous.name = "other".into();
            store.containers.insert("other".into(), ambiguous);
        }
        assert_eq!(read(app.clone()).await["reason"], "invalid_registry");
        state.store.write().await.containers.remove("other");
        let guard = state.mutation_lock.lock().await;
        assert_eq!(read(app.clone()).await["reason"], "node_busy");
        drop(guard);
        {
            let mut store = state.store.write().await;
            store.cells.get_mut(&cell_name).unwrap().state = CellState::Running;
            store.containers.get_mut("owner").unwrap().state = "running".into();
        }
        assert_eq!(read(app.clone()).await["reason"], "vmm_unverified");
        {
            let mut store = state.store.write().await;
            store.pending_deployments.insert("owner".into(), workload_admission::PendingDeployment { publication_scope:None,
                runtime_profile: None,
                cell_name:cell_name.clone(), vmm_identity: None, named_volumes:true, port_intents:vec![],
            });
        }
        assert_eq!(read(app.clone()).await["reason"], "pending_deployment");
        {
            let mut store = state.store.write().await;
            store.pending_deployments.clear();
            store.cells.get_mut(&cell_name).unwrap().volume_owner = Some("other".into());
        }
        assert_eq!(read(app.clone()).await["reason"], "invalid_registry");
        state.store.write().await.containers.get_mut("owner").unwrap().volumes.clear();
        assert_eq!(read(app.clone()).await["status"], "not_declared");
        for (path, status) in [
            ("/v1/containers/missing/volumes", StatusCode::NOT_FOUND),
            ("/v1/containers/BAD_NAME/volumes", StatusCode::BAD_REQUEST),
        ] {
            let response = call(app.clone(), "GET", path, Some("fixture"), "").await;
            assert_eq!(response.status(), status);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        }
        assert!(!state.cfg.state_dir.exists());
    }

    #[tokio::test]
    async fn real_router_scoped_role_matrix_and_durable_revocation() {
        let dir = TestDir::new();
        let state = fixture_state(&dir);
        let app = build_router(state.clone(), false);
        let (viewer_id, viewer) = issue_scoped(app.clone(), "fixture", "viewer", 3600).await;
        let (_, operator) = issue_scoped(app.clone(), "fixture", "operator", 3600).await;
        let (_, admin) = issue_scoped(app.clone(), "fixture", "admin", 3600).await;
        let read_paths = ["/v1/status", "/v1/cells", "/v1/containers", "/v1/ports"];
        for path in read_paths {
            assert_eq!(call(app.clone(), "GET", path, Some(&viewer), "").await.status(), StatusCode::OK);
            assert_eq!(call(app.clone(), "HEAD", path, Some(&viewer), "").await.status(), StatusCode::OK);
        }
        let operator_paths = [
            ("POST", "/v1/cells"), ("POST", "/v1/cells/no-such-cell/start"),
            ("POST", "/v1/cells/no-such-cell/stop"), ("POST", "/v1/containers"),
            ("POST", "/v1/containers/batch"), ("POST", "/v1/containers/no-such-cont/stop"),
            ("POST", "/v1/containers/no-such-cont/start"),
            ("GET", "/v1/containers/no-such-cont/logs"),
            ("GET", "/v1/containers/no-such-cont/volumes"),
        ];
        for (method, path) in operator_paths {
            assert_eq!(call(app.clone(), method, path, Some(&viewer), "{").await.status(), StatusCode::FORBIDDEN);
            let status = call(app.clone(), method, path, Some(&operator), "{").await.status();
            assert!(matches!(status, StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND), "{method} {path}: {status}");
        }
        let credential_path = format!("/v1/auth/credentials/{viewer_id}");
        let admin_paths = [
            ("DELETE", "/v1/cells/no-such-cell"),
            ("DELETE", "/v1/containers/no-such-cont"),
            ("GET", "/v1/audit"), ("GET", "/v1/auth/credentials"),
            ("POST", "/v1/auth/rotate"), ("POST", "/v1/auth/credentials"),
            ("DELETE", credential_path.as_str()),
        ];
        for (method, path) in admin_paths {
            assert_eq!(call(app.clone(), method, path, Some(&viewer), "{").await.status(), StatusCode::FORBIDDEN);
            assert_eq!(call(app.clone(), method, path, Some(&operator), "{").await.status(), StatusCode::FORBIDDEN);
        }
        for (method, path) in [("DELETE", "/v1/cells/no-such-cell"), ("DELETE", "/v1/containers/no-such-cont")] {
            assert_eq!(call(app.clone(), method, path, Some(&admin), "").await.status(), StatusCode::NOT_FOUND);
        }
        assert_eq!(call(app.clone(), "GET", "/v1/audit", Some(&admin), "").await.status(), StatusCode::OK);
        assert_eq!(call(app.clone(), "POST", "/v1/auth/credentials", Some(&admin),
            r#"{"label":"x","role":"admin","ttl_seconds":0}"#).await.status(), StatusCode::BAD_REQUEST);
        let list = call(app.clone(), "GET", "/v1/auth/credentials", Some(&admin), "").await;
        let list_bytes = axum::body::to_bytes(list.into_body(), 1024 * 1024).await.unwrap();
        let list_text = std::str::from_utf8(&list_bytes).unwrap();
        assert!(list_text.contains(&viewer_id));
        assert!(!list_text.contains("sha256") && !list_text.contains(&viewer));

        let path = state.cfg.state_dir.join("credentials.json");
        let stored = std::fs::read_to_string(&path).unwrap();
        assert!(stored.contains(&hash_token(&viewer)));
        assert!(!stored.contains(&viewer) && !stored.contains(&operator) && !stored.contains(&admin));
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        *state.credentials.write().await = CredentialStore::load(&state.cfg).unwrap();
        assert_eq!(call(app.clone(), "GET", "/v1/cells", Some(&viewer), "").await.status(), StatusCode::OK);

        assert_eq!(call(app.clone(), "DELETE", &credential_path, Some(&admin), "").await.status(), StatusCode::NO_CONTENT);
        *state.credentials.write().await = CredentialStore::load(&state.cfg).unwrap();
        assert_eq!(call(app.clone(), "GET", "/v1/cells", Some(&viewer), "").await.status(), StatusCode::UNAUTHORIZED);
        let audit = std::fs::read_to_string(&state.cfg.audit_log_path).unwrap();
        assert!(audit.contains(&format!("credential:{viewer_id}")) && audit.contains("auth.credential.revoke"));
        assert!(!audit.contains(&viewer) && !audit.contains(&operator) && !audit.contains(&admin));
        assert!(state.store.read().await.cells.is_empty());
    }

    #[tokio::test]
    async fn scoped_expiry_and_queued_revocation_deny_requests() {
        let dir = TestDir::new();
        let state = fixture_state(&dir);
        let app = build_router(state.clone(), true);
        let (_, brief) = issue_scoped(app.clone(), "fixture", "viewer", 1).await;
        assert_eq!(call(app.clone(), "GET", "/v1/cells", Some(&brief), "").await.status(), StatusCode::OK);
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        assert_eq!(call(app.clone(), "GET", "/v1/cells", Some(&brief), "").await.status(), StatusCode::UNAUTHORIZED);

        let (operator_id, operator) = issue_scoped(app.clone(), "fixture", "operator", 3600).await;
        let lock = state.mutation_lock.lock().await;
        let revoke_app = app.clone();
        let mut revoking = tokio::spawn(async move {
            call(revoke_app, "DELETE", &format!("/v1/auth/credentials/{operator_id}"), Some("fixture"), "").await
        });
        let wait = std::time::Duration::from_millis(100);
        assert!(tokio::time::timeout(wait, &mut revoking).await.is_err());
        let mut queued = tokio::spawn(async move {
            call(app, "POST", "/v1/cells/no-such-cell/start", Some(&operator), "").await
        });
        assert!(tokio::time::timeout(wait, &mut queued).await.is_err());
        // Tokio's FIFO mutation lock admits the revocation first; the
        // previously authenticated queued operator must be checked again.
        drop(lock);
        assert_eq!(revoking.await.unwrap().status(), StatusCode::NO_CONTENT);
        assert_eq!(queued.await.unwrap().status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn scoped_store_failure_disables_cached_credentials_and_mutations() {
        let dir = TestDir::new();
        let state = fixture_state(&dir);
        let app = build_router(state.clone(), true);
        let (viewer_id, viewer) = issue_scoped(app.clone(), "fixture", "viewer", 3600).await;
        let path = state.cfg.state_dir.join("credentials.json");
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(CredentialStore::load(&state.cfg).is_err());
        assert_eq!(call(app.clone(), "DELETE", &format!("/v1/auth/credentials/{viewer_id}"), Some("fixture"), "").await.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(call(app.clone(), "GET", "/v1/cells", Some(&viewer), "").await.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(call(app.clone(), "GET", "/v1/cells", Some("fixture"), "").await.status(), StatusCode::OK);
        assert_eq!(call(app, "POST", "/v1/cells", Some("fixture"), "{").await.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn scoped_store_rejects_malformed_version_or_public_file() {
        let dir = TestDir::new();
        let state = fixture_state(&dir);
        let path = state.cfg.state_dir.join("credentials.json");
        assert!(CredentialStore::load(&state.cfg).is_ok());
        write_private_file(&path, b"not-json").unwrap();
        assert!(CredentialStore::load(&state.cfg).is_err());
        write_private_file(&path, br#"{"version":99,"records":[]}"#).unwrap();
        assert!(CredentialStore::load(&state.cfg).is_err());
        write_private_file(&path, br#"{"version":1,"records":[]}"#).unwrap();
        assert!(CredentialStore::load(&state.cfg).is_ok());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(CredentialStore::load(&state.cfg).is_err());
    }

    #[tokio::test]
    async fn trusted_unix_bypass_does_not_override_supplied_credential_scope() {
        let dir = TestDir::new();
        let mut state = fixture_state(&dir);
        Arc::make_mut(&mut state.cfg).auth.trust_unix_socket = true;
        let local = build_router(state.clone(), true);
        let remote = build_router(state.clone(), false);
        let (_, viewer) = issue_scoped(local.clone(), "fixture", "viewer", 3600).await;
        assert_eq!(call(local.clone(), "GET", "/v1/auth/credentials", None, "").await.status(), StatusCode::OK);
        assert_eq!(call(local.clone(), "GET", "/v1/auth/credentials", Some(&viewer), "").await.status(), StatusCode::FORBIDDEN);
        assert_eq!(call(local, "GET", "/v1/cells", Some("invalid"), "").await.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(call(remote, "GET", "/v1/cells", None, "").await.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn request_source_limit_is_bounded_and_expires() {
        let now = Instant::now();
        let mut entries = HashMap::new();
        assert!(rate_limit_allows(&mut entries, "existing", now, 1));
        assert!(!rate_limit_allows(&mut entries, "existing", now, 1));
        for n in 1..MAX_RATE_SOURCES {
            assert!(rate_limit_allows(&mut entries, &n.to_string(), now, 1));
        }
        assert!(!rate_limit_allows(&mut entries, "new", now, 1));
        assert_eq!(entries.len(), MAX_RATE_SOURCES);
        assert!(rate_limit_allows(&mut entries, "new", now + RATE_WINDOW, 1));
        assert_eq!(entries.len(), 1);
    }

    #[tokio::test]
    async fn interrupted_launch_fence_survives_reload_and_denies_target_mutations() {
        let _fixture_epoch = CHECKED_PLAN_FIXTURE.lock().await;
        let dir = TestDir::new();
        let mut state = fixture_state(&dir);
        Arc::make_mut(&mut state.cfg).runtime.run_dir=dir.0.join("run");
        let req:DeployContainerRequest=serde_json::from_str(
            r#"{"name":"web-fenced","image":"alpine","placement":"isolated","user":"101:101","ports":[{"host_port":18888,"container_port":8080,"protocol":"tcp"}]}"#).unwrap();
        let decision=ironcell_core::placement::decide_placement(&req,&[],&state.cfg.placement);
        let name=decision.cell_name.clone();
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        Arc::make_mut(&mut state.cfg).runtime.guest_agent_port=listener.local_addr().unwrap().port();
        {
            let mut store=state.store.write().await;
            let cell=CellInfo{guest_variant:Default::default(),guest_bundle_pin:None,remap_owner:None,
                name:name.clone(),kind:decision.cell_kind,state:CellState::Starting,
                vcpus:2,memory_mib:1024,reserved_memory_mib:128,disk_gib:8,
                ip_address:Some("127.0.0.1".into()),socket_path:crate::vmm::cell_socket_path(&state.cfg,&name).display().to_string(),
                pid:None,process_identity:None,container_count:1,pending_deployments:vec![],volume_owner:None,
                created_at:Utc::now(),last_error:None};
            let mut healthy=cell.clone();
            healthy.name="non-fenced".into();healthy.state=CellState::Stopped;
            healthy.container_count=0;healthy.reserved_memory_mib=0;
            healthy.socket_path=crate::vmm::cell_socket_path(&state.cfg,&healthy.name).display().to_string();
            healthy.ip_address=Some("10.77.0.20".into());
            store.cells.insert(healthy.name.clone(),healthy);
            store.guest_tokens.insert("non-fenced".into(),"other-token".into());
            store.cells.insert(name.clone(),cell);
            store.guest_tokens.insert(name.clone(),"private-token".into());
            store.containers.insert(req.name.clone(),ContainerInfo{ publication_scope:None,colocation_verified:false,runtime_profile:None,
                name:req.name.clone(),image:req.image.clone(),cell_name:name.clone(),state:"running".into(),
                ports:req.ports.clone(),volumes:vec![],stack:None,memory_mib:128,vcpus:Some(1),placement:decision,
                created_at:Utc::now(),last_error:None});
            store.port_forwards.push(PortForwardRule{host_port:18888,container_port:8080,protocol:"tcp".into(),
                cell_name:name.clone(),target_ip:"127.0.0.1".into(),container_name:req.name.clone(),active:true});
            store.desired_cells.insert(name.clone());
            store.desired_containers.insert(req.name.clone());
            store.spec_hashes.insert(req.name.clone(),recovery::spec_hash(&req).unwrap());
            store.prepare_recovery(&state.cfg,false);
            assert_eq!(store.cells[&name].state,CellState::RecoveryRequired);
            assert_eq!(store.containers[&req.name].state,"unknown");
            assert!(!store.desired_cells.contains(&name));
            assert!(!store.port_forwards[0].active);
            assert!(store.desired_containers.contains(&req.name));
            assert_eq!(store.cells["non-fenced"].state,CellState::Stopped);
        }
        state.save_state().await.unwrap();
        let saved=AppState::load_state(&state.cfg).unwrap();
        assert!(!saved.port_forwards[0].active);
        let mut direct=saved.cells[&name].clone();
        assert!(start_microvm(&state.cfg,&mut direct,"not-used",false).await.unwrap_err().to_string().contains("operator reconciliation"));
        assert!(stop_microvm(&state.cfg,&mut direct).await.is_err());
        assert_eq!(direct.state,CellState::RecoveryRequired);
        let raw=serde_json::to_value(&saved).unwrap();
        #[derive(serde::Deserialize)]
        #[serde(rename_all="snake_case")]
        enum LegacyCellState {Stopped,Starting,Running,Degraded}
        assert!(serde_json::from_value::<LegacyCellState>(raw["cells"][&name]["state"].clone()).is_err());
        assert_eq!(raw["cells"][&name]["state"],"recovery_required");
        let mut again=saved;
        again.prepare_recovery(&state.cfg,true);
        again.prepare_recovery(&state.cfg,false);
        assert_eq!(again.cells[&name].state,CellState::RecoveryRequired);
        assert!(!again.desired_cells.contains(&name));
        let disk_before=std::fs::read(state.cfg.state_dir.join("state.json")).unwrap();
        let app=build_router(state.clone(),false);
        for (verb,path) in [
            ("POST",format!("/v1/cells/{name}/start")),
            ("POST",format!("/v1/cells/{name}/stop")),
            ("DELETE",format!("/v1/cells/{name}")),
            ("POST",format!("/v1/cells/{name}/snapshots/retained")),
            ("POST",format!("/v1/cells/{name}/snapshots/retained/restore")),
            ("DELETE",format!("/v1/cells/{name}/snapshots/retained")),
            ("POST",format!("/v1/containers/{}/start",req.name)),
            ("POST",format!("/v1/containers/{}/stop",req.name)),
            ("DELETE",format!("/v1/containers/{}",req.name)),
        ] {
            let response=call(app.clone(),verb,&path,Some("fixture"),"{}").await;
            assert_eq!(response.status(),StatusCode::CONFLICT,"{verb} {path}");
        }
        let reapply=call(app.clone(),"POST","/v1/containers",Some("fixture"),&serde_json::to_string(&req).unwrap()).await;
        assert_eq!(reapply.status(),StatusCode::CONFLICT);
        let manifest=serde_json::json!({"containers":[req.clone()]});
        let response=call(app.clone(),"POST","/v1/containers/plan",Some("fixture"),&manifest.to_string()).await;
        assert_eq!(response.status(),StatusCode::OK);
        let plan:ironcell_core::stack_plan::StackPlan=serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(),8192).await.unwrap()).unwrap();
        assert_eq!(plan.entries[0].action,ironcell_core::stack_plan::PlanAction::Conflict);
        let apply=serde_json::json!({"containers":[req.clone()],"plan_digest":plan.plan_digest.unwrap()});
        assert_eq!(call(app.clone(),"POST","/v1/containers/apply",Some("fixture"),&apply.to_string()).await.status(),StatusCode::CONFLICT);
        assert_eq!(call(app.clone(),"GET","/v1/cells",Some("fixture"),"").await.status(),StatusCode::OK);
        assert_eq!(call(app.clone(),"GET",&format!("/v1/containers/{}/logs",req.name),Some("fixture"),"").await.status(),StatusCode::OK);
        let rule=PortForwardRule{host_port:18888,container_port:8080,protocol:"tcp".into(),
            cell_name:name.clone(),target_ip:"127.0.0.1".into(),container_name:req.name.clone(),active:false};
        assert!(publish_workload_port(&state,&rule).await.is_err());
        assert!(tokio::time::timeout(std::time::Duration::from_millis(100),listener.accept()).await.is_err());
        assert_eq!(std::fs::read(state.cfg.state_dir.join("state.json")).unwrap(),disk_before);
        assert!(!state.cfg.runtime.run_dir.exists());
        // Maintenance does not turn the uncertain cell into a safe offline target.
        assert_eq!(call(app.clone(),"POST","/v1/maintenance",Some("fixture"),r#"{"enabled":true}"#).await.status(),StatusCode::OK);
        for (verb,path) in [("POST",format!("/v1/cells/{name}/stop")),
            ("DELETE",format!("/v1/cells/{name}")),("DELETE",format!("/v1/containers/{}",req.name)),
            ("POST",format!("/v1/containers/{}/stop",req.name))] {
            assert_eq!(call(app.clone(),verb,&path,Some("fixture"),"{}").await.status(),StatusCode::CONFLICT);
        }
        assert_eq!(call(app,"DELETE","/v1/cells/non-fenced",Some("fixture"),"").await.status(),StatusCode::OK);
        assert!(state.store.read().await.cells.contains_key(&name));
    }

    #[tokio::test]
    async fn node_capacity_denies_create_and_auto_placement_before_reservation() {
        let dir = TestDir::new();
        let mut state = fixture_state(&dir);
        Arc::make_mut(&mut state.cfg).capacity.max_cells = 0;
        let app = build_router(state.clone(), true);
        let create = call(app.clone(), "POST", "/v1/cells", Some("fixture"),
            r#"{"name":"cap-denied"}"#).await;
        assert_eq!(create.status(), StatusCode::CONFLICT);
        let error = axum::body::to_bytes(create.into_body(), 1024).await.unwrap();
        assert!(String::from_utf8_lossy(&error).contains("node capacity exceeded for cells"));
        let deploy = call(app.clone(), "POST", "/v1/containers", Some("fixture"),
            r#"{"name":"cap-denied","image":"alpine","user":"101:101"}"#).await;
        assert_eq!(deploy.status(), StatusCode::CONFLICT);
        let error = axum::body::to_bytes(deploy.into_body(), 1024).await.unwrap();
        assert!(String::from_utf8_lossy(&error).contains("node capacity exceeded for cells"));
        let invalid = call(app, "POST", "/v1/cells", Some("fixture"),
            r#"{"name":"bad-size","memory_mib":255}"#).await;
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
        let store = state.store.read().await;
        assert!(store.cells.is_empty() && store.guest_tokens.is_empty());
        assert!(store.containers.is_empty() && store.port_forwards.is_empty());
        assert!(!state.cfg.state_dir.exists());
    }

    #[tokio::test]
    async fn serialized_capacity_reservation_survives_failed_boot_and_can_be_reused() {
        let dir = TestDir::new();
        let mut state = fixture_state(&dir);
        let cfg = Arc::make_mut(&mut state.cfg);
        cfg.capacity = ironcell_core::CapacityConfig {
            max_cells: 1, max_vcpus: 2, max_memory_mib: 1024, max_disk_gib: 8,
        };
        // Guarantee that VMM preflight fails before touching runtime files
        // or host networking even on a host with actual KVM available.
        cfg.runtime.cloud_hypervisor_bin = dir.0.join("missing-ch");
        cfg.runtime.guest_kernel = dir.0.join("missing-kernel");
        cfg.runtime.guest_rootfs = dir.0.join("missing-rootfs");
        cfg.runtime.run_dir = dir.0.join("run");
        let app = build_router(state.clone(), true);
        let (a, b) = tokio::join!(
            call(app.clone(), "POST", "/v1/cells", Some("fixture"), r#"{"name":"cap-race-a"}"#),
            call(app.clone(), "POST", "/v1/cells", Some("fixture"), r#"{"name":"cap-race-b"}"#)
        );
        let statuses = [a.status(), b.status()];
        assert!(statuses.contains(&StatusCode::SERVICE_UNAVAILABLE));
        assert!(statuses.contains(&StatusCode::CONFLICT));
        let name = {
            let store = state.store.read().await;
            assert_eq!(store.cells.len(), 1);
            assert_eq!(store.guest_tokens.len(), 1);
            let cell = store.cells.values().next().unwrap();
            assert_eq!(cell.state, CellState::Degraded);
            assert!(cell.pid.is_none());
            assert_eq!((cell.vcpus, cell.memory_mib, cell.disk_gib), (2, 1024, 8));
            cell.name.clone()
        };
        let persisted = AppState::load_state(&state.cfg).unwrap();
        assert_eq!(persisted.cells.len(), 1);
        assert!(persisted.cells.contains_key(&name));
        assert!(!state.cfg.runtime.run_dir.exists());

        // Reboot/reuse at exact capacity proceeds to preflight, not a second reservation.
        let path = format!("/v1/cells/{name}/start");
        let retry = call(app.clone(), "POST", &path, Some("fixture"), "").await;
        assert_eq!(retry.status(), StatusCode::SERVICE_UNAVAILABLE);
        state.store.write().await.cells.get_mut(&name).unwrap().state = CellState::Stopped;
        let named = serde_json::json!({"name":"cap-reuse","image":"alpine","placement":{"named":name},"user":"101:101"}).to_string();
        let reuse = call(app, "POST", "/v1/containers", Some("fixture"), &named).await;
        assert_eq!(reuse.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(state.store.read().await.cells.len(), 1);
        assert_eq!(state.store.read().await.guest_tokens.len(), 1);

        // A cap lowered below existing reservations prevents any new boot or
        // deployment, without mutating persisted data or killing existing cells.
        Arc::make_mut(&mut state.cfg).capacity.max_cells = 0;
        let persisted_path = state.cfg.state_dir.join("state.json");
        let before = std::fs::read(&persisted_path).unwrap();
        let app = build_router(state.clone(), true);
        assert_eq!(call(app.clone(), "POST", &path, Some("fixture"), "").await.status(), StatusCode::CONFLICT);
        assert_eq!(call(app.clone(), "POST", "/v1/containers", Some("fixture"), &named).await.status(), StatusCode::CONFLICT);
        assert_eq!(std::fs::read(&persisted_path).unwrap(), before);
        assert_eq!(state.store.read().await.cells.len(), 1);
        // Stop/delete remain available for reconciliation; failed reservation
        // with no pid/sock/TAP owns only temporary metadata in this test.
        let delete_path = format!("/v1/cells/{name}");
        let deleted = call(app, "DELETE", &delete_path, Some("fixture"), "").await;
        assert_eq!(deleted.status(), StatusCode::OK);
        assert!(state.store.read().await.cells.is_empty());
        assert!(state.store.read().await.guest_tokens.is_empty());
    }

    #[tokio::test]
    async fn secret_file_is_private_on_replacement() {
        let dir = TestDir::new();
        let path = dir.0.join("token");
        write_secret_file(&path, "test-one").await.unwrap();
        write_secret_file(&path, "test-two").await.unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "test-two");
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn missing_state_is_initial_but_corrupt_state_is_not() {
        let dir = TestDir::new();
        let path = dir.0.join("state.json");
        assert_eq!(read_state(&path).unwrap().schema_version, STATE_SCHEMA_VERSION);
        write_private_file(&path, b"not json").unwrap();
        assert!(read_state(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "not json");
    }

    #[test]
    fn missing_state_allows_empty_directory_but_not_retained_or_unsafe_storage() {
        let dir = TestDir::new();
        let state_dir = dir.0.join("state");
        let path = state_dir.join("state.json");
        assert!(read_state(&path).is_ok());
        std::fs::create_dir_all(state_dir.join("vms")).unwrap();
        std::fs::create_dir(state_dir.join("snapshots")).unwrap();
        assert!(read_state(&path).is_ok());
        let retained = state_dir.join("vms/cell");
        std::fs::create_dir(&retained).unwrap();
        assert!(read_state(&path).unwrap_err().to_string().contains("retained VM/snapshot"));
        assert!(!path.exists());
        std::fs::remove_dir(&retained).unwrap();
        std::fs::write(state_dir.join("snapshots/.interrupted"), b"retained").unwrap();
        assert!(read_state(&path).is_err());
        assert!(!path.exists());
        std::fs::remove_file(state_dir.join("snapshots/.interrupted")).unwrap();
        std::fs::remove_dir(state_dir.join("vms")).unwrap();
        std::os::unix::fs::symlink(dir.0.join("nonexistent"), state_dir.join("vms")).unwrap();
        assert!(read_state(&path).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn missing_state_refuses_exact_private_write_temporary_names_without_recovery_side_effects() {
        let dir = TestDir::new();
        let path = dir.0.join("state.json");
        // Lookalikes are not produced by uuid::Uuid::new_v4(). Display is
        // canonical lowercase hyphenated UUIDv4; the generic writer never
        // uses arbitrary .tmp names.
        for name in [
            ".ironcell-not-a-uuid.tmp",
            ".ironcell-00000000-0000-1000-8000-000000000000.tmp",
            ".ironcell-AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA.tmp",
        ] {
            std::fs::write(dir.0.join(name), b"unrelated").unwrap();
        }
        assert!(read_state(&path).is_ok());
        let interrupted = dir.0.join(format!(".ironcell-{}.tmp", uuid::Uuid::new_v4()));
        write_private_file(&interrupted, b"partial-private-write").unwrap();
        let original = std::fs::read(&interrupted).unwrap();
        let error = read_state(&path).unwrap_err();
        assert!(error.to_string().contains("interrupted private-write temporary file"));
        assert!(!path.exists());
        assert_eq!(std::fs::read(&interrupted).unwrap(), original);
        // The name is enough for ambiguity even if the entry is a symlink.
        std::fs::remove_file(&interrupted).unwrap();
        let target = dir.0.join("no-such-target");
        std::os::unix::fs::symlink(&target, &interrupted).unwrap();
        assert!(read_state(&path).is_err());
        assert_eq!(std::fs::read_link(&interrupted).unwrap(), target);
        assert!(!path.exists());

        // With an authoritative state.json present, this narrow missing-state
        // check does not change ordinary reads or delete uncertain temp files.
        write_state(&path, &PersistedState::default()).unwrap();
        assert!(read_state(&path).is_ok());
        assert!(std::fs::symlink_metadata(&interrupted).unwrap().is_symlink());
    }

    #[test]
    fn rejects_nonregular_linked_public_and_oversized_state_without_mutation() {
        use std::os::unix::ffi::OsStrExt;
        let dir = TestDir::new();
        let path = dir.0.join("state.json");
        let other = dir.0.join("other");
        write_state(&other, &PersistedState::default()).unwrap();
        let original = std::fs::read(&other).unwrap();
        std::os::unix::fs::symlink(&other, &path).unwrap();
        assert!(read_state(&path).is_err());
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(dir.0.join("missing"), &path).unwrap();
        assert!(read_state(&path).is_err());
        std::fs::remove_file(&path).unwrap();
        std::fs::hard_link(&other, &path).unwrap();
        assert!(read_state(&path).is_err());
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(read_state(&path).is_err());
        std::fs::remove_dir(&path).unwrap();
        let fifo = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: fifo is a valid NUL-terminated path in the disposable fixture.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(read_state(&path).is_err());
        std::fs::remove_file(&path).unwrap();

        write_state(&path, &PersistedState::default()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_state(&path).is_err());
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o644);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert!(read_state(&path).is_ok());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        // Sparse logical file; no 64 MiB buffer or data allocation required.
        file.set_len(MAX_PERSISTED_STATE_BYTES as u64 + 1).unwrap();
        assert!(read_state(&path).unwrap_err().to_string().contains("64 MiB"));
        assert_eq!(file.metadata().unwrap().len(), MAX_PERSISTED_STATE_BYTES as u64 + 1);
        assert_eq!(std::fs::read(&other).unwrap(), original);
    }

    #[test]
    fn write_bound_preserves_existing_complete_state() {
        let dir = TestDir::new();
        let path = dir.0.join("state.json");
        let state = PersistedState::default();
        write_state(&path, &state).unwrap();
        let original = std::fs::read(&path).unwrap();
        assert!(write_state_with_limit(&path, &state, original.len() - 1).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 1);
        write_state_with_limit(&path, &state, original.len()).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), original);
    }

    #[test]
    fn legacy_state_migrates_and_unknown_schema_is_rejected() {
        let dir = TestDir::new();
        let path = dir.0.join("state.json");
        write_private_file(&path, br#"{"cells":{},"containers":{},"port_forwards":[],"guest_tokens":{}}"#).unwrap();
        let mut state = read_state(&path).unwrap();
        assert_eq!(state.schema_version, 1);
        state.schema_version = 999;
        assert!(write_state(&path, &state).is_err());
        assert_eq!(read_state(&path).unwrap().schema_version,STATE_SCHEMA_VERSION);
        write_private_file(&path,&serde_json::to_vec(&state).unwrap()).unwrap();
        assert!(read_state(&path).is_err());
    }

    #[tokio::test]
    async fn sealed_populated_runtime_save_fails_closed_and_preserves_existing_bytes(){
        let dir=TestDir::new();
        let state=fixture_state(&dir);
        state.save_state().await.unwrap();
        let path=state.cfg.state_dir.join("state.json");
        let before=std::fs::read(&path).unwrap();
        *state.store.write().await=sealed_ledger::reserved_fixture();
        assert!(state.save_state().await.is_err());
        assert!(state.persistence_failed.load(Ordering::Acquire));
        assert_eq!(std::fs::read(&path).unwrap(),before);
        assert_eq!(AppState::load_state(&state.cfg).unwrap().schema_version,STATE_SCHEMA_VERSION);
    }

    #[tokio::test]
    async fn numeric_populated_runtime_save_fails_closed_and_preserves_existing_bytes(){
        let dir=TestDir::new();
        let state=fixture_state(&dir);
        state.save_state().await.unwrap();
        let path=state.cfg.state_dir.join("state.json");
        let before=std::fs::read(&path).unwrap();
        *state.store.write().await=numeric_ledger::reserved_fixture();
        assert!(state.save_state().await.is_err());
        assert!(state.persistence_failed.load(Ordering::Acquire));
        assert_eq!(std::fs::read(&path).unwrap(),before);
        assert_eq!(AppState::load_state(&state.cfg).unwrap().schema_version,STATE_SCHEMA_VERSION);
    }

    #[test]
    fn inert_schema10_exact_empty_marker_and_canonical_parser() {
        let dir=TestDir::new();
        let path=dir.0.join("state.json");
        for version in [1,2,3,4,5,6,7,8,9] {
            let state=PersistedState{schema_version:version,..Default::default()};
            write_state(&path,&state).unwrap();
            let wire=std::fs::read(&path).unwrap();
            assert!(serde_json::from_slice::<serde_json::Value>(&wire).unwrap().get("numeric_remap_ledger").is_none());
            assert_eq!(read_state(&path).unwrap().schema_version,version);
            let mut raw=serde_json::from_slice::<serde_json::Value>(&wire).unwrap();
            // The old reader still accepts unknown ordinary metadata and
            // retains documented legacy behavior, without a new marker.
            raw["legacy_unknown_fixture"]=true.into();
            write_private_file(&path,&serde_json::to_vec(&raw).unwrap()).unwrap();
            assert_eq!(read_state(&path).unwrap().schema_version,version);
            for marker in [serde_json::json!({}),serde_json::Value::Null] {
                raw["numeric_remap_ledger"]=marker;
                write_private_file(&path,&serde_json::to_vec(&raw).unwrap()).unwrap();
                assert!(read_state(&path).is_err());
            }
        }
        let mut state=PersistedState{schema_version:NUMERIC_REMAP_STATE_SCHEMA_VERSION,
            numeric_remap_ledger:Some(numeric_ledger::Ledger::default()),..Default::default()};
        state.guest_tokens.insert("fixture".into(),"synthetic".into());
        state.desired_cells.insert("fixture".into());
        write_state(&path,&state).unwrap();
        let original=std::fs::read(&path).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode()&0o777,0o600);
        let canonical=serde_json::to_value(&state).unwrap();
        let compact=serde_json::to_string(&canonical).unwrap();
        // Object-key order and whitespace are irrelevant.
        write_private_file(&path,compact.as_bytes()).unwrap();
        assert_eq!(serde_json::to_value(read_state(&path).unwrap()).unwrap(),canonical);
        for bad in [
            compact.replace("\"numeric_remap_ledger\":{}", "\"numeric_remap_ledger\":null"),
            compact.replace("\"numeric_remap_ledger\":{}", "\"numeric_remap_ledger\":[]"),
            compact.replace("\"numeric_remap_ledger\":{}", "\"numeric_remap_ledger\":{\"owner\":{}}"),
            compact.replace("\"numeric_remap_ledger\":{}", "\"numeric_remap_ledger\":{},\"numeric_remap_ledger\":{}"),
            compact.replace("\"numeric_remap_ledger\":{},",""),
            compact.replace("\"schema_version\":10","\"schema_version\":11"),
            compact.replace("\"schema_version\":10","\"schema_version\":9"),
            compact.replace("\"schema_version\":10","\"schema_version\":10,\"foreign\":{}"),
            compact.replace("\"fixture\":\"synthetic\"","\"fixture\":\"synthetic\",\"fixture\":\"synthetic\""),
            compact.replace("\"desired_cells\":[\"fixture\"]","\"desired_cells\":[\"fixture\",\"fixture\"]"),
        ]{
            assert_ne!(bad,compact,"fixture modification must be effective");
            write_private_file(&path,bad.as_bytes()).unwrap();
            let before=std::fs::read(&path).unwrap();
            assert!(read_state(&path).is_err(),"accepted malformed synthetic state");
            assert_eq!(std::fs::read(&path).unwrap(),before);
        }
        write_private_file(&path,&original).unwrap();
        let mut bad=read_state(&path).unwrap();
        bad.schema_version=9;
        assert!(write_state(&path,&bad).is_err());
        bad.schema_version=10;bad.numeric_remap_ledger=None;
        assert!(write_state(&path,&bad).is_err());
        bad.schema_version=11;
        assert!(write_state(&path,&bad).is_err());
        assert_eq!(std::fs::read(&path).unwrap(),original);
        assert!(write_state_with_limit(&path,&state,original.len()-1).is_err());
        assert_eq!(std::fs::read(&path).unwrap(),original);
        write_state(&path,&state).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(),original);
        let cfg=Config{state_dir:dir.0.clone(),..Config::default()};
        let loaded=AppState::load_state(&cfg).unwrap();
        assert_eq!(loaded.schema_version,10);
        assert_eq!(std::fs::read(&path).unwrap(),original);
    }

    #[test]
    fn inert_schema10_preserves_real_mixed_profile_and_guest_only_registry() {
        use ironcell_core::{GuestVariant,GuestBundlePin,RuntimeProfile,PublicationScope};
        let dir=TestDir::new();
        let path=dir.0.join("state.json");
        let mut state=PersistedState{schema_version:9,..Default::default()};
        let mut add=|name:&str,index:u8,profile:Option<RuntimeProfile>,guest_only:bool,colocated:bool|{
            let spec=profile.map(RuntimeProfile::spec);
            let image=spec.as_ref().map_or("docker.io/library/busybox:1",|s|s.image);
            let memory=spec.as_ref().map_or(128,|s|s.memory_mib);
            let cpu=spec.as_ref().map_or(1,|s|s.vcpus);
            let req:DeployContainerRequest=serde_json::from_value(serde_json::json!({
                "name":name,"image":image,"placement":"isolated","vcpus":cpu,"memory_mib":memory
            })).unwrap();
            let mut decision=ironcell_core::placement::decide_placement(&req,&[],&Config::default().placement);
            if colocated{decision.cell_kind=ironcell_core::CellKind::Shared;}
            let key=decision.cell_name.clone();
            let remap=profile==Some(RuntimeProfile::HttpEchoRemapV1);
            let ports=if guest_only{vec![ironcell_core::PortMapping{host_port:5230,container_port:5230,protocol:"tcp".into()}]}else{vec![]};
            let volumes=if guest_only{vec!["data:/var/opt/memos".into()]}else{vec![]};
            state.cells.insert(key.clone(),CellInfo{
                guest_variant:if remap{GuestVariant::WorkloadRootRemapV1}else{GuestVariant::Standard},
                guest_bundle_pin:remap.then(||GuestBundlePin{manifest_sha256:"a".repeat(64),kernel_sha256:"b".repeat(64),rootfs_sha256:"c".repeat(64)}),
                remap_owner:remap.then(||name.into()),name:key.clone(),kind:decision.cell_kind,
                state:CellState::Stopped,vcpus:2,memory_mib:1024,reserved_memory_mib:memory,disk_gib:8,
                ip_address:Some(format!("10.77.0.{index}")),socket_path:"unused".into(),pid:None,process_identity:None,
                container_count:1,pending_deployments:vec![],volume_owner:guest_only.then(||name.into()),created_at:Utc::now(),last_error:None
            });
            state.containers.insert(name.into(),ContainerInfo{
                publication_scope:guest_only.then_some(PublicationScope::GuestOnly), runtime_profile:profile,
                colocation_verified:colocated,name:name.into(),image:image.into(),cell_name:key.clone(),state:"stopped".into(),
                ports,volumes,stack:None,memory_mib:memory,vcpus:Some(cpu),placement:decision,created_at:Utc::now(),last_error:None
            });
            if guest_only{state.guest_only_owners.insert(key,name.into());}
            if remap{state.remap_container_ids.insert(name.into(),"d".repeat(64));}
            state.spec_hashes.insert(name.into(),recovery::spec_hash(&req).unwrap());
        };
        add("nginx",10,Some(RuntimeProfile::NginxReadonlyV1),false,false);
        add("whoami",11,Some(RuntimeProfile::WhoamiReadonlyV1),false,false);
        add("echo",12,Some(RuntimeProfile::HttpEchoRemapV1),false,false);
        add("cyberchef",13,Some(RuntimeProfile::CyberchefReadonlyV1),false,false);
        add("memos",14,None,true,false);
        add("shared",15,None,false,true);
        write_state(&path,&state).unwrap();
        let old=std::fs::read(&path).unwrap();
        let cfg=Config{state_dir:dir.0.clone(),..Config::default()};
        let mut state=AppState::load_state(&cfg).unwrap();
        assert_eq!(state.schema_version,9);
        assert_eq!(std::fs::read(&path).unwrap(),old);
        // Explicit synthetic fixture only: there is no production promotion.
        state.schema_version=10;
        state.numeric_remap_ledger=Some(numeric_ledger::Ledger::default());
        write_state(&path,&state).unwrap();
        let canonical=serde_json::to_value(&state).unwrap();
        let loaded=AppState::load_state(&cfg).unwrap();
        assert_eq!(serde_json::to_value(&loaded).unwrap(),canonical);
        let original=std::fs::read(&path).unwrap();
        assert_eq!(loaded.guest_only_owners.len(),1);
        assert_eq!(loaded.remap_container_ids.len(),1);
        assert_eq!(loaded.containers.len(),6);
        for version in [1,2,3,4,5,6,7,8,9] {
            let mut bad=read_state(&path).unwrap();bad.schema_version=version;
            assert!(write_state(&path,&bad).is_err());
        }
        let raw=serde_json::to_string(&canonical).unwrap();
        let bad=raw.replacen("\"guest_variant\":\"workload_root_remap_v1\"","\"guest_variant\":\"numeric_remap_v1\"",1);
        assert_ne!(bad,raw);
        write_private_file(&path,bad.as_bytes()).unwrap();
        assert!(read_state(&path).is_err());
        let bad=raw.replacen("\"guest_variant\":\"workload_root_remap_v1\"","\"guest_variant\":\"workload_root_remap_v1\",\"numeric_owner\":\"echo\"",1);
        assert_ne!(bad,raw);
        write_private_file(&path,bad.as_bytes()).unwrap();
        assert!(read_state(&path).is_err());
        write_private_file(&path,&original).unwrap();
        write_state(&path,&loaded).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(),original);
        // Explicit fixture only; no automatic schema11 migration. All old
        // typed profiles, guest-only volume and shared marker coexist.
        let mut sealed=loaded;
        sealed.schema_version=SEALED_NUMERIC_STATE_SCHEMA_VERSION;
        sealed.sealed_numeric_echo_ledger=Some(sealed_ledger::Ledger::default());
        write_state(&path,&sealed).unwrap();
        let before=std::fs::read(&path).unwrap();
        let roundtrip=AppState::load_state(&cfg).unwrap();
        assert_eq!(serde_json::to_value(&roundtrip).unwrap(),serde_json::to_value(&sealed).unwrap());
        assert_eq!(std::fs::read(&path).unwrap(),before);
    }

    #[test]
    fn atomic_replacement_is_private_and_complete() {
        let dir = TestDir::new();
        let path = dir.0.join("state.json");
        let mut state = PersistedState::default();
        state.guest_tokens.insert("cell".into(), "fixture".into());
        write_state(&path, &state).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(read_state(&path).unwrap().guest_tokens["cell"], "fixture");
        state.guest_tokens.clear();
        write_state(&path, &state).unwrap();
        assert!(read_state(&path).unwrap().guest_tokens.is_empty());
        assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 1);
    }

    #[test]
    fn impossible_destination_returns_error_and_cleans_temporary_file() {
        let dir = TestDir::new();
        let path = dir.0.join("state.json");
        std::fs::create_dir(&path).unwrap();
        assert!(write_state(&path, &PersistedState::default()).is_err());
        assert!(path.is_dir());
        assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 1);
    }
}

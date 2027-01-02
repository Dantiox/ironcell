// SPDX-License-Identifier: AGPL-3.0-only
//! Durable admission guard around the external guest container creation.
use super::{json_err, meta_of, AppState, PersistedState};
use axum::{
    extract::Request,
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use ironcell_client::ApiClient;
use ironcell_core::{
    validate_container_name, workload_capacity::WorkloadUsage, AuditEvent, AuditOutcome, CellInfo,
    CellState, DeployContainerRequest, GuestContainerSummary, GuestRunRequest, PortForwardRule, ProcessIdentity,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::time::Duration;

pub(super) const MAX_PENDING_PORT_INTENTS: usize = 128;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(super) struct PendingDeployment {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) publication_scope:Option<ironcell_core::PublicationScope>,
    pub(super) cell_name: String,
    /// Needed to distinguish a verified new guest from the guest that may
    /// still be completing an ambiguous creation request.
    pub(super) vmm_identity: Option<ProcessIdentity>,
    /// Exact managed DNAT identities that may be published after the guest
    /// POST. Older pending records lack them; startup replaces the managed
    /// firewall baseline before admitting requests from that legacy state.
    #[serde(default)]
    pub(super) port_intents: Vec<PortForwardRule>,
    /// Volume intent must have a matching durable cell owner pin.
    #[serde(default)]
    pub(super) named_volumes: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) runtime_profile: Option<ironcell_core::RuntimeProfile>,

}

/// A surviving volume-bearing VM is data-bearing even with zero registered
/// workloads. Never admit another logical workload to its guest boundary.
pub(super) fn check_volume_owner(cell: &CellInfo, name: &str) -> Result<(), (StatusCode, String)> {
    if let Some(owner) = &cell.volume_owner {
        if owner != name || validate_container_name(owner).is_err() || cell.kind != ironcell_core::CellKind::Isolated {
            return Err((StatusCode::CONFLICT, "selected cell retains named-volume data for a different or uncertain workload owner".into()));
        }
    }
    Ok(())
}

pub(super) fn check_existing(
    store: &PersistedState,
    cell: &CellInfo,
    memory_mib: u64,
    vcpus: u32,
    max_shared: usize,
) -> Result<WorkloadUsage, (StatusCode, String)> {
    if !cell.guest_variant.is_standard() { return Err((StatusCode::CONFLICT,"cell is reserved for remapped workload isolation; ordinary admission forbidden".into())); }
    if let Some((name, _)) = store
        .pending_deployments
        .iter()
        .find(|(_, pending)| pending.cell_name == cell.name)
    {
        return Err((StatusCode::CONFLICT, format!("cell has unfinished deployment '{name}'; explicitly reconcile before new admission")));
    }
    if cell.kind!=ironcell_core::CellKind::Isolated && store.containers.values().any(|item|item.cell_name==cell.name && !item.colocation_verified){
        return Err((StatusCode::CONFLICT,"cell contains legacy or unverified co-residents; no new co-location".into()));
    }
    WorkloadUsage::from_records(
        store
            .containers
            .values()
            .filter(|record| record.cell_name == cell.name),
    )
    .and_then(|usage| usage.admit_existing(cell, memory_mib, vcpus, max_shared))
    .map_err(|e| (StatusCode::CONFLICT, e.to_string()))
}

/// Old guest serde ignores unknown request fields. Never send a volume
/// claim until the guest explicitly advertises this exact capability.
pub(super) async fn require_named_volumes(client: &ApiClient) -> Result<(), (StatusCode, String)> {
    let health = tokio::time::timeout(
        Duration::from_secs(5),
        client.request_with_response_limit::<(), serde_json::Value>("GET", "/guest/v1/health", None, 64 * 1024),
    ).await.ok().and_then(Result::ok).ok_or((
        StatusCode::BAD_GATEWAY, "guest named-volume capability unavailable".into(),
    ))?;
    if health["named_volume_mounts"] != ironcell_core::volumes::NAMED_VOLUME_CAPABILITY {
        return Err((StatusCode::SERVICE_UNAVAILABLE, "guest does not support verified named volumes; use an upgraded guest before deploying".into()));
    }
    Ok(())
}

async fn inventory(client: &ApiClient, new_deploy: bool, profile: Option<ironcell_core::RuntimeProfile>) -> Result<Vec<GuestContainerSummary>, (StatusCode, String)> {
    // Older guests may silently turn malformed Podman output into an empty
    // array. Require the admission-inventory capability before trusting it.
    let health = tokio::time::timeout(
        Duration::from_secs(5),
        client.request_with_response_limit::<(), serde_json::Value>(
            "GET",
            "/guest/v1/health",
            None,
            64 * 1024,
        ),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .ok_or((
        StatusCode::BAD_GATEWAY,
        "guest admission inventory health unavailable".into(),
    ))?;
    if health["admission_inventory"] != 1 {
        return Err((StatusCode::SERVICE_UNAVAILABLE, "guest does not support verified admission inventory; update/recreate guest before new deployment".into()));
    }
    if new_deploy && health["minimal_capabilities"] != ironcell_core::MINIMAL_CAPABILITIES_VERSION {
        return Err((StatusCode::SERVICE_UNAVAILABLE, "guest does not support verified minimal capability defaults; update/recreate guest before new deployment".into()));
    }
    if new_deploy && health["fixed_pids_limit"] != ironcell_core::FIXED_WORKLOAD_PIDS_LIMIT {
        return Err((StatusCode::SERVICE_UNAVAILABLE, "guest does not support the fixed workload PID limit; update/recreate guest before new deployment".into()));
    }
    if new_deploy && health["managed_image_volume_policy"] != 1 {
        return Err((StatusCode::SERVICE_UNAVAILABLE,"guest does not support managed image volume policy; update/recreate guest before new deployment".into()));
    }
    if new_deploy && health["vendor_seccomp_policy"] != ironcell_core::VENDOR_SECCOMP_POLICY_VERSION {
        return Err((StatusCode::SERVICE_UNAVAILABLE, "guest does not support the fixed vendor seccomp policy; update/recreate guest before new deployment".into()));
    }
    if new_deploy && health["explicit_identity_policy"] != ironcell_core::EXPLICIT_IDENTITY_POLICY_VERSION {
        return Err((StatusCode::SERVICE_UNAVAILABLE, "guest does not support explicit workload identity policy; update/recreate guest before new deployment".into()));
    }
    if let Some(profile)=profile.filter(|_|new_deploy) {
        let spec=profile.spec();
        if health[spec.health_key]!=spec.health_version {
            return Err((StatusCode::SERVICE_UNAVAILABLE,format!("guest does not support {}; use an upgraded guest before deploying",spec.name)));
        }
    }
    if new_deploy && if profile==Some(ironcell_core::RuntimeProfile::HttpEchoRemapV1){health["guest_variant"]!="workload_root_remap_v1"}else{!health["guest_variant"].is_null()} {
        return Err((StatusCode::SERVICE_UNAVAILABLE,"guest variant does not match workload profile".into()));
    }
    let records = tokio::time::timeout(
        Duration::from_secs(10),
        client.request_with_response_limit::<(), Vec<GuestContainerSummary>>(
            "GET",
            "/guest/v1/containers",
            None,
            1024 * 1024,
        ),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .ok_or((
        StatusCode::BAD_GATEWAY,
        "guest admission inventory unavailable".into(),
    ))?;
    let mut seen = BTreeSet::new();
    if records.iter().any(|record| {
        validate_container_name(&record.name).is_err()
            || record.status.is_empty()
            || !seen.insert(record.name.as_str())
    }) {
        return Err((
            StatusCode::BAD_GATEWAY,
            "guest inventory contains malformed or duplicate workload identity".into(),
        ));
    }
    Ok(records)
}

/// Fetch independent bounded authenticated evidence; never propagate guest output.
pub(super) async fn remap_proof(client:&ApiClient,name:&str)->Result<ironcell_core::RemapEvidence,(StatusCode,String)>{
    validate_container_name(name).map_err(|_|(StatusCode::BAD_REQUEST,"invalid remap workload name".into()))?;
    tokio::time::timeout(Duration::from_secs(10),client.request_with_response_limit::<(),ironcell_core::RemapEvidence>(
        "GET",&format!("/guest/v1/containers/{name}/remap-proof"),None,4096))
        .await.ok().and_then(Result::ok).filter(ironcell_core::RemapEvidence::valid)
        .ok_or((StatusCode::BAD_GATEWAY,"remap evidence unavailable or invalid; admission retained".into()))
}

const GUEST_DEPLOY_TIMEOUT: Duration = Duration::from_secs(180);
#[cfg(test)]
tokio::task_local! { static TEST_GUEST_DEPLOY_TIMEOUT: Duration; }

pub(super) async fn create_guest_workload(
    client: &ApiClient,
    request: &GuestRunRequest,
) -> Result<GuestContainerSummary, (StatusCode, String)> {
    let deadline = GUEST_DEPLOY_TIMEOUT;
    #[cfg(test)]
    let deadline = TEST_GUEST_DEPLOY_TIMEOUT
        .try_with(|v| *v)
        .unwrap_or(deadline);
    // Expiration cancels the HTTP wait, not necessarily the guest's Podman
    // operation; keep the already durable reservation in either case.
    tokio::time::timeout(
        deadline,
        client.request_with_response_limit(
            "POST",
            "/guest/v1/containers",
            Some(request),
            1024 * 1024,
        ),
    )
    .await
    .map_err(|_| {
        #[cfg(debug_assertions)]
        let _=std::io::Write::write_all(&mut std::io::stderr(),b"IronCell host admission failed at guest-post-timeout\n");
        (
            StatusCode::GATEWAY_TIMEOUT,
            "guest deployment timed out; pending admission retained, explicitly delete this workload to reconcile".into(),
        )
    })?
    .map_err(|e| {
        #[cfg(debug_assertions)]
        {
            let marker:&[u8]=if e.downcast_ref::<ironcell_client::ApiHttpError>().is_some() {
                b"IronCell host admission failed at guest-post-http\n"
            } else if e.downcast_ref::<serde_json::Error>().is_some() {
                b"IronCell host admission failed at guest-post-invalid-receipt\n"
            } else {
                b"IronCell host admission failed at guest-post-transport-or-framing\n"
            };
            let _=std::io::Write::write_all(&mut std::io::stderr(),marker);
        }
        (
            StatusCode::BAD_GATEWAY,
            format!("{e}; pending admission retained, explicitly delete this workload to reconcile"),
        )
    })
}

fn validate_inventory<'a>(
    records: &[GuestContainerSummary],
    known: impl IntoIterator<Item = &'a str>,
    new_name: &str,
) -> Result<(), (StatusCode, String)> {
    let known: BTreeSet<_> = known.into_iter().collect();
    let mut seen = BTreeSet::new();
    for record in records {
        if validate_container_name(&record.name).is_err() || !seen.insert(record.name.as_str()) {
            return Err((
                StatusCode::BAD_GATEWAY,
                "guest inventory contains malformed or duplicate workload identity".into(),
            ));
        }
        if record.name == new_name {
            return Err((
                StatusCode::CONFLICT,
                "guest already has this untracked workload name; refuse to overwrite".into(),
            ));
        }
        // Inactive, untracked legacy leftovers consume disk but are not
        // granted CPU/memory by the host agent. Any active or uncertain
        // untracked workload blocks new co-location instead of undercounting.
        if !known.contains(record.name.as_str())
            && !matches!(
                record.status.as_str(),
                "configured" | "created" | "exited" | "stopped"
            )
        {
            return Err((StatusCode::CONFLICT, "guest has an unrecorded active or uncertain workload; reconcile cell before new admission".into()));
        }
    }
    Ok(())
}

pub(super) async fn reserve(
    state: &AppState,
    cell: &CellInfo,
    client: &ApiClient,
    request: &DeployContainerRequest,
    port_intents: &[PortForwardRule],
) -> Result<WorkloadUsage, (StatusCode, String)> {
    let name = request.name.as_str();
    let memory_mib = request.memory_mib.unwrap_or(128);
    let vcpus = request.vcpus.unwrap_or(1);
    let named_volumes = !request.volumes.is_empty();
    if port_intents.len() > MAX_PENDING_PORT_INTENTS {
        return Err((StatusCode::BAD_REQUEST, "too many port publication intents".into()));
    }
    let records = inventory(client, true, request.runtime_profile).await?;
    let projected = {
        let mut store = state.store.write().await;
        let current_cell = store.cells.get(&cell.name).ok_or((StatusCode::CONFLICT, "selected cell no longer exists".into()))?;
        check_volume_owner(current_cell, name)?;
        super::check_guest_only_owner(&store,current_cell,name,request.publication_scope)?;
        if let Some(profile)=request.runtime_profile.filter(|_|current_cell.kind!=ironcell_core::CellKind::Isolated
            || current_cell.volume_owner.is_some() || !records.is_empty()
            || store.containers.values().any(|item|item.cell_name==cell.name)) {
            return Err((StatusCode::CONFLICT,format!("{} requires an empty fresh isolated guest",profile.spec().name)));
        }

        let colocated=current_cell.kind!=ironcell_core::CellKind::Isolated;
        if !colocated && !records.is_empty(){
            return Err((StatusCode::CONFLICT,"new isolated workload requires empty guest container inventory; reconcile retained workloads".into()));
        }
        if ironcell_core::validate::compatibility_identity(request.identity_policy)
            && (current_cell.kind != ironcell_core::CellKind::Isolated || !records.is_empty()
                || store.containers.values().any(|item| item.cell_name == cell.name)
                || store.pending_deployments.values().any(|item| item.cell_name == cell.name)
                || !current_cell.pending_deployments.is_empty()) {
            return Err((StatusCode::CONFLICT, "acknowledged USER compatibility requires an empty dedicated guest; reconcile inventory before deployment".into()));
        }

        if named_volumes && current_cell.kind != ironcell_core::CellKind::Isolated {
            return Err((StatusCode::CONFLICT, "named volumes require an isolated cell".into()));
        }
        let projected = if request.runtime_profile==Some(ironcell_core::RuntimeProfile::HttpEchoRemapV1) {
            if current_cell.guest_variant.is_standard() || current_cell.remap_owner.as_deref()!=Some(name)
                || !super::schema_allows_active_remap(store.schema_version) || current_cell.guest_bundle_pin.is_none()
                || store.pending_deployments.values().any(|item|item.cell_name==cell.name) {
                return Err((StatusCode::CONFLICT,"remap reservation does not match exact owner and variant".into()));
            }
            WorkloadUsage::from_records(store.containers.values().filter(|item|item.cell_name==cell.name))
                .and_then(|usage|usage.admit_existing(current_cell,memory_mib,vcpus,state.cfg.placement.shared_max_containers))
                .map_err(|e|(StatusCode::CONFLICT,e.to_string()))?
        } else {check_existing(
            &store,
            current_cell,
            memory_mib,
            vcpus,
            state.cfg.placement.shared_max_containers,
        )?};
        validate_inventory(
            &records,
            store
                .containers
                .values()
                .filter(|record| record.cell_name == cell.name)
                .map(|record| record.name.as_str()),
            name,
        )?;
        if store.containers.contains_key(name) || store.pending_deployments.contains_key(name) {
            return Err((
                StatusCode::CONFLICT,
                "workload name already reserved".into(),
            ));
        }
        // Persist ownership before any guest volume creation, even when
        // the subsequent HTTP operation fails or is ambiguous.
        if named_volumes {
            // Old daemons deserialize v1 and discard these new fields.
            // Persist v2 in the very same pre-POST transaction as the
            // owner pin; the fence survives deletion and reconciliation.
            store.schema_version = store.schema_version.max(super::VOLUME_STATE_SCHEMA_VERSION);
            store.cells.get_mut(&cell.name).expect("checked above").volume_owner = Some(name.into());
        }
        if colocated {
            if records.iter().any(|record|!store.containers.get(&record.name).is_some_and(|item|item.cell_name==cell.name && item.colocation_verified)){
                return Err((StatusCode::CONFLICT,"guest has untracked or unverified co-resident storage; reconcile before new co-location".into()));
            }
            // Fence pre-POST, including ambiguous results and cancellation.
            store.schema_version=store.schema_version.max(super::COLOCATION_STATE_SCHEMA_VERSION);
        }
        if let Some(profile)=request.runtime_profile {
            let floor=match profile{
                ironcell_core::RuntimeProfile::NginxReadonlyV1=>super::RUNTIME_PROFILE_STATE_SCHEMA_VERSION,
                ironcell_core::RuntimeProfile::WhoamiReadonlyV1=>super::WHOAMI_PROFILE_STATE_SCHEMA_VERSION,
                ironcell_core::RuntimeProfile::HttpEchoRemapV1=>super::REMAP_PROFILE_STATE_SCHEMA_VERSION,
                ironcell_core::RuntimeProfile::CyberchefReadonlyV1=>super::CYBERCHEF_PROFILE_STATE_SCHEMA_VERSION,
            };
            store.schema_version=store.schema_version.max(floor);
        }
        if request.publication_scope.is_some(){
            if !port_intents.is_empty(){return Err((StatusCode::CONFLICT,"guest-only publication cannot reserve host DNAT".into()));}
            store.schema_version=store.schema_version.max(super::GUEST_ONLY_STATE_SCHEMA_VERSION);
            store.guest_only_owners.insert(cell.name.clone(),name.into());
        }
        store.pending_deployments.insert(
            name.into(),
            PendingDeployment { publication_scope:request.publication_scope,
                cell_name: cell.name.clone(),
                vmm_identity: cell.process_identity.clone(),
                port_intents: port_intents.to_vec(),
                named_volumes,
                runtime_profile: request.runtime_profile,
            },
        );
        projected
    };
    // Persist before the asynchronous side effect. A failed durable write
    // disables mutations and no guest POST is attempted.
    state.save_state().await?;
    Ok(projected)
}

fn verified_new_vmm(pending: &PendingDeployment, cell: &CellInfo) -> bool {
    match (&pending.vmm_identity, &cell.process_identity) {
        (Some(old), Some(current)) => old != current,
        _ => false,
    }
}

/// Explicit Admin DELETE of a pending workload is the recovery action; no
/// automatic removal of pre-existing guest data is attempted.
pub(super) async fn cleanup_pending(state: &AppState, name: &str, req: Request) -> Response {
    let meta = meta_of(req.extensions());
    let result = cleanup_pending_checked(state, name).await;
    state
        .audit
        .record(&AuditEvent::new(
            &meta.request_id,
            &meta.actor,
            &meta.source,
            "container.pending_delete",
            name,
            if result.is_ok() {
                AuditOutcome::Success
            } else {
                AuditOutcome::Failure
            },
            None,
        ))
        .await;
    match result {
        Ok(()) => {
            Json(serde_json::json!({"status":"deleted","name":name,"pending":true})).into_response()
        }
        Err((code, message)) => json_err(code, &message, &meta.request_id),
    }
}

async fn cleanup_pending_checked(state: &AppState, name: &str) -> Result<(), (StatusCode, String)> {
    let (pending, cell, token) = {
        let store = state.store.read().await;
        let pending = store
            .pending_deployments
            .get(name)
            .cloned()
            .ok_or((StatusCode::NOT_FOUND, "container not found".into()))?;
        let cell = store.cells.get(&pending.cell_name).cloned().ok_or((
            StatusCode::CONFLICT,
            "pending deployment cell missing; operator reconciliation required".into(),
        ))?;
        let token = store.guest_tokens.get(&cell.name).cloned().ok_or((
            StatusCode::SERVICE_UNAVAILABLE,
            "guest credential unavailable".into(),
        ))?;
        (pending, cell, token)
    };
    // A canceled deployment may already have published any of these
    // identities. Remove them before clearing the pending admission marker,
    // even if the guest cannot currently be reached. Failure is fail closed.
    for rule in &pending.port_intents {
        crate::network::remove_port_forward(&state.cfg.network, rule)
            .await
            .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "pending port withdrawal not confirmed; reservation retained".into()))?;
    }
    if cell.state != CellState::Running {
        return Err((
            StatusCode::CONFLICT,
            "start the cell before reconciling its pending deployment".into(),
        ));
    }
    let ip = cell.ip_address.as_deref().ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        "cell IP unavailable".into(),
    ))?;
    let client = ApiClient::new(
        &format!("http://{ip}:{}", state.cfg.runtime.guest_agent_port),
        Some(token),
        None,
        None,
    )
    .map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid guest endpoint".into(),
        )
    })?;
    // Verify the strict, serialized inventory capability before removal.
    let before = inventory(&client, false, None).await?;
    if before.iter().any(|record| record.name == name) {
        let removed = tokio::time::timeout(
            Duration::from_secs(30),
            client.request_with_response_limit::<(), serde_json::Value>(
                "DELETE",
                &format!("/guest/v1/containers/{name}"),
                None,
                64 * 1024,
            ),
        )
        .await;
        if !matches!(removed, Ok(Ok(ref reply)) if reply["status"] == "deleted" && reply["name"] == name)
        {
            return Err((
                StatusCode::BAD_GATEWAY,
                "pending workload removal not confirmed; reservation retained".into(),
            ));
        }
        let after = inventory(&client, false, None).await?;
        if after.iter().any(|record| record.name == name) {
            return Err((
                StatusCode::CONFLICT,
                "pending workload still appears in guest inventory; reservation retained".into(),
            ));
        }
    } else if !verified_new_vmm(&pending, &cell) {
        // Absence from the original guest is not proof that its previous
        // ambiguous POST cannot still arrive or complete. A verified fresh
        // VMM cannot execute that original guest request.
        return Err((StatusCode::CONFLICT, "pending workload absent but original guest may still have an unfinished request; stop/start the cell then retry cleanup".into()));
    }
    {
        let mut store=state.store.write().await;
        store.pending_deployments.remove(name);
        store.remap_container_ids.remove(name);
    }
    state.save_state().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{api::{build_router,read_state,write_private_file}, audit::AuditLog};
    use axum::{
        body::{to_bytes, Body},
        extract::State,
        http::{header, Request as HttpRequest},
        routing::{delete, get},
        Router,
    };
    use chrono::Utc;
    use ironcell_core::{auth::hash_token, CellKind, Config};
    use std::{
        path::PathBuf,
        sync::{
            atomic::{AtomicU8, AtomicUsize, Ordering},
            Arc,
        },
        time::Instant,
    };
    use tokio::sync::{Mutex, RwLock};
    use tower::ServiceExt;

    struct TestDir(PathBuf);
    impl TestDir {
        fn new() -> Self {
            let path = std::env::temp_dir()
                .join(format!("ironcell-cell-admission-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn remap_proof_requires_exact_authenticated_bounded_receipt(){
        use axum::{routing::get,Router,http::HeaderMap};
        let proof=serde_json::json!({"profile":"http_echo_remap_v1","version":1,"container_id_sha256":"a".repeat(64),
            "manifest_digest":ironcell_core::HTTP_ECHO_REMAP_MANIFEST_DIGEST,"config_digest":ironcell_core::HTTP_ECHO_REMAP_CONFIG_DIGEST,
            "outer_uid_count":131072,"outer_gid_count":131072,"child_uid_base":65536,"child_gid_base":65536,
            "child_uid_count":65536,"child_gid_count":65536,"guest_uid":65536,"guest_gid":65536,
            "distinct_user_namespace":true,"zero_capabilities":true,"no_new_privileges":true,"seccomp_filter":true,"pids_limit":512});
        let reply=Arc::new(Mutex::new(proof.clone()));
        let server=Router::new().route("/guest/v1/containers/echo/remap-proof",get({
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
        assert_eq!(remap_proof(&client,"echo").await.unwrap().container_id_sha256,"a".repeat(64));
        for (field,invalid) in [("guest_uid",serde_json::json!(0)),("child_gid_base",serde_json::json!(0)),
            ("zero_capabilities",serde_json::json!(false)),("container_id_sha256",serde_json::json!("short")),
            ("manifest_digest",serde_json::json!("sha256:wrong")),("pids_limit",serde_json::json!(0)),
            ("raw_pid",serde_json::json!(123)),("config_digest",serde_json::json!("x".repeat(8192)))]{
            let mut bad=proof.clone();bad[field]=invalid;*reply.lock().await=bad;
            assert_eq!(remap_proof(&client,"echo").await.unwrap_err().0,StatusCode::BAD_GATEWAY, "{field}");
        }
        assert_eq!(remap_proof(&client,"missing").await.unwrap_err().0,StatusCode::BAD_GATEWAY);
        handle.abort();
    }

    #[derive(Clone, Default)]
    struct MockGuest {
        records: Arc<Mutex<Vec<GuestContainerSummary>>>,
        mode: Arc<AtomicU8>,
        runs: Arc<AtomicUsize>,
        fail_final_save: Arc<Mutex<Option<PathBuf>>>,
        named_volume_capability: Arc<AtomicU8>,
        minimal_capability_version: Arc<AtomicU8>,
        fixed_pids_limit: Arc<std::sync::atomic::AtomicU16>,
        vendor_seccomp_policy: Arc<AtomicU8>,
        managed_image_volume_policy:Arc<AtomicU8>,
        nginx_readonly_profile: Arc<AtomicU8>,
        whoami_readonly_profile:Arc<AtomicU8>,
        cyberchef_readonly_profile:Arc<AtomicU8>,
        remap_profile:Arc<AtomicU8>,
        explicit_identity_version: Arc<AtomicU8>,
        observe_profile_fence: Arc<Mutex<Option<PathBuf>>>,
        observe_colocation_fence:Arc<Mutex<Option<PathBuf>>>,
        observe_guest_only_fence:Arc<Mutex<Option<PathBuf>>>,
        volume_requests: Arc<Mutex<Vec<Vec<String>>>>,
        observe_volume_fence: Arc<Mutex<Option<PathBuf>>>,
    }
    async fn guest_health(State(mock): State<MockGuest>) -> Json<serde_json::Value> {
        let version = mock.named_volume_capability.load(Ordering::SeqCst);
        let minimal = mock.minimal_capability_version.load(Ordering::SeqCst);
        let pids = mock.fixed_pids_limit.load(Ordering::SeqCst);
        let seccomp = mock.vendor_seccomp_policy.load(Ordering::SeqCst);
        let mut report = serde_json::json!({"status":"ok","admission_inventory":1});
        let volume_policy=mock.managed_image_volume_policy.load(Ordering::SeqCst);
        if volume_policy==u8::MAX{report["managed_image_volume_policy"]=serde_json::json!("1");}
        else if volume_policy!=0{report["managed_image_volume_policy"]=serde_json::json!(volume_policy);}
        if version != 0 { report["named_volume_mounts"] = serde_json::json!(version); }
        if minimal != 0 { report["minimal_capabilities"] = serde_json::json!(minimal); }
        if pids == u16::MAX {
            report["fixed_pids_limit"] = serde_json::json!("512");
        } else if pids != 0 {
            report["fixed_pids_limit"] = serde_json::json!(pids);
        }
        if seccomp == u8::MAX {
            report["vendor_seccomp_policy"] = serde_json::json!("1");
        } else if seccomp != 0 {
            report["vendor_seccomp_policy"] = serde_json::json!(seccomp);
        }
        let identity=mock.explicit_identity_version.load(Ordering::SeqCst);
        if identity==u8::MAX { report["explicit_identity_policy"]=serde_json::json!("1"); }
        else if identity!=0 { report["explicit_identity_policy"]=serde_json::json!(identity); }
        let profile = mock.nginx_readonly_profile.load(Ordering::SeqCst);
        if profile == u8::MAX {
            report["nginx_readonly_profile"] = serde_json::json!("1");
        } else if profile != 0 {
            report["nginx_readonly_profile"] = serde_json::json!(profile);
        }
        let whoami=mock.whoami_readonly_profile.load(Ordering::SeqCst);
        if whoami==u8::MAX{report["whoami_readonly_profile"]=serde_json::json!("1");}
        else if whoami!=0{report["whoami_readonly_profile"]=serde_json::json!(whoami);}
        let cyberchef=mock.cyberchef_readonly_profile.load(Ordering::SeqCst);
        if cyberchef==u8::MAX{report["cyberchef_readonly_profile"]=serde_json::json!("1");}
        else if cyberchef!=0{report["cyberchef_readonly_profile"]=serde_json::json!(cyberchef);}
        let remap=mock.remap_profile.load(Ordering::SeqCst);
        if remap!=0{
            report["guest_variant"]=serde_json::json!("workload_root_remap_v1");
            report["http_echo_remap_profile"]=serde_json::json!(remap);
        }
        Json(report)
    }
    async fn guest_list(State(mock): State<MockGuest>) -> Json<Vec<GuestContainerSummary>> {
        Json(mock.records.lock().await.clone())
    }
    async fn guest_run(
        State(mock): State<MockGuest>,
        Json(req): Json<GuestRunRequest>,
    ) -> Response {
        mock.runs.fetch_add(1, Ordering::SeqCst);
        if let Some(path)=mock.observe_guest_only_fence.lock().await.as_ref(){
            let durable=super::super::read_state(path).unwrap();
            let pending=&durable.pending_deployments[&req.name];
            assert_eq!(durable.schema_version,9);
            assert_eq!(pending.publication_scope,Some(ironcell_core::PublicationScope::GuestOnly));
            assert_eq!(durable.guest_only_owners[&pending.cell_name],req.name);
            assert_eq!(durable.cells[&pending.cell_name].volume_owner.as_deref(),Some(req.name.as_str()));
            assert!(pending.named_volumes);
            assert!(pending.port_intents.is_empty());
            assert!(durable.port_forwards.iter().all(|r|r.cell_name!=pending.cell_name));
            assert_eq!(req.ports.len(),1);
            assert_eq!((req.ports[0].host_port,req.ports[0].container_port),(18080,8080));
        }
        if let Some(path)=mock.observe_colocation_fence.lock().await.as_ref(){
            let durable:serde_json::Value=serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            assert_eq!(durable["schema_version"],5);
            assert!(durable["pending_deployments"][&req.name].is_object());
        }
        mock.volume_requests.lock().await.push(req.volumes.clone());
        if !req.volumes.is_empty() {
            if let Some(path) = mock.observe_volume_fence.lock().await.as_ref() {
                let durable: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
                // Observe the actual fsynced state from the guest POST
                // handler, not from the controller after the guest reply.
                assert_eq!(durable["schema_version"], 2);
                let pending = &durable["pending_deployments"][&req.name];
                assert_eq!(pending["named_volumes"], true);
                let cell = pending["cell_name"].as_str().unwrap();
                assert_eq!(durable["cells"][cell]["volume_owner"], req.name);
            }
        }
        if let Some(profile)=req.runtime_profile {
            if let Some(path) = mock.observe_profile_fence.lock().await.as_ref() {
                let durable: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
                assert_eq!(durable["schema_version"],match profile{
                    ironcell_core::RuntimeProfile::NginxReadonlyV1=>3,
                    ironcell_core::RuntimeProfile::WhoamiReadonlyV1=>6,
                    ironcell_core::RuntimeProfile::HttpEchoRemapV1=>7,
                    ironcell_core::RuntimeProfile::CyberchefReadonlyV1=>8,
                });
                assert_eq!(durable["pending_deployments"][&req.name]["runtime_profile"], profile.spec().name);
            }
        }
        let mode = mock.mode.load(Ordering::SeqCst);
        if mode == 1 {
            return (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({"error":"ambiguous absent"})),
            )
                .into_response();
        }
        let summary = GuestContainerSummary {
            name: req.name,
            image: req.image,
            status: "running".into(),
        };
        mock.records.lock().await.push(summary.clone());
        if mode == 3 {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        if mode == 2 {
            return (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({"error":"ambiguous active"})),
            )
                .into_response();
        }
        if let Some(path) = mock.fail_final_save.lock().await.take() {
            // Preserve the actual durable pre-POST state while forcing the
            // subsequent write to fail. Test-owned directory only.
            std::fs::rename(&path, path.with_file_name("previous-state")).unwrap();
            std::fs::write(&path, "not a directory").unwrap();
        }
        (StatusCode::CREATED, Json(summary)).into_response()
    }
    async fn guest_lifecycle(State(mock):State<MockGuest>,
        axum::extract::Path((name,action)):axum::extract::Path<(String,String)>)->Response{
        let status=match action.as_str(){"start"=>"running","stop"=>"stopped",_=>return StatusCode::NOT_FOUND.into_response()};
        let mut records=mock.records.lock().await;
        let Some(record)=records.iter_mut().find(|r|r.name==name)else{return StatusCode::NOT_FOUND.into_response();};
        record.status=status.into();
        Json(serde_json::json!({"name":name,"status":status})).into_response()
    }
    async fn guest_delete(
        State(mock): State<MockGuest>,
        axum::extract::Path(name): axum::extract::Path<String>,
    ) -> Response {
        let mut records = mock.records.lock().await;
        let old = records.len();
        records.retain(|record| record.name != name);
        if records.len() == old {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error":"not found"})),
            )
                .into_response();
        }
        Json(serde_json::json!({"status":"deleted","name":name})).into_response()
    }

    async fn fixture(dir: &TestDir) -> (AppState, MockGuest, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mock = MockGuest::default();
        mock.minimal_capability_version.store(1, Ordering::SeqCst);
        mock.explicit_identity_version.store(1, Ordering::SeqCst);
        mock.fixed_pids_limit.store(ironcell_core::FIXED_WORKLOAD_PIDS_LIMIT as u16, Ordering::SeqCst);
        mock.vendor_seccomp_policy.store(ironcell_core::VENDOR_SECCOMP_POLICY_VERSION as u8, Ordering::SeqCst);
        mock.managed_image_volume_policy.store(1,Ordering::SeqCst);
        let server = Router::new()
            .route("/guest/v1/health", get(guest_health))
            .route("/guest/v1/containers", get(guest_list).post(guest_run))
            .route("/guest/v1/containers/{name}", delete(guest_delete))
            .route("/guest/v1/containers/{name}/{action}", axum::routing::post(guest_lifecycle))
            .with_state(mock.clone());
        let task = tokio::spawn(async move {
            axum::serve(listener, server).await.unwrap();
        });
        let mut cfg = Config {
            state_dir: dir.0.join("state"),
            audit_log_path: dir.0.join("audit.jsonl"),
            ..Default::default()
        };
        cfg.runtime.guest_agent_port = port;
        cfg.network.auto_port_forward = false;
        let mut store = PersistedState::default();
        let cell = CellInfo {
            guest_variant: Default::default(), guest_bundle_pin: None, remap_owner: None,
            name: "test-cell".into(),
            kind: CellKind::Shared,
            state: CellState::Running,
            vcpus: 1,
            memory_mib: 1024,
            reserved_memory_mib: 0,
            disk_gib: 8,
            ip_address: Some("127.0.0.1".into()),
            socket_path: "unused-test-socket".into(),
            pid: None,
            process_identity: Some(ProcessIdentity {
                boot_id: "fixture".into(),
                start_ticks: 1,
            }),
            container_count: 0,
            pending_deployments: Vec::new(),
            volume_owner: None,
            created_at: Utc::now(),
            last_error: None,
        };
        store.cells.insert(cell.name.clone(), cell);
        store
            .guest_tokens
            .insert("test-cell".into(), "fixture-guest-token".into());
        let state = AppState {
            audit: Arc::new(AuditLog::new(cfg.audit_log_path.clone())),
            cfg: Arc::new(cfg),
            started_at: Instant::now(),
            tls_fingerprint: Arc::new(None),
            token_hash: Arc::new(RwLock::new(hash_token("fixture-admin"))),
            credentials: Default::default(),
            maintenance: Default::default(),
            store: Arc::new(RwLock::new(store)),
            rate_limiter: Default::default(),
            request_metrics: Default::default(),
            mutation_lock: Default::default(),
            persistence_failed: Default::default(),
        };
        (state, mock, task)
    }

    async fn request(app: Router, method: &str, path: &str, body: &str) -> Response {
        app.oneshot(
            HttpRequest::builder()
                .method(method)
                .uri(path)
                .header(header::AUTHORIZATION, "Bearer fixture-admin")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
    }
    #[tokio::test]
    async fn new_isolated_workload_denies_inactive_untracked_guest_record(){
        let dir=TestDir::new();
        let (state,mock,task)=fixture(&dir).await;
        state.store.write().await.cells.get_mut("test-cell").unwrap().kind=CellKind::Isolated;
        mock.records.lock().await.push(GuestContainerSummary{name:"leftover".into(),image:"alpine".into(),status:"exited".into()});
        let app=build_router(state.clone(),true);
        let body=r#"{"name":"new-isolated","image":"alpine","placement":{"named":"test-cell"},"user":"101:101"}"#;
        let denied=request(app.clone(),"POST","/v1/containers",body).await;
        assert_eq!(denied.status(),StatusCode::CONFLICT);
        assert!(error_message(denied).await.contains("empty guest container inventory"));
        assert_eq!(mock.runs.load(Ordering::SeqCst),0);
        assert!(state.store.read().await.pending_deployments.is_empty());
        assert_eq!(mock.records.lock().await.len(),1);
        mock.records.lock().await.clear();
        assert_eq!(request(app,"POST","/v1/containers",body).await.status(),StatusCode::CREATED);
        assert_eq!(state.store.read().await.schema_version,1);
        task.abort();
    }

    #[tokio::test]
    async fn managed_image_volume_gate_is_new_only_and_colocation_fence_durable(){
        let dir=TestDir::new();
        let (state,mock,task)=fixture(&dir).await;
        let app=build_router(state.clone(),true);
        let body=r#"{"name":"volume-policy","image":"alpine","placement":{"named":"test-cell"},"user":"1000:1000"}"#;
        for version in [0,2,u8::MAX]{
            mock.managed_image_volume_policy.store(version,Ordering::SeqCst);
            let result=request(app.clone(),"POST","/v1/containers",body).await;
            assert_eq!(result.status(),StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(mock.runs.load(Ordering::SeqCst),0);
            let store=state.store.read().await;
            assert!(store.pending_deployments.is_empty());
            assert_eq!(store.schema_version,1);
        }
        mock.managed_image_volume_policy.store(1,Ordering::SeqCst);
        *mock.observe_colocation_fence.lock().await=Some(state.cfg.state_dir.join("state.json"));
        let result=request(app.clone(),"POST","/v1/containers",body).await;
        assert_eq!(result.status(),StatusCode::CREATED);
        let path=state.cfg.state_dir.join("state.json");
        let durable=read_state(&path).unwrap();
        assert_eq!(durable.schema_version,5);
        assert!(durable.containers["volume-policy"].colocation_verified);
        let mut downgraded:serde_json::Value=serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        downgraded["schema_version"]=4.into();
        let invalid=dir.0.join("invalid.json");
        write_private_file(&invalid,&serde_json::to_vec(&downgraded).unwrap()).unwrap();
        assert!(read_state(&invalid).is_err());
        mock.managed_image_volume_policy.store(0,Ordering::SeqCst);
        assert_eq!(request(app,"DELETE","/v1/containers/volume-policy","").await.status(),StatusCode::OK);
        assert_eq!(read_state(&path).unwrap().schema_version,5);
        task.abort();
    }

    #[tokio::test]
    async fn explicit_identity_version_and_inactive_unknown_guest_fail_closed() {
        let dir=TestDir::new();
        let (state,mock,task)=fixture(&dir).await;
        let client=ApiClient::new(&format!("http://127.0.0.1:{}",state.cfg.runtime.guest_agent_port),Some("fixture-guest-token".into()),None,None).unwrap();
        for version in [0,2,u8::MAX] {
            mock.explicit_identity_version.store(version,Ordering::SeqCst);
            assert!(matches!(inventory(&client,true,None).await,Err((StatusCode::SERVICE_UNAVAILABLE,_))));
            assert!(inventory(&client,false,None).await.is_ok());
        }
        mock.explicit_identity_version.store(1,Ordering::SeqCst);
        assert!(inventory(&client,true,None).await.is_ok());
        let cell={
            let mut store=state.store.write().await;
            store.schema_version=2;
            let cell=store.cells.get_mut("test-cell").unwrap();
            cell.kind=CellKind::Isolated;cell.volume_owner=Some("owner".into());cell.clone()
        };
        let request:DeployContainerRequest=serde_json::from_value(serde_json::json!({"name":"owner","image":"alpine","placement":"isolated","identity_policy":"image_user_acknowledged","volumes":["data:/data"]})).unwrap();
        mock.records.lock().await.push(GuestContainerSummary{name:"unknown".into(),image:"alpine".into(),status:"exited".into()});
        let before=serde_json::to_vec(&*state.store.read().await).unwrap();
        assert!(matches!(reserve(&state,&cell,&client,&request,&[]).await,Err((StatusCode::CONFLICT,_))));
        assert_eq!(mock.records.lock().await.len(),1);
        assert_eq!(mock.runs.load(Ordering::SeqCst),0);
        assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(),before);
        // Existing same-owner volume reservation is not guest inventory.
        mock.records.lock().await.clear();
        assert!(reserve(&state,&cell,&client,&request,&[]).await.is_ok());
        assert_eq!(state.store.read().await.cells["test-cell"].volume_owner.as_deref(),Some("owner"));
        assert_eq!(mock.runs.load(Ordering::SeqCst),0);
        task.abort();
    }

    #[tokio::test]
    async fn minimal_capabilities_requires_exact_guest_version_and_rejects_bad_wire() {
        let dir = TestDir::new();
        let (state, mock, task) = fixture(&dir).await;
        let app = build_router(state.clone(), true);
        let body = r#"{"name":"minimal","image":"alpine","placement":{"named":"test-cell"},"user":"1000:1000"}"#;
        for version in [0, 2] {
            mock.minimal_capability_version.store(version, Ordering::SeqCst);
            let result = request(app.clone(), "POST", "/v1/containers", body).await;
            assert_eq!(result.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(mock.runs.load(Ordering::SeqCst), 0);
            assert!(state.store.read().await.pending_deployments.is_empty());
        }
        mock.minimal_capability_version.store(1, Ordering::SeqCst);
        for bad in [
            r#"{"name":"minimal","image":"alpine","placement":{"named":"test-cell"},"user":"private invalid"}"#,
            r#"{"name":"minimal","image":"alpine","placement":{"named":"test-cell"},"user":"1000:1000","cap_add":["NET_BIND_SERVICE","NET_BIND_SERVICE"]}"#,
            r#"{"name":"minimal","image":"alpine","placement":{"named":"test-cell"},"user":"1000:1000","cap_add":["SYS_ADMIN"]}"#,
            r#"{"name":"minimal","image":"alpine","placement":{"named":"test-cell"},"user":"1000:1000","security_opt":"private"}"#,
        ] {
            let result = request(app.clone(), "POST", "/v1/containers", bad).await;
            assert_eq!(result.status(), StatusCode::BAD_REQUEST);
            assert!(!String::from_utf8_lossy(&to_bytes(result.into_body(), 4096).await.unwrap()).contains("private"));
            assert_eq!(mock.runs.load(Ordering::SeqCst), 0);
            assert!(state.store.read().await.pending_deployments.is_empty());
        }
        let result = request(app, "POST", "/v1/containers", body).await;
        assert_eq!(result.status(), StatusCode::CREATED);
        assert_eq!(mock.runs.load(Ordering::SeqCst), 1);
        task.abort();
    }

    #[tokio::test]
    async fn fixed_pid_limit_requires_exact_guest_capability_only_for_new_admission() {
        let dir = TestDir::new();
        let (state, mock, task) = fixture(&dir).await;
        let app = build_router(state.clone(), true);
        let body = r#"{"name":"fixed-pids","image":"alpine","placement":{"named":"test-cell"},"user":"1000:1000"}"#;
        let client = ApiClient::new(
            &format!("http://127.0.0.1:{}", state.cfg.runtime.guest_agent_port),
            Some("fixture-guest-token".into()), None, None,
        ).unwrap();
        for version in [0, 511, 513, u16::MAX] {
            mock.fixed_pids_limit.store(version, Ordering::SeqCst);
            let result = request(app.clone(), "POST", "/v1/containers", body).await;
            assert_eq!(result.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(mock.runs.load(Ordering::SeqCst), 0);
            let store = state.store.read().await;
            assert!(store.pending_deployments.is_empty() && store.containers.is_empty());
            drop(store);
            // Old guests can still be inventoried for explicit recovery and
            // cleanup; the new admission-only capability cannot block it.
            assert!(inventory(&client, false, None).await.is_ok());
        }
        mock.fixed_pids_limit.store(ironcell_core::FIXED_WORKLOAD_PIDS_LIMIT as u16, Ordering::SeqCst);
        let refused = request(app.clone(), "POST", "/v1/containers",
            r#"{"name":"fixed-pids","image":"alpine","placement":{"named":"test-cell"},"user":"1000:1000","pids_limit":-1}"#).await;
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
        assert_eq!(mock.runs.load(Ordering::SeqCst), 0);
        let result = request(app, "POST", "/v1/containers", body).await;
        assert_eq!(result.status(), StatusCode::CREATED);
        assert_eq!(mock.runs.load(Ordering::SeqCst), 1);
        task.abort();
    }

    #[tokio::test]
    async fn fixed_vendor_seccomp_requires_exact_guest_capability_only_for_new_admission() {
        let dir = TestDir::new();
        let (state, mock, task) = fixture(&dir).await;
        let app = build_router(state.clone(), true);
        let body = r#"{"name":"fixed-seccomp","image":"alpine","placement":{"named":"test-cell"},"user":"1000:1000"}"#;
        let client = ApiClient::new(
            &format!("http://127.0.0.1:{}", state.cfg.runtime.guest_agent_port),
            Some("fixture-guest-token".into()), None, None,
        ).unwrap();
        for version in [0, 2, u8::MAX] {
            mock.vendor_seccomp_policy.store(version, Ordering::SeqCst);
            let result = request(app.clone(), "POST", "/v1/containers", body).await;
            assert_eq!(result.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(mock.runs.load(Ordering::SeqCst), 0);
            let store = state.store.read().await;
            assert!(store.pending_deployments.is_empty() && store.containers.is_empty());
            drop(store);
            assert!(inventory(&client, false, None).await.is_ok()); // legacy recovery is not fenced
        }
        mock.vendor_seccomp_policy.store(ironcell_core::VENDOR_SECCOMP_POLICY_VERSION as u8, Ordering::SeqCst);
        mock.managed_image_volume_policy.store(1,Ordering::SeqCst);
        for bad in [
            r#"{"name":"fixed-seccomp","image":"alpine","placement":{"named":"test-cell"},"user":"1000:1000","security_opt":"seccomp=unconfined"}"#,
            r#"{"name":"fixed-seccomp","image":"alpine","placement":{"named":"test-cell"},"user":"1000:1000","seccomp_profile":"/tmp/custom"}"#,
            r#"{"name":"fixed-seccomp","image":"alpine","placement":{"named":"test-cell"},"user":"1000:1000","systemd":true}"#,
        ] {
            assert_eq!(request(app.clone(), "POST", "/v1/containers", bad).await.status(), StatusCode::BAD_REQUEST);
            assert_eq!(mock.runs.load(Ordering::SeqCst), 0);
        }
        let result = request(app, "POST", "/v1/containers", body).await;
        assert_eq!(result.status(), StatusCode::CREATED);
        assert_eq!(mock.runs.load(Ordering::SeqCst), 1);
        task.abort();
    }

    #[tokio::test]
    async fn whoami_profile_exact_health_fence_and_legacy_schema_coexistence(){
        let dir=TestDir::new();
        let (state,mock,task)=fixture(&dir).await;
        {
            let mut store=state.store.write().await;
            store.cells.get_mut("test-cell").unwrap().kind=CellKind::Isolated;
            store.schema_version=5;
        }
        let cell=state.store.read().await.cells["test-cell"].clone();
        let client=ApiClient::new(&format!("http://127.0.0.1:{}",state.cfg.runtime.guest_agent_port),
            Some("fixture-guest-token".into()),None,None).unwrap();
        let req:DeployContainerRequest=serde_json::from_value(serde_json::json!({
            "name":"whoami-test","image":ironcell_core::WHOAMI_READONLY_IMAGE,
            "runtime_profile":"whoami_readonly_v1","identity_policy":"non_root_numeric","user":"65534:65534",
            "command":["--port=8080"],"placement":"isolated","vcpus":1,"memory_mib":128
        })).unwrap();
        // NGINX-only health is not proof of Whoami support.
        mock.nginx_readonly_profile.store(1,Ordering::SeqCst);
        for bad in [0,2,u8::MAX]{
            mock.whoami_readonly_profile.store(bad,Ordering::SeqCst);
            assert_eq!(reserve(&state,&cell,&client,&req,&[]).await.unwrap_err().0,StatusCode::SERVICE_UNAVAILABLE);
            assert!(state.store.read().await.pending_deployments.is_empty());
            assert_eq!(state.store.read().await.schema_version,5);
            assert_eq!(mock.runs.load(Ordering::SeqCst),0);
            assert!(inventory(&client,false,None).await.is_ok());
        }
        mock.whoami_readonly_profile.store(1,Ordering::SeqCst);
        *mock.observe_profile_fence.lock().await=Some(state.cfg.state_dir.join("state.json"));
        reserve(&state,&cell,&client,&req,&[]).await.unwrap();
        let guest:GuestRunRequest=serde_json::from_value(serde_json::json!({
            "name":req.name,"image":req.image,"runtime_profile":"whoami_readonly_v1",
            "identity_policy":"non_root_numeric","user":"65534:65534","command":["--port=8080"]
        })).unwrap();
        assert_eq!(create_guest_workload(&client,&guest).await.unwrap().status,"running");
        let durable=AppState::load_state(&state.cfg).unwrap();
        assert_eq!(durable.schema_version,6);
        assert_eq!(durable.pending_deployments["whoami-test"].runtime_profile,Some(ironcell_core::RuntimeProfile::WhoamiReadonlyV1));
        let path=dir.0.join("registered.json");
        let mut registered:PersistedState=serde_json::from_value(serde_json::to_value(&durable).unwrap()).unwrap();
        registered.pending_deployments.clear();
        let mut decision=ironcell_core::decide_placement(&req,&[],&state.cfg.placement);
        decision.cell_name=cell.name.clone();
        registered.containers.insert(req.name.clone(),ironcell_core::ContainerInfo{ publication_scope:None,
            colocation_verified:false,runtime_profile:req.runtime_profile,name:req.name.clone(),image:req.image.clone(),
            cell_name:cell.name.clone(),state:"running".into(),ports:vec![],volumes:vec![],stack:None,memory_mib:128,
            vcpus:Some(1),placement:decision,created_at:Utc::now(),last_error:None
        });
        super::super::write_state(&path,&registered).unwrap();
        assert_eq!(super::super::read_state(&path).unwrap().schema_version,6);
        for version in 1..=5{
            registered.schema_version=version;
            assert!(super::super::write_state(&path,&registered).is_err());
            super::super::write_private_file(&path,&serde_json::to_vec(&registered).unwrap()).unwrap();
            assert!(super::super::read_state(&path).is_err());
        }
        registered.schema_version=6;
        registered.containers.get_mut("whoami-test").unwrap().image=ironcell_core::NGINX_READONLY_IMAGE.into();
        assert!(super::super::write_state(&path,&registered).is_err());
        super::super::write_private_file(&path,&serde_json::to_vec(&registered).unwrap()).unwrap();
        assert!(super::super::read_state(&path).is_err());
        // Retiring the actual pending profile does not remove the fence.
        mock.whoami_readonly_profile.store(0,Ordering::SeqCst);
        cleanup_pending_checked(&state,"whoami-test").await.unwrap();
        assert_eq!(AppState::load_state(&state.cfg).unwrap().schema_version,6);
        let mut nginx=req.clone();nginx.name="nginx-next".into();
        nginx.image=ironcell_core::NGINX_READONLY_IMAGE.into();
        nginx.runtime_profile=Some(ironcell_core::RuntimeProfile::NginxReadonlyV1);
        nginx.identity_policy=None;nginx.user=None;nginx.command.clear();
        reserve(&state,&cell,&client,&nginx,&[]).await.unwrap();
        assert_eq!(AppState::load_state(&state.cfg).unwrap().schema_version,6);
        task.abort();
    }

    #[tokio::test]
    async fn cyberchef_profile_exact_health_fence_and_legacy_schema_coexistence(){
        let dir=TestDir::new();
        let (state,mock,task)=fixture(&dir).await;
        {
            let mut store=state.store.write().await;
            store.cells.get_mut("test-cell").unwrap().kind=CellKind::Isolated;
            store.schema_version=7;
        }
        let cell=state.store.read().await.cells["test-cell"].clone();
        let client=ApiClient::new(&format!("http://127.0.0.1:{}",state.cfg.runtime.guest_agent_port),
            Some("fixture-guest-token".into()),None,None).unwrap();
        let req:DeployContainerRequest=serde_json::from_value(serde_json::json!({
            "name":"cyberchef-test","image":ironcell_core::CYBERCHEF_READONLY_IMAGE,
            "runtime_profile":"cyberchef_readonly_v1","identity_policy":"non_root_numeric","user":"101:101",
            "placement":"isolated","vcpus":1,"memory_mib":128
        })).unwrap();
        // Neither NGINX nor Whoami health is proof of CyberChef support.
        mock.nginx_readonly_profile.store(1,Ordering::SeqCst);
        mock.whoami_readonly_profile.store(1,Ordering::SeqCst);
        for bad in [0,2,u8::MAX]{
            mock.cyberchef_readonly_profile.store(bad,Ordering::SeqCst);
            assert_eq!(reserve(&state,&cell,&client,&req,&[]).await.unwrap_err().0,StatusCode::SERVICE_UNAVAILABLE);
            assert!(state.store.read().await.pending_deployments.is_empty());
            assert_eq!(state.store.read().await.schema_version,7);
            assert_eq!(mock.runs.load(Ordering::SeqCst),0);
            assert!(inventory(&client,false,None).await.is_ok());
        }
        mock.cyberchef_readonly_profile.store(1,Ordering::SeqCst);
        *mock.observe_profile_fence.lock().await=Some(state.cfg.state_dir.join("state.json"));
        reserve(&state,&cell,&client,&req,&[]).await.unwrap();
        let guest:GuestRunRequest=serde_json::from_value(serde_json::json!({
            "name":req.name,"image":req.image,"runtime_profile":"cyberchef_readonly_v1",
            "identity_policy":"non_root_numeric","user":"101:101"
        })).unwrap();
        assert_eq!(create_guest_workload(&client,&guest).await.unwrap().status,"running");
        let durable=AppState::load_state(&state.cfg).unwrap();
        assert_eq!(durable.schema_version,8);
        assert_eq!(durable.pending_deployments["cyberchef-test"].runtime_profile,Some(ironcell_core::RuntimeProfile::CyberchefReadonlyV1));
        let path=dir.0.join("registered.json");
        let mut registered:PersistedState=serde_json::from_value(serde_json::to_value(&durable).unwrap()).unwrap();
        registered.pending_deployments.clear();
        let mut decision=ironcell_core::decide_placement(&req,&[],&state.cfg.placement);
        decision.cell_name=cell.name.clone();
        registered.containers.insert(req.name.clone(),ironcell_core::ContainerInfo{ publication_scope:None,
            colocation_verified:false,runtime_profile:req.runtime_profile,name:req.name.clone(),image:req.image.clone(),
            cell_name:cell.name.clone(),state:"running".into(),ports:vec![],volumes:vec![],stack:None,memory_mib:128,
            vcpus:Some(1),placement:decision,created_at:Utc::now(),last_error:None
        });
        super::super::write_state(&path,&registered).unwrap();
        assert_eq!(super::super::read_state(&path).unwrap().schema_version,8);
        for version in 1..=7{
            registered.schema_version=version;
            assert!(super::super::write_state(&path,&registered).is_err());
            super::super::write_private_file(&path,&serde_json::to_vec(&registered).unwrap()).unwrap();
            assert!(super::super::read_state(&path).is_err());
        }
        registered.schema_version=8;
        registered.containers.get_mut("cyberchef-test").unwrap().image=ironcell_core::NGINX_READONLY_IMAGE.into();
        assert!(super::super::write_state(&path,&registered).is_err());
        super::super::write_private_file(&path,&serde_json::to_vec(&registered).unwrap()).unwrap();
        assert!(super::super::read_state(&path).is_err());
        // Retiring the actual pending profile does not remove the fence.
        mock.cyberchef_readonly_profile.store(0,Ordering::SeqCst);
        cleanup_pending_checked(&state,"cyberchef-test").await.unwrap();
        assert_eq!(AppState::load_state(&state.cfg).unwrap().schema_version,8);
        let mut nginx=req.clone();nginx.name="nginx-next".into();
        nginx.image=ironcell_core::NGINX_READONLY_IMAGE.into();
        nginx.runtime_profile=Some(ironcell_core::RuntimeProfile::NginxReadonlyV1);
        nginx.identity_policy=None;nginx.user=None;nginx.command.clear();
        reserve(&state,&cell,&client,&nginx,&[]).await.unwrap();
        assert_eq!(AppState::load_state(&state.cfg).unwrap().schema_version,8);
        task.abort();
    }

    #[tokio::test]
    async fn remap_reservation_after_cyberchef_keeps_schema8(){
        let dir=TestDir::new();
        let (state,mock,task)=fixture(&dir).await;
        let req:DeployContainerRequest=serde_json::from_value(serde_json::json!({
            "name":"remap-next","image":ironcell_core::HTTP_ECHO_REMAP_IMAGE,"runtime_profile":"http_echo_remap_v1",
            "identity_policy":"remapped_root_acknowledged","user":"0:0","placement":"isolated","vcpus":1,"memory_mib":128
        })).unwrap();
        let cell={
            let mut store=state.store.write().await;
            let mut cell=store.cells.remove("test-cell").unwrap();
            cell.kind=CellKind::Isolated;cell.name=ironcell_core::placement::isolated_cell_name(&req.name);
            cell.guest_variant=ironcell_core::GuestVariant::WorkloadRootRemapV1;
            cell.remap_owner=Some(req.name.clone());
            cell.guest_bundle_pin=Some(ironcell_core::GuestBundlePin{manifest_sha256:"a".repeat(64),kernel_sha256:"b".repeat(64),rootfs_sha256:"c".repeat(64)});
            store.cells.insert(cell.name.clone(),cell.clone());
            store.schema_version=8;
            cell
        };
        let client=ApiClient::new(&format!("http://127.0.0.1:{}",state.cfg.runtime.guest_agent_port),
            Some("fixture-guest-token".into()),None,None).unwrap();
        mock.remap_profile.store(1,Ordering::SeqCst);
        reserve(&state,&cell,&client,&req,&[]).await.unwrap();
        let durable=AppState::load_state(&state.cfg).unwrap();
        assert_eq!(durable.schema_version,8);
        assert_eq!(durable.pending_deployments["remap-next"].runtime_profile,Some(ironcell_core::RuntimeProfile::HttpEchoRemapV1));
        assert_eq!(durable.cells[&cell.name].remap_owner.as_deref(),Some("remap-next"));
        task.abort();
    }

    #[tokio::test]
    async fn typed_readonly_requires_exact_guest_version_and_sticky_v3_before_post() {
        let dir = TestDir::new();
        let (state,mock,task)=fixture(&dir).await;
        {
            let mut store=state.store.write().await;
            store.cells.get_mut("test-cell").unwrap().kind=CellKind::Isolated;
        }
        let cell=state.store.read().await.cells["test-cell"].clone();
        let client=ApiClient::new(&format!("http://127.0.0.1:{}",state.cfg.runtime.guest_agent_port),
            Some("fixture-guest-token".into()),None,None).unwrap();
        let req: DeployContainerRequest=serde_json::from_value(serde_json::json!({
            "name":"profile-test","image":ironcell_core::NGINX_READONLY_IMAGE,"runtime_profile":"nginx_readonly_v1","placement":"isolated"
        })).unwrap();
        for version in [0,2,u8::MAX] {
            mock.nginx_readonly_profile.store(version,Ordering::SeqCst);
            assert_eq!(reserve(&state,&cell,&client,&req,&[]).await.unwrap_err().0,StatusCode::SERVICE_UNAVAILABLE);
            assert!(state.store.read().await.pending_deployments.is_empty());
            assert_eq!(state.store.read().await.schema_version,1);
            assert_eq!(mock.runs.load(Ordering::SeqCst),0);
            assert!(inventory(&client,false,None).await.is_ok());
        }
        mock.nginx_readonly_profile.store(1,Ordering::SeqCst);
        *mock.observe_profile_fence.lock().await=Some(state.cfg.state_dir.join("state.json"));
        reserve(&state,&cell,&client,&req,&[]).await.unwrap();
        let guest: GuestRunRequest=serde_json::from_value(serde_json::json!({
            "name":req.name,"image":req.image,"runtime_profile":"nginx_readonly_v1"
        })).unwrap();
        assert_eq!(create_guest_workload(&client,&guest).await.unwrap().status,"running");
        assert_eq!(mock.runs.load(Ordering::SeqCst),1);
        let durable=AppState::load_state(&state.cfg).unwrap();
        assert_eq!(durable.schema_version,3);
        assert_eq!(durable.pending_deployments["profile-test"].runtime_profile,Some(ironcell_core::RuntimeProfile::NginxReadonlyV1));
        // Registered-profile state also round-trips, but malformed image
        // identity or a lower schema cannot be written/loaded as trusted.
        let mut registered: PersistedState=serde_json::from_value(serde_json::to_value(&durable).unwrap()).unwrap();
        registered.pending_deployments.clear();
        let decision=ironcell_core::decide_placement(&req,&[],&state.cfg.placement);
        registered.containers.insert(req.name.clone(),ironcell_core::ContainerInfo { publication_scope:None,
            colocation_verified: false,
            runtime_profile:req.runtime_profile,name:req.name.clone(),image:req.image.clone(),
            cell_name:cell.name.clone(),state:"running".into(),ports:vec![],volumes:vec![],stack:None,
            memory_mib:128,vcpus:Some(1),placement:decision,created_at:Utc::now(),last_error:None
        });
        let registered_path=dir.0.join("registered.json");
        super::super::write_state(&registered_path,&registered).unwrap();
        let loaded=super::super::read_state(&registered_path).unwrap();
        assert_eq!(loaded.containers["profile-test"].runtime_profile,req.runtime_profile);
        registered.schema_version=2;
        assert!(super::super::write_state(&registered_path,&registered).is_err());
        let mut bad=serde_json::to_value(&loaded).unwrap();
        bad["containers"]["profile-test"]["image"]=serde_json::json!("alpine");
        super::super::write_private_file(&registered_path,&serde_json::to_vec(&bad).unwrap()).unwrap();
        assert!(super::super::read_state(&registered_path).is_err());
        // Previous exact 1|2 reader check rejects v3 and cannot erase the
        // new profile. Lower-version records with a profile fail closed.
        assert!(!matches!(durable.schema_version,1|2));
        let path=state.cfg.state_dir.join("state.json");
        let mut downgraded=serde_json::to_value(&durable).unwrap();
        downgraded["schema_version"]=serde_json::json!(2);
        super::super::write_private_file(&path,&serde_json::to_vec(&downgraded).unwrap()).unwrap();
        assert!(super::super::read_state(&path).is_err());
        // Restore the test-owned authoritative bytes, then exercise actual
        // pending reconciliation. The v3 marker survives the last profile.
        super::super::write_state(&path,&durable).unwrap();
        mock.nginx_readonly_profile.store(0,Ordering::SeqCst);
        cleanup_pending_checked(&state,"profile-test").await.unwrap();
        let cleared=AppState::load_state(&state.cfg).unwrap();
        assert_eq!(cleared.schema_version,3);
        assert!(cleared.pending_deployments.is_empty());
        // Subsequent named volumes must not lower a sticky v3 marker.
        let mut named=req.clone();
        named.name="volume-next".into();
        named.image="alpine".into();
        named.runtime_profile=None;
        named.volumes=vec!["claim:/data".into()];
        reserve(&state,&cell,&client,&named,&[]).await.unwrap();
        let both=AppState::load_state(&state.cfg).unwrap();
        assert_eq!(both.schema_version,3);
        assert!(both.pending_deployments["volume-next"].named_volumes);
        assert_eq!(both.cells["test-cell"].volume_owner.as_deref(),Some("volume-next"));
        task.abort();
    }

    #[tokio::test]
    async fn named_volumes_require_exact_guest_capability_before_post_and_persist_inventory() {
        let dir = TestDir::new();
        let (state, mock, task) = fixture(&dir).await;
        {
            let mut store = state.store.write().await;
            let mut cell = store.cells.remove("test-cell").unwrap();
            let token = store.guest_tokens.remove("test-cell").unwrap();
            cell.name = "iso-volume-test".into();
            cell.kind = CellKind::Isolated;
            store.cells.insert(cell.name.clone(), cell);
            store.guest_tokens.insert("iso-volume-test".into(), token);
        }
        let app = build_router(state.clone(), true);
        let body = r#"{"name":"volume-test","image":"alpine","placement":"isolated","identity_policy":"image_user_acknowledged","volumes":["claim:/data"]}"#;
        for version in [0, 2] {
            mock.named_volume_capability.store(version, Ordering::SeqCst);
            let result = request(app.clone(), "POST", "/v1/containers", body).await;
            assert_eq!(result.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(mock.runs.load(Ordering::SeqCst), 0);
            assert!(state.store.read().await.pending_deployments.is_empty());
        }
        assert_eq!(state.store.read().await.schema_version, 1);
        *mock.observe_volume_fence.lock().await = Some(state.cfg.state_dir.join("state.json"));
        mock.named_volume_capability.store(1, Ordering::SeqCst);
        let result = request(app.clone(), "POST", "/v1/containers", body).await;
        assert_eq!(result.status(), StatusCode::CREATED);
        assert_eq!(mock.runs.load(Ordering::SeqCst), 1);
        assert_eq!(*mock.volume_requests.lock().await, vec![vec!["claim:/data".to_string()]]);
        let store = state.store.read().await;
        assert_eq!(store.containers["volume-test"].volumes, ["claim:/data"]);
        assert_eq!(store.cells["iso-volume-test"].volume_owner.as_deref(), Some("volume-test"));
        assert!(store.pending_deployments.is_empty());
        drop(store);
        let bytes = to_bytes(result.into_body(), 64 * 1024).await.unwrap();
        let info: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(info["volumes"], serde_json::json!(["claim:/data"]));
        let durable = AppState::load_state(&state.cfg).unwrap();
        assert_eq!(durable.schema_version, 2);
        // Pre-volume read_state checks exact equality to schema 1 before
        // startup; the on-disk v2 marker therefore prevents field loss.
        assert_ne!(durable.schema_version, 1);
        assert_eq!(durable.cells["iso-volume-test"].volume_owner.as_deref(), Some("volume-test"));
        let mut malformed = serde_json::to_value(&durable).unwrap();
        malformed["cells"]["iso-volume-test"].as_object_mut().unwrap().remove("volume_owner");
        let bad = dir.0.join("missing-volume-pin.json");
        std::fs::write(&bad, serde_json::to_vec(&malformed).unwrap()).unwrap();
        assert!(super::super::read_state(&bad).is_err());
        let removed = request(app.clone(), "DELETE", "/v1/containers/volume-test", "").await;
        assert_eq!(removed.status(), StatusCode::OK);
        let store = state.store.read().await;
        assert!(!store.containers.contains_key("volume-test"));
        assert_eq!(store.cells["iso-volume-test"].container_count, 0);
        // Workload deletion never destroys the dedicated cell rootfs.
        assert!(store.cells.contains_key("iso-volume-test"));
        assert_eq!(store.cells["iso-volume-test"].volume_owner.as_deref(), Some("volume-test"));
        drop(store);
        let other = r#"{"name":"other","image":"alpine","placement":{"named":"iso-volume-test"},"user":"101:101"}"#;
        let plan_body = serde_json::json!({"containers":[serde_json::from_str::<serde_json::Value>(other).unwrap()]}).to_string();
        let plan = request(app.clone(), "POST", "/v1/containers/plan", &plan_body).await;
        assert_eq!(plan.status(), StatusCode::OK);
        let plan: serde_json::Value = serde_json::from_slice(&to_bytes(plan.into_body(), 64 * 1024).await.unwrap()).unwrap();
        assert_eq!(plan["entries"][0]["action"], "conflict");
        assert_eq!(request(app.clone(), "POST", "/v1/containers", other).await.status(), StatusCode::CONFLICT);
        assert_eq!(mock.runs.load(Ordering::SeqCst), 1);

        // A failed new guest attempt still leaves a persistent owner pin
        // and pending volume reservation, even if no container exists.
        mock.mode.store(1, Ordering::SeqCst);
        assert_eq!(request(app.clone(), "POST", "/v1/containers", body).await.status(), StatusCode::BAD_GATEWAY);
        let durable = AppState::load_state(&state.cfg).unwrap();
        assert!(durable.pending_deployments["volume-test"].named_volumes);
        assert_eq!(durable.cells["iso-volume-test"].volume_owner.as_deref(), Some("volume-test"));
        // Simulate verified restart before explicit pending cleanup; this
        // must never clear the retained cell ownership.
        state.store.write().await.cells.get_mut("iso-volume-test").unwrap().process_identity = Some(ProcessIdentity {
            boot_id: "fixture".into(), start_ticks: 2,
        });
        assert_eq!(request(app.clone(), "DELETE", "/v1/containers/volume-test", "").await.status(), StatusCode::OK);
        assert_eq!(AppState::load_state(&state.cfg).unwrap().cells["iso-volume-test"].volume_owner.as_deref(), Some("volume-test"));
        assert_eq!(request(app.clone(), "POST", "/v1/containers", other).await.status(), StatusCode::CONFLICT);
        mock.mode.store(0, Ordering::SeqCst);
        assert_eq!(request(app, "POST", "/v1/containers", body).await.status(), StatusCode::CREATED);
        assert_eq!(mock.runs.load(Ordering::SeqCst), 3);
        task.abort();
    }

    #[tokio::test]
    async fn legacy_volume_owner_migrates_durably_and_fence_remains_after_last_cell_removal() {
        let dir = TestDir::new();
        let (state, _mock, task) = fixture(&dir).await;
        let path = state.cfg.state_dir.join("state.json");
        std::fs::create_dir_all(&state.cfg.state_dir).unwrap();
        let mut store = state.store.write().await;
        let cell = store.cells.get_mut("test-cell").unwrap();
        cell.kind = CellKind::Isolated;
        cell.volume_owner = Some("retained-owner".into());
        assert_eq!(store.schema_version, 1);
        // Production must never write new volume ownership as v1.
        assert!(super::super::write_state(&path, &store).is_err());
        assert!(!path.exists());
        // Emulate an earlier development build that wrote a valid retained
        // v1 pin, even with no registered container or pending operation.
        super::super::write_private_file(&path, &serde_json::to_vec(&*store).unwrap()).unwrap();
        drop(store);
        let mut migrated = AppState::load_state(&state.cfg).unwrap();
        assert_eq!(migrated.schema_version, 2);
        assert_eq!(migrated.cells["test-cell"].volume_owner.as_deref(), Some("retained-owner"));
        let disk: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(disk["schema_version"], 2);
        // If a later administrator removes every cell, keep the fence
        // rather than reopen the state to a volume-unaware daemon.
        migrated.cells.clear();
        migrated.guest_tokens.clear();
        super::super::write_state(&path, &migrated).unwrap();
        let reloaded = AppState::load_state(&state.cfg).unwrap();
        assert_eq!(reloaded.schema_version, 2);
        assert!(reloaded.cells.is_empty());
        task.abort();
    }

    async fn deploy(app: Router, name: &str) -> Response {
        request(
            app,
            "POST",
            "/v1/containers",
            &serde_json::json!({
                "name":name, "image":"alpine", "placement":{"named":"test-cell"},"user":"1000:1000"
            })
            .to_string(),
        )
        .await
    }
    async fn error_message(response: Response) -> String {
        String::from_utf8_lossy(&to_bytes(response.into_body(), 8192).await.unwrap()).to_string()
    }

    #[tokio::test]
    async fn delayed_guest_creation_times_out_but_retains_durable_admission_and_releases_lock() {
        let dir = TestDir::new();
        let (state, mock, task) = fixture(&dir).await;
        mock.mode.store(3, Ordering::SeqCst);
        let app = build_router(state.clone(), true);
        let failed = TEST_GUEST_DEPLOY_TIMEOUT
            .scope(Duration::from_secs(1), deploy(app.clone(), "delayed"))
            .await;
        assert_eq!(failed.status(), StatusCode::GATEWAY_TIMEOUT);
        assert!(error_message(failed)
            .await
            .contains("pending admission retained"));
        assert_eq!(mock.runs.load(Ordering::SeqCst), 1);
        assert_eq!(mock.records.lock().await[0].name, "delayed");
        let durable = AppState::load_state(&state.cfg).unwrap();
        assert!(durable.pending_deployments.contains_key("delayed"));
        assert!(durable.containers.is_empty());
        // A later mutator can take the lock and gets a concrete pending
        // conflict rather than waiting on the abandoned guest HTTP call.
        let denied = tokio::time::timeout(Duration::from_secs(2), deploy(app, "another"))
            .await
            .expect("mutation lock must be released");
        assert_eq!(denied.status(), StatusCode::CONFLICT);
        assert_eq!(mock.runs.load(Ordering::SeqCst), 1);
        task.abort();
    }

    #[tokio::test]
    async fn concurrent_admission_exact_cpu_limit_and_confirmed_delete_release() {
        let dir = TestDir::new();
        let (state, mock, task) = fixture(&dir).await;
        let app = build_router(state.clone(), true);
        let (a, b) = tokio::join!(deploy(app.clone(), "first"), deploy(app.clone(), "second"));
        let statuses = [a.status(), b.status()];
        assert!(statuses.contains(&StatusCode::CREATED));
        assert!(statuses.contains(&StatusCode::CONFLICT));
        assert_eq!(mock.runs.load(Ordering::SeqCst), 1);
        let (name, old) = {
            let store = state.store.read().await;
            assert_eq!(store.cells["test-cell"].container_count, 1);
            assert_eq!(store.cells["test-cell"].reserved_memory_mib, 128);
            assert!(store.pending_deployments.is_empty());
            let record = store.containers.values().next().unwrap();
            assert_eq!(record.vcpus, Some(1));
            (record.name.clone(), record.clone())
        };
        // Stopped/legacy workload still reserves count/memory and its old CPU
        // is unknown rather than being silently counted as zero.
        {
            let mut store = state.store.write().await;
            let record = store.containers.get_mut(&name).unwrap();
            record.vcpus = None;
            record.state = "stopped".into();
        }
        let denied = deploy(app.clone(), "legacy-block").await;
        assert_eq!(denied.status(), StatusCode::CONFLICT);
        assert!(error_message(denied)
            .await
            .contains("unknown CPU reservations"));
        state
            .store
            .write()
            .await
            .containers
            .insert(name.clone(), old);
        state
            .store
            .write()
            .await
            .cells
            .get_mut("test-cell")
            .unwrap()
            .container_count = 0;
        let denied = deploy(app.clone(), "stale-counter").await;
        assert_eq!(denied.status(), StatusCode::CONFLICT);
        assert!(error_message(denied)
            .await
            .contains("counters do not match"));
        // Deletion recalculates count/memory from remaining inventory rather
        // than saturating stale cached counters.
        assert_eq!(
            request(app.clone(), "DELETE", &format!("/v1/containers/{name}"), "")
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            state.store.read().await.cells["test-cell"].reserved_memory_mib,
            0
        );
        assert_eq!(
            deploy(app, "replacement").await.status(),
            StatusCode::CREATED
        );
        assert_eq!(mock.runs.load(Ordering::SeqCst), 2);
        task.abort();
    }

    #[tokio::test]
    async fn ambiguous_absence_is_durable_and_requires_new_vmm_before_cleanup() {
        let dir = TestDir::new();
        let (state, mock, task) = fixture(&dir).await;
        mock.mode.store(1, Ordering::SeqCst);
        let app = build_router(state.clone(), true);
        let failed = deploy(app.clone(), "uncertain").await;
        assert_eq!(failed.status(), StatusCode::BAD_GATEWAY);
        assert!(error_message(failed)
            .await
            .contains("pending admission retained"));
        assert!(AppState::load_state(&state.cfg)
            .unwrap()
            .pending_deployments
            .contains_key("uncertain"));
        assert!(state.store.read().await.containers.is_empty());
        let cell_list = request(app.clone(), "GET", "/v1/cells", "").await;
        let body = to_bytes(cell_list.into_body(), 8192).await.unwrap();
        let cells: Vec<CellInfo> = serde_json::from_slice(&body).unwrap();
        assert_eq!(cells[0].pending_deployments, ["uncertain"]);
        assert_eq!(
            deploy(app.clone(), "another").await.status(),
            StatusCode::CONFLICT
        );
        assert_eq!(
            deploy(app.clone(), "uncertain").await.status(),
            StatusCode::CONFLICT
        );
        assert_eq!(mock.runs.load(Ordering::SeqCst), 1);
        let denied = request(app.clone(), "DELETE", "/v1/containers/uncertain", "").await;
        assert_eq!(denied.status(), StatusCode::CONFLICT);
        assert!(error_message(denied).await.contains("original guest"));
        // Simulate a verified fresh VMM identity, without real VM operations.
        state
            .store
            .write()
            .await
            .cells
            .get_mut("test-cell")
            .unwrap()
            .process_identity = Some(ProcessIdentity {
            boot_id: "fixture".into(),
            start_ticks: 2,
        });
        assert_eq!(
            request(app.clone(), "DELETE", "/v1/containers/uncertain", "")
                .await
                .status(),
            StatusCode::OK
        );
        assert!(AppState::load_state(&state.cfg)
            .unwrap()
            .pending_deployments
            .is_empty());
        mock.mode.store(0, Ordering::SeqCst);
        assert_eq!(deploy(app, "another").await.status(), StatusCode::CREATED);
        task.abort();
    }

    #[tokio::test]
    async fn ambiguous_active_workload_requires_explicit_delete_and_untracked_active_is_denied() {
        let dir = TestDir::new();
        let (state, mock, task) = fixture(&dir).await;
        let app = build_router(state.clone(), true);
        // Existing untracked active workload is not automatically removed by
        // admission. An inactive leftover still blocks reuse of its own name.
        mock.records.lock().await.push(GuestContainerSummary {
            name: "unknown-guest".into(),
            image: "alpine".into(),
            status: "running".into(),
        });
        let denied = deploy(app.clone(), "new").await;
        assert_eq!(denied.status(), StatusCode::CONFLICT);
        assert!(error_message(denied).await.contains("unrecorded active"));
        assert_eq!(mock.records.lock().await.len(), 1);
        assert_eq!(mock.runs.load(Ordering::SeqCst), 0);
        mock.records.lock().await[0].status = "exited".into();
        assert_eq!(
            deploy(app.clone(), "unknown-guest").await.status(),
            StatusCode::CONFLICT
        );
        // A stopped untracked record also blocks adding another co-resident.
        let denied=deploy(app.clone(),"different").await;
        assert_eq!(denied.status(),StatusCode::CONFLICT);
        assert!(error_message(denied).await.contains("untracked or unverified"));
        assert_eq!(mock.records.lock().await.len(),1);
        assert_eq!(mock.runs.load(Ordering::SeqCst),0);
        // Model explicit reconciliation in the isolated mock only; the
        // daemon did not delete the leftover automatically.
        mock.records.lock().await.clear();
        mock.mode.store(2, Ordering::SeqCst);
        let failed = deploy(app.clone(), "uncertain-active").await;
        assert_eq!(failed.status(), StatusCode::BAD_GATEWAY);
        assert!(state
            .store
            .read()
            .await
            .pending_deployments
            .contains_key("uncertain-active"));
        assert!(mock
            .records
            .lock()
            .await
            .iter()
            .any(|record| record.name == "uncertain-active"));
        assert_eq!(
            deploy(app.clone(), "another").await.status(),
            StatusCode::CONFLICT
        );
        assert_eq!(
            request(app.clone(), "DELETE", "/v1/containers/uncertain-active", "")
                .await
                .status(),
            StatusCode::OK
        );
        assert!(!mock
            .records
            .lock()
            .await
            .iter()
            .any(|record| record.name == "uncertain-active"));
        assert!(!mock
            .records
            .lock()
            .await
            .iter()
            .any(|record| record.name == "unknown-guest"));
        assert!(state.store.read().await.pending_deployments.is_empty());
        mock.mode.store(0, Ordering::SeqCst);
        assert_eq!(deploy(app, "another").await.status(), StatusCode::CREATED);
        task.abort();
    }

    #[tokio::test]
    async fn failed_final_save_does_not_report_durable_success_after_guest_creation() {
        let dir = TestDir::new();
        let (state, mock, task) = fixture(&dir).await;
        *mock.fail_final_save.lock().await = Some(state.cfg.state_dir.clone());
        let app = build_router(state.clone(), true);
        let response = deploy(app.clone(), "final-save-failure").await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(mock.runs.load(Ordering::SeqCst), 1);
        assert!(state.persistence_failed.load(Ordering::Acquire));
        let previous_cfg = Config {
            state_dir: state.cfg.state_dir.with_file_name("previous-state"),
            ..(*state.cfg).clone()
        };
        let persisted = AppState::load_state(&previous_cfg).unwrap();
        // The last durable checkpoint retained the pending marker and did
        // not claim a workload was successfully recorded.
        assert!(persisted
            .pending_deployments
            .contains_key("final-save-failure"));
        assert!(!persisted.containers.contains_key("final-save-failure"));
        assert_eq!(
            deploy(app, "another").await.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(mock.runs.load(Ordering::SeqCst), 1);
        task.abort();
    }

    #[tokio::test]
    async fn guest_only_noncanonical_or_orphaned_intent_refused_before_any_create(){
        let _fixture_epoch=super::super::persistence_tests::CHECKED_PLAN_FIXTURE.lock().await;
        let dir=TestDir::new();
        let (mut state,mock,task)=fixture(&dir).await;
        Arc::make_mut(&mut state.cfg).runtime.run_dir=dir.0.join("run");
        // Exercise the real slug helper rather than naïve "iso-" concatenation:
        // repeated hyphens and the long-name hashed suffix both matter here.
        let owner=format!("{}--{}","a".repeat(22),"b".repeat(24));
        let canonical=ironcell_core::placement::isolated_cell_name(&owner);
        assert_ne!(canonical,format!("iso-{owner}"));
        let wrong="retained-alternate";
        {
            let mut store=state.store.write().await;
            let mut cell=store.cells.remove("test-cell").unwrap();
            let token=store.guest_tokens.remove("test-cell").unwrap();
            cell.kind=CellKind::Isolated;cell.name=wrong.into();
            store.cells.insert(wrong.into(),cell);
            store.guest_tokens.insert(wrong.into(),token);
            store.schema_version=9;
            store.guest_only_owners.insert(wrong.into(),owner.clone());
        }
        let path=dir.0.join("owner.json");
        // Persist malformed raw JSON only in the disposable test fixture;
        // the normal writer must already refuse it.
        {
            let invalid=state.store.read().await;
            assert!(super::super::write_state(&path,&invalid).is_err());
            super::super::write_private_file(&path,&serde_json::to_vec(&*invalid).unwrap()).unwrap();
        }
        assert!(super::super::read_state(&path).unwrap_err().to_string().contains("invalid guest-only owner"));
        let app=build_router(state.clone(),true);
        let req=serde_json::json!({"name":owner,"image":"alpine","placement":"isolated","user":"101:101",
            "publication_scope":"guest_only","ports":[{"host_port":18080,"container_port":8080}]});
        async fn assert_no_effect(state:&AppState,mock:&MockGuest,app:Router,req:&serde_json::Value,canonical:&str){
            let before=serde_json::to_vec(&*state.store.read().await).unwrap();
            let response=request(app.clone(),"POST","/v1/containers",&req.to_string()).await;
            assert_eq!(response.status(),StatusCode::CONFLICT);
            let plan=request(app.clone(),"POST","/v1/containers/plan",&serde_json::json!({"containers":[req]}).to_string()).await;
            assert_eq!(plan.status(),StatusCode::OK);
            let plan:serde_json::Value=serde_json::from_slice(&to_bytes(plan.into_body(),8192).await.unwrap()).unwrap();
            assert_eq!(plan["entries"][0]["action"],"conflict");
            let apply=serde_json::json!({"containers":[req],"plan_digest":plan["plan_digest"]});
            assert_eq!(request(app,"POST","/v1/containers/apply",&apply.to_string()).await.status(),StatusCode::CONFLICT);
            assert_eq!(serde_json::to_vec(&*state.store.read().await).unwrap(),before);
            assert!(!state.cfg.runtime.run_dir.exists());
            assert!(!state.cfg.state_dir.join("vms").join(canonical).exists());
            assert!(!state.persistence_failed.load(Ordering::Acquire));
            assert_eq!(mock.runs.load(Ordering::SeqCst),0);
        }
        assert_no_effect(&state,&mock,app.clone(),&req,&canonical).await;
        // Correct key but mismatched embedded cell.name is independently
        // invalid. Canonicalizing the key alone must not repair or boot it.
        {
            let mut store=state.store.write().await;
            let cell=store.cells.remove(wrong).unwrap();
            store.cells.insert(canonical.clone(),cell);
            store.guest_only_owners.remove(wrong);
            store.guest_only_owners.insert(canonical.clone(),owner.clone());
        }
        super::super::write_private_file(&path,&serde_json::to_vec(&*state.store.read().await).unwrap()).unwrap();
        assert!(super::super::read_state(&path).unwrap_err().to_string().contains("invalid guest-only owner"));
        assert_no_effect(&state,&mock,app.clone(),&req,&canonical).await;
        // A truly canonical retained owner with the long-name helper is
        // accepted by persistence, independent of any deployment.
        {
            let mut store=state.store.write().await;
            store.cells.get_mut(&canonical).unwrap().name=canonical.clone();
        }
        super::super::write_state(&path,&*state.store.read().await).unwrap();
        assert_eq!(super::super::read_state(&path).unwrap().guest_only_owners[&canonical],owner);
        // A forged unrelated owner/cell label still targets the canonical IP.
        // This is refused both while pinned and before first private pin.
        {
            let mut store=state.store.write().await;
            let target_ip=store.cells[&canonical].ip_address.clone().unwrap();
            store.port_forwards.push(PortForwardRule{host_port:19091,container_port:80,protocol:"tcp".into(),
                cell_name:"mislabeled-cell".into(),target_ip,container_name:"mislabeled-owner".into(),active:false});
        }
        assert_no_effect(&state,&mock,app.clone(),&req,&canonical).await;
        // A preexisting private-target DNAT contradiction is also a blocker
        // for unrelated new public admission, before it can create a VM.
        let public=serde_json::json!({"name":"fresh-public","image":"alpine","placement":"isolated","user":"101:101",
            "ports":[{"host_port":19092,"container_port":80}]});
        assert_no_effect(&state,&mock,app.clone(),&public,"iso-fresh-public").await;
        {
            state.store.write().await.guest_only_owners.clear();
        }
        assert_no_effect(&state,&mock,app.clone(),&req,&canonical).await;
        // Pending intent targeting the preexisting canonical IP is also refused.
        {
            let mut store=state.store.write().await;
            let rule=store.port_forwards.pop().unwrap();
            store.pending_deployments.insert("mislabeled-owner".into(),PendingDeployment{publication_scope:None,
                cell_name:"mislabeled-cell".into(),vmm_identity:None,port_intents:vec![rule],named_volumes:false,runtime_profile:None});
        }
        assert_no_effect(&state,&mock,app.clone(),&req,&canonical).await;
        state.store.write().await.pending_deployments.clear();
        // Legacy orphan public rule for the same requested owner, with no
        // selected canonical cell or ledger, is separately refused early.
        {
            let mut store=state.store.write().await;
            store.cells.remove(&canonical);
            store.guest_only_owners.clear();
            store.port_forwards.push(PortForwardRule{host_port:19090,container_port:80,protocol:"tcp".into(),
                cell_name:wrong.into(),target_ip:"10.77.0.50".into(),container_name:owner.clone(),active:false});
        }
        assert_no_effect(&state,&mock,app.clone(),&req,&canonical).await;
        // Pending public intent bound to exact owner is also rejected even
        // when held under another pending key due to malformed legacy state.
        {
            let mut store=state.store.write().await;
            let rule=store.port_forwards.pop().unwrap();
            store.pending_deployments.insert("foreign".into(),PendingDeployment{publication_scope:None,
                cell_name:wrong.into(),vmm_identity:None,port_intents:vec![rule],named_volumes:false,runtime_profile:None});
        }
        assert_no_effect(&state,&mock,app.clone(),&req,&canonical).await;
        // A differently labeled orphan can target the *next* allocation
        // before any canonical cell exists. Refuse before creating it.
        {
            let mut store=state.store.write().await;
            store.pending_deployments.clear();
            let ip=super::super::allocate_guest_ip(&state.cfg.network,&std::collections::BTreeSet::new()).unwrap();
            store.port_forwards.push(PortForwardRule{host_port:19091,container_port:80,protocol:"tcp".into(),
                cell_name:"mislabeled-cell".into(),target_ip:ip,container_name:"mislabeled-owner".into(),active:false});
        }
        assert_no_effect(&state,&mock,app,&req,&canonical).await;
        task.abort();
    }

    #[tokio::test]
    async fn guest_only_scope_is_durable_before_post_and_cannot_promote(){
        let _fixture_epoch=super::super::persistence_tests::CHECKED_PLAN_FIXTURE.lock().await;
        let dir=TestDir::new();
        let (mut state,mock,task)=fixture(&dir).await;
        // Invalid nft table is a fail-safe: any accidental publication must fail
        // before executing a real nft command on the laptop.
        Arc::make_mut(&mut state.cfg).network.auto_port_forward=true;
        Arc::make_mut(&mut state.cfg).network.nft_table="invalid;table".into();
        {
            let mut store=state.store.write().await;
            let mut cell=store.cells.remove("test-cell").unwrap();
            let token=store.guest_tokens.remove("test-cell").unwrap();
            cell.name="iso-private-app".into();cell.kind=CellKind::Isolated;
            let mut unrelated=cell.clone();
            unrelated.name="iso-unrelated".into();unrelated.ip_address=Some("10.77.0.50".into());
            unrelated.pid=None;unrelated.process_identity=None;unrelated.state=CellState::Stopped;
            unrelated.container_count=1;unrelated.reserved_memory_mib=128;
            let unrelated_request:DeployContainerRequest=serde_json::from_value(serde_json::json!({
                "name":"unrelated","image":"alpine","placement":"isolated","user":"101:101",
                "ports":[{"host_port":18080,"container_port":80}]})).unwrap();
            let placement=ironcell_core::placement::decide_placement(&unrelated_request,&[],&state.cfg.placement);
            store.containers.insert("unrelated".into(),ironcell_core::ContainerInfo{publication_scope:None,
                colocation_verified:false,runtime_profile:None,name:"unrelated".into(),image:"alpine".into(),
                cell_name:unrelated.name.clone(),state:"stopped".into(),ports:unrelated_request.ports,volumes:vec![],stack:None,
                memory_mib:128,vcpus:Some(1),placement,created_at:Utc::now(),last_error:None});
            store.cells.insert(unrelated.name.clone(),unrelated);
            store.cells.insert(cell.name.clone(),cell);
            store.guest_tokens.insert("iso-private-app".into(),token);
            // An unrelated public node tuple must not reserve the isolated
            // guest-local listener. No rule is applied in the fixture.
            store.port_forwards.push(PortForwardRule{host_port:18080,container_port:80,protocol:"tcp".into(),
                cell_name:"iso-unrelated".into(),target_ip:"10.77.0.50".into(),container_name:"unrelated".into(),active:false});
        }
        let app=build_router(state.clone(),true);
        *mock.observe_guest_only_fence.lock().await=Some(state.cfg.state_dir.join("state.json"));
        mock.named_volume_capability.store(1,Ordering::SeqCst);
        let private=serde_json::json!({"name":"private-app","image":"alpine","placement":"isolated","user":"101:101",
            "publication_scope":"guest_only","volumes":["data:/data"],"ports":[{"host_port":18080,"container_port":8080}]});
        let body=private.to_string();
        mock.mode.store(1,Ordering::SeqCst);
        assert_eq!(request(app.clone(),"POST","/v1/containers",&body).await.status(),StatusCode::BAD_GATEWAY);
        let pending=AppState::load_state(&state.cfg).unwrap();
        assert_eq!(pending.schema_version,9);
        assert_eq!(pending.pending_deployments["private-app"].publication_scope,Some(ironcell_core::PublicationScope::GuestOnly));
        assert!(pending.pending_deployments["private-app"].port_intents.is_empty());
        state.store.write().await.cells.get_mut("iso-private-app").unwrap().process_identity=Some(ProcessIdentity{boot_id:"fixture".into(),start_ticks:2});
        assert_eq!(request(app.clone(),"DELETE","/v1/containers/private-app","").await.status(),StatusCode::OK);
        let retained=AppState::load_state(&state.cfg).unwrap();
        assert_eq!(retained.guest_only_owners["iso-private-app"],"private-app");
        assert_eq!(retained.cells["iso-private-app"].volume_owner.as_deref(),Some("private-app"));
        // Scope cannot be silently promoted after reconciliation.
        let mut public=private.clone();public.as_object_mut().unwrap().remove("publication_scope");
        assert_eq!(request(app.clone(),"POST","/v1/containers",&public.to_string()).await.status(),StatusCode::CONFLICT);
        let other=serde_json::json!({"name":"other","image":"alpine","placement":{"named":"iso-private-app"},"user":"101:101"});
        assert_eq!(request(app.clone(),"POST","/v1/containers",&other.to_string()).await.status(),StatusCode::CONFLICT);
        mock.mode.store(0,Ordering::SeqCst);
        let manifest=serde_json::json!({"containers":[private.clone()]});
        let response=request(app.clone(),"POST","/v1/containers/plan",&manifest.to_string()).await;
        assert_eq!(response.status(),StatusCode::OK);
        let plan:serde_json::Value=serde_json::from_slice(&to_bytes(response.into_body(),8192).await.unwrap()).unwrap();
        assert_eq!(plan["entries"][0]["action"],"create");
        let bad_apply=serde_json::json!({"containers":[public],"plan_digest":plan["plan_digest"]});
        assert_eq!(request(app.clone(),"POST","/v1/containers/apply",&bad_apply.to_string()).await.status(),StatusCode::CONFLICT);
        assert_eq!(mock.runs.load(Ordering::SeqCst),1);
        let apply=serde_json::json!({"containers":[private.clone()],"plan_digest":plan["plan_digest"]});
        let response=request(app.clone(),"POST","/v1/containers/apply",&apply.to_string()).await;
        assert_eq!(response.status(),StatusCode::OK);
        let reply:serde_json::Value=serde_json::from_slice(&to_bytes(response.into_body(),8192).await.unwrap()).unwrap();
        assert_eq!(reply["entries"][0]["action"],"created");
        let response=request(app.clone(),"GET","/v1/containers","").await;
        let reply:serde_json::Value=serde_json::from_slice(&to_bytes(response.into_body(),8192).await.unwrap()).unwrap();
        assert_eq!(reply[0]["publication_scope"],"guest_only");
        assert_eq!(request(app.clone(),"POST","/v1/containers/private-app/stop","").await.status(),StatusCode::OK);
        let response=request(app.clone(),"POST","/v1/containers/plan",&manifest.to_string()).await;
        let plan:serde_json::Value=serde_json::from_slice(&to_bytes(response.into_body(),8192).await.unwrap()).unwrap();
        assert_eq!(plan["entries"][0]["action"],"match");
        let apply=serde_json::json!({"containers":[private],"plan_digest":plan["plan_digest"]});
        let response=request(app.clone(),"POST","/v1/containers/apply",&apply.to_string()).await;
        let reply:serde_json::Value=serde_json::from_slice(&to_bytes(response.into_body(),8192).await.unwrap()).unwrap();
        assert_eq!(reply["entries"][0]["action"],"matched");
        assert_eq!(mock.records.lock().await[0].status,"stopped");
        // Legacy direct identical reapply deliberately resumes existing
        // workload, unlike checked match; no new pull/POST or host DNAT.
        // The loopback mock is the existing guest, not a real VMM. A
        // synthetic unreachable positive PID selects resume without boot.
        state.store.write().await.cells.get_mut("iso-private-app").unwrap().pid=Some(1_000_000_000);
        assert_eq!(request(app.clone(),"POST","/v1/containers",&body).await.status(),StatusCode::CREATED);
        assert_eq!(mock.records.lock().await[0].status,"running");
        assert_eq!(mock.runs.load(Ordering::SeqCst),2);
        let durable=AppState::load_state(&state.cfg).unwrap();
        assert_eq!(durable.port_forwards.len(),1);assert_eq!(durable.port_forwards[0].container_name,"unrelated");
        assert!(durable.pending_deployments.is_empty());
        // Explicit attempted publication must be rejected before the nft call.
        let forged=PortForwardRule{host_port:18080,container_port:8080,protocol:"tcp".into(),cell_name:"iso-private-app".into(),
            target_ip:"127.0.0.1".into(),container_name:"private-app".into(),active:false};
        assert!(super::super::publish_workload_port(&state,&forged).await.unwrap_err().to_string().contains("guest-only"));
        let private_ip=durable.cells["iso-private-app"].ip_address.clone().unwrap();
        let mislabeled=PortForwardRule{host_port:19091,container_port:80,protocol:"tcp".into(),
            cell_name:"iso-unrelated".into(),target_ip:private_ip,container_name:"unrelated".into(),active:false};
        // Both actual nft boundaries fail closed on numeric IP even though
        // labels identify the unrelated legitimate public workload.
        assert!(super::super::publish_workload_port(&state,&mislabeled).await.unwrap_err().to_string().contains("guest-only"));
        assert!(super::super::checked_start::test_publish(&state,&mislabeled).await.unwrap_err().to_string().contains("guest-only"));
        assert!(super::super::ensure_not_guest_only_port(&state,&durable.port_forwards[0]).await.is_ok());
        let target_bad=dir.0.join("target-ip.json");
        for pending in [false,true]{
            let mut bad_state:PersistedState=serde_json::from_value(serde_json::to_value(&durable).unwrap()).unwrap();
            if pending{
                bad_state.pending_deployments.insert("mislabeled".into(),PendingDeployment{publication_scope:None,
                    cell_name:"iso-unrelated".into(),vmm_identity:None,port_intents:vec![mislabeled.clone()],named_volumes:false,runtime_profile:None});
            }else{bad_state.port_forwards.push(mislabeled.clone());}
            assert!(super::super::write_state(&target_bad,&bad_state).unwrap_err().to_string().contains("guest-only"));
            super::super::write_private_file(&target_bad,&serde_json::to_vec(&bad_state).unwrap()).unwrap();
            assert!(super::super::read_state(&target_bad).unwrap_err().to_string().contains("guest-only"));
        }
        let mut malformed=serde_json::to_value(&durable).unwrap();malformed["schema_version"]=serde_json::json!(8);
        let bad=dir.0.join("downgrade.json");std::fs::write(&bad,serde_json::to_vec(&malformed).unwrap()).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bad,std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(super::super::read_state(&bad).is_err());
        let mut malformed=serde_json::to_value(&durable).unwrap();malformed["port_forwards"].as_array_mut().unwrap().push(serde_json::to_value(&forged).unwrap());
        std::fs::write(&bad,serde_json::to_vec(&malformed).unwrap()).unwrap();
        assert!(super::super::read_state(&bad).is_err());
        assert_eq!(request(app.clone(),"DELETE","/v1/containers/private-app","").await.status(),StatusCode::OK);
        assert_eq!(AppState::load_state(&state.cfg).unwrap().guest_only_owners["iso-private-app"],"private-app");
        assert_eq!(mock.runs.load(Ordering::SeqCst),2);
        task.abort();
    }

    #[tokio::test]
    async fn pending_publication_intents_survive_ambiguity_and_failed_withdrawal() {
        let dir = TestDir::new();
        let (mut state, mock, task) = fixture(&dir).await;
        // The invalid table fails validation before any nft command; do
        // not touch the actual host's network in this regression fixture.
        Arc::make_mut(&mut state.cfg).network.auto_port_forward = true;
        Arc::make_mut(&mut state.cfg).network.nft_table = "invalid;table".into();
        mock.mode.store(2, Ordering::SeqCst); // guest created but POST failed
        let app = build_router(state.clone(), true);
        let body = |name| serde_json::json!({
            "name": name, "image":"alpine", "placement":{"named":"test-cell"},"user":"1000:1000",
            "ports":[{"host_port":18080,"container_port":8080,"protocol":"tcp"}]
        }).to_string();
        let failed = request(app.clone(), "POST", "/v1/containers", &body("pending-port")).await;
        assert_eq!(failed.status(), StatusCode::BAD_GATEWAY);
        let durable = AppState::load_state(&state.cfg).unwrap();
        let intents = &durable.pending_deployments["pending-port"].port_intents;
        assert_eq!(intents.len(), 1);
        assert_eq!(intents[0].host_port, 18080);
        assert_eq!(intents[0].container_port, 8080);
        assert_eq!(intents[0].cell_name, "test-cell");
        assert_eq!(intents[0].container_name, "pending-port");
        assert!(!intents[0].active);
        // No other cell can re-reserve this potentially published port.
        let conflict = request(app.clone(), "POST", "/v1/containers", &body("other-port")).await;
        assert_eq!(conflict.status(), StatusCode::CONFLICT);
        assert!(error_message(conflict).await.contains("host port is held"));
        // Pending DELETE must not release name/port when nft withdrawal
        // cannot be confirmed, even if guest removal would have succeeded.
        let cleanup = request(app.clone(), "DELETE", "/v1/containers/pending-port", "").await;
        assert_eq!(cleanup.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(error_message(cleanup).await.contains("pending port withdrawal not confirmed"));
        assert_eq!(mock.records.lock().await.len(), 1);
        assert_eq!(AppState::load_state(&state.cfg).unwrap().pending_deployments["pending-port"].port_intents.len(), 1);
        // Corrupt persisted rule identity must not permit recovery with an
        // arbitrary unrelated target/comment.
        let path = state.cfg.state_dir.join("state.json");
        let mut stored: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        stored["pending_deployments"]["pending-port"]["port_intents"][0]["container_name"] = serde_json::json!("unrelated");
        std::fs::write(&path, serde_json::to_vec(&stored).unwrap()).unwrap();
        assert!(AppState::load_state(&state.cfg).is_err());
        task.abort();
    }

    #[tokio::test]
    async fn failed_reservation_persistence_never_calls_guest_run() {
        let dir = TestDir::new();
        let (state, mock, task) = fixture(&dir).await;
        std::fs::write(&state.cfg.state_dir, "not a directory").unwrap();
        let app = build_router(state.clone(), true);
        assert_eq!(
            deploy(app, "persist-failure").await.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(mock.runs.load(Ordering::SeqCst), 0);
        assert!(state.store.read().await.containers.is_empty());
        assert!(state.persistence_failed.load(Ordering::Acquire));
        task.abort();
    }
}

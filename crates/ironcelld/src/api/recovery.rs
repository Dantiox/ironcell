// SPDX-License-Identifier: AGPL-3.0-only
//! Restore existing Podman containers in place. Never recreate their filesystems.

use super::*;
use sha2::{Digest, Sha256};
use std::time::Duration;

impl PersistedState {
    pub fn prepare_recovery(&mut self, cfg: &Config, maintenance: bool) {
        // Migrate old state only where intent is unambiguous. Never auto-start
        // a legacy stopped container, which may have been stopped by the user.
        let mut verified_active = BTreeSet::new();
        for cell in self.cells.values_mut() {
            if cell.state == CellState::RecoveryRequired
                || (cell.state == CellState::Starting && cell.pid.is_none())
            {
                // Starting was durably reserved before spawning. No durable PID
                // is not proof that the child never launched. Keep the fence
                // across every daemon restart, including maintenance recovery.
                cell.state = CellState::RecoveryRequired;
                cell.last_error = Some("interrupted VM launch; operator reconciliation required (no supported online clear)".into());
                self.desired_cells.remove(&cell.name);
                continue;
            }
            if cell.state == CellState::Running && cell.guest_variant.is_standard() {
                self.desired_cells.insert(cell.name.clone());
            }
            if !cell.guest_variant.is_standard() && !self.containers.values().any(|item|item.cell_name==cell.name){self.desired_cells.remove(&cell.name);}
            match crate::vmm::recover_process_identity(cfg, cell) {
                Ok(true) => { if maintenance { verified_active.insert(cell.name.clone()); } },
                Ok(false) => {
                    cell.pid = None;
                    cell.process_identity = None;
                    cell.state = CellState::Stopped;
                }
                Err(error) => {
                    cell.state = CellState::Degraded;
                    cell.last_error = Some(error.to_string());
                    if !maintenance { self.desired_cells.remove(&cell.name); }
                    // Keep unresolved process identity for explicit operator recovery.
                }
            }
        }
        for item in self.containers.values_mut() {
            if self.cells.get(&item.cell_name).is_some_and(|cell|cell.state==CellState::RecoveryRequired) {
                item.state="unknown".into();
                continue;
            }
            if checked_start::fenced(item){
                self.desired_containers.remove(&item.name);
                item.state="unknown".into();
                continue;
            }
            if item.state == "running" && item.runtime_profile!=Some(ironcell_core::RuntimeProfile::HttpEchoRemapV1) {
                self.desired_containers.insert(item.name.clone());
            }
            // A surviving verified VM may still have running containers,
            // but guest recovery/inspection is deliberately deferred.
            let remap_quarantined=item.runtime_profile==Some(ironcell_core::RuntimeProfile::HttpEchoRemapV1)
                && item.state=="unknown" && !self.desired_containers.contains(&item.name);
            item.state = if remap_quarantined || (maintenance && verified_active.contains(&item.cell_name)) {
                "unknown".into()
            } else {
                "stopped".into()
            };
        }
        for rule in &mut self.port_forwards {
            rule.active = false;
        }
    }

    /// An uncertain remap proof/boot is not a deferred automatic retry.
    /// Keep the private identity and dedicated disk for explicit reconciliation.
    pub(super) fn quarantine_remap(&mut self,cell:&str,message:&str){
        self.desired_cells.remove(cell);
        for item in self.containers.values_mut().filter(|item|item.cell_name==cell
            && item.runtime_profile==Some(ironcell_core::RuntimeProfile::HttpEchoRemapV1)){
            if self.desired_containers.remove(&item.name){
                item.state="unknown".into();
                if !checked_start::fenced(item){item.last_error=Some(message.into());}
            }
        }
    }

    pub(super) fn forget_container(&mut self, name: &str) {
        self.desired_containers.remove(name);
        self.spec_hashes.remove(name);
        self.remap_container_ids.remove(name);
        self.containers.remove(name);
    }

    fn workloads(&self, cell: &str) -> Vec<String> {
        self.containers
            .values()
            .filter(|c| c.cell_name == cell && self.desired_containers.contains(&c.name) && !checked_start::fenced(c))
            .map(|c| c.name.clone())
            .collect()
    }
}

pub(super) fn spec_hash(req: &DeployContainerRequest) -> serde_json::Result<String> {
    // All maps in the typed request use deterministic BTreeMap ordering.
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(req)?)))
}

pub async fn restore_on_startup(state: &AppState) -> Result<(), String> {
    let frozen = state.maintenance.read().await.enabled();
    let (cells, rules) = {
        let store = state.store.read().await;
        (store.desired_cells.clone(), store.port_forwards.clone())
    };
    // A daemon restart leaves the host rules intact. Withdraw them before
    // publishing a service again, including rules for guests that fail to boot.
    for rule in rules {
        if let Err(error) = remove_port_forward(&state.cfg.network, &rule).await {
            warn!(%error, "cannot withdraw stale port during recovery");
            state.persistence_failed.store(true, Ordering::Release);
            return Err("cannot withdraw stale port during recovery".into());
        }
    }
    if frozen {
        return defer_workload_recovery(state).await;
    }
    let mut failures = 0usize;
    for name in cells {
        if state.persistence_failed.load(Ordering::Acquire) {
            return Err("durable state unavailable; recovery stopped".into());
        }
        let active = {
            let store = state.store.read().await;
            store.cells.get(&name).filter(|c| c.pid.is_some()).cloned()
        };
        let result = if let Some(cell) = active {
            match crate::vmm::restore_cell_network(&state.cfg, &cell).await {
                Ok(()) => {
                    let token = state.store.read().await.guest_tokens.get(&name).cloned();
                    match token {
                        Some(token) => restore_workloads(state, &cell, &token).await,
                        None => Err("missing guest token".into()),
                    }
                }
                Err(error) => Err(format!("cannot restore guest network identity: {error}")),
            }
        } else {
            boot_existing(state, &name)
                .await
                .map_err(|(_, e)| e)
                .and_then(|cell| cell.last_error.map_or(Ok(()), Err))
        };
        if let Err(message) = &result {
            failures += 1;
            warn!(cell = %name, error = %message, "automatic recovery failed");
            let mut store=state.store.write().await;
            if store.cells.get(&name).is_some_and(|cell|!cell.guest_variant.is_standard()){
                store.quarantine_remap(&name,"remap recovery uncertain; explicit reconciliation required");
            }
            if let Some(record) = store.cells.get_mut(&name) {
                record.last_error = Some(message.clone());
                if record.pid.is_none() && record.state != CellState::RecoveryRequired {
                    record.state = CellState::Degraded;
                }
            }
        }
        state
            .audit
            .record(&AuditEvent::new(
                AuditEvent::fresh_request_id(),
                "system",
                "local",
                "cell.restore",
                &name,
                if result.is_ok() {
                    AuditOutcome::Success
                } else {
                    AuditOutcome::Failure
                },
                result.err(),
            ))
            .await;
    }
    if state.persistence_failed.load(Ordering::Acquire) {
        return Err("durable state unavailable; recovery stopped".into());
    }
    state.save_state().await.map_err(|(_, error)| error)?;
    // The deferred recovery was attempted. Individual failures remain
    // observable in audit/state; do not silently retry all healthy cells.
    state.maintenance.write().await.set_recovery_deferred(false);
    if failures > 0 {
        return Err(format!("{failures} cell(s) failed recovery; inspect cell state and audit"));
    }
    Ok(())
}

async fn defer_workload_recovery(state: &AppState) -> Result<(), String> {
    state.maintenance.write().await.set_recovery_deferred(true);
    // Keep host-to-guest control available for inspection and safe stop of
    // existing verified VMMs. Never publish workload ports or call guest
    // start/boot while maintenance is enabled.
    let active = state.store.read().await.cells.values()
        .filter(|cell| cell.pid.is_some() && cell.state!=CellState::RecoveryRequired)
        .cloned().collect::<Vec<_>>();
    let mut failures = 0usize;
    for cell in active {
        if let Err(error) = crate::vmm::restore_cell_network(&state.cfg, &cell).await {
            failures += 1;
            warn!(cell = %cell.name, %error, "maintenance: verified guest network recovery failed");
            if let Some(record) = state.store.write().await.cells.get_mut(&cell.name) {
                record.state = CellState::Degraded;
                record.last_error = Some(format!("maintenance: network identity recovery failed: {error}"));
            }
        }
    }
    // Preserve all desired records across repeated restarts while frozen.
    state.save_state().await.map_err(|(_, error)| error)?;
    state.audit.record(&AuditEvent::new(AuditEvent::fresh_request_id(), "system", "local",
        "maintenance.defer_recovery", "node",
        if failures == 0 { AuditOutcome::Success } else { AuditOutcome::Failure },
        Some("workload autostart and publication deferred".into()))).await;
    if failures > 0 {
        return Err(format!("{failures} existing cell(s) failed network recovery"));
    }
    Ok(())
}

pub(super) async fn restore_workloads(
    state: &AppState,
    cell: &CellInfo,
    token: &str,
) -> Result<(), String> {
    if cell.state == CellState::RecoveryRequired {
        return Err("interrupted VM launch; operator reconciliation required".into());
    }
    let names = state.store.read().await.workloads(&cell.name);
    let mut failures = Vec::new();
    for name in names {
        if let Err(e) = resume(state, cell, &name, token).await {
            failures.push(format!("{name}: {e}"));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

// A repeated deploy of an identical specification is an explicit request to
// run the existing container. A different or unknown spec must never replace it.
pub(super) async fn reapply(
    state: &AppState,
    info: ContainerInfo,
    digest: &str,
) -> Result<ContainerInfo, (StatusCode, String)> {
    let (cell, token) = {
        let store = state.store.read().await;
        match store.spec_hashes.get(&info.name) {
            Some(saved) if saved == digest => {}
            Some(_) => {
                return Err((
                    StatusCode::CONFLICT,
                    "container specification changed; existing data preserved".into(),
                ))
            }
            None => {
                return Err((
                    StatusCode::CONFLICT,
                    "legacy container has no specification digest; existing data preserved".into(),
                ))
            }
        }
        let cell = store
            .cells
            .get(&info.cell_name)
            .cloned()
            .ok_or_else(|| (StatusCode::NOT_FOUND, "missing cell".into()))?;
        workload_admission::check_volume_owner(&cell, &info.name)?;
        super::check_guest_only_owner(&store,&cell,&info.name,info.publication_scope)?;
        let token = store
            .guest_tokens
            .get(&info.cell_name)
            .cloned()
            .ok_or_else(|| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "missing guest token".into(),
                )
            })?;
        (cell, token)
    };
    let name = &info.name;
    let desired = state.store.read().await.desired_containers.contains(name);
    let needs_boot = cell.pid.is_none();
    let cell = if needs_boot {
        boot_existing(state, &cell.name).await?
    } else {
        cell
    };
    if cell.state != CellState::Running {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            cell.last_error
                .unwrap_or_else(|| "cell is not running".into()),
        ));
    }
    // boot_existing already resumed all desired workloads, including this one.
    if needs_boot && desired {
        let store = state.store.read().await;
        if let Some(error) = store
            .containers
            .get(name)
            .and_then(|item| item.last_error.clone())
        {
            return Err((StatusCode::BAD_GATEWAY, error));
        }
    } else {
        let result = resume(state, &cell, name, &token).await;
        state.save_state().await?;
        result.map_err(|e| (StatusCode::BAD_GATEWAY, e))?;
    }
    let item = state
        .store
        .read()
        .await
        .containers
        .get(name)
        .cloned()
        .ok_or_else(|| (StatusCode::NOT_FOUND, "container disappeared".into()))?;
    if item.state != "running" {
        return Err((
            StatusCode::BAD_GATEWAY,
            "guest did not resume container".into(),
        ));
    }
    Ok(item)
}

async fn resume(state: &AppState, cell: &CellInfo, name: &str, token: &str) -> Result<(), String> {
    validate_container_name(name).map_err(|e| e.to_string())?;
    let ip = cell.ip_address.as_deref().ok_or("missing guest IP")?;
    let client = ApiClient::new(
        &format!("http://{ip}:{}", state.cfg.runtime.guest_agent_port),
        Some(token.to_owned()),
        None,
        None,
    )
    .map_err(|e| e.to_string())?;
    let bundle_valid=if cell.guest_variant.is_standard(){true}else{
        crate::guest_assets::verify_for_variant(&state.cfg.runtime,cell.guest_variant).await
            .ok().and_then(|bundle|bundle.pin().ok()).is_some_and(|pin|Some(pin)==cell.guest_bundle_pin)
    };
    resume_verified_bundle(state,cell,name,&client,bundle_valid).await
}

pub(super) async fn resume_verified_bundle(state:&AppState,cell:&CellInfo,name:&str,client:&ApiClient,bundle_valid:bool)->Result<(),String>{
    if cell.state == CellState::RecoveryRequired {
        return Err("interrupted VM launch; operator reconciliation required".into());
    }
    let path = format!("/guest/v1/containers/{name}/start");
    let mut started = if !bundle_valid{Err("remap guest bundle missing or changed; refusing start".into())}else{tokio::time::timeout(
        Duration::from_secs(30),
        client.request::<(), serde_json::Value>("POST", &path, None),
    )
    .await
    .map_err(|_| "guest start timed out".to_string())
    .and_then(|result| result.map_err(|e| e.to_string()))
    .and_then(|body| {
        if body["name"] == name && body["status"] == "running" {
            Ok(())
        } else {
            Err("guest did not confirm container startup".into())
        }
    })};
    if !cell.guest_variant.is_standard() && started.is_ok() {
        let expected=state.store.read().await.remap_container_ids.get(name).cloned();
        started=workload_admission::remap_proof(client,name).await
            .map_err(|(_,message)|message).and_then(|proof|{
                if expected.as_deref()==Some(proof.container_id_sha256.as_str()){Ok(())}
                else{Err("remap stable identity mismatch".into())}
            });
    }
    let running = started.is_ok();
    let mut error = started.err();
    let mut rules = state
        .store
        .read()
        .await
        .port_forwards
        .iter()
        .filter(|r| r.container_name == name)
        .cloned()
        .collect::<Vec<_>>();
    for rule in &mut rules {
        if running && state.cfg.network.auto_port_forward {
            if rule.active {
                continue;
            }
            match publish_workload_port(state,rule).await {
                Ok(()) => rule.active = true,
                Err(e) => error = Some(format!("port forward {} failed: {e}", rule.host_port)),
            }
        } else if rule.active {
            if let Err(e) = withdraw_workload_port(state,rule).await {
                error = Some(e.to_string());
                if !cell.guest_variant.is_standard(){state.persistence_failed.store(true,Ordering::Release);}
                continue;
            }
            rule.active = false;
        }
    }
    let mut store = state.store.write().await;
    if running {
        store.desired_containers.insert(name.into());
    } else if !cell.guest_variant.is_standard(){store.desired_containers.remove(name);store.desired_cells.remove(&cell.name);}
    if let Some(item) = store.containers.get_mut(name) {
        item.state = if running { "running" } else if !cell.guest_variant.is_standard(){"unknown"} else { "stopped" }.into();
        item.last_error.clone_from(&error);
    }
    store.port_forwards.retain(|r| r.container_name != name);
    store.port_forwards.extend(rules);
    error.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use ironcell_core::decide_placement;
    use super::*;
    use ironcell_core::CellKind;

    fn fixture() -> anyhow::Result<(PersistedState, DeployContainerRequest)> {
        let request: DeployContainerRequest = serde_json::from_str(
            r#"{"name":"web","image":"nginx","env":{"KEY":"private-value"}}"#,
        )?;
        let cell = CellInfo {
            guest_variant: Default::default(), guest_bundle_pin: None, remap_owner: None,
            name: "shared-1".into(),
            kind: CellKind::Shared,
            state: CellState::Running,
            vcpus: 2,
            memory_mib: 1024,
            reserved_memory_mib: 128,
            disk_gib: 8,
            ip_address: Some("127.0.0.1".into()),
            socket_path: String::new(),
            pid: None,
            process_identity: None,
            container_count: 1,
            pending_deployments: Vec::new(),
            volume_owner: None,
            created_at: Utc::now(),
            last_error: None,
        };
        let item = ContainerInfo { publication_scope:None,
            colocation_verified: false,
            runtime_profile: None,
            name: request.name.clone(),
            image: request.image.clone(),
            cell_name: cell.name.clone(),
            state: "running".into(),
            ports: vec![],
            volumes: vec![],
            stack: None,
            memory_mib: 128,
            vcpus: Some(1),
            placement: decide_placement(&request, &[], &Default::default()),
            created_at: Utc::now(),
            last_error: None,
        };
        let mut store = PersistedState::default();
        store
            .guest_tokens
            .insert(cell.name.clone(), "test-token".into());
        store.cells.insert(cell.name.clone(), cell);
        store.containers.insert(item.name.clone(), item);
        Ok((store, request))
    }

    #[test]
    fn legacy_state_and_manual_stops_survive_reboot() -> anyhow::Result<()> {
        let (store, _) = fixture()?;
        let mut legacy = serde_json::to_value(store)?;
        for key in ["desired_cells", "desired_containers", "spec_hashes"] {
            legacy
                .as_object_mut()
                .ok_or_else(|| anyhow::anyhow!("invalid fixture"))?
                .remove(key);
        }
        let mut store: PersistedState = serde_json::from_value(legacy)?;
        let cfg = Config::default();
        store.prepare_recovery(&cfg, false);
        assert!(store.desired_cells.contains("shared-1"));
        assert_eq!(store.cells["shared-1"].state, CellState::Stopped);
        assert_eq!(store.workloads("shared-1"), ["web"]);
        // Manual cell stop suppresses autostart but retains container intent.
        store.desired_cells.remove("shared-1");
        let mut reloaded: PersistedState = serde_json::from_slice(&serde_json::to_vec(&store)?)?;
        reloaded.prepare_recovery(&cfg, false);
        assert!(reloaded.desired_cells.is_empty());
        assert_eq!(reloaded.workloads("shared-1"), ["web"]);
        reloaded.desired_containers.remove("web");
        reloaded.prepare_recovery(&cfg, false);
        assert!(reloaded.workloads("shared-1").is_empty());
        Ok(())
    }

    #[test]
    fn spec_digest_tracks_secrets_without_persisting_plaintext() -> anyhow::Result<()> {
        let (mut store, mut request) = fixture()?;
        let digest = spec_hash(&request)?;
        store.spec_hashes.insert("web".into(), digest.clone());
        assert!(!serde_json::to_string(&store)?.contains("private-value"));
        request.env.insert("KEY".into(), "changed".into());
        assert_ne!(spec_hash(&request)?, digest);
        store.forget_container("web");
        assert!(store.spec_hashes.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn restore_uses_authenticated_start_and_never_recreates() -> anyhow::Result<()> {
        let (mut store, request) = fixture()?;
        let mut cfg = Config::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        cfg.runtime.guest_agent_port = listener.local_addr()?.port();
        cfg.state_dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        let app = Router::new().route(
            "/guest/v1/containers/web/start",
            post(|headers: axum::http::HeaderMap| async move {
                assert_eq!(headers["authorization"], "Bearer test-token");
                Json(serde_json::json!({"name":"web","status":"running"}))
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let digest = spec_hash(&request)?;
        store.spec_hashes.insert("web".into(), digest.clone());
        store.prepare_recovery(&cfg, false);
        let mut cell = store.cells["shared-1"].clone();
        cell.pid = Some(42);
        cell.state = CellState::Running;
        store.cells.insert(cell.name.clone(), cell.clone());
        let state = AppState {
            audit: Arc::new(AuditLog::new(cfg.state_dir.join("audit"))),
            cfg: Arc::new(cfg),
            store: Arc::new(RwLock::new(store)),
            token_hash: Default::default(),
            credentials: Default::default(),
            maintenance: Default::default(),
            mutation_lock: Default::default(),
            persistence_failed: Default::default(),
            rate_limiter: Default::default(),
            request_metrics: Default::default(),
            started_at: Instant::now(),
            tls_fingerprint: Default::default(),
        };
        restore_workloads(&state, &cell, "test-token")
            .await
            .map_err(anyhow::Error::msg)?;
        let item = state.store.read().await.containers["web"].clone();
        assert_eq!(item.state, "running");
        assert!(matches!(
            reapply(&state, item.clone(), "changed").await,
            Err((StatusCode::CONFLICT, _))
        ));
        assert!(reapply(&state, item, &digest).await.is_ok());
        let saved = AppState::load_state(&state.cfg)?;
        assert_eq!(saved.cells["shared-1"].container_count, 1);
        assert_eq!(saved.cells["shared-1"].reserved_memory_mib, 128);
        assert_eq!(saved.containers.len(), 1);
        server.abort();
        std::fs::remove_file(state.cfg.state_dir.join("state.json"))?;
        std::fs::remove_dir(&state.cfg.state_dir)?;
        Ok(())
    }
}

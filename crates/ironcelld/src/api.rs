// SPDX-License-Identifier: AGPL-3.0-only
//! REST JSON API router, Bearer auth middleware, rate limiter, and state orchestration.

use crate::audit::AuditLog;
use crate::network::{allocate_guest_ip, apply_port_forward, remove_port_forward};
use crate::vmm::{delete_cell_storage, probe_host_checks, start_microvm, stop_microvm};
use axum::body::Body;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{header, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::Utc;
use ironcell_client::ApiClient;
use ironcell_core::auth::{generate_token, hash_token, verify_token_hash};
use ironcell_core::validate::{
    validate_cell_name, validate_container_image, validate_container_name, validate_env_key,
    validate_port_mapping,
};
use ironcell_core::{
    decide_placement, ApiErrorBody, AuditEvent, AuditOutcome, BatchDeployError, BatchDeployRequest,
    BatchDeployResponse, CellInfo, CellState, Config, ContainerInfo, CreateCellRequest,
    DeployContainerRequest, GuestLogsResponse, GuestRunRequest, HealthResponse, NodeStatus,
    PortForwardRule, TokenRotateResponse,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::RwLock;
use tower_http::limit::RequestBodyLimitLayer;
use tracing::{info, warn};

mod recovery;
pub use recovery::restore_on_startup;

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct PersistedState {
    pub cells: BTreeMap<String, CellInfo>,
    pub containers: BTreeMap<String, ContainerInfo>,
    pub port_forwards: Vec<PortForwardRule>,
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
}

#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<Config>,
    pub started_at: Instant,
    pub tls_fingerprint: Arc<Option<String>>,
    pub token_hash: Arc<RwLock<String>>,
    pub audit: Arc<AuditLog>,
    pub store: Arc<RwLock<PersistedState>>,
    pub mutations: Arc<tokio::sync::Mutex<()>>,
    pub rate_limiter: Arc<RwLock<HashMap<String, (Instant, u32)>>>,
}

impl AppState {
    async fn save_state(&self) -> Result<(), (StatusCode, String)> {
        self.persist().await.map_err(|error| {
            (StatusCode::INTERNAL_SERVER_ERROR, format!("failed to persist IronCell state: {error}"))
        })
    }

    async fn persist(&self) -> anyhow::Result<()> {
        use tokio::io::AsyncWriteExt;
        // API mutations and startup recovery share one lock. Publish only a
        // complete, private snapshot, including the manual stop policy.
        let dir = &self.cfg.state_dir;
        tokio::fs::create_dir_all(dir).await?;
        let bytes = serde_json::to_vec_pretty(&*self.store.read().await)?;
        let tmp = dir.join(format!("state-{}.tmp", uuid::Uuid::new_v4()));
        let mut file = tokio::fs::OpenOptions::new()
            .write(true).create_new(true).mode(0o600).open(&tmp).await?;
        let write = async {
            file.write_all(&bytes).await?;
            file.sync_all().await?;
            tokio::fs::rename(&tmp, dir.join("state.json")).await
        }.await;
        if let Err(error) = write {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(error.into());
        }
        tokio::fs::File::open(dir).await?.sync_all().await?;
        Ok(())
    }

    pub fn load_state(cfg: &Config) -> anyhow::Result<PersistedState> {
        let state_path = cfg.state_dir.join("state.json");
        match std::fs::read(&state_path) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(PersistedState::default()),
            Err(error) => Err(error.into()),
        }
    }
}

pub fn build_router(state: AppState, is_unix: bool) -> Router {
    let max_body = state.cfg.api.max_body_bytes;
    let protected = Router::new()
        .route("/v1/status", get(get_status))
        .route("/v1/cells", get(list_cells).post(create_cell))
        .route("/v1/cells/{name}/start", post(start_cell))
        .route("/v1/cells/{name}/stop", post(stop_cell))
        .route("/v1/cells/{name}", delete(delete_cell))
        .route("/v1/containers", get(list_containers).post(deploy_container))
        .route("/v1/containers/batch", post(deploy_batch))
        .route("/v1/containers/{name}/stop", post(stop_container))
        .route("/v1/containers/{name}", delete(delete_container))
        .route("/v1/containers/{name}/logs", get(container_logs))
        .route("/v1/ports", get(list_ports))
        .route("/v1/audit", get(get_audit))
        .route("/v1/auth/rotate", post(rotate_token))
        .layer(middleware::from_fn_with_state(
            (state.clone(), is_unix),
            auth_and_ratelimit,
        ));

    Router::new()
        .route("/v1/health", get(health))
        .merge(protected)
        .layer(RequestBodyLimitLayer::new(max_body))
        .with_state(state)
}

#[derive(Clone)]
struct RequestMeta {
    request_id: String,
    source: String,
    actor: String,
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
        let entry = rl.entry(source.clone()).or_insert((now, 0));
        if now.duration_since(entry.0).as_secs() >= 60 {
            *entry = (now, 0);
        }
        entry.1 += 1;
        if entry.1 > state.cfg.api.rate_limit_per_min {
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

    let trusted_unix = is_unix && state.cfg.auth.trust_unix_socket;
    let bearer = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));

    let authenticated = if trusted_unix {
        true
    } else if let Some(tok) = bearer {
        let hash = state.token_hash.read().await;
        verify_token_hash(tok, &hash)
    } else {
        false
    };

    if !authenticated {
        state
            .audit
            .record(&AuditEvent::new(
                &request_id,
                "anonymous",
                &source,
                format!("{} {}", req.method(), req.uri().path()),
                req.uri().path(),
                AuditOutcome::Denied,
                Some("missing or invalid bearer token".to_string()),
            ))
            .await;
        return json_err(
            StatusCode::UNAUTHORIZED,
            "missing or invalid bearer token",
            &request_id,
        );
    }

    let actor = if trusted_unix {
        "local-unix".to_string()
    } else {
        "bearer-admin".to_string()
    };
    req.extensions_mut().insert(RequestMeta {
        request_id,
        source,
        actor,
    });
    // Serialize writes across both listeners, including placement and disk operations.
    let _guard = if req.method() == axum::http::Method::GET {
        None
    } else {
        Some(state.mutations.lock().await)
    };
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
    Json(store.cells.values().cloned().collect())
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

    let cell = match ensure_cell_exists_and_start(&state, &body.name, body.kind, body.vcpus, body.memory_mib, body.disk_gib).await {
        Ok(c) => c,
        Err(e) => {
            state.audit.record(&AuditEvent::new(
                &meta.request_id, &meta.actor, &meta.source, "cell.create", &body.name,
                AuditOutcome::Failure, Some(e.clone()),
            )).await;
            return json_err(StatusCode::CONFLICT, &e, &meta.request_id);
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
    let (mut cell, token) = {
        let mut store = state.store.write().await;
        let token = store.guest_tokens.get(name).cloned();
        if store.containers.values().any(|c| c.cell_name == name)
            && !crate::vmm::cell_disk_path(&state.cfg, name).is_file()
        {
            return Err((StatusCode::SERVICE_UNAVAILABLE, "existing cell disk missing; refusing reinitialization".into()));
        }
        let cell = store.cells.get_mut(name)
            .ok_or_else(|| (StatusCode::NOT_FOUND, "cell not found".into()))?;
        if cell.pid.is_some() || matches!(cell.state, CellState::Running | CellState::Starting) {
            return Err((StatusCode::CONFLICT, "stop the active cell first".into()));
        }
        let token = token.ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "missing guest token".into()))?;
        cell.state = CellState::Starting;
        (cell.clone(), token)
    };
    if let Err(e) = start_microvm(&state.cfg, &mut cell, &token).await {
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
    state.store.write().await.cells.insert(name.to_owned(), cell.clone());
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
    if !crate::vmm::owns_vm_process(&state.cfg, cell) {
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
    let _guard = state.mutations.lock().await;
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
    if let Err(e) = quiesce(&state, &cell).await {
        return json_err(StatusCode::SERVICE_UNAVAILABLE, &format!("guest sync failed: {e}"), &meta.request_id);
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
        store.port_forwards.iter_mut().filter(|r| r.cell_name == name)
            .map(|r| { r.active = false; r.clone() }).collect::<Vec<_>>()
    };
    for rule in rules {
        remove_port_forward(&state.cfg.network, &rule).await;
    }
    {
        let mut store = state.store.write().await;
        store.cells.insert(name.clone(), cell.clone());
    }
    if let Err((status, message)) = state.save_state().await {
        return json_err(status, &message, &meta.request_id);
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
        let rules: Vec<PortForwardRule> = store
            .port_forwards
            .iter()
            .filter(|r| r.cell_name == name)
            .cloned()
            .collect();
        (c, rules)
    };
    if let Err(e) = stop_microvm(&state.cfg, &mut cell).await {
        return json_err(StatusCode::CONFLICT, &e.to_string(), &meta.request_id);
    }
    for r in &rules_to_remove {
        remove_port_forward(&state.cfg.network, r).await;
    }
    delete_cell_storage(&state.cfg, &name).await;
    {
        let mut store = state.store.write().await;
        store.cells.remove(&name);
        store.guest_tokens.remove(&name);
        store.desired_cells.remove(&name);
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
        Err(e) => return json_err(StatusCode::BAD_REQUEST, &format!("invalid JSON: {e}"), &meta.request_id),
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
        Err(e) => return json_err(StatusCode::BAD_REQUEST, &format!("invalid JSON: {e}"), &meta.request_id),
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
    let result = deploy_checked(state, body, meta).await;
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
) -> std::result::Result<ContainerInfo, (StatusCode, String)> {
    validate_container_name(&body.name).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    validate_container_image(&body.image).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    for k in body.env.keys() {
        validate_env_key(k).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    }
    if body.host_network || !body.devices.is_empty() || !body.volumes.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "host_network, devices and volumes are unsupported".into()));
    }
    let reserved_port = state
        .cfg
        .api
        .tcp_addr
        .rsplit(':')
        .next()
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(9443);
    for p in &body.ports {
        validate_port_mapping(p, reserved_port)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    }

    // Check host port conflicts before mutating anything.
    {
        let store = state.store.read().await;
        let mut ports = BTreeSet::new();
        for p in &body.ports {
            if !ports.insert((p.host_port, &p.protocol)) ||
                (p.host_port == state.cfg.runtime.guest_agent_port && p.protocol == "tcp") {
                return Err((StatusCode::BAD_REQUEST, "duplicate or reserved guest port".into()));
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
        let result = recovery::reapply(state, info, &digest).await?;
        state.audit.record(&AuditEvent::new(
            &meta.request_id, &meta.actor, &meta.source, "container.reapply", &body.name,
            AuditOutcome::Success, None,
        )).await;
        return Ok(result);
    }

    // Run automatic placement decision engine.
    let decision = {
        let store = state.store.read().await;
        let existing: Vec<CellInfo> = store.cells.values().cloned().collect();
        decide_placement(&body, &existing, &state.cfg.placement)
    };
    info!(
        container = %body.name,
        cell = %decision.cell_name,
        reason = ?decision.reason,
        explanation = %decision.explanation,
        "placement decision"
    );

    validate_cell_name(&decision.cell_name).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    // Ensure target Cloud Hypervisor microVM exists and attempt to boot it if needed.
    let cell = if decision.create_new_cell {
        ensure_cell_exists_and_start(
            state,
            &decision.cell_name,
            decision.cell_kind,
            decision.vcpus,
            decision.memory_mib,
            state.cfg.placement.default_disk_gib,
        )
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?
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
    let guest_req = GuestRunRequest {
        name: body.name.clone(),
        image: body.image.clone(),
        command: body.command,
        env: body.env,
        ports: body.ports.clone(),
        memory_mib: body.memory_mib,
        user: body.user,
        cap_add: body.cap_add,
        privileged: body.privileged,
    };
    client.guest_run(&guest_req).await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;
    let mut last_error = None;

    // Configure nftables DNAT forwards automatically.
    let mut new_rules = Vec::new();
    for p in body.ports.iter().filter(|_| state.cfg.network.auto_port_forward) {
        let mut rule = PortForwardRule {
            host_port: p.host_port,
            container_port: p.container_port,
            protocol: p.protocol.clone(),
            cell_name: cell.name.clone(),
            target_ip: target_ip.clone(),
            container_name: body.name.clone(),
            active: false,
        };
        match apply_port_forward(&state.cfg.network, &rule).await {
            Ok(()) => rule.active = true,
            Err(e) => {
                warn!(port = p.host_port, error = %e, "nftables port forward failed");
                if last_error.is_none() {
                    last_error = Some(format!("port forward {} failed: {e}", p.host_port));
                }
            }
        }
        new_rules.push(rule);
    }

    let req_mem = body.memory_mib.unwrap_or(128);
    let info = ContainerInfo {
        name: body.name.clone(),
        image: body.image,
        cell_name: cell.name.clone(),
        state: "running".to_string(),
        ports: body.ports,
        stack: body.stack,
        memory_mib: req_mem,
        placement: decision.clone(),
        created_at: Utc::now(),
        last_error: last_error.clone(),
    };

    {
        let mut store = state.store.write().await;
        store.spec_hashes.insert(body.name.clone(), digest);
        store.desired_containers.insert(body.name.clone());
        store.containers.insert(body.name.clone(), info.clone());
        if let Some(c) = store.cells.get_mut(&cell.name) {
            c.container_count += 1;
            c.reserved_memory_mib += req_mem;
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

async fn stop_container(
    State(state): State<AppState>,
    Path(name): Path<String>,
    req: axum::extract::Request,
) -> Response {
    let meta = meta_of(req.extensions());
    if let Err(e) = validate_container_name(&name) {
        return json_err(StatusCode::BAD_REQUEST, &e.to_string(), &meta.request_id);
    }
    let (mut info, target_ip, guest_token) = {
        let store = state.store.read().await;
        let Some(c) = store.containers.get(&name).cloned() else {
            return json_err(StatusCode::NOT_FOUND, "container not found", &meta.request_id);
        };
        let ip = store.cells.get(&c.cell_name).and_then(|cell| cell.ip_address.clone());
        let tok = store.guest_tokens.get(&c.cell_name).cloned().unwrap_or_default();
        (c, ip, tok)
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
    if let Err(e) = client.guest_stop(&name).await {
        return json_err(StatusCode::BAD_GATEWAY, &e.to_string(), &meta.request_id);
    }
    info.state = "stopped".to_string();
    let rules = {
        let mut store = state.store.write().await;
        store.desired_containers.remove(&name);
        store.containers.insert(name.clone(), info.clone());
        store.port_forwards.iter_mut().filter(|r| r.container_name == name)
            .map(|r| { r.active = false; r.clone() }).collect::<Vec<_>>()
    };
    for rule in rules {
        remove_port_forward(&state.cfg.network, &rule).await;
    }
    if let Err((status, message)) = state.save_state().await {
        return json_err(status, &message, &meta.request_id);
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
    let (info, target_ip, guest_token, rules) = {
        let store = state.store.read().await;
        let Some(c) = store.containers.get(&name).cloned() else {
            return json_err(StatusCode::NOT_FOUND, "container not found", &meta.request_id);
        };
        let ip = store.cells.get(&c.cell_name).and_then(|cell| cell.ip_address.clone());
        let tok = store.guest_tokens.get(&c.cell_name).cloned().unwrap_or_default();
        let rules: Vec<PortForwardRule> = store
            .port_forwards
            .iter()
            .filter(|r| r.container_name == name)
            .cloned()
            .collect();
        (c, ip, tok, rules)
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
        remove_port_forward(&state.cfg.network, r).await;
    }
    {
        let mut store = state.store.write().await;
        store.forget_container(&name);
        store.port_forwards.retain(|r| r.container_name != name);
        if let Some(c) = store.cells.get_mut(&info.cell_name) {
            c.container_count = c.container_count.saturating_sub(1);
            c.reserved_memory_mib = c.reserved_memory_mib.saturating_sub(info.memory_mib);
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
        let ip = store.cells.get(&c.cell_name).and_then(|cell| cell.ip_address.clone());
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

    Json(TokenRotateResponse {
        token: new_token,
        note: "Store this token securely; only its SHA-256 hash is kept on disk.".to_string(),
    })
    .into_response()
}

async fn ensure_cell_exists_and_start(
    state: &AppState,
    name: &str,
    kind: ironcell_core::CellKind,
    vcpus: u32,
    memory_mib: u64,
    disk_gib: u64,
) -> std::result::Result<CellInfo, String> {
    let (mut cell, guest_token) = {
        let mut store = state.store.write().await;
        if let Some(existing) = store.cells.get(name) {
            return Err(format!("cell '{name}' already exists (state={:?})", existing.state));
        }
        let used_ips: BTreeSet<String> = store
            .cells
            .values()
            .filter_map(|c| c.ip_address.clone())
            .collect();
        let ip = allocate_guest_ip(&state.cfg.network, &used_ips).map_err(|e| e.to_string())?;
        let tok = generate_token().map_err(|e| e.to_string())?;
        let cell = CellInfo {
            name: name.to_string(),
            kind,
            state: CellState::Starting,
            vcpus: vcpus.max(1),
            memory_mib: memory_mib.max(256),
            reserved_memory_mib: 0,
            disk_gib: disk_gib.max(2),
            ip_address: Some(ip),
            socket_path: state.cfg.runtime.run_dir.join(format!("{name}.sock")).display().to_string(),
            pid: None,
            container_count: 0,
            created_at: Utc::now(),
            last_error: None,
        };
        store.guest_tokens.insert(name.to_string(), tok.clone());
        store.cells.insert(name.to_string(), cell.clone());
        (cell, tok)
    };

    if let Err(e) = start_microvm(&state.cfg, &mut cell, &guest_token).await {
        cell.state = CellState::Degraded;
        cell.last_error = Some(e.to_string());
    }
    {
        let mut store = state.store.write().await;
        if cell.state == CellState::Running {
            store.desired_cells.insert(name.to_string());
        }
        store.cells.insert(name.to_string(), cell.clone());
    }
    state.save_state().await.map_err(|(_, message)| message)?;
    Ok(cell)
}

pub async fn write_secret_file(path: &std::path::Path, contents: &str) -> std::result::Result<(), String> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| format!("create dir {}: {e}", parent.display()))?;
    }
    tokio::fs::write(path, contents.as_bytes())
        .await
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod 0600 {}: {e}", path.display()))?;
    }
    Ok(())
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

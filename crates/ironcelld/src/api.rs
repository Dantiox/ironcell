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
    validate_cell_name, validate_container_name, validate_deploy_request,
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
use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
use std::time::Instant;
use tokio::sync::{Mutex, RwLock};
use tower_http::limit::RequestBodyLimitLayer;
use tracing::{info, warn};

const STATE_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
pub struct PersistedState {
    #[serde(default = "state_schema_version")]
    pub schema_version: u32,
    pub cells: BTreeMap<String, CellInfo>,
    pub containers: BTreeMap<String, ContainerInfo>,
    pub port_forwards: Vec<PortForwardRule>,
    /// Per-VM CSPRNG tokens kept strictly in daemon memory/root-only state (0600).
    pub guest_tokens: BTreeMap<String, String>,
}

fn state_schema_version() -> u32 {
    STATE_SCHEMA_VERSION
}

impl Default for PersistedState {
    fn default() -> Self {
        Self {
            schema_version: STATE_SCHEMA_VERSION,
            cells: BTreeMap::new(),
            containers: BTreeMap::new(),
            port_forwards: Vec::new(),
            guest_tokens: BTreeMap::new(),
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<Config>,
    pub started_at: Instant,
    pub tls_fingerprint: Arc<Option<String>>,
    pub token_hash: Arc<RwLock<String>>,
    pub audit: Arc<AuditLog>,
    pub store: Arc<RwLock<PersistedState>>,
    pub rate_limiter: Arc<RwLock<HashMap<String, (Instant, u32)>>>,
    /// Serializes mutating API calls, including allocation and external side effects.
    pub mutation_lock: Arc<Mutex<()>>,
    /// Refuse further writes after durable storage failure; require operator recovery.
    pub persistence_failed: Arc<AtomicBool>,
}

fn read_state(path: &std::path::Path) -> anyhow::Result<PersistedState> {
    use anyhow::Context;
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(PersistedState::default()),
        Err(e) => return Err(e).context("read persisted IronCell state"),
    };
    let state: PersistedState = serde_json::from_slice(&bytes)
        .context("invalid persisted IronCell state; refusing to initialize empty state")?;
    anyhow::ensure!(state.schema_version == STATE_SCHEMA_VERSION,
        "unsupported persisted state schema {}", state.schema_version);
    Ok(state)
}

fn write_state(path: &std::path::Path, state: &PersistedState) -> anyhow::Result<()> {
    write_private_file(path, &serde_json::to_vec_pretty(state)?)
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
    pub async fn save_state(&self) -> Result<(), String> {
        let state_path = self.cfg.state_dir.join("state.json");
        // Mutations hold mutation_lock. Do not retain the store guard across
        // asynchronous work or let another request publish stale state.
        let guard = self.store.read().await;
        let result = write_state(&state_path, &guard);
        if let Err(e) = result {
            self.persistence_failed.store(true, Ordering::Release);
            tracing::error!(error = %e, "state persistence failed: mutations disabled");
            return Err("state persistence failed; mutations disabled until operator recovery".to_string());
        }
        Ok(())
    }

    pub fn load_state(cfg: &Config) -> anyhow::Result<PersistedState> {
        read_state(&cfg.state_dir.join("state.json"))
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

    let mutation = !matches!(*req.method(), axum::http::Method::GET | axum::http::Method::HEAD);
    let _mutation_guard = if mutation {
        Some(state.mutation_lock.lock().await)
    } else {
        None
    };

    // A queued request must not retain an expired token after key rotation.
    if mutation && !trusted_unix {
        let hash = state.token_hash.read().await;
        if !bearer.is_some_and(|tok| verify_token_hash(tok, &hash)) {
            return json_err(StatusCode::UNAUTHORIZED, "bearer token no longer valid", &request_id);
        }
    }
    if mutation && state.persistence_failed.load(Ordering::Acquire) {
        return json_err(StatusCode::SERVICE_UNAVAILABLE, "persistent state unavailable; operator recovery required", &request_id);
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
            return json_err(if state.persistence_failed.load(Ordering::Acquire) { StatusCode::SERVICE_UNAVAILABLE } else { StatusCode::CONFLICT }, &e, &meta.request_id);
        }
    };

    state.audit.record(&AuditEvent::new(
        &meta.request_id, &meta.actor, &meta.source, "cell.create", &cell.name,
        AuditOutcome::Success, Some(format!("state={:?} ip={:?}", cell.state, cell.ip_address)),
    )).await;
    (StatusCode::CREATED, Json(cell)).into_response()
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
    let (mut cell, guest_token) = {
        let mut store = state.store.write().await;
        let Some(c) = store.cells.get(&name).cloned() else {
            return json_err(StatusCode::NOT_FOUND, "cell not found", &meta.request_id);
        };
        if c.state == CellState::Running || c.state == CellState::Starting {
            return Json(c).into_response();
        }
        if c.pid.is_some() {
            return json_err(StatusCode::CONFLICT, "cell has an unresolved VMM process; reconcile it before starting", &meta.request_id);
        }
        let tok = match store.guest_tokens.get(&name) {
            Some(tok) => tok.clone(),
            None => match generate_token() {
                Ok(tok) => {
                    store.guest_tokens.insert(name.clone(), tok.clone());
                    tok
                }
                Err(_) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, "secure token generation failed", &meta.request_id),
            },
        };
        (c, tok)
    };
    if let Err(e) = state.save_state().await {
        return json_err(StatusCode::SERVICE_UNAVAILABLE, &e, &meta.request_id);
    }
    if let Err(e) = start_microvm(&state.cfg, &mut cell, &guest_token).await {
        cell.state = CellState::Degraded;
        cell.last_error = Some(e.to_string());
    }
    {
        let mut store = state.store.write().await;
        store.cells.insert(name.clone(), cell.clone());
    }
    if let Err(e) = state.save_state().await {
        return json_err(StatusCode::SERVICE_UNAVAILABLE, &e, &meta.request_id);
    }
    state.audit.record(&AuditEvent::new(
        &meta.request_id, &meta.actor, &meta.source, "cell.start", &name,
        if cell.state == CellState::Running { AuditOutcome::Success } else { AuditOutcome::Failure },
        cell.last_error.clone(),
    )).await;
    Json(cell).into_response()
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
    if let Err(e) = stop_microvm(&state.cfg, &mut cell).await {
        return json_err(StatusCode::CONFLICT, &e.to_string(), &meta.request_id);
    }
    {
        let mut store = state.store.write().await;
        store.cells.insert(name.clone(), cell.clone());
    }
    if let Err(e) = state.save_state().await {
        return json_err(StatusCode::SERVICE_UNAVAILABLE, &e, &meta.request_id);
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
        if let Err(e) = remove_port_forward(&state.cfg.network, r).await {
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string(), &meta.request_id);
        }
    }
    if let Err(e) = delete_cell_storage(&state.cfg, &name).await {
        // Keep metadata, credentials and observed stop state if disk cleanup
        // fails, so a later repair/retry does not operate on a phantom cell.
        state.store.write().await.cells.insert(name.clone(), cell);
        if let Err(save_error) = state.save_state().await {
            return json_err(StatusCode::SERVICE_UNAVAILABLE, &save_error, &meta.request_id);
        }
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string(), &meta.request_id);
    }
    {
        let mut store = state.store.write().await;
        store.cells.remove(&name);
        store.guest_tokens.remove(&name);
        store.containers.retain(|_, c| c.cell_name != name);
        store.port_forwards.retain(|r| r.cell_name != name);
    }
    if let Err(e) = state.save_state().await {
        return json_err(StatusCode::SERVICE_UNAVAILABLE, &e, &meta.request_id);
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
    if state.persistence_failed.load(Ordering::Acquire) {
        return Err((StatusCode::SERVICE_UNAVAILABLE, "persistent state unavailable; operator recovery required".to_string()));
    }
    let reserved_port = state.cfg.api.tcp_addr.rsplit(':').next()
        .and_then(|p| p.parse::<u16>().ok()).unwrap_or(9443);
    validate_deploy_request(&body, &state.cfg.placement, reserved_port, state.cfg.runtime.guest_agent_port)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    // Check host port conflicts before mutating anything.
    {
        let store = state.store.read().await;
        if store.containers.contains_key(&body.name) {
            return Err((StatusCode::CONFLICT, "workload already exists; use its lifecycle operations rather than replacing it implicitly".to_string()));
        }
        for p in &body.ports {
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

    // Run automatic placement decision engine.
    let decision = {
        let store = state.store.read().await;
        let existing: Vec<CellInfo> = store.cells.values().cloned().collect();
        decide_placement(&body, &existing, &state.cfg.placement)
    };
    validate_cell_name(&decision.cell_name).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    {
        let store = state.store.read().await;
        if let Some(cell) = store.cells.get(&decision.cell_name) {
            if cell.kind != decision.cell_kind || cell.state != CellState::Running {
                return Err((StatusCode::CONFLICT, "selected cell has incompatible type or is not ready".to_string()));
            }
            if cell.kind == ironcell_core::CellKind::Isolated && cell.container_count != 0 {
                return Err((StatusCode::CONFLICT, "isolated cell is already occupied".to_string()));
            }
            if cell.kind != ironcell_core::CellKind::Isolated && cell.container_count >= state.cfg.placement.shared_max_containers {
                return Err((StatusCode::CONFLICT, "selected cell reached its workload limit".to_string()));
            }
            if cell.memory_mib.saturating_sub(cell.reserved_memory_mib) < body.memory_mib.unwrap_or(128)
                || cell.vcpus < body.vcpus.unwrap_or(1) {
                return Err((StatusCode::CONFLICT, "selected cell lacks requested capacity".to_string()));
            }
            if store.port_forwards.iter().any(|r| r.cell_name == cell.name && body.ports.iter().any(|p| p.container_port == r.container_port && p.protocol == r.protocol)) {
                return Err((StatusCode::CONFLICT, "guest port already occupied in selected cell".to_string()));
            }
        }
    }
    info!(
        container = %body.name,
        cell = %decision.cell_name,
        reason = ?decision.reason,
        explanation = %decision.explanation,
        "placement decision"
    );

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

    let target_ip = cell
        .ip_address
        .clone()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "cell has no IP address".to_string()))?;
    let guest_token = {
        let store = state.store.read().await;
        store.guest_tokens.get(&cell.name).cloned().unwrap_or_default()
    };

    // Call guest agent inside the microVM when it is Running.
    let c_state;
    let mut last_error = None;
    if cell.state == CellState::Running {
        let url = format!("http://{target_ip}:{}", state.cfg.runtime.guest_agent_port);
        match ApiClient::new(&url, Some(guest_token), None, None) {
            Ok(client) => {
                let guest_req = GuestRunRequest {
                    name: body.name.clone(),
                    image: body.image.clone(),
                    command: body.command.clone(),
                    env: body.env.clone(),
                    ports: body.ports.clone(),
                    memory_mib: Some(body.memory_mib.unwrap_or(128)),
                    vcpus: Some(body.vcpus.unwrap_or(1)),
                    privileged: body.privileged,
                };
                match client.guest_run(&guest_req).await {
                    Ok(_) => c_state = "running".to_string(),
                    Err(e) => {
                        c_state = "error".to_string();
                        last_error = Some(e.to_string());
                    }
                }
            }
            Err(e) => {
                c_state = "error".to_string();
                last_error = Some(e.to_string());
            }
        }
    } else {
        c_state = "queued".to_string();
        last_error = cell.last_error.clone().or_else(|| {
            Some("microVM is not running yet (check KVM / guest kernel status)".to_string())
        });
    }

    // Configure nftables DNAT forwards automatically.
    let mut new_rules = Vec::new();
    for p in body.ports.iter().filter(|_| c_state == "running" && state.cfg.network.auto_port_forward) {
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
        state: c_state.clone(),
        ports: body.ports,
        stack: body.stack,
        memory_mib: req_mem,
        placement: decision.clone(),
        created_at: Utc::now(),
        last_error: last_error.clone(),
    };

    {
        let mut store = state.store.write().await;
        if let Some(prev) = store.containers.insert(body.name.clone(), info.clone()) {
            if let Some(prev_cell) = store.cells.get_mut(&prev.cell_name) {
                prev_cell.container_count = prev_cell.container_count.saturating_sub(1);
                prev_cell.reserved_memory_mib =
                    prev_cell.reserved_memory_mib.saturating_sub(prev.memory_mib);
            }
        }
        if let Some(c) = store.cells.get_mut(&cell.name) {
            c.container_count += 1;
            c.reserved_memory_mib += req_mem;
        }
        store.port_forwards.retain(|r| r.container_name != body.name);
        store.port_forwards.extend(new_rules);
    }
    state.save_state().await.map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?;

    state
        .audit
        .record(&AuditEvent::new(
            &meta.request_id,
            &meta.actor,
            &meta.source,
            "container.deploy",
            &body.name,
            if c_state == "running" || c_state == "queued" {
                AuditOutcome::Success
            } else {
                AuditOutcome::Failure
            },
            Some(format!(
                "cell={} state={} reason={}",
                cell.name, c_state, decision.explanation
            )),
        ))
        .await;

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
    if let Some(ip) = target_ip {
        if let Ok(client) = ApiClient::new(
            &format!("http://{ip}:{}", state.cfg.runtime.guest_agent_port),
            Some(guest_token),
            None,
            None,
        ) {
            let _ = client.guest_stop(&name).await;
        }
    }
    info.state = "stopped".to_string();
    {
        let mut store = state.store.write().await;
        store.containers.insert(name.clone(), info.clone());
    }
    if let Err(e) = state.save_state().await {
        return json_err(StatusCode::SERVICE_UNAVAILABLE, &e, &meta.request_id);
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
    for r in &rules {
        if let Err(e) = remove_port_forward(&state.cfg.network, r).await {
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string(), &meta.request_id);
        }
    }
    if let Some(ip) = target_ip {
        if let Ok(client) = ApiClient::new(
            &format!("http://{ip}:{}", state.cfg.runtime.guest_agent_port),
            Some(guest_token),
            None,
            None,
        ) {
            let _ = client.guest_remove(&name).await;
        }
    }
    {
        let mut store = state.store.write().await;
        store.containers.remove(&name);
        store.port_forwards.retain(|r| r.container_name != name);
        if let Some(c) = store.cells.get_mut(&info.cell_name) {
            c.container_count = c.container_count.saturating_sub(1);
            c.reserved_memory_mib = c.reserved_memory_mib.saturating_sub(info.memory_mib);
        }
    }
    if let Err(e) = state.save_state().await {
        return json_err(StatusCode::SERVICE_UNAVAILABLE, &e, &meta.request_id);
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
            state: CellState::Stopped,
            vcpus: vcpus.max(1),
            memory_mib: memory_mib.max(256),
            reserved_memory_mib: 0,
            disk_gib: disk_gib.max(2),
            ip_address: Some(ip),
            socket_path: state.cfg.runtime.run_dir.join(format!("{name}.sock")).display().to_string(),
            pid: None,
            process_identity: None,
            container_count: 0,
            created_at: Utc::now(),
            last_error: None,
        };
        store.guest_tokens.insert(name.to_string(), tok.clone());
        store.cells.insert(name.to_string(), cell.clone());
        (cell, tok)
    };

    state.save_state().await?;
    if let Err(e) = start_microvm(&state.cfg, &mut cell, &guest_token).await {
        cell.state = CellState::Degraded;
        cell.last_error = Some(e.to_string());
    }
    {
        let mut store = state.store.write().await;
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
            store: Arc::new(RwLock::new(PersistedState::default())),
            rate_limiter: Arc::new(RwLock::new(HashMap::new())),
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
        std::fs::write(&path, "not json").unwrap();
        assert!(read_state(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "not json");
    }

    #[test]
    fn legacy_state_migrates_and_unknown_schema_is_rejected() {
        let dir = TestDir::new();
        let path = dir.0.join("state.json");
        std::fs::write(&path, r#"{"cells":{},"containers":{},"port_forwards":[],"guest_tokens":{}}"#).unwrap();
        let mut state = read_state(&path).unwrap();
        assert_eq!(state.schema_version, 1);
        state.schema_version = 999;
        write_state(&path, &state).unwrap();
        assert!(read_state(&path).is_err());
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

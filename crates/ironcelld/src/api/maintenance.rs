// SPDX-License-Identifier: AGPL-3.0-only
//! Durable admission freeze. Entering maintenance never implicitly stops
//! healthy workloads; deferred startup recovery is an explicit exit action.
use super::{json_err, meta_of, restore_on_startup, write_private_file, AppState};
use axum::{
    extract::{Request, State},
    http::{header, Method, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::{DateTime, Utc};
use ironcell_core::{AuditEvent, AuditOutcome, Config};
use serde::{Deserialize, Serialize};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::Ordering;

const VERSION: u32 = 1;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceStore {
    version: u32,
    enabled: bool,
    changed_at: Option<DateTime<Utc>>,
    changed_by: Option<String>,
    // Indicates that daemon startup skipped restoring desired workloads.
    // Recomputed from the durable maintenance flag on every restart.
    #[serde(skip)]
    recovery_deferred: bool,
}

impl Default for MaintenanceStore {
    fn default() -> Self {
        Self {
            version: VERSION,
            enabled: false,
            changed_at: None,
            changed_by: None,
            recovery_deferred: false,
        }
    }
}

#[derive(Serialize)]
struct Status {
    enabled: bool,
    changed_at: Option<DateTime<Utc>>,
    changed_by: Option<String>,
    recovery_deferred: bool,
    persistence_healthy: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangeRequest {
    enabled: bool,
}

impl MaintenanceStore {
    pub fn load(cfg: &Config) -> anyhow::Result<Self> {
        use anyhow::Context;
        let path = cfg.state_dir.join("maintenance.json");
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e).context("inspect maintenance marker"),
        };
        anyhow::ensure!(
            meta.is_file() && meta.permissions().mode() & 0o077 == 0 && meta.len() <= 16 * 1024,
            "maintenance marker must be a small private regular file"
        );
        let mut marker: Self = serde_json::from_slice(&std::fs::read(path)?)
            .context("malformed maintenance marker; refusing startup")?;
        anyhow::ensure!(
            marker.version == VERSION,
            "unsupported maintenance marker version"
        );
        anyhow::ensure!(
            marker.changed_at.is_some() == marker.changed_by.is_some()
                && (!marker.enabled || marker.changed_by.is_some())
                && marker
                    .changed_by
                    .as_ref()
                    .is_none_or(|actor| !actor.is_empty() && actor.len() <= 128),
            "invalid maintenance marker metadata"
        );
        marker.recovery_deferred = marker.enabled;
        Ok(marker)
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub(super) fn set_recovery_deferred(&mut self, deferred: bool) {
        self.recovery_deferred = deferred;
    }

    fn status(&self, state: &AppState) -> Status {
        Status {
            enabled: self.enabled,
            changed_at: self.changed_at,
            changed_by: self.changed_by.clone(),
            recovery_deferred: self.recovery_deferred,
            persistence_healthy: !state.persistence_failed.load(Ordering::Acquire),
        }
    }

    fn persist_change(&mut self, candidate: Self, state: &AppState) -> anyhow::Result<()> {
        // Publish the new in-memory policy only after the private, atomic
        // marker is on disk. A failure after rename can be ambiguous, so
        // globally fail closed until the operator restarts/reconciles.
        let result = serde_json::to_vec_pretty(&candidate)
            .map_err(anyhow::Error::from)
            .and_then(|bytes| {
                write_private_file(&state.cfg.state_dir.join("maintenance.json"), &bytes)
            });
        if let Err(error) = result {
            state.persistence_failed.store(true, Ordering::Release);
            tracing::error!(%error, "maintenance persistence failed: mutations disabled");
            return Err(error);
        }
        *self = candidate;
        Ok(())
    }
}

/// While frozen, admit only explicitly listed safe management mutations.
/// Future mutating routes are frozen by default until reviewed.
pub(super) fn allows_while_frozen(method: &Method, matched_path: &str) -> bool {
    matches!(
        (method, matched_path),
        (&Method::GET | &Method::HEAD, _)
            | (
                &Method::POST,
                "/v1/maintenance"
                    | "/v1/os-update/check"
                    | "/v1/os-update/stage"
                    | "/v1/os-update/rollback"
                    | "/v1/auth/rotate"
                    | "/v1/auth/credentials"
                    | "/v1/cells/{name}/stop"
                    | "/v1/cells/{name}/snapshots/{snapshot}"
                    | "/v1/cells/{name}/snapshots/{snapshot}/restore"
                    | "/v1/cells/{name}/snapshots/{snapshot}/import"
                    | "/v1/containers/{name}/stop"
            )
            | (
                &Method::DELETE,
                "/v1/auth/credentials/{id}" | "/v1/cells/{name}" | "/v1/containers/{name}" | "/v1/cells/{name}/snapshots/{snapshot}"
            )
    )
}

pub(super) async fn status(State(state): State<AppState>) -> Response {
    let status = state.maintenance.read().await.status(&state);
    ([(header::CACHE_CONTROL, "no-store")], Json(status)).into_response()
}

pub(super) async fn change(State(state): State<AppState>, req: Request) -> Response {
    let meta = meta_of(req.extensions());
    let Ok(bytes) = axum::body::to_bytes(req.into_body(), state.cfg.api.max_body_bytes).await
    else {
        return json_err(
            StatusCode::BAD_REQUEST,
            "failed to read maintenance request",
            &meta.request_id,
        );
    };
    let request: ChangeRequest = match serde_json::from_slice(&bytes) {
        Ok(request) => request,
        Err(_) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                "expected JSON with boolean enabled",
                &meta.request_id,
            )
        }
    };
    let mut store = state.maintenance.write().await;
    if !request.enabled && super::os_update::recovery_blocked(&state) {
        return json_err(StatusCode::CONFLICT, "host update reconciliation required before leaving maintenance", &meta.request_id);
    }
    if request.enabled != store.enabled {
        let candidate = MaintenanceStore {
            enabled: request.enabled,
            changed_at: Some(Utc::now()),
            changed_by: Some(meta.actor.clone()),
            ..store.clone()
        };
        let result = store.persist_change(candidate, &state);
        state
            .audit
            .record(&AuditEvent::new(
                &meta.request_id,
                &meta.actor,
                &meta.source,
                if request.enabled {
                    "maintenance.enter"
                } else {
                    "maintenance.exit"
                },
                "node",
                if result.is_ok() {
                    AuditOutcome::Success
                } else {
                    AuditOutcome::Failure
                },
                None,
            ))
            .await;
        if result.is_err() {
            return json_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "maintenance marker unavailable; mutations disabled until operator recovery",
                &meta.request_id,
            );
        }
    }
    let resume = !store.enabled && store.recovery_deferred;
    drop(store);
    if resume {
        // The authorized mutation holds mutation_lock through this
        // deliberate recovery; no new workload can race the exit.
        if let Err(error) = restore_on_startup(&state).await {
            return json_err(
                StatusCode::SERVICE_UNAVAILABLE,
                &format!("maintenance disabled; deferred recovery incomplete: {error}"),
                &meta.request_id,
            );
        }
    }
    status(State(state)).await
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{build_router, PersistedState};
    use crate::audit::AuditLog;
    use axum::{body::Body, http::Request as HttpRequest, Router};
    use ironcell_core::{
        auth::hash_token, decide_placement, CellInfo, CellKind, CellState, ContainerInfo,
        DeployContainerRequest,
    };
    use serde_json::{json, Value};
    use std::{path::PathBuf, sync::Arc, time::Instant};
    use tokio::sync::RwLock;
    use tower::ServiceExt;

    struct TestDir(PathBuf);
    impl TestDir {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("ironcell-maintenance-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn fixture(dir: &TestDir) -> AppState {
        let cfg = Config {
            state_dir: dir.0.join("state"),
            audit_log_path: dir.0.join("audit.jsonl"),
            runtime: ironcell_core::RuntimeConfig {
                run_dir: dir.0.join("run"),
                cloud_hypervisor_bin: dir.0.join("no-hypervisor"),
                guest_rootfs: dir.0.join("no-rootfs"),
                ..Default::default()
            },
            ..Default::default()
        };
        AppState {
            audit: Arc::new(AuditLog::new(cfg.audit_log_path.clone())),
            cfg: Arc::new(cfg),
            started_at: Instant::now(),
            tls_fingerprint: Default::default(),
            token_hash: Arc::new(RwLock::new(hash_token("admin-test"))),
            credentials: Default::default(),
            maintenance: Default::default(),
            store: Default::default(),
            rate_limiter: Default::default(),
            request_metrics: Default::default(),
            mutation_lock: Default::default(),
            persistence_failed: Default::default(),
        }
    }

    async fn call(
        app: Router,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: &str,
    ) -> Response {
        let mut builder = HttpRequest::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        app.oneshot(builder.body(Body::from(body.to_owned())).unwrap())
            .await
            .unwrap()
    }
    async fn response_json(response: Response) -> Value {
        serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap()
    }
    async fn issue(app: Router, role: &str) -> String {
        let response = call(
            app,
            "POST",
            "/v1/auth/credentials",
            Some("admin-test"),
            &json!({"label": role, "role": role, "ttl_seconds": 3600}).to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        response_json(response).await["token"]
            .as_str()
            .unwrap()
            .to_string()
    }
    async fn set(app: Router, enabled: bool) -> Response {
        call(
            app,
            "POST",
            "/v1/maintenance",
            Some("admin-test"),
            &json!({"enabled": enabled}).to_string(),
        )
        .await
    }

    #[tokio::test]
    async fn role_matrix_freezes_admission_not_safe_management() {
        let dir = TestDir::new();
        let state = fixture(&dir);
        let app = build_router(state.clone(), true);
        let viewer = issue(app.clone(), "viewer").await;
        let operator = issue(app.clone(), "operator").await;
        assert_eq!(
            call(app.clone(), "GET", "/v1/maintenance", None, "")
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let initial = call(app.clone(), "GET", "/v1/maintenance", Some(&viewer), "").await;
        assert_eq!(initial.status(), StatusCode::OK);
        assert_eq!(response_json(initial).await["enabled"], false);
        for token in [&viewer, &operator] {
            assert_eq!(
                call(
                    app.clone(),
                    "POST",
                    "/v1/maintenance",
                    Some(token),
                    r#"{"enabled":true}"#
                )
                .await
                .status(),
                StatusCode::FORBIDDEN
            );
        }

        let enabled = set(app.clone(), true).await;
        assert_eq!(enabled.status(), StatusCode::OK);
        let enabled = response_json(enabled).await;
        assert_eq!(enabled["enabled"], true);
        assert_eq!(enabled["recovery_deferred"], false);
        assert_eq!(enabled["persistence_healthy"], true);
        assert_eq!(enabled["changed_by"], "bearer-admin");
        let marker = state.cfg.state_dir.join("maintenance.json");
        assert_eq!(
            std::fs::metadata(&marker).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(MaintenanceStore::load(&state.cfg).unwrap().enabled());
        let before = std::fs::read(&marker).unwrap();
        assert_eq!(response_json(set(app.clone(), true).await).await, enabled);
        assert_eq!(std::fs::read(marker).unwrap(), before);
        for path in [
            "/v1/cells",
            "/v1/cells/missing/start",
            "/v1/containers",
            "/v1/containers/batch",
        ] {
            for token in [&operator[..], "admin-test"] {
                assert_eq!(
                    call(app.clone(), "POST", path, Some(token), "{")
                        .await
                        .status(),
                    StatusCode::SERVICE_UNAVAILABLE,
                    "{path}"
                );
            }
        }
        for path in ["/v1/cells/missing/stop", "/v1/containers/missing/stop"] {
            assert_eq!(
                call(app.clone(), "POST", path, Some(&operator), "")
                    .await
                    .status(),
                StatusCode::NOT_FOUND
            );
            assert_eq!(
                call(app.clone(), "POST", path, Some(&viewer), "")
                    .await
                    .status(),
                StatusCode::FORBIDDEN
            );
        }
        assert_eq!(
            call(
                app.clone(),
                "DELETE",
                "/v1/cells/missing",
                Some("admin-test"),
                ""
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            call(app.clone(), "GET", "/v1/audit", Some("admin-test"), "")
                .await
                .status(),
            StatusCode::OK
        );
        let _ = issue(app.clone(), "viewer").await; // auth recovery still available
        assert!(state.store.read().await.cells.is_empty());
        assert_eq!(
            response_json(set(app.clone(), false).await).await["enabled"],
            false
        );
        assert!(!MaintenanceStore::load(&state.cfg).unwrap().enabled());
        assert_eq!(
            call(app, "POST", "/v1/cells", Some(&operator), "{")
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        let audit = std::fs::read_to_string(&state.cfg.audit_log_path).unwrap();
        assert!(
            audit.contains("maintenance.enter")
                && audit.contains("maintenance.exit")
                && audit.contains("maintenance admission freeze")
        );
    }

    #[tokio::test]
    async fn in_flight_admission_queued_after_freeze_is_denied() {
        let dir = TestDir::new();
        let state = fixture(&dir);
        let app = build_router(state.clone(), true);
        let lock = state.mutation_lock.lock().await;
        let mut entering = tokio::spawn(set(app.clone(), true));
        let wait = std::time::Duration::from_millis(100);
        assert!(tokio::time::timeout(wait, &mut entering).await.is_err());
        let mut queued = tokio::spawn(call(app, "POST", "/v1/cells", Some("admin-test"), "{"));
        assert!(tokio::time::timeout(wait, &mut queued).await.is_err());
        drop(lock);
        assert_eq!(entering.await.unwrap().status(), StatusCode::OK);
        assert_eq!(
            queued.await.unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(state.store.read().await.cells.is_empty());
    }

    async fn seed_desired(state: &AppState) -> (String, String) {
        let cell_name = format!("defer-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
        let request: DeployContainerRequest =
            serde_json::from_value(json!({"name":"web","image":"nginx"})).unwrap();
        let cell = CellInfo {
            guest_variant: Default::default(), guest_bundle_pin: None, remap_owner: None,
            name: cell_name.clone(),
            kind: CellKind::Shared,
            state: CellState::Running,
            vcpus: 2,
            memory_mib: 1024,
            reserved_memory_mib: 128,
            disk_gib: 8,
            ip_address: Some("10.77.0.50".into()),
            socket_path: crate::vmm::cell_socket_path(&state.cfg, &cell_name)
                .display()
                .to_string(),
            pid: None,
            process_identity: None,
            container_count: 1,
            pending_deployments: Vec::new(),
            volume_owner: None,
            created_at: Utc::now(),
            last_error: None,
        };
        let container = ContainerInfo { publication_scope:None,
            colocation_verified: false,
            runtime_profile: None,
            name: request.name.clone(),
            image: request.image.clone(),
            cell_name: cell_name.clone(),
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
        let mut store = state.store.write().await;
        store
            .guest_tokens
            .insert(cell_name.clone(), "fixture-guest-token".into());
        store.cells.insert(cell_name.clone(), cell);
        store.containers.insert(request.name.clone(), container);
        drop(store);
        state.save_state().await.unwrap();
        (cell_name, request.name)
    }

    async fn restart_frozen(state: &AppState) {
        *state.maintenance.write().await = MaintenanceStore::load(&state.cfg).unwrap();
        let mut persisted: PersistedState = AppState::load_state(&state.cfg).unwrap();
        persisted.prepare_recovery(&state.cfg, true);
        *state.store.write().await = persisted;
        restore_on_startup(state).await.unwrap();
    }

    #[tokio::test]
    async fn restart_preserves_desired_state_and_explicit_stops_override_deferred_recovery() {
        let dir = TestDir::new();
        let state = fixture(&dir);
        let app = build_router(state.clone(), true);
        let (cell, container) = seed_desired(&state).await;
        assert_eq!(set(app.clone(), true).await.status(), StatusCode::OK);
        // No real VM is booted, despite recorded running intent.
        for _ in 0..2 {
            restart_frozen(&state).await;
            let stored = AppState::load_state(&state.cfg).unwrap();
            assert!(stored.desired_cells.contains(&cell));
            assert!(stored.desired_containers.contains(&container));
            assert_eq!(stored.cells[&cell].state, CellState::Stopped);
            assert!(stored.cells[&cell].pid.is_none());
            assert_eq!(stored.containers[&container].state, "stopped");
            assert!(state.maintenance.read().await.recovery_deferred);
            assert!(
                stored.cells[&cell].last_error.is_none(),
                "must not attempt boot"
            );
        }
        assert_eq!(
            call(
                app.clone(),
                "POST",
                &format!("/v1/containers/{container}/stop"),
                Some("admin-test"),
                ""
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            call(
                app.clone(),
                "POST",
                &format!("/v1/cells/{cell}/stop"),
                Some("admin-test"),
                ""
            )
            .await
            .status(),
            StatusCode::OK
        );
        let stored = AppState::load_state(&state.cfg).unwrap();
        assert!(!stored.desired_cells.contains(&cell));
        assert!(!stored.desired_containers.contains(&container));
        let exited = set(app, false).await;
        assert_eq!(exited.status(), StatusCode::OK);
        assert_eq!(response_json(exited).await["recovery_deferred"], false);
        assert!(!MaintenanceStore::load(&state.cfg).unwrap().enabled());
    }

    #[tokio::test]
    async fn exit_attempts_retained_intent_but_reports_failed_recovery() {
        let dir = TestDir::new();
        let state = fixture(&dir);
        let app = build_router(state.clone(), true);
        let (cell, container) = seed_desired(&state).await;
        assert_eq!(set(app.clone(), true).await.status(), StatusCode::OK);
        restart_frozen(&state).await;

        // The fixture's missing disk must fail before VMM/network operations.
        let exited = set(app.clone(), false).await;
        assert_eq!(exited.status(), StatusCode::SERVICE_UNAVAILABLE);
        let error = response_json(exited).await["error"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(error.contains("maintenance disabled; deferred recovery incomplete"));
        assert!(error.contains("1 cell(s) failed recovery"));
        let status =
            response_json(call(app, "GET", "/v1/maintenance", Some("admin-test"), "").await).await;
        assert_eq!(status["enabled"], false);
        assert_eq!(status["recovery_deferred"], false);
        let stored = AppState::load_state(&state.cfg).unwrap();
        assert!(stored.desired_cells.contains(&cell));
        assert!(stored.desired_containers.contains(&container));
        assert!(!MaintenanceStore::load(&state.cfg).unwrap().enabled());
        let audit = std::fs::read_to_string(&state.cfg.audit_log_path).unwrap();
        assert!(!audit.contains("existing cell disk missing"));
        assert!(audit.lines().filter_map(|line| serde_json::from_str::<AuditEvent>(line).ok())
            .any(|event| event.action == "cell.restore" &&
                event.outcome == AuditOutcome::Failure && event.detail.as_deref() == Some("details omitted")));
    }

    #[tokio::test]
    async fn failed_marker_write_refuses_mutations_and_preserves_status() {
        let dir = TestDir::new();
        let state = fixture(&dir);
        let app = build_router(state.clone(), true);
        assert_eq!(set(app.clone(), true).await.status(), StatusCode::OK);
        let marker = state.cfg.state_dir.join("maintenance.json");
        std::fs::remove_file(&marker).unwrap();
        std::fs::create_dir(&marker).unwrap();
        assert_eq!(
            set(app.clone(), false).await.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        let status = response_json(
            call(
                app.clone(),
                "GET",
                "/v1/maintenance",
                Some("admin-test"),
                "",
            )
            .await,
        )
        .await;
        assert_eq!(status["enabled"], true);
        assert_eq!(status["persistence_healthy"], false);
        assert!(MaintenanceStore::load(&state.cfg).is_err());
        assert_eq!(
            call(
                app,
                "POST",
                "/v1/cells/missing/stop",
                Some("admin-test"),
                ""
            )
            .await
            .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[test]
    fn malformed_or_public_marker_refuses_startup() {
        let dir = TestDir::new();
        let state = fixture(&dir);
        let marker = state.cfg.state_dir.join("maintenance.json");
        assert!(!MaintenanceStore::load(&state.cfg).unwrap().enabled());
        write_private_file(&marker, b"broken json").unwrap();
        assert!(MaintenanceStore::load(&state.cfg).is_err());
        write_private_file(&marker, br#"{"version":99,"enabled":false}"#).unwrap();
        assert!(MaintenanceStore::load(&state.cfg).is_err());
        write_private_file(&marker, br#"{"version":1,"enabled":true}"#).unwrap();
        assert!(MaintenanceStore::load(&state.cfg).is_err());
        write_private_file(&marker, br#"{"version":1,"enabled":false}"#).unwrap();
        assert!(!MaintenanceStore::load(&state.cfg).unwrap().enabled());
        std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(MaintenanceStore::load(&state.cfg).is_err());
    }
}

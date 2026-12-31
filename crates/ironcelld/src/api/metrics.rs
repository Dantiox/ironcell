// SPDX-License-Identifier: AGPL-3.0-only
//! Authenticated aggregate metrics. Snapshot inventory under one read lock,
//! and sample bounded optional host telemetry outside inventory locks.
use super::{AppState, json_err, meta_of};
use axum::{
    Json,
    extract::{Request, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use ironcell_core::{
    CellState,
    capacity::AllocationUsage,
    metrics::{
        AllocationMetrics, CellMetrics, ContainerMetrics, MetricLimit, NodeMetrics, PortMetrics,
    },
};
use std::fmt::Write;
use std::sync::atomic::Ordering;

async fn collect(state: &AppState) -> anyhow::Result<NodeMetrics> {
    let (allocation, cells, containers, ports) = {
        let store = state.store.read().await;
        // Reuse admission's checked reservation accounting, but do not
        // reject over-limit usage: administrators need to see it to recover.
        let usage = AllocationUsage::from_cells(store.cells.values())?;
        let mut cells = CellMetrics {
            total: usage.cells,
            running: u64::try_from(
                store
                    .cells
                    .values()
                    .filter(|cell| cell.state == CellState::Running)
                    .count(),
            )?,
            stopped: u64::try_from(
                store
                    .cells
                    .values()
                    .filter(|cell| cell.state == CellState::Stopped)
                    .count(),
            )?,
            degraded: u64::try_from(
                store
                    .cells
                    .values()
                    .filter(|cell| matches!(cell.state, CellState::Degraded | CellState::RecoveryRequired))
                    .count(),
            )?,
            starting: u64::try_from(
                store
                    .cells
                    .values()
                    .filter(|cell| cell.state == CellState::Starting)
                    .count(),
            )?,
            other: 0,
        };
        cells.other = cells
            .total
            .checked_sub(cells.running)
            .and_then(|n| n.checked_sub(cells.stopped))
            .and_then(|n| n.checked_sub(cells.degraded))
            .and_then(|n| n.checked_sub(cells.starting))
            .ok_or_else(|| anyhow::anyhow!("invalid cell counts"))?;
        let total = u64::try_from(store.containers.len())?;
        let running = u64::try_from(
            store
                .containers
                .values()
                .filter(|container| container.state == "running")
                .count(),
        )?;
        let stopped = u64::try_from(
            store
                .containers
                .values()
                .filter(|container| container.state == "stopped")
                .count(),
        )?;
        let containers = ContainerMetrics {
            total,
            running,
            stopped,
            // Each record appears in precisely one observed-state bucket.
            other: total
                .checked_sub(running)
                .and_then(|n| n.checked_sub(stopped))
                .ok_or_else(|| anyhow::anyhow!("invalid container counts"))?,
        };
        let ports = PortMetrics {
            total: u64::try_from(store.port_forwards.len())?,
            active: u64::try_from(
                store
                    .port_forwards
                    .iter()
                    .filter(|rule| rule.active)
                    .count(),
            )?,
        };
        (
            AllocationMetrics::from_usage(usage, &state.cfg.capacity),
            cells,
            containers,
            ports,
        )
    };
    // Policy and persistence health are sampled separately, outside the
    // inventory lock, so readers do not block recovery or invert lock order.
    let maintenance_enabled = state.maintenance.read().await.enabled();
    let persistence_healthy = !state.persistence_failed.load(Ordering::Acquire);
    let host = super::host_telemetry::sample(&state.cfg.state_dir).await;
    Ok(NodeMetrics {
        allocation,
        cells,
        containers,
        ports,
        uptime_secs: state.started_at.elapsed().as_secs(),
        persistence_healthy,
        maintenance_enabled,
        host,
        api_requests: Some(state.request_metrics.snapshot()),
    })
}

pub(super) async fn json(State(state): State<AppState>, req: Request) -> Response {
    match collect(&state).await {
        Ok(metrics) => ([(header::CACHE_CONTROL, "no-store")], Json(metrics)).into_response(),
        Err(_) => json_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "metrics unavailable; invalid or overflowing allocation inventory",
            &meta_of(req.extensions()).request_id,
        ),
    }
}

pub(super) async fn prometheus(State(state): State<AppState>, req: Request) -> Response {
    match collect(&state).await {
        Ok(metrics) => (
            [
                (header::CACHE_CONTROL, "no-store"),
                (
                    header::CONTENT_TYPE,
                    "text/plain; version=0.0.4; charset=utf-8",
                ),
            ],
            render_prometheus(&metrics),
        )
            .into_response(),
        Err(_) => json_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "metrics unavailable; invalid or overflowing allocation inventory",
            &meta_of(req.extensions()).request_id,
        ),
    }
}

fn describe(out: &mut String, name: &str, description: &str) {
    // All names, help strings and labels are compile-time literals at call
    // sites. String formatting is infallible; no resource labels are emitted.
    writeln!(out, "# HELP {name} {description}\n# TYPE {name} gauge").expect("write String");
}

fn allocation(out: &mut String, name: &str, description: &str, measure: MetricLimit, scale: u128) {
    describe(out, name, description);
    // u128 covers all u64 MiB/GiB values multiplied into base units
    // without overflow, including configured limits larger than inventory.
    writeln!(
        out,
        "{name}{{kind=\"used\"}} {}",
        u128::from(measure.used) * scale
    )
    .expect("write String");
    writeln!(
        out,
        "{name}{{kind=\"limit\"}} {}",
        u128::from(measure.limit) * scale
    )
    .expect("write String");
}

fn gauge(out: &mut String, name: &str, description: &str, value: u64) {
    describe(out, name, description);
    writeln!(out, "{name} {value}").expect("write String");
}

fn states(out: &mut String, name: &str, description: &str, values: &[(&str, u64)]) {
    describe(out, name, description);
    for (state, count) in values {
        writeln!(out, "{name}{{state=\"{state}\"}} {count}").expect("write String");
    }
}

fn render_api_requests(out: &mut String, metrics: ironcell_core::metrics::ApiRequestMetrics) {
    for (name, help, value) in [
        (
            "ironcell_api_requests_started_total",
            "Protected API middleware requests started.",
            metrics.started,
        ),
        (
            "ironcell_api_requests_completed_total",
            "Protected API middleware responses completed.",
            metrics.completed,
        ),
        (
            "ironcell_api_requests_aborted_total",
            "Protected API middleware futures dropped before response.",
            metrics.aborted,
        ),
    ] {
        writeln!(
            out,
            "# HELP {name} {help}\n# TYPE {name} counter\n{name} {value}"
        )
        .expect("write String");
    }
    gauge(
        out,
        "ironcell_api_requests_in_flight",
        "Protected API middleware requests in flight.",
        metrics.in_flight,
    );

    const RESPONSES: &str = "ironcell_api_responses_total";
    writeln!(out, "# HELP {RESPONSES} Completed protected API responses by status class.\n# TYPE {RESPONSES} counter")
        .expect("write String");
    for (class, count) in [
        ("1xx", metrics.responses.informational),
        ("2xx", metrics.responses.success),
        ("3xx", metrics.responses.redirection),
        ("4xx", metrics.responses.client_error),
        ("5xx", metrics.responses.server_error),
        ("other", metrics.responses.other),
    ] {
        writeln!(out, "{RESPONSES}{{class=\"{class}\"}} {count}").expect("write String");
    }

    const SELECTED: &str = "ironcell_api_selected_status_total";
    writeln!(out, "# HELP {SELECTED} Selected completed protected API response codes (subset of 4xx).\n# TYPE {SELECTED} counter")
        .expect("write String");
    for (code, count) in [
        ("401", metrics.selected_status.unauthorized),
        ("403", metrics.selected_status.forbidden),
        ("429", metrics.selected_status.rate_limited),
    ] {
        writeln!(out, "{SELECTED}{{code=\"{code}\"}} {count}").expect("write String");
    }

    const DURATION: &str = "ironcell_api_request_duration_seconds";
    writeln!(out, "# HELP {DURATION} Protected API middleware duration through response creation, excluding response body transmission.\n# TYPE {DURATION} histogram")
        .expect("write String");
    // All bounds are the fixed wire schema. The cumulative +Inf bucket
    // and histogram count are identical to the completed response count.
    for bucket in metrics.latency.buckets {
        writeln!(
            out,
            "{DURATION}_bucket{{le=\"{}\"}} {}",
            bucket.le_seconds, bucket.count
        )
        .expect("write String");
    }
    writeln!(
        out,
        "{DURATION}_bucket{{le=\"+Inf\"}} {}",
        metrics.latency.count
    )
    .expect("write String");
    writeln!(out, "{DURATION}_sum {}", metrics.latency.sum_seconds).expect("write String");
    writeln!(out, "{DURATION}_count {}", metrics.latency.count).expect("write String");
}

fn render_prometheus(metrics: &NodeMetrics) -> String {
    let mut out = String::new();
    let a = metrics.allocation;
    allocation(
        &mut out,
        "ironcell_allocation_cells",
        "Logical cell allocation and configured limit.",
        a.cells,
        1,
    );
    allocation(
        &mut out,
        "ironcell_allocation_vcpus",
        "Logical virtual CPU allocation and configured limit.",
        a.vcpus,
        1,
    );
    allocation(
        &mut out,
        "ironcell_allocation_memory_bytes",
        "Logical memory allocation and configured limit in bytes.",
        a.memory_mib,
        1 << 20,
    );
    allocation(
        &mut out,
        "ironcell_allocation_disk_bytes",
        "Logical disk allocation and configured limit in bytes.",
        a.disk_gib,
        1 << 30,
    );
    gauge(
        &mut out,
        "ironcell_cells",
        "Number of recorded cells.",
        metrics.cells.total,
    );
    states(
        &mut out,
        "ironcell_cells_by_state",
        "Recorded cells by observed state.",
        &[
            ("running", metrics.cells.running),
            ("stopped", metrics.cells.stopped),
            ("degraded", metrics.cells.degraded),
            ("starting", metrics.cells.starting),
            ("other", metrics.cells.other),
        ],
    );
    gauge(
        &mut out,
        "ironcell_containers",
        "Number of recorded containers.",
        metrics.containers.total,
    );
    states(
        &mut out,
        "ironcell_containers_by_state",
        "Recorded containers by observed state.",
        &[
            ("running", metrics.containers.running),
            ("stopped", metrics.containers.stopped),
            ("other", metrics.containers.other),
        ],
    );
    gauge(
        &mut out,
        "ironcell_port_forwards",
        "Number of recorded port forwards.",
        metrics.ports.total,
    );
    gauge(
        &mut out,
        "ironcell_port_forwards_active",
        "Number of port forwards recorded as active.",
        metrics.ports.active,
    );
    gauge(
        &mut out,
        "ironcell_uptime_seconds",
        "Daemon uptime in seconds.",
        metrics.uptime_secs,
    );
    gauge(
        &mut out,
        "ironcell_persistence_healthy",
        "Persistent mutation state is healthy (1) or failed (0).",
        u64::from(metrics.persistence_healthy),
    );
    gauge(
        &mut out,
        "ironcell_maintenance_enabled",
        "Maintenance admission freeze is enabled (1) or disabled (0).",
        u64::from(metrics.maintenance_enabled),
    );
    // Optional measured gauges are absent when the corresponding probe
    // was unavailable, malformed, busy or timed out. A real measured zero
    // remains a present zero-valued sample.
    for (name, description, value) in [
        (
            "ironcell_host_load_1m",
            "Daemon-visible Linux one-minute load average.",
            metrics.host.load_1m,
        ),
        (
            "ironcell_host_load_5m",
            "Daemon-visible Linux five-minute load average.",
            metrics.host.load_5m,
        ),
        (
            "ironcell_host_load_15m",
            "Daemon-visible Linux fifteen-minute load average.",
            metrics.host.load_15m,
        ),
    ] {
        if let Some(value) = value.filter(|v| v.is_finite() && !v.is_sign_negative()) {
            describe(&mut out, name, description);
            writeln!(out, "{name} {value}").expect("write String");
        }
    }
    for (total_name, available_name, total_description, available_description, pair) in [
        (
            "ironcell_host_memory_total_bytes",
            "ironcell_host_memory_available_bytes",
            "Daemon-visible Linux MemTotal in bytes.",
            "Daemon-visible Linux MemAvailable in bytes.",
            metrics
                .host
                .memory_total_bytes
                .zip(metrics.host.memory_available_bytes)
                .filter(|(total, available)| *total > 0 && available <= total),
        ),
        (
            "ironcell_host_state_filesystem_total_bytes",
            "ironcell_host_state_filesystem_available_bytes",
            "State filesystem total logical capacity in bytes.",
            "State filesystem available unreserved blocks in bytes.",
            metrics
                .host
                .state_filesystem_total_bytes
                .zip(metrics.host.state_filesystem_available_bytes)
                .filter(|(total, available)| available <= total),
        ),
    ] {
        if let Some((total, available)) = pair {
            gauge(&mut out, total_name, total_description, total);
            gauge(&mut out, available_name, available_description, available);
        }
    }
    if let Some(api_requests) = metrics.api_requests {
        render_api_requests(&mut out, api_requests);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        api::{PersistedState, build_router},
        audit::AuditLog,
    };
    use axum::{
        Router,
        body::{Body, to_bytes},
        http::Request as HttpRequest,
    };
    use chrono::Utc;
    use ironcell_core::{
        CapacityConfig, CellInfo, CellKind, Config, ContainerInfo, PlacementDecision,
        PlacementReason, PortForwardRule, auth::hash_token, credentials::IssuedCredential,
    };
    use std::{
        path::PathBuf,
        sync::{Arc, atomic::AtomicBool},
        time::Instant,
    };
    use tokio::sync::RwLock;
    use tower::ServiceExt;

    struct TestDir(PathBuf);
    impl TestDir {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("ironcell-metrics-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn fixture(dir: &TestDir, capacity: CapacityConfig) -> AppState {
        let config = Config {
            state_dir: dir.0.join("state"),
            audit_log_path: dir.0.join("audit.jsonl"),
            capacity,
            ..Config::default()
        };
        AppState {
            audit: Arc::new(AuditLog::new(config.audit_log_path.clone())),
            cfg: Arc::new(config),
            started_at: Instant::now(),
            tls_fingerprint: Arc::new(None),
            token_hash: Arc::new(RwLock::new(hash_token("admin-test-token"))),
            credentials: Default::default(),
            maintenance: Default::default(),
            store: Arc::new(RwLock::new(PersistedState::default())),
            rate_limiter: Default::default(),
            request_metrics: Default::default(),
            mutation_lock: Default::default(),
            persistence_failed: Arc::new(AtomicBool::new(false)),
        }
    }

    async fn call(
        app: Router,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: &str,
    ) -> Response {
        let mut request = HttpRequest::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        app.oneshot(request.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap()
    }
    async fn bytes(response: Response) -> Vec<u8> {
        to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap()
            .to_vec()
    }
    async fn viewer(app: Router) -> String {
        let issued = call(
            app,
            "POST",
            "/v1/auth/credentials",
            Some("admin-test-token"),
            r#"{"label":"metrics-test","role":"viewer","ttl_seconds":3600}"#,
        )
        .await;
        assert_eq!(issued.status(), StatusCode::CREATED);
        serde_json::from_slice::<IssuedCredential>(&bytes(issued).await)
            .unwrap()
            .token
    }

    fn test_cell(name: String, state: CellState) -> CellInfo {
        CellInfo {
            guest_variant: Default::default(), guest_bundle_pin: None, remap_owner: None,
            name,
            kind: CellKind::Shared,
            state,
            vcpus: 2,
            memory_mib: 1024,
            reserved_memory_mib: 128,
            disk_gib: 8,
            ip_address: Some("10.77.0.10".into()),
            socket_path: "/private/path/guest.sock".into(),
            pid: None,
            process_identity: None,
            container_count: 1,
            pending_deployments: Vec::new(),
            volume_owner: None,
            created_at: Utc::now(),
            last_error: Some("private-cell-error".into()),
        }
    }

    fn test_container(name: String, state: &str) -> ContainerInfo {
        ContainerInfo { publication_scope:None,
            colocation_verified: false,
            runtime_profile: None,
            name,
            image: "private-registry.example/custom-workload".into(),
            cell_name: "private-cell-0".into(),
            state: state.into(),
            ports: Vec::new(),
            volumes: vec![],
            stack: None,
            memory_mib: 128,
            vcpus: Some(1),
            placement: PlacementDecision {
                cell_name: "private-cell-0".into(),
                cell_kind: CellKind::Shared,
                create_new_cell: false,
                vcpus: 2,
                memory_mib: 1024,
                reason: PlacementReason::SharedPacked,
                risk_score: 0,
                explanation: "private-placement-explanation".into(),
            },
            created_at: Utc::now(),
            last_error: Some("private-container-error".into()),
        }
    }

    #[tokio::test]
    async fn real_router_cell_metrics_viewer_unknown_and_bounded_inventory() {
        let dir = TestDir::new();
        let state = fixture(&dir, CapacityConfig::default());
        let mut running = test_cell("fixture-running".into(), CellState::Running);
        running.pid = Some(u32::MAX); // Invalid PID is rejected before procfs access.
        running.process_identity = Some(ironcell_core::ProcessIdentity {
            boot_id: "private-boot-id".into(), start_ticks: 123,
        });
        {
            let mut store = state.store.write().await;
            store.cells.insert(running.name.clone(), running);
            let stopped = test_cell("fixture-stopped".into(), CellState::Stopped);
            store.cells.insert(stopped.name.clone(), stopped);
        }
        let app = super::super::build_router(state.clone(), true);
        let token = viewer(app.clone()).await;
        assert_eq!(call(app.clone(), "GET", "/v1/cell-metrics", None, "").await.status(), StatusCode::UNAUTHORIZED);
        let reply = call(app.clone(), "GET", "/v1/cell-metrics", Some(&token), "").await;
        assert_eq!(reply.status(), StatusCode::OK);
        assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
        let body = bytes(reply).await;
        let rows: Vec<ironcell_core::metrics::CellVmmMetrics> = serde_json::from_slice(&body).unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|row| row.vmm.is_none()));
        assert!(rows.iter().any(|row| row.name == "fixture-running"));
        assert!(rows.iter().any(|row| row.name == "fixture-stopped"));
        let text = std::str::from_utf8(&body).unwrap();
        for secret in ["private-boot-id", "4294967295", "start_ticks", "socket_path", "private-cell-error"] {
            assert!(!text.contains(secret));
        }
        {
            let mut store = state.store.write().await;
            for index in 0..257 {
                let name = format!("fixture-{index}");
                store.cells.insert(name.clone(),test_cell(name,CellState::Stopped));
            }
        }
        assert_eq!(call(app, "GET", "/v1/cell-metrics", Some(&token), "").await.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn real_router_viewer_metrics_report_all_reservations_over_limits_without_leaking_names()
    {
        let dir = TestDir::new();
        // Intentionally below inventory: read-only observability must not
        // reject over-cap state that administrators need to reconcile.
        let state = fixture(
            &dir,
            CapacityConfig {
                max_cells: 2,
                max_vcpus: 4,
                max_memory_mib: 2048,
                max_disk_gib: 16,
            },
        );
        {
            let mut store = state.store.write().await;
            for (index, status) in [
                CellState::Running,
                CellState::Stopped,
                CellState::Degraded,
                CellState::RecoveryRequired,
                CellState::Starting,
            ]
            .into_iter()
            .enumerate()
            {
                let name = format!("private-cell-{index}");
                store
                    .cells
                    .insert(name.clone(), test_cell(name.clone(), status));
                store
                    .guest_tokens
                    .insert(name, "private-guest-token".into());
            }
            for (index, status) in ["running", "stopped", "private-unknown-state"]
                .into_iter()
                .enumerate()
            {
                let name = format!("private-container-{index}");
                store
                    .containers
                    .insert(name.clone(), test_container(name, status));
            }
            for active in [true, false] {
                store.port_forwards.push(PortForwardRule {
                    host_port: 18080,
                    container_port: 80,
                    protocol: "tcp".into(),
                    cell_name: "private-cell-0".into(),
                    target_ip: "10.77.0.10".into(),
                    container_name: "private-container-0".into(),
                    active,
                });
            }
        }
        let app = build_router(state.clone(), false);
        for path in ["/v1/metrics", "/v1/metrics/prometheus"] {
            assert_eq!(
                call(app.clone(), "GET", path, None, "").await.status(),
                StatusCode::UNAUTHORIZED
            );
            assert_eq!(
                call(app.clone(), "GET", path, Some("invalid-token"), "")
                    .await
                    .status(),
                StatusCode::UNAUTHORIZED
            );
        }
        let token = viewer(app.clone()).await;
        let entered = call(
            app.clone(),
            "POST",
            "/v1/maintenance",
            Some("admin-test-token"),
            r#"{"enabled":true}"#,
        )
        .await;
        assert_eq!(entered.status(), StatusCode::OK);
        // Observability must remain accessible under maintenance/fail-closed
        // persistence while new mutations are disallowed.
        state.persistence_failed.store(true, Ordering::Release);
        for path in ["/v1/metrics", "/v1/metrics/prometheus"] {
            assert_eq!(
                call(app.clone(), "HEAD", path, Some(&token), "")
                    .await
                    .status(),
                StatusCode::OK
            );
        }
        let response = call(app.clone(), "GET", "/v1/metrics", Some(&token), "").await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let body = bytes(response).await;
        let metrics: NodeMetrics = serde_json::from_slice(&body).unwrap();
        assert_eq!(metrics.allocation.cells, MetricLimit { used: 5, limit: 2 });
        assert_eq!(metrics.allocation.vcpus, MetricLimit { used: 10, limit: 4 });
        assert_eq!(
            metrics.allocation.memory_mib,
            MetricLimit {
                used: 5120,
                limit: 2048
            }
        );
        assert_eq!(
            metrics.allocation.disk_gib,
            MetricLimit {
                used: 40,
                limit: 16
            }
        );
        assert_eq!(
            metrics.cells,
            CellMetrics {
                total: 5,
                running: 1,
                stopped: 1,
                degraded: 2,
                starting: 1,
                other: 0
            }
        );
        assert_eq!(
            metrics.containers,
            ContainerMetrics {
                total: 3,
                running: 1,
                stopped: 1,
                other: 1
            }
        );
        assert_eq!(
            metrics.ports,
            PortMetrics {
                total: 2,
                active: 1
            }
        );
        assert!(!metrics.persistence_healthy);
        assert!(metrics.maintenance_enabled);

        let prom = call(app, "GET", "/v1/metrics/prometheus", Some(&token), "").await;
        assert_eq!(prom.status(), StatusCode::OK);
        assert_eq!(
            prom.headers()[header::CONTENT_TYPE],
            "text/plain; version=0.0.4; charset=utf-8"
        );
        assert_eq!(prom.headers()[header::CACHE_CONTROL], "no-store");
        let prom = String::from_utf8(bytes(prom).await).unwrap();
        for line in [
            "# TYPE ironcell_allocation_cells gauge",
            r#"ironcell_allocation_cells{kind="used"} 5"#,
            r#"ironcell_allocation_memory_bytes{kind="used"} 5368709120"#,
            r#"ironcell_allocation_disk_bytes{kind="limit"} 17179869184"#,
            r#"ironcell_cells_by_state{state="degraded"} 2"#,
            r#"ironcell_containers_by_state{state="other"} 1"#,
            "ironcell_port_forwards_active 1",
            "ironcell_persistence_healthy 0",
            "ironcell_maintenance_enabled 1",
        ] {
            assert!(prom.contains(line), "missing sample {line}");
        }
        let json = String::from_utf8(body).unwrap();
        for forbidden in [
            "private-cell",
            "private-container",
            "private-guest-token",
            "private-registry",
            "10.77.0.10",
            "/private/path",
            "admin-test-token",
            token.as_str(),
        ] {
            assert!(!json.contains(forbidden));
            assert!(!prom.contains(forbidden));
        }
        let audit = state.audit.tail(20).await;
        assert!(audit.iter().any(|entry| entry.target == "/v1/metrics"));
        assert!(
            audit
                .iter()
                .any(|entry| entry.target == "/v1/metrics/prometheus")
        );
    }

    #[tokio::test]
    async fn protected_router_metrics_count_denials_limits_errors_and_fixed_labels() {
        let dir = TestDir::new();
        let state = fixture(&dir, CapacityConfig::default());
        let unix = build_router(state.clone(), true);
        let tcp = build_router(state.clone(), false);
        assert_eq!(
            call(tcp.clone(), "GET", "/v1/health", None, "")
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            call(tcp.clone(), "GET", "/v1/unmatched-private-route", None, "")
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            call(tcp.clone(), "GET", "/admin/", None, "").await.status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(state.request_metrics.snapshot().started, 0);

        assert_eq!(
            call(tcp.clone(), "GET", "/v1/status", None, "")
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let token = viewer(unix.clone()).await;
        assert_eq!(
            call(unix.clone(), "GET", "/v1/status", Some(&token), "")
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            call(unix.clone(), "POST", "/v1/cells", Some(&token), "{}")
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                unix.clone(),
                "POST",
                "/v1/cells",
                Some("admin-test-token"),
                "{"
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );

        // Body-limit middleware can reject a request before authentication.
        let oversized = HttpRequest::builder()
            .method("POST")
            .uri("/v1/cells")
            .header(
                header::CONTENT_LENGTH,
                (state.cfg.api.max_body_bytes + 1).to_string(),
            )
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            unix.clone().oneshot(oversized).await.unwrap().status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );

        state.persistence_failed.store(true, Ordering::Release);
        assert_eq!(
            call(
                unix.clone(),
                "POST",
                "/v1/cells",
                Some("admin-test-token"),
                "{}"
            )
            .await
            .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        state.rate_limiter.write().await.insert(
            "tcp".to_string(),
            (Instant::now(), state.cfg.api.rate_limit_per_min),
        );
        assert_eq!(
            call(tcp.clone(), "GET", "/v1/status", Some(&token), "")
                .await
                .status(),
            StatusCode::TOO_MANY_REQUESTS
        );

        // Arbitrarily varying actual path components and query values do
        // not create a series or get retained. The protected routes are real,
        // but anonymous requests never reach the resource handlers.
        for index in 0..12 {
            let path = format!(
                "/v1/containers/private-resource-{index}/logs?secret=private-query-{index}"
            );
            assert_eq!(
                call(unix.clone(), "GET", &path, None, "").await.status(),
                StatusCode::UNAUTHORIZED
            );
        }
        let snapshot = state.request_metrics.snapshot();
        assert_eq!(snapshot.started, 20);
        assert_eq!(snapshot.completed, 20);
        assert_eq!(snapshot.aborted, 0);
        assert_eq!(snapshot.in_flight, 0);
        assert_eq!(snapshot.responses.success, 2);
        assert_eq!(snapshot.responses.client_error, 17);
        assert_eq!(snapshot.responses.server_error, 1);
        assert_eq!(snapshot.selected_status.unauthorized, 13);
        assert_eq!(snapshot.selected_status.forbidden, 1);
        assert_eq!(snapshot.selected_status.rate_limited, 1);
        assert_eq!(snapshot.latency.count, snapshot.completed);
        assert!(snapshot.latency.sum_seconds.is_finite() && snapshot.latency.sum_seconds >= 0.0);
        assert!(
            snapshot
                .latency
                .buckets
                .windows(2)
                .all(|pair| pair[0].count <= pair[1].count)
        );
        assert!(
            snapshot
                .latency
                .buckets
                .iter()
                .all(|bucket| bucket.count <= snapshot.completed)
        );

        let json_response = call(unix.clone(), "GET", "/v1/metrics", Some(&token), "").await;
        assert_eq!(json_response.status(), StatusCode::OK);
        let json = String::from_utf8(bytes(json_response).await).unwrap();
        let decoded: NodeMetrics = serde_json::from_str(&json).unwrap();
        let in_scrape = decoded.api_requests.unwrap();
        // This scrape is already started, but is not yet a completed response.
        assert_eq!(in_scrape.started, snapshot.started + 1);
        assert_eq!(in_scrape.in_flight, 1);
        assert_eq!(in_scrape.completed, snapshot.completed);
        assert_eq!(in_scrape.latency, snapshot.latency);

        let prom_response = call(unix, "GET", "/v1/metrics/prometheus", Some(&token), "").await;
        assert_eq!(prom_response.status(), StatusCode::OK);
        let prom = String::from_utf8(bytes(prom_response).await).unwrap();
        for line in [
            "# TYPE ironcell_api_requests_started_total counter",
            "# TYPE ironcell_api_requests_in_flight gauge",
            "# TYPE ironcell_api_responses_total counter",
            "# TYPE ironcell_api_selected_status_total counter",
            "# TYPE ironcell_api_request_duration_seconds histogram",
            "ironcell_api_requests_started_total 22",
            "ironcell_api_requests_completed_total 21",
            "ironcell_api_requests_aborted_total 0",
            "ironcell_api_requests_in_flight 1",
            r#"ironcell_api_responses_total{class="1xx"} 0"#,
            r#"ironcell_api_responses_total{class="2xx"} 3"#,
            r#"ironcell_api_responses_total{class="4xx"} 17"#,
            r#"ironcell_api_responses_total{class="5xx"} 1"#,
            r#"ironcell_api_selected_status_total{code="401"} 13"#,
            r#"ironcell_api_selected_status_total{code="403"} 1"#,
            r#"ironcell_api_selected_status_total{code="429"} 1"#,
            r#"ironcell_api_request_duration_seconds_bucket{le="+Inf"} 21"#,
            "ironcell_api_request_duration_seconds_count 21",
        ] {
            assert!(prom.contains(line), "missing sample {line}");
        }
        let series = prom
            .lines()
            .filter(|line| line.starts_with("ironcell_api_"))
            .count();
        assert_eq!(
            series, 32,
            "must have fixed cardinality including all zero buckets/classes"
        );
        for forbidden in [
            "private-resource",
            "private-query",
            "unmatched-private-route",
            "admin-test-token",
            token.as_str(),
        ] {
            assert!(!json.contains(forbidden));
            assert!(!prom.contains(forbidden));
        }
    }

    #[test]
    fn older_metrics_wire_response_defaults_measured_host_fields_to_unknown() {
        let json = serde_json::json!({
            "allocation": {
                "cells": {"used": 0, "limit": 32},
                "vcpus": {"used": 0, "limit": 64},
                "memory_mib": {"used": 0, "limit": 32768},
                "disk_gib": {"used": 0, "limit": 256}
            },
            "cells": {"total":0,"running":0,"stopped":0,"degraded":0,"starting":0,"other":0},
            "containers": {"total":0,"running":0,"stopped":0,"other":0},
            "ports": {"total":0,"active":0},
            "uptime_secs":0,
            "persistence_healthy":true,
            "maintenance_enabled":false
        });
        let mut metrics: NodeMetrics = serde_json::from_value(json).unwrap();
        assert_eq!(
            metrics.host,
            ironcell_core::metrics::HostTelemetry::default()
        );
        assert!(metrics.api_requests.is_none());
        metrics.host.load_1m = Some(0.0);
        let json = serde_json::to_value(metrics).unwrap();
        assert_eq!(json["host"]["load_1m"], 0.0);
        assert!(json["host"]["memory_available_bytes"].is_null());
        let roundtrip: NodeMetrics = serde_json::from_value(json).unwrap();
        assert_eq!(roundtrip, metrics);
    }

    #[test]
    fn prometheus_omits_unknown_host_values_but_keeps_measured_zero() {
        let mut metrics = NodeMetrics {
            allocation: AllocationMetrics::from_usage(
                AllocationUsage::default(),
                &CapacityConfig::default(),
            ),
            cells: CellMetrics::default(),
            containers: ContainerMetrics::default(),
            ports: PortMetrics::default(),
            uptime_secs: 0,
            persistence_healthy: true,
            maintenance_enabled: false,
            host: Default::default(),
            api_requests: None,
        };
        let empty = render_prometheus(&metrics);
        assert!(!empty.contains("ironcell_host_"));
        assert!(empty.contains("ironcell_cells 0"));
        metrics.host.load_1m = Some(0.0);
        metrics.host.load_15m = Some(1.25);
        metrics.host.memory_total_bytes = Some(4096);
        metrics.host.memory_available_bytes = Some(0);
        metrics.host.state_filesystem_total_bytes = Some(8192);
        metrics.host.state_filesystem_available_bytes = Some(4096);
        let measured = render_prometheus(&metrics);
        for line in [
            "# TYPE ironcell_host_load_1m gauge",
            "ironcell_host_load_1m 0",
            "ironcell_host_load_15m 1.25",
            "ironcell_host_memory_total_bytes 4096",
            "ironcell_host_memory_available_bytes 0",
            "ironcell_host_state_filesystem_total_bytes 8192",
            "ironcell_host_state_filesystem_available_bytes 4096",
        ] {
            assert!(measured.contains(line), "missing {line}");
        }
        assert!(!measured.contains("ironcell_host_load_5m"));
        metrics.host.memory_available_bytes = None;
        metrics.host.state_filesystem_available_bytes = Some(8193);
        let inconsistent = render_prometheus(&metrics);
        assert!(!inconsistent.contains("ironcell_host_memory_"));
        assert!(!inconsistent.contains("ironcell_host_state_filesystem_"));
    }

    #[tokio::test]
    async fn zero_limits_are_reported_without_division_and_invalid_inventory_is_503() {
        let dir = TestDir::new();
        let state = fixture(
            &dir,
            CapacityConfig {
                max_cells: 0,
                max_vcpus: 0,
                max_memory_mib: 0,
                max_disk_gib: 0,
            },
        );
        let app = build_router(state.clone(), false);
        let token = viewer(app.clone()).await;
        let response = call(app.clone(), "GET", "/v1/metrics", Some(&token), "").await;
        assert_eq!(response.status(), StatusCode::OK);
        let metrics: NodeMetrics = serde_json::from_slice(&bytes(response).await).unwrap();
        assert_eq!(metrics.allocation.cells, MetricLimit { used: 0, limit: 0 });
        assert_eq!(metrics.allocation.vcpus, MetricLimit { used: 0, limit: 0 });
        assert_eq!(
            metrics.allocation.memory_mib,
            MetricLimit { used: 0, limit: 0 }
        );
        assert_eq!(
            metrics.allocation.disk_gib,
            MetricLimit { used: 0, limit: 0 }
        );
        assert_eq!(metrics.cells, CellMetrics::default());
        assert_eq!(metrics.containers, ContainerMetrics::default());
        assert_eq!(metrics.ports, PortMetrics::default());
        assert!(metrics.persistence_healthy);
        assert!(!metrics.maintenance_enabled);
        let response = call(
            app.clone(),
            "GET",
            "/v1/metrics/prometheus",
            Some(&token),
            "",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let prom = String::from_utf8(bytes(response).await).unwrap();
        assert!(prom.contains(r#"ironcell_allocation_cells{kind="limit"} 0"#));
        // A persisted size whose byte representation overflows is invalid.
        let mut cell = test_cell("secret-overflowing-cell".into(), CellState::Degraded);
        cell.memory_mib = u64::MAX;
        state
            .store
            .write()
            .await
            .cells
            .insert(cell.name.clone(), cell);
        for path in ["/v1/metrics", "/v1/metrics/prometheus"] {
            let response = call(app.clone(), "GET", path, Some(&token), "").await;
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            let error = String::from_utf8(bytes(response).await).unwrap();
            assert!(error.contains("invalid or overflowing allocation inventory"));
            assert!(!error.contains("secret-overflowing-cell"));
        }
    }
}

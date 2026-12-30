// SPDX-License-Identifier: AGPL-3.0-only
//! A strictly projected, data-only operator support report. No raw API
//! diagnostics, arbitrary strings, host files, or state-changing requests.

use anyhow::{anyhow, ensure, Result};
use ironcell_client::ApiClient;
use ironcell_core::diagnostics::DiagnosticStatus;
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use std::time::Duration;

const RESPONSE_BYTES: usize = 32 * 1024;
const REPORT_BYTES: usize = 16 * 1024;
const CHECK_IDS: &[&str] = &[
    "kvm",
    "cloud_hypervisor",
    "guest_kernel",
    "guest_rootfs",
    "guest_asset_policy",
    "firmware",
    "nftables",
    "qemu_absence",
    "default_disk",
    "state_filesystem",
    "selinux",
    "bootc",
    "artifact_signature",
    "logical_capacity",
    "persistence",
    "maintenance",
];

// Support schema v1 is a separate input projection, not the evolving general
// NodeMetrics/NodeDiagnostics wire types. In particular excluded fields such
// as api_requests cannot make support collection fail merely by gaining a
// new shape on the API. Included fields still require their original types;
// serde skips unknown fields in every nested object.
#[derive(Deserialize)]
struct SupportMetrics {
    allocation: SupportAllocation,
    cells: SupportCells,
    containers: SupportContainers,
    ports: SupportPorts,
    uptime_secs: u64,
    persistence_healthy: bool,
    maintenance_enabled: bool,
    #[serde(default)]
    host: SupportHost,
}

#[derive(Deserialize)]
struct SupportAllocation {
    cells: MetricLimit,
    vcpus: MetricLimit,
    memory_mib: MetricLimit,
    disk_gib: MetricLimit,
}

#[derive(Deserialize)]
struct MetricLimit {
    used: u64,
    limit: u64,
}

#[derive(Deserialize)]
struct SupportCells {
    total: u64,
    running: u64,
    stopped: u64,
    degraded: u64,
    starting: u64,
    other: u64,
}

#[derive(Deserialize)]
struct SupportContainers {
    total: u64,
    running: u64,
    stopped: u64,
    other: u64,
}

#[derive(Deserialize)]
struct SupportPorts {
    total: u64,
    active: u64,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct SupportHost {
    load_1m: Option<f64>,
    load_5m: Option<f64>,
    load_15m: Option<f64>,
    memory_total_bytes: Option<u64>,
    memory_available_bytes: Option<u64>,
    state_filesystem_total_bytes: Option<u64>,
    state_filesystem_available_bytes: Option<u64>,
}

#[derive(Deserialize)]
struct SupportDiagnostics {
    ready_for_workloads: bool,
    checks: Vec<SupportCheck>,
}

#[derive(Deserialize)]
struct SupportCheck {
    id: String,
    status: DiagnosticStatus,
}

/// Do not forward arbitrary server error bodies, deserializer details, or
/// connection endpoint strings even on failure. Preserve common auth status.
fn safe_error(error: anyhow::Error) -> anyhow::Error {
    let description = error.to_string();
    if description.starts_with("API returned HTTP 401:") {
        anyhow!("support bundle authentication failed (HTTP 401)")
    } else if description.starts_with("API returned HTTP 403:") {
        anyhow!("support bundle access denied (HTTP 403)")
    } else {
        anyhow!("support bundle source failed or returned invalid/beyond-limit data; no report produced")
    }
}

async fn get<T: DeserializeOwned>(client: &ApiClient, path: &str, deadline: Duration) -> Result<T> {
    tokio::time::timeout(
        deadline,
        client.request_with_response_limit::<(), T>("GET", path, None, RESPONSE_BYTES),
    )
    .await
    .map_err(|_| anyhow!("support bundle source timed out; no report produced"))?
    .map_err(safe_error)
}

fn metric_limit(pair: MetricLimit) -> Value {
    json!({ "used": pair.used, "limit": pair.limit })
}

fn project(metrics: SupportMetrics, diagnostics: SupportDiagnostics) -> Result<Value> {
    // Whitelist every field, including nested fields: future API additions
    // must not silently expand the data included in a support artifact.
    let metrics = json!({
        "allocation": {
            "cells": metric_limit(metrics.allocation.cells),
            "vcpus": metric_limit(metrics.allocation.vcpus),
            "memory_mib": metric_limit(metrics.allocation.memory_mib),
            "disk_gib": metric_limit(metrics.allocation.disk_gib),
        },
        "cells": {
            "total": metrics.cells.total, "running": metrics.cells.running,
            "stopped": metrics.cells.stopped, "degraded": metrics.cells.degraded,
            "starting": metrics.cells.starting, "other": metrics.cells.other,
        },
        "containers": {
            "total": metrics.containers.total, "running": metrics.containers.running,
            "stopped": metrics.containers.stopped, "other": metrics.containers.other,
        },
        "ports": { "total": metrics.ports.total, "active": metrics.ports.active },
        "uptime_secs": metrics.uptime_secs,
        "persistence_healthy": metrics.persistence_healthy,
        "maintenance_enabled": metrics.maintenance_enabled,
        "host": {
            "load_1m": metrics.host.load_1m, "load_5m": metrics.host.load_5m,
            "load_15m": metrics.host.load_15m,
            "memory_total_bytes": metrics.host.memory_total_bytes,
            "memory_available_bytes": metrics.host.memory_available_bytes,
            "state_filesystem_total_bytes": metrics.host.state_filesystem_total_bytes,
            "state_filesystem_available_bytes": metrics.host.state_filesystem_available_bytes,
        },
    });

    let mut checks = Vec::with_capacity(CHECK_IDS.len());
    for id in CHECK_IDS {
        let mut matches = diagnostics.checks.iter().filter(|check| check.id == *id);
        let status = matches
            .next()
            .map(|c| c.status)
            .unwrap_or(DiagnosticStatus::Unknown);
        ensure!(
            matches.next().is_none(),
            "support bundle diagnostics contained duplicate known checks; no report produced"
        );
        // Use the fixed ID, not an arbitrary supplied string, and never
        // include arbitrary summary text, even for known checks.
        checks.push(json!({ "id": id, "status": status }));
    }
    Ok(json!({
        "schema": 1,
        "captured_at_utc": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "metrics": metrics,
        "diagnostics": {
            "reported_ready_for_workloads": diagnostics.ready_for_workloads,
            "checks": checks,
        },
        "omissions": [
            "node and workload identifiers, addresses, ports and paths",
            "credentials, tokens, certificates and keys",
            "raw diagnostic summaries, unknown diagnostic identifiers and error bodies",
            "configuration files, environment, commands, logs and audit history",
            "container images, volumes, filesystem contents and snapshots",
        ],
    }))
}

pub(crate) async fn collect(client: &ApiClient) -> Result<Vec<u8>> {
    let metrics = get(client, "/v1/metrics", Duration::from_secs(10)).await?;
    // Initial guest integrity verification may require up to 90 seconds.
    let diagnostics = get(client, "/v1/diagnostics", Duration::from_secs(100)).await?;
    let report = project(metrics, diagnostics)?;
    let mut bytes = serde_json::to_vec_pretty(&report)
        .map_err(|_| anyhow!("support bundle serialization failed; no report produced"))?;
    bytes.push(b'\n');
    ensure!(
        bytes.len() <= REPORT_BYTES,
        "support bundle exceeds the report bound; no report produced"
    );
    Ok(bytes)
}

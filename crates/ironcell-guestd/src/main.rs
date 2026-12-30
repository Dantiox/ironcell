// SPDX-License-Identifier: AGPL-3.0-only
//! Minimal guest agent running inside each Cloud Hypervisor microVM.
//! Accepts bearer-authenticated container lifecycle requests from host `ironcelld`
//! and executes `podman` strictly via argv (never via shell).

use anyhow::{Context, Result};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use clap::Parser;
use ironcell_core::auth::verify_token_hash;
use ironcell_core::validate::{
    validate_container_name, validate_guest_request,
};
use ironcell_core::{GuestContainerSummary, GuestLogsResponse, GuestRunRequest};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::process::Command;
use tower_http::limit::RequestBodyLimitLayer;
use tracing::{info, warn};

#[derive(Parser, Debug)]
#[command(name = "ironcell-guestd", about = "IronCell microVM guest container agent")]
struct Args {
    /// Listen address on the private microVM bridge network.
    #[arg(long, default_value = "0.0.0.0:9444")]
    listen: String,
    /// Path to file containing the SHA-256 hex digest of the host-shared bearer token.
    #[arg(long, default_value = "/run/ironcell-guest/token.sha256")]
    token_hash_file: PathBuf,
    /// Kernel cmdline path to extract per-VM `ironcell.token_hash=<hex>` when present.
    #[arg(long, default_value = "/proc/cmdline")]
    cmdline_file: PathBuf,
}

#[derive(Clone)]
struct AppState {
    token_hash: Arc<Option<String>>,
    listen_port: u16,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let token_hash = load_token_hash(&args.token_hash_file, &args.cmdline_file);
    if token_hash.is_none() {
        warn!("no guest token hash configured; all mutating endpoints will reject requests");
    }

    let listen_port = args.listen.parse::<std::net::SocketAddr>()
        .context("invalid guest agent listen address")?.port();
    let state = AppState {
        token_hash: Arc::new(token_hash),
        listen_port,
    };

    let app = Router::new()
        .route("/guest/v1/quiesce", post(quiesce))
        .route("/guest/v1/health", get(health))
        .route("/guest/v1/containers", get(list_containers).post(run_container))
        .route("/guest/v1/containers/{name}/start", post(start_container))
        .route("/guest/v1/containers/{name}/stop", post(stop_container))
        .route("/guest/v1/containers/{name}", delete(remove_container))
        .route("/guest/v1/containers/{name}/logs", get(container_logs))
        .layer(RequestBodyLimitLayer::new(512 * 1024))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(&args.listen)
        .await
        .with_context(|| format!("bind guest agent on {}", args.listen))?;
    info!(listen = %args.listen, "ironcell-guestd ready");
    axum::serve(listener, app).await?;
    Ok(())
}

fn load_token_hash(file: &PathBuf, cmdline_file: &PathBuf) -> Option<String> {
    if let Ok(contents) = std::fs::read_to_string(file) {
        let trimmed = contents.trim();
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(trimmed.to_ascii_lowercase());
        }
    }
    if let Ok(cmdline) = std::fs::read_to_string(cmdline_file) {
        for part in cmdline.split_whitespace() {
            if let Some(hash) = part.strip_prefix("ironcell.token_hash=") {
                if hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Some(hash.to_ascii_lowercase());
                }
            }
        }
    }
    None
}

fn check_auth(headers: &HeaderMap, state: &AppState) -> std::result::Result<(), Response> {
    let Some(expected) = state.token_hash.as_deref() else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "guest agent token not provisioned"})),
        )
            .into_response());
    };
    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));
    match bearer {
        Some(tok) if verify_token_hash(tok, expected) => Ok(()),
        _ => Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "invalid guest bearer token"})),
        )
            .into_response()),
    }
}

async fn health(headers: HeaderMap, State(state): State<AppState>) -> Response {
    if let Err(response) = check_auth(&headers, &state) { return response; }
    Json(serde_json::json!({"status": "ok", "agent": "ironcell-guestd"})).into_response()
}

async fn list_containers(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> std::result::Result<Json<Vec<GuestContainerSummary>>, Response> {
    check_auth(&headers, &state)?;
    let output = Command::new("podman")
        .args(["ps", "-a", "--format", "json"])
        .output()
        .await
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("podman ps failed: {e}")))?;
    if !output.status.success() {
        return Err(err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ));
    }
    let items: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout).unwrap_or_default();
    let summaries = items
        .into_iter()
        .map(|v| {
            let name = v
                .get("Names")
                .and_then(|n| n.as_array())
                .and_then(|a| a.first())
                .and_then(|s| s.as_str())
                .unwrap_or("unknown")
                .to_string();
            let image = v
                .get("Image")
                .and_then(|s| s.as_str())
                .unwrap_or("")
                .to_string();
            let status = v
                .get("State")
                .and_then(|s| s.as_str())
                .unwrap_or("unknown")
                .to_string();
            GuestContainerSummary {
                name,
                image,
                status,
            }
        })
        .collect();
    Ok(Json(summaries))
}

async fn run_container(
    headers: HeaderMap,
    State(state): State<AppState>,
    Json(req): Json<GuestRunRequest>,
) -> std::result::Result<(StatusCode, Json<GuestContainerSummary>), Response> {
    check_auth(&headers, &state)?;
    validate_guest_request(&req, state.listen_port)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;

    let mut cmd = Command::new("podman");
    // No implicit replacement; preserve beta's pasta and log-driver.
    cmd.arg("run").arg("-d").arg("--log-driver=k8s-file").arg("--network=pasta");
    cmd.arg("--name").arg(&req.name);
    cmd.arg("--security-opt=no-new-privileges");
    cmd.arg("--cap-drop=ALL");
    cmd.arg("--cap-add=NET_BIND_SERVICE");
    for cap in &req.cap_add { cmd.arg(format!("--cap-add={}", cap.as_str())); }
    if let Some(user) = &req.user { cmd.arg(format!("--user={user}")); }
    cmd.arg(format!("--memory={}m", req.memory_mib.unwrap_or(128)));
    cmd.arg(format!("--cpus={}", req.vcpus.unwrap_or(1)));
    for (k, v) in &req.env {
        cmd.arg("-e").arg(format!("{k}={v}"));
    }
    for p in &req.ports {
        // Two services in one VM may both listen on the same container port.
        cmd.arg("-p")
            .arg(format!("{}:{}/{}", p.host_port, p.container_port, p.protocol));
    }
    cmd.arg(&req.image);
    for arg in &req.command {
        cmd.arg(arg);
    }

    let output = cmd
        .output()
        .await
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("podman run failed: {e}")))?;
    if !output.status.success() {
        return Err(err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            String::from_utf8_lossy(&output.stderr).trim().to_string(),
        ));
    }
    verify_running(&req.name).await?;
    Ok((
        StatusCode::CREATED,
        Json(GuestContainerSummary {
            name: req.name,
            image: req.image,
            status: "running".to_string(),
        }),
    ))
}

async fn verify_running(name: &str) -> std::result::Result<(), Response> {
    // A detached run can succeed even when the entrypoint immediately exits.
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let inspected = Command::new("podman")
        .args(["container", "inspect", "--format", "{{.State.Status}}", name])
        .output().await
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("inspect failed: {e}")))?;
    let status = String::from_utf8_lossy(&inspected.stdout);
    if !inspected.status.success() || status.trim() != "running" {
        return Err(err_resp(StatusCode::BAD_GATEWAY,
            format!("container {} failed startup (status: {})", name, status.trim())));
    }
    Ok(())
}

// Reuse the existing Podman container, including its writable layer and volumes.
// Podman start on a running container is a no-op. Never pull, run or replace here.
async fn start_container(
    headers: HeaderMap,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> std::result::Result<Json<serde_json::Value>, Response> {
    check_auth(&headers, &state)?;
    validate_container_name(&name)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let output = Command::new("podman")
        .args(["start", &name])
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("podman start failed: {e}")))?;
    if !output.status.success() {
        return Err(err_resp(
            StatusCode::BAD_GATEWAY,
            String::from_utf8_lossy(&output.stderr).trim().to_string(),
        ));
    }
    verify_running(&name).await?;
    Ok(Json(serde_json::json!({"status": "running", "name": name})))
}

// Stop the workloads and flush the guest disk before the VMM powers off.
async fn quiesce(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> std::result::Result<Json<serde_json::Value>, Response> {
    check_auth(&headers, &state)?;
    for (bin, args) in [("podman", &["stop", "--all", "--time", "12"][..]), ("sync", &[][..])] {
        let status = Command::new(bin).args(args).kill_on_drop(true).status().await
            .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        if !status.success() {
            return Err(err_resp(StatusCode::BAD_GATEWAY, format!("{bin} failed: {status}")));
        }
    }
    Ok(Json(serde_json::json!({"synced": true})))
}

async fn stop_container(
    headers: HeaderMap,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> std::result::Result<Json<serde_json::Value>, Response> {
    check_auth(&headers, &state)?;
    validate_container_name(&name)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let output = Command::new("podman")
        .args(["stop", "-t", "10", &name])
        .output()
        .await
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("podman stop failed: {e}")))?;
    if !output.status.success() {
        return Err(err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            String::from_utf8_lossy(&output.stderr).trim().to_string(),
        ));
    }
    Ok(Json(serde_json::json!({"status": "stopped", "name": name})))
}

async fn remove_container(
    headers: HeaderMap,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> std::result::Result<Json<serde_json::Value>, Response> {
    check_auth(&headers, &state)?;
    validate_container_name(&name)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let output = Command::new("podman")
        .args(["rm", "-f", &name])
        .output()
        .await
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("podman rm failed: {e}")))?;
    if !output.status.success() {
        return Err(err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            String::from_utf8_lossy(&output.stderr).trim().to_string(),
        ));
    }
    Ok(Json(serde_json::json!({"status": "deleted", "name": name})))
}

async fn container_logs(
    headers: HeaderMap,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> std::result::Result<Json<GuestLogsResponse>, Response> {
    check_auth(&headers, &state)?;
    validate_container_name(&name)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let output = Command::new("podman")
        .args(["logs", "--tail", "200", &name])
        .output()
        .await
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("podman logs failed: {e}")))?;
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(Json(GuestLogsResponse {
        name,
        logs: combined,
    }))
}

fn err_resp(status: StatusCode, msg: String) -> Response {
    (status, Json(serde_json::json!({"error": msg}))).into_response()
}


#[cfg(test)]
mod tests {
    use super::*;
    use ironcell_core::auth::hash_token;

    #[tokio::test]
    async fn readiness_requires_provisioned_guest_identity() {
        let state = AppState { token_hash: Arc::new(Some(hash_token("fixture"))), listen_port: 9444 };
        let mut headers = HeaderMap::new();
        assert_eq!(health(headers.clone(), State(state.clone())).await.status(), StatusCode::UNAUTHORIZED);
        headers.insert(axum::http::header::AUTHORIZATION, "Bearer fixture".parse().unwrap());
        assert_eq!(health(headers.clone(), State(state)).await.status(), StatusCode::OK);
        let missing = AppState { token_hash: Arc::new(None), listen_port: 9444 };
        assert_eq!(health(headers, State(missing)).await.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn privileged_workload_rejected_before_podman_invocation() {
        let state = AppState { token_hash: Arc::new(Some(hash_token("fixture"))), listen_port: 9444 };
        let mut headers = HeaderMap::new();
        headers.insert(axum::http::header::AUTHORIZATION, "Bearer fixture".parse().unwrap());
        let request: GuestRunRequest = serde_json::from_value(serde_json::json!({
            "name":"test", "image":"alpine", "privileged": true
        })).unwrap();
        let result = run_container(headers, State(state), Json(request)).await;
        assert!(matches!(result, Err(response) if response.status() == StatusCode::BAD_REQUEST));
    }
}

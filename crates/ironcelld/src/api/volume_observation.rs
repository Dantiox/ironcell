// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded observation of declared named-volume metadata, not content.
use super::{json_err, meta_of, AppState};
use axum::{extract::{Path, State}, http::{header, Request, StatusCode}, response::{IntoResponse, Response}, Json};
use ironcell_client::ApiClient;
use ironcell_core::{
    CellKind, CellState, validate_container_name,
    volumes::{parse_volume_claims, GuestVolumeObservation, GuestVolumeObservationRequest,
              VOLUME_OBSERVATION_CAPABILITY},
};
use serde::Serialize;
use std::{sync::atomic::Ordering, time::Duration};

#[derive(Serialize)]
struct Observation {
    name: String,
    /// Canonical claim names only. Never return storage IDs, targets, raw
    /// Podman metadata, guest addresses, labels or credentials.
    declared_claims: Vec<String>,
    status: &'static str,
    reason: &'static str,
}

fn reply(name: String, declared_claims: Vec<String>, status: &'static str, reason: &'static str) -> Response {
    ([(header::CACHE_CONTROL, "no-store")], Json(Observation { name, declared_claims, status, reason })).into_response()
}

async fn inspect_guest(client: &ApiClient, name: &str, volumes: Vec<String>) -> &'static str {
    let health = tokio::time::timeout(Duration::from_secs(2),
        client.request_with_response_limit::<(), serde_json::Value>(
            "GET", "/guest/v1/health", None, 4096)).await;
    let Ok(Ok(health)) = health else { return "guest_unavailable"; };
    if health["status"] != "ok" || health["volume_observation"] != VOLUME_OBSERVATION_CAPABILITY {
        return "guest_capability_unavailable";
    }
    let path = format!("/guest/v1/containers/{name}/volumes/observe");
    let response = tokio::time::timeout(Duration::from_secs(10),
        client.request_with_response_limit::<_, GuestVolumeObservation>(
            "POST", &path, Some(&GuestVolumeObservationRequest { volumes }), 4096)).await;
    match response {
        Ok(Ok(response)) if response.verified_metadata => "metadata_matches",
        Ok(Ok(_)) => "metadata_unverified",
        _ => "guest_unavailable",
    }
}

pub(super) async fn observe(
    State(state): State<AppState>,
    Path(name): Path<String>,
    req: Request<axum::body::Body>,
) -> Response {
    let meta = meta_of(req.extensions());
    if validate_container_name(&name).is_err() {
        return ([(header::CACHE_CONTROL, "no-store")],
            json_err(StatusCode::BAD_REQUEST, "invalid workload name", &meta.request_id)).into_response();
    }
    // Never queue a read behind mutations or let lifecycle changes race the
    // observed metadata. Concurrent requests return an explicit unknown.
    let guard = state.mutation_lock.try_lock();
    let (info, cell, guest_token, pending, valid_owner_registry) = {
        let store = state.store.read().await;
        let Some(info) = store.containers.get(&name).cloned() else {
            return ([(header::CACHE_CONTROL, "no-store")],
                json_err(StatusCode::NOT_FOUND, "container not found", &meta.request_id)).into_response();
        };
        let cell = store.cells.get(&info.cell_name).cloned();
        let token = store.guest_tokens.get(&info.cell_name).cloned();
        let pending = store.pending_deployments.contains_key(&name)
            || store.pending_deployments.values().any(|p| p.cell_name == info.cell_name);
        let valid_owner_registry = store.validate_schema_marker().is_ok()
            && super::schema_allows_named_volumes(store.schema_version)
            && store.containers.values().filter(|record| record.cell_name == info.cell_name).count() == 1;
        (info, cell, token, pending, valid_owner_registry)
    };
    let Ok(mounts) = parse_volume_claims(&info.volumes) else {
        return reply(name, vec![], "unknown", "invalid_registry");
    };
    let declared: Vec<String> = mounts.iter().map(|m| m.claim().to_owned()).collect();
    if declared.is_empty() {
        return reply(name, declared, "not_declared", "no_registered_claims");
    }
    let Ok(_guard) = guard else { return reply(name, declared, "unknown", "node_busy"); };
    if state.persistence_failed.load(Ordering::Acquire) {
        return reply(name, declared, "unknown", "persistence_unhealthy");
    }
    if pending {
        return reply(name, declared, "unknown", "pending_deployment");
    }
    let Some(cell) = cell else { return reply(name, declared, "unknown", "invalid_registry"); };
    if !valid_owner_registry || cell.volume_owner.as_deref() != Some(&name) || !matches!(cell.kind, CellKind::Isolated)
        || !cell.guest_variant.is_standard() || cell.guest_bundle_pin.is_some() || cell.remap_owner.is_some()
        || info.colocation_verified || info.runtime_profile.is_some()
        || info.name != name || cell.name != info.cell_name || cell.container_count != 1
    {
        return reply(name, declared, "unknown", "invalid_registry");
    }
    if cell.state != CellState::Running || info.state != "running" {
        return reply(name, declared, "unknown", "workload_not_running");
    }
    if !matches!(crate::vmm::recover_process_identity(&state.cfg, &cell), Ok(true)) {
        return reply(name, declared, "unknown", "vmm_unverified");
    }
    let Some(ip) = cell.ip_address.as_deref().and_then(|ip| crate::network::guest_address(&state.cfg.network, ip).ok()) else {
        return reply(name, declared, "unknown", "invalid_registry");
    };
    let Some(token) = guest_token.filter(|s| !s.is_empty()) else {
        return reply(name, declared, "unknown", "guest_unavailable");
    };
    let Ok(client) = ApiClient::new(&format!("http://{ip}:{}", state.cfg.runtime.guest_agent_port),
        Some(token), None, None) else {
        return reply(name, declared, "unknown", "guest_unavailable");
    };
    let reason = inspect_guest(&client, &name, info.volumes).await;
    // VMM may have exited independently of the daemon while the RPC ran.
    if !matches!(crate::vmm::recover_process_identity(&state.cfg, &cell), Ok(true)) {
        return reply(name, declared, "unknown", "vmm_unverified");
    }
    let status = if reason == "metadata_matches" { "verified_metadata" } else { "unknown" };
    reply(name, declared, status, reason)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{routing::{get, post}, Router};
    use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};

    #[tokio::test]
    async fn guest_rpc_exact_capability_and_redacted_typed_response() {
        for (capability, verified, extra, expected, count) in [
            (None, true, false, "guest_capability_unavailable", 0),
            (Some(2), true, false, "guest_capability_unavailable", 0),
            (Some(1), true, false, "metadata_matches", 1),
            (Some(1), false, false, "metadata_unverified", 1),
            (Some(1), true, true, "guest_unavailable", 1),
        ] {
            let calls = Arc::new(AtomicUsize::new(0));
            let seen = calls.clone();
            let app = Router::new()
                .route("/guest/v1/health", get(move || async move {
                    Json(serde_json::json!({"status":"ok","volume_observation":capability}))
                }))
                .route("/guest/v1/containers/owner/volumes/observe", post(move |
                    headers: axum::http::HeaderMap, Json(body): Json<GuestVolumeObservationRequest>| {
                    let seen = seen.clone();
                    async move {
                        assert_eq!(headers.get("authorization").unwrap(), "Bearer fixture");
                        assert_eq!(body.volumes, ["claim:/data"]);
                        seen.fetch_add(1, Ordering::SeqCst);
                        let mut result = serde_json::json!({"verified_metadata":verified});
                        if extra { result["mountpoint"] = serde_json::json!("/private"); }
                        Json(result)
                    }
                }));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
            let client = ApiClient::new(&format!("http://{addr}"), Some("fixture".into()), None, None).unwrap();
            assert_eq!(inspect_guest(&client, "owner", vec!["claim:/data".into()]).await, expected);
            assert_eq!(calls.load(Ordering::SeqCst), count);
            server.abort();
        }
    }
}

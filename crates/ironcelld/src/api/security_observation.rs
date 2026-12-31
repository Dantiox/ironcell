// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded read-only selected init-process observation; not policy compliance.
use super::{AppState, json_err, meta_of};
use axum::{
    extract::{Path, State}, http::{header, Request, StatusCode},
    response::{IntoResponse, Response}, Json,
};
use ironcell_client::ApiClient;
use ironcell_core::{
    CellState, RuntimeProfile, validate_cell_name, validate_container_name,
    security_observation::{INIT_SECURITY_OBSERVATION_CAPABILITY, InitSecurityObservation},
};
use serde::{Deserialize, Serialize};
use std::{sync::atomic::Ordering, time::Duration};
use tokio::time::{Instant, timeout_at};

const TOTAL_DEADLINE: Duration = Duration::from_secs(5);
const HEALTH_DEADLINE: Duration = Duration::from_secs(2);
const MAX_RECEIPT: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Reason {
    InitProcessObserved, NodeBusy, PersistenceUnhealthy, PendingDeployment,
    InvalidRegistry, UnsupportedGuestVariant, WorkloadNotRunning,
    VmmUnverified, GuestUnavailable, GuestCapabilityUnavailable, ObservationUnverified,
}

#[derive(Serialize)]
struct Observation {
    name: String,
    status: &'static str,
    reason: Reason,
    observation: Option<InitSecurityObservation>,
}

fn reply(name: String, result: Result<InitSecurityObservation, Reason>) -> Response {
    let (status, reason, observation) = match result {
        Ok(value) => ("observed", Reason::InitProcessObserved, Some(value)),
        Err(reason) => ("unknown", reason, None),
    };
    ([(header::CACHE_CONTROL, "no-store")], Json(Observation { name, status, reason, observation })).into_response()
}

/// Also cover authentication/role/rate-limit rejection before the handler.
pub(super) async fn no_store(req: Request<axum::body::Body>, next: axum::middleware::Next) -> Response {
    let own = req.uri().path().strip_prefix("/v1/containers/")
        .and_then(|path| path.strip_suffix("/security"))
        .is_some_and(|name| !name.contains('/'));
    let mut response = next.run(req).await;
    if own { response.headers_mut().insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store")); }
    response
}

// Guest health includes unrelated versioned capability markers. Project only
// these recognized fields; the typed deserializer rejects duplicate recognized
// keys or wrong field types, and no other health data crosses this boundary.
#[derive(Deserialize)]
struct Health {
    status: String,
    agent: String,
    init_security_observation: Option<u64>,
    guest_variant: Option<String>,
}

async fn inspect_guest(client: &ApiClient, name: &str, deadline: Instant) -> Result<InitSecurityObservation, Reason> {
    let health_deadline = deadline.min(Instant::now() + HEALTH_DEADLINE);
    let Ok(Ok(health)) = timeout_at(health_deadline, client.get_strict_json_200::<Health>("/guest/v1/health", MAX_RECEIPT)).await else { return Err(Reason::GuestUnavailable); };
    if health.status != "ok" || health.agent != "ironcell-guestd"
        || health.guest_variant.is_some() || health.init_security_observation != Some(INIT_SECURITY_OBSERVATION_CAPABILITY)
    {
        return Err(Reason::GuestCapabilityUnavailable);
    }
    let path = format!("/guest/v1/containers/{name}/security/observe");
    let Ok(Ok(receipt)) = timeout_at(deadline, client.get_strict_json_200::<InitSecurityObservation>(&path, MAX_RECEIPT)).await else { return Err(Reason::ObservationUnverified); };
    if receipt.version != INIT_SECURITY_OBSERVATION_CAPABILITY { return Err(Reason::ObservationUnverified); }
    Ok(receipt)
}

pub(super) async fn observe(
    State(state): State<AppState>, Path(name): Path<String>, req: Request<axum::body::Body>,
) -> Response {
    let deadline = Instant::now() + TOTAL_DEADLINE;
    let meta = meta_of(req.extensions());
    if validate_container_name(&name).is_err() {
        return ([(header::CACHE_CONTROL, "no-store")],
            json_err(StatusCode::BAD_REQUEST, "invalid workload name", &meta.request_id)).into_response();
    }
    // A single nonqueued observation across the node. The same mutation
    // lock serializes lifecycle and ensures there is no registry ABA while
    // a receipt is collected; no async network operation can extend its
    // lifetime past the shared absolute deadline.
    let Ok(_guard) = state.mutation_lock.try_lock() else { return reply(name, Err(Reason::NodeBusy)); };
    let (cell, token) = {
        let Ok(store) = state.store.try_read() else { return reply(name, Err(Reason::NodeBusy)); };
        let Some(info) = store.containers.get(&name) else {
            return ([(header::CACHE_CONTROL, "no-store")],
                json_err(StatusCode::NOT_FOUND, "container not found", &meta.request_id)).into_response();
        };
        if state.persistence_failed.load(Ordering::Acquire) {
            return reply(name, Err(Reason::PersistenceUnhealthy));
        }
        let Some(cell) = store.cells.get(&info.cell_name) else { return reply(name, Err(Reason::InvalidRegistry)); };
        if !(super::STATE_SCHEMA_VERSION..=super::GUEST_ONLY_STATE_SCHEMA_VERSION).contains(&store.schema_version)
            || info.name != name || cell.name != info.cell_name || validate_cell_name(&cell.name).is_err()
        {
            return reply(name, Err(Reason::InvalidRegistry));
        }
        if !cell.guest_variant.is_standard() || cell.guest_bundle_pin.is_some() || cell.remap_owner.is_some()
            || info.runtime_profile == Some(RuntimeProfile::HttpEchoRemapV1) || store.remap_container_ids.contains_key(&name)
        {
            return reply(name, Err(Reason::UnsupportedGuestVariant));
        }
        if store.pending_deployments.contains_key(&name)
            || store.pending_deployments.values().any(|p| p.cell_name == cell.name)
            || !cell.pending_deployments.is_empty()
        {
            return reply(name, Err(Reason::PendingDeployment));
        }
        if cell.state != CellState::Running || info.state != "running" {
            return reply(name, Err(Reason::WorkloadNotRunning));
        }
        if info.last_error.is_some() || cell.last_error.is_some()
            || cell.container_count != store.containers.values().filter(|c| c.cell_name == cell.name).count()
            || std::path::Path::new(&cell.socket_path) != crate::vmm::cell_socket_path(&state.cfg, &cell.name)
            || cell.ip_address.as_ref().is_none_or(|ip| store.cells.values().filter(|c| c.ip_address.as_ref() == Some(ip)).count() != 1)
        {
            return reply(name, Err(Reason::InvalidRegistry));
        }
        (cell.clone(), store.guest_tokens.get(&cell.name).cloned())
    };
    if !matches!(crate::vmm::recover_process_identity(&state.cfg, &cell), Ok(true)) {
        return reply(name, Err(Reason::VmmUnverified));
    }
    let Some(ip) = cell.ip_address.as_deref().and_then(|ip| crate::network::guest_address(&state.cfg.network, ip).ok()) else {
        return reply(name, Err(Reason::InvalidRegistry));
    };
    // Persisted credential is internal; never pass unchecked header text.
    let Some(token) = token.filter(|token| token.strip_prefix("ic_").is_some_and(|hex|
        hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))) else {
        return reply(name, Err(Reason::GuestUnavailable));
    };
    let Ok(client) = ApiClient::new(&format!("http://{ip}:{}", state.cfg.runtime.guest_agent_port), Some(token), None, None) else {
        return reply(name, Err(Reason::GuestUnavailable));
    };
    if Instant::now() >= deadline { return reply(name, Err(Reason::ObservationUnverified)); }
    let result = inspect_guest(&client, &name, deadline).await;
    // The guest VMM could exit independently even while the daemon mutation
    // lock is held. Do not return stale facts for a replacement/dead process.
    if Instant::now() >= deadline { return reply(name, Err(Reason::ObservationUnverified)); }
    if state.persistence_failed.load(Ordering::Acquire) { return reply(name, Err(Reason::PersistenceUnhealthy)); }
    if !matches!(crate::vmm::recover_process_identity(&state.cfg, &cell), Ok(true)) {
        return reply(name, Err(Reason::VmmUnverified));
    }
    if Instant::now() >= deadline { return reply(name, Err(Reason::ObservationUnverified)); }
    reply(name, result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{routing::get, Router};
    use std::sync::{Arc,atomic::{AtomicUsize,Ordering}};

    #[tokio::test]
    async fn guest_rpc_exact_health_version_and_no_raw_fields() {
        for (marker,variant,extra,version,expected,observations) in [
            (None,None,false,1,Err(Reason::GuestCapabilityUnavailable),0),
            (Some(2),None,false,1,Err(Reason::GuestCapabilityUnavailable),0),
            (Some(1),Some("workload_root_remap_v1"),false,1,Err(Reason::GuestCapabilityUnavailable),0),
            (Some(1),None,true,1,Err(Reason::ObservationUnverified),1),
            (Some(1),None,false,2,Err(Reason::ObservationUnverified),1),
            (Some(1),None,false,1,Ok(InitSecurityObservation {
                version:1, configured_numeric_identity:ironcell_core::security_observation::ConfiguredNumericIdentity::Differs,
                guest_uid_nonzero:false,guest_gid_nonzero:true,root_supplementary_group:true,
                all_capability_sets_zero:false,no_new_privileges:false,seccomp_filter:true,pids_limit_512:false,
            }),1),
        ] {
            let count=Arc::new(AtomicUsize::new(0));
            let seen=count.clone();
            let app=Router::new().route("/guest/v1/health",get(move |headers:axum::http::HeaderMap| async move {
                assert_eq!(headers["authorization"],"Bearer fixture");
                Json(serde_json::json!({"status":"ok","agent":"ironcell-guestd","init_security_observation":marker,"guest_variant":variant}))
            })).route("/guest/v1/containers/owner/security/observe",get(move |headers:axum::http::HeaderMap| {
                let seen=seen.clone();
                async move {
                    assert_eq!(headers["authorization"],"Bearer fixture");
                    seen.fetch_add(1,Ordering::SeqCst);
                    let mut value=serde_json::json!({"version":version,"configured_numeric_identity":"differs",
                        "guest_uid_nonzero":false,"guest_gid_nonzero":true,"root_supplementary_group":true,
                        "all_capability_sets_zero":false,"no_new_privileges":false,"seccomp_filter":true,"pids_limit_512":false});
                    if extra { value["raw_pid"]=serde_json::json!("private"); }
                    Json(value)
                }
            }));
            let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address=listener.local_addr().unwrap();
            let task=tokio::spawn(async move { axum::serve(listener,app).await.unwrap(); });
            let client=ApiClient::new(&format!("http://{address}"),Some("fixture".into()),None,None).unwrap();
            assert_eq!(inspect_guest(&client,"owner",Instant::now()+TOTAL_DEADLINE).await,expected);
            assert_eq!(count.load(Ordering::SeqCst),observations);
            task.abort();
        }
    }

    #[tokio::test]
    async fn guest_observation_refuses_non200_ambiguous_transport_and_duplicate_markers() {
        use tokio::io::{AsyncReadExt,AsyncWriteExt};
        // Complete typed payloads are intentionally used inside invalid
        // HTTP replies so serde alone would not have caught the problem.
        let health=r#"{"status":"ok","agent":"ironcell-guestd","init_security_observation":1}"#;
        let observation=r#"{"version":1,"configured_numeric_identity":"matches","guest_uid_nonzero":true,"guest_gid_nonzero":true,"root_supplementary_group":false,"all_capability_sets_zero":true,"no_new_privileges":true,"seccomp_filter":true,"pids_limit_512":true}"#;
        fn plain(status:u16,body:&str)->Vec<u8>{
            format!("HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).into_bytes()
        }
        fn invalid_frames(body:&str)->Vec<Vec<u8>>{
            let length=body.len();
            let head="HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n";
            let chunk=format!("{length:x}\r\n{body}\r\n0\r\n\r\n");
            vec![
                plain(101,body),plain(204,body),plain(302,body),
                plain(200,&format!("{body}{}"," ".repeat(MAX_RECEIPT))),
                format!("{head}Content-Length: {length}\r\nContent-Length: {length}\r\n\r\n{body}").into_bytes(),
                format!("{head}Content-Length: {}\r\n\r\n{body}",length+1).into_bytes(),
                format!("{head}Content-Length: {length}\r\n\r\n{body} ").into_bytes(),
                format!("{head}Content-Length: {length}\r\nTransfer-Encoding: chunked\r\n\r\n{chunk}").into_bytes(),
                format!("{head}Transfer-Encoding: xchunked\r\n\r\n{chunk}").into_bytes(),
                format!("{head}Transfer-Encoding: chunked\r\n\r\n{length:x}\r\n{body}XX0\r\n\r\n").into_bytes(),
                format!("{head}Transfer-Encoding: chunked\r\n\r\n{length:x}\r\n{body}\r\n0\r\n").into_bytes(),
                format!("{head}Transfer-Encoding: chunked\r\n\r\n{chunk}EXTRA").into_bytes(),
                format!("{head}Transfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}",usize::MAX).into_bytes(),
            ]
        }
        async fn run(responses:Vec<Vec<u8>>)->Result<InitSecurityObservation,Reason> {
            let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address=listener.local_addr().unwrap();
            let server=tokio::spawn(async move {
                for (index,response) in responses.into_iter().enumerate() {
                    let (mut socket,_)=tokio::time::timeout(Duration::from_secs(2),listener.accept()).await.unwrap().unwrap();
                    let mut request=Vec::new();
                    let mut bytes=[0;512];
                    loop {
                        let n=socket.read(&mut bytes).await.unwrap();
                        assert_ne!(n,0);
                        request.extend_from_slice(&bytes[..n]);
                        assert!(request.len()<=4096);
                        if request.ends_with(b"\r\n\r\n") {break;}
                    }
                    let path=if index==0 {"/guest/v1/health"} else {"/guest/v1/containers/owner/security/observe"};
                    let header=std::str::from_utf8(&request).unwrap();
                    assert!(header.starts_with(&format!("GET {path} HTTP/1.1\r\n")));
                    assert!(header.contains("Authorization: Bearer fixture\r\n"));
                    let _=socket.write_all(&response).await;
                    let _=socket.shutdown().await;
                }
                // A failed health must not reach the observation endpoint,
                // and a failed observation must never be retried.
                assert!(tokio::time::timeout(Duration::from_millis(40),listener.accept()).await.is_err());
            });
            let client=ApiClient::new(&format!("http://{address}"),Some("fixture".into()),None,None).unwrap();
            let result=inspect_guest(&client,"owner",Instant::now()+TOTAL_DEADLINE).await;
            server.await.unwrap();
            result
        }
        for response in invalid_frames(health) {
            assert_eq!(run(vec![response]).await,Err(Reason::GuestUnavailable));
        }
        for response in invalid_frames(observation) {
            assert_eq!(run(vec![plain(200,health),response]).await,Err(Reason::ObservationUnverified));
        }
        // serde-derived recognized fields reject duplicate capability,
        // status, agent and version even when repeated values agree.
        for repeated in [
            r#"{"status":"ok","status":"ok","agent":"ironcell-guestd","init_security_observation":1}"#,
            r#"{"status":"ok","agent":"ironcell-guestd","agent":"ironcell-guestd","init_security_observation":1}"#,
            r#"{"status":"ok","agent":"ironcell-guestd","init_security_observation":1,"init_security_observation":1}"#,
            r#"{"status":"ok","agent":"ironcell-guestd","init_security_observation":1,"guest_variant":null,"guest_variant":null}"#,
        ] {
            assert_eq!(run(vec![plain(200,repeated)]).await,Err(Reason::GuestUnavailable));
        }
        let duplicate=observation.replacen(r#""version":1"#,r#""version":1,"version":1"#,1);
        assert_eq!(run(vec![plain(200,health),plain(200,&duplicate)]).await,Err(Reason::ObservationUnverified));
        // Preserve the actual strict success shape and support complete,
        // unambiguous chunked HTTP/1.1 if the transport emits it.
        let chunked=format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{observation}\r\n0\r\n\r\n",observation.len()).into_bytes();
        assert_eq!(run(vec![plain(200,health),chunked]).await.unwrap().version,1);
    }

    #[tokio::test]
    async fn health_and_observation_share_one_absolute_deadline() {
        let app=Router::new().route("/guest/v1/health",get(||async {
            tokio::time::sleep(Duration::from_millis(150)).await;
            Json(serde_json::json!({"status":"ok","agent":"ironcell-guestd","init_security_observation":1}))
        })).route("/guest/v1/containers/owner/security/observe",get(||async {
            tokio::time::sleep(Duration::from_millis(250)).await;
            Json(serde_json::json!({"version":1,"configured_numeric_identity":"matches",
                "guest_uid_nonzero":true,"guest_gid_nonzero":true,"root_supplementary_group":false,
                "all_capability_sets_zero":true,"no_new_privileges":true,"seccomp_filter":true,"pids_limit_512":true}))
        }));
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address=listener.local_addr().unwrap();
        let task=tokio::spawn(async move { axum::serve(listener,app).await.unwrap(); });
        let client=ApiClient::new(&format!("http://{address}"),None,None,None).unwrap();
        let start=Instant::now();
        let receipt=inspect_guest(&client,"owner",start+Duration::from_millis(300)).await;
        assert_eq!(receipt,Err(Reason::ObservationUnverified));
        // Both individual operations fit 300ms; the shared deadline does not.
        task.abort();
    }
}

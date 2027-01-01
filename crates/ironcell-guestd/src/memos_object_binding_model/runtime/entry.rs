// SPDX-License-Identifier: AGPL-3.0-only
//! Closed disposable Memos server; no ordinary guest route or fallback.
use super::{adapter, run_and_inspect};
use crate::memos_object_binding_model::journal::generation::{
    configured_token_hash, consume_boot, GenerationPermit,
};
use anyhow::{ensure, Result};
use axum::{
    body::to_bytes,
    extract::{Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use clap::Parser;
use ironcell_core::auth::verify_token_hash;
use std::{fs::File, io::Read, sync::Arc, time::Duration};
use tokio::sync::{oneshot, Mutex};
use tower_http::limit::RequestBodyLimitLayer;

const MARKER: &str = "memos_object_binding_fixture_v1";
const LISTEN: &str = "192.0.2.2:9444";
const ROUTE: &str = "/guest/v1/kvm/memos-object-binding";

fn read(path: &str, max: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take((max + 1) as u64)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= max, "fixture kernel observation too large");
    Ok(bytes)
}

fn exact_outer_map(bytes: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(bytes) else {
        return false;
    };
    let Some(row) = s.strip_suffix('\n') else {
        return false;
    };
    row.bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b' ' | b'\t'))
        && row.split_ascii_whitespace().eq(["0", "0", "65536"])
}

// Standard stock init with no gateway: exact one connected IPv4 route.
// Not a claim of host firewall/no-uplink or general network isolation.
fn exact_routes(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let mut lines = text.lines();
    let Some(header) = lines.next() else {
        return false;
    };
    let Some(row) = lines.next() else {
        return false;
    };
    if !header.split_ascii_whitespace().eq([
        "Iface",
        "Destination",
        "Gateway",
        "Flags",
        "RefCnt",
        "Use",
        "Metric",
        "Mask",
        "MTU",
        "Window",
        "IRTT",
    ]) || lines.next().is_some()
    {
        return false;
    }
    let cols = row.split_ascii_whitespace().collect::<Vec<_>>();
    cols.len() == 11
        && cols[0..4] == ["eth0", "000200C0", "00000000", "0001"]
        && cols[7] == "FCFFFFFF"
        && [4, 5, 6, 8, 9, 10]
            .into_iter()
            .all(|i| !cols[i].is_empty() && cols[i].bytes().all(|b| b.is_ascii_digit()))
}

fn ready() -> Result<()> {
    let (mut r, mut e, mut s) = (u32::MAX, u32::MAX, u32::MAX);
    // SAFETY: libc writes initialized uid/gid slots.
    ensure!(
        unsafe { libc::getresuid(&mut r, &mut e, &mut s) } == 0 && [r, e, s] == [0; 3],
        "fixture identity unavailable"
    );
    ensure!(
        unsafe { libc::getresgid(&mut r, &mut e, &mut s) } == 0 && [r, e, s] == [0; 3],
        "fixture identity unavailable"
    );
    ensure!(
        exact_outer_map(&read("/proc/self/uid_map", 256)?)
            && exact_outer_map(&read("/proc/self/gid_map", 256)?),
        "fixture outer map unavailable"
    );
    ensure!(
        crate::pids_controller_ready() && crate::security::available(),
        "fixture security unavailable"
    );
    ensure!(
        exact_routes(&read("/proc/net/route", 8192)?),
        "fixture route unavailable"
    );
    Ok(())
}

#[derive(Clone)]
struct EntryState {
    token_hash: String,
    generation: String,
    permit: Arc<Mutex<Option<GenerationPermit>>>,
}
fn authenticate(headers: &HeaderMap, state: &EntryState) -> bool {
    headers.get_all(header::AUTHORIZATION).iter().count() == 1
        && headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .is_some_and(|v| {
                crate::memos_object_binding_model::full_id(v)
                    && verify_token_hash(v, &state.token_hash)
            })
}
fn denied(status: StatusCode) -> Response {
    (
        status,
        Json(serde_json::json!({"error":"memos fixture unavailable"})),
    )
        .into_response()
}
async fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
async fn request_empty(req: Request) -> bool {
    req.uri().query().is_none()
        && tokio::time::timeout(Duration::from_secs(5), to_bytes(req.into_body(), 1))
            .await
            .is_ok_and(|r| r.is_ok_and(|b| b.is_empty()))
}
async fn deadline(req: Request, next: axum::middleware::Next) -> Response {
    tokio::time::timeout(Duration::from_secs(370), next.run(req))
        .await
        .unwrap_or_else(|_| denied(StatusCode::SERVICE_UNAVAILABLE))
}
async fn health(State(state): State<EntryState>, req: Request) -> Response {
    if req.method() != axum::http::Method::GET {
        return denied(StatusCode::METHOD_NOT_ALLOWED);
    }
    if !authenticate(req.headers(), &state) {
        return denied(StatusCode::UNAUTHORIZED);
    }
    if !request_empty(req).await {
        return denied(StatusCode::BAD_REQUEST);
    }
    Json(serde_json::json!({"version":1,"fixture":MARKER,"generation_sha256":state.generation,"descriptor_sha256":adapter::descriptor_sha()})).into_response()
}
async fn run(State(state): State<EntryState>, req: Request) -> Response {
    if !authenticate(req.headers(), &state) {
        return denied(StatusCode::UNAUTHORIZED);
    }
    if !request_empty(req).await {
        return denied(StatusCode::BAD_REQUEST);
    }
    let Ok(mut slot) = state.permit.try_lock() else {
        return denied(StatusCode::CONFLICT);
    };
    let Some(permit) = slot.take() else {
        return denied(StatusCode::CONFLICT);
    };
    drop(slot);
    // Sender lives with HTTP handler. Cancellation/drop closes receiver,
    // the worker owns permit and checks its deadline/cancellation even
    // after capture. No second request can take or recreate it.
    let (cancel, receiver) = oneshot::channel::<()>();
    let (result, finished) = oneshot::channel();
    tokio::spawn(async move {
        let outcome = async {
            ready()?;
            let intent = permit.claim()?;
            let object = run_and_inspect(intent, receiver).await?;
            ready()?;
            adapter::runtime_receipt(state.generation, &object.id)
                .ok_or_else(|| anyhow::anyhow!("fixture proof unavailable"))
        }
        .await;
        let _ = result.send(outcome.ok());
    });
    let outcome = finished.await.ok().flatten();
    drop(cancel);
    match outcome {
        Some(receipt) => Json(receipt).into_response(),
        None => denied(StatusCode::SERVICE_UNAVAILABLE),
    }
}
fn router(state: EntryState) -> Router {
    Router::new()
        .route("/guest/v1/health", get(health))
        .route(ROUTE, post(run))
        .layer(RequestBodyLimitLayer::new(1))
        .layer(axum::middleware::from_fn(deadline))
        .layer(axum::middleware::map_response(no_store))
        .with_state(state)
}

pub(in crate::memos_object_binding_model) async fn serve() -> Result<()> {
    async fn guarded() -> Result<()> {
        let args = crate::Args::try_parse()
            .map_err(|_| anyhow::anyhow!("fixture arguments unavailable"))?;
        ensure!(
            args.listen == "0.0.0.0:9444"
                && args.token_hash_file == std::path::Path::new("/run/ironcell-guest/token.sha256")
                && args.cmdline_file == std::path::Path::new("/proc/cmdline"),
            "fixture arguments unavailable"
        );
        ready()?;
        let token_hash = configured_token_hash()?;
        let permit = consume_boot(&token_hash)?;
        let generation = permit.generation().to_owned();
        let state = EntryState {
            token_hash,
            generation,
            permit: Arc::new(Mutex::new(Some(permit))),
        };
        let listener = tokio::net::TcpListener::bind(LISTEN).await?;
        axum::serve(listener, router(state)).await?;
        Ok(())
    }
    guarded()
        .await
        .map_err(|_| anyhow::anyhow!("Memos fixture startup unavailable"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[test]
    fn exact_connected_ipv4_route_and_outer_map() {
        let header = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n";
        let row = "eth0 000200C0 00000000 0001 0 0 0 FCFFFFFF 0 0 0\n";
        assert!(exact_routes(format!("{header}{row}").as_bytes()));
        assert!(!exact_routes(
            format!("{header}{row}eth0 00000000 010200C0 0003 0 0 0 00000000 0 0 0\n").as_bytes()
        ));
        assert!(!exact_routes(
            format!("{header}{}", row.replace("eth0", "eth1")).as_bytes()
        ));
        assert!(exact_outer_map(b"         0          0      65536\n"));
        assert!(!exact_outer_map(b"0 0 131072\n"));
    }
    #[tokio::test]
    async fn closed_router_auth_and_replay_no_workload_execution() {
        let token = "a".repeat(64);
        let state = EntryState {
            token_hash: ironcell_core::auth::hash_token(&token),
            generation: "b".repeat(64),
            permit: Arc::new(Mutex::new(None)),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server =
            tokio::spawn(async move { axum::serve(listener, router(state)).await.unwrap() });
        for (method, path, bearer, body, status) in [
            ("GET", "/guest/v1/health", false, "", 401),
            ("GET", "/guest/v1/health", true, "", 200),
            ("HEAD", "/guest/v1/health", true, "", 405),
            ("GET", "/guest/v1/health?x=1", true, "", 400),
            (
                "POST",
                "/guest/v1/kvm/memos-object-binding?x=1",
                true,
                "",
                400,
            ),
            ("POST", ROUTE, true, "xx", 413),
            ("POST", ROUTE, false, "", 401),
            ("POST", ROUTE, true, "x", 400),
            ("POST", ROUTE, true, "", 409),
            ("GET", ROUTE, true, "", 405),
            ("GET", "/guest/v1/containers", true, "", 404),
            ("POST", "/guest/v1/containers", true, "", 404),
            ("POST", "/guest/v1/quiesce", true, "", 404),
        ] {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let auth = if bearer {
                format!("Authorization: Bearer {token}\r\n")
            } else {
                String::new()
            };
            let req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n{auth}\r\n{body}",body.len());
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut bytes = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut bytes))
                .await
                .unwrap()
                .unwrap();
            let response = String::from_utf8(bytes).unwrap();
            assert!(response.starts_with(&format!("HTTP/1.1 {status} ")));
            let (headers, data) = response.split_once("\r\n\r\n").unwrap();
            assert!(headers
                .lines()
                .any(|line| line.eq_ignore_ascii_case("cache-control: no-store")));
            if status == 200 {
                assert_eq!(
                    serde_json::from_str::<serde_json::Value>(data).unwrap(),
                    serde_json::json!({"version":1,"fixture":MARKER,"generation_sha256":"b".repeat(64),"descriptor_sha256":adapter::descriptor_sha()})
                );
            }
        }
        server.abort();
    }
}

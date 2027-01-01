// SPDX-License-Identifier: AGPL-3.0-only
//! Build-only distinct guest identity. No admission or workload lifecycle.
use super::{check_auth, err_resp, AppState};
use anyhow::{ensure, Result};
use axum::{
    extract::State,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use std::{
    fs::OpenOptions,
    io::Read,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::Path,
};

const VARIANT: &str = "disjoint_numeric_v1";
const MAX_MAP: u64 = 128;

fn exact_outer_map(bytes: &[u8]) -> bool {
    let Ok(value) = std::str::from_utf8(bytes) else {
        return false;
    };
    let Some(row) = value.strip_suffix('\n') else {
        return false;
    };
    bytes.len() as u64 <= MAX_MAP
        && row
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b' ' | b'\t'))
        && row.split_ascii_whitespace().eq(["0", "0", "131072"])
}

fn read_exact(path: &Path) -> Result<()> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let mut fs = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: owned file descriptor and writable statfs buffer.
    ensure!(
        unsafe { libc::fstatfs(file.as_raw_fd(), fs.as_mut_ptr()) } == 0,
        "outer kernel map unavailable"
    );
    // SAFETY: successful fstatfs initialized the structure.
    ensure!(
        unsafe { fs.assume_init() }.f_type == libc::PROC_SUPER_MAGIC,
        "outer kernel map filesystem mismatch"
    );
    let mut bytes = Vec::new();
    file.take(MAX_MAP + 1).read_to_end(&mut bytes)?;
    ensure!(exact_outer_map(&bytes), "outer kernel map mismatch");
    Ok(())
}

fn verify_own_ids(uid: [u32; 3], gid: [u32; 3]) -> Result<()> {
    ensure!(
        uid == [0; 3] && gid == [0; 3],
        "outer guest identity mismatch"
    );
    Ok(())
}

pub(super) fn outer_ready() -> Result<()> {
    let (mut ur, mut ue, mut us) = (u32::MAX, u32::MAX, u32::MAX);
    let (mut gr, mut ge, mut gs) = (u32::MAX, u32::MAX, u32::MAX);
    // SAFETY: each function writes three valid initialized uid/gid slots.
    ensure!(
        unsafe { libc::getresuid(&mut ur, &mut ue, &mut us) } == 0,
        "outer guest UID unavailable"
    );
    // SAFETY: each function writes three valid initialized uid/gid slots.
    ensure!(
        unsafe { libc::getresgid(&mut gr, &mut ge, &mut gs) } == 0,
        "outer guest GID unavailable"
    );
    verify_own_ids([ur, ue, us], [gr, ge, gs])?;
    read_exact(Path::new("/proc/self/uid_map"))?;
    read_exact(Path::new("/proc/self/gid_map"))?;
    Ok(())
}

fn health_response(
    headers: &HeaderMap,
    state: &AppState,
    check: impl FnOnce() -> Result<()>,
) -> Response {
    let mut response = match check_auth(headers, state) {
        Err(response) => response,
        Ok(()) if check().is_err() => err_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            "numeric remap guest identity not verified".into(),
        ),
        Ok(()) => Json(serde_json::json!({
            "status": "ok",
            "agent": "ironcell-guestd",
            "guest_variant": VARIANT,
        }))
        .into_response(),
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

pub(super) async fn health(headers: HeaderMap, State(state): State<AppState>) -> Response {
    health_response(&headers, &state, outer_ready)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, sync::Arc};
    fn state() -> AppState {
        AppState {
            token_hash: Arc::new(Some(ironcell_core::auth::hash_token("fixture"))),
            listen_port: 9444,
            pids_controller_ready: true,
            vendor_seccomp_ready: true,
            mutation_lock: Default::default(),
        }
    }

    #[test]
    fn exact_map_and_all_own_identity_slots() {
        assert!(exact_outer_map(b"         0          0     131072\n"));
        assert!(exact_outer_map(b"0\t0\t131072\n"));
        for wrong in [
            b"0 0 65536\n".as_slice(),
            b"0 65536 65536\n",
            b"0 1 131072\n",
            b"1 0 131072\n",
            b"0 0 131071\n",
            b"0 0 131073\n",
            b"0 0 +131072\n",
            b"0 0 0131072\n",
            b"0 0 131072\r\n",
            b"0 0 131072",
            b"0 0 131072\n0 0 1\n",
            b"0 0 131072\n\n",
            b"\xff",
            b"",
        ] {
            assert!(!exact_outer_map(wrong));
        }
        let oversized = format!("{}0 0 131072\n", " ".repeat(128));
        assert!(!exact_outer_map(oversized.as_bytes()));
        assert!(verify_own_ids([0; 3], [0; 3]).is_ok());
        for slot in 0..3 {
            let mut ids = [0; 3];
            ids[slot] = 1;
            assert!(verify_own_ids(ids, [0; 3]).is_err());
            assert!(verify_own_ids([0; 3], ids).is_err());
        }
    }

    #[tokio::test]
    async fn auth_first_fixed_identity_only_and_no_cache() {
        let state = state();
        let checked = Cell::new(false);
        let mut headers = HeaderMap::new();
        let response = health_response(&headers, &state, || {
            checked.set(true);
            Ok(())
        });
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert!(!checked.get());
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer fixture"),
        );
        let response =
            health_response(&headers, &state, || anyhow::bail!("private kernel details"));
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({"error":"numeric remap guest identity not verified"})
        );
        let response = health_response(&headers, &state, || Ok(()));
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({"status":"ok","agent":"ironcell-guestd","guest_variant":"disjoint_numeric_v1"})
        );
        let mut unprovisioned = state;
        unprovisioned.token_hash = Arc::new(None);
        let response = health_response(&headers, &unprovisioned, || {
            panic!("auth must precede map check")
        });
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn real_router_only_health_no_workload_or_fixture_routes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, super::super::guest_router(state()))
                .await
                .unwrap();
        });
        async fn request(
            addr: std::net::SocketAddr,
            method: &str,
            path: &str,
            auth: bool,
        ) -> String {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let header = if auth {
                "Authorization: Bearer fixture\r\n"
            } else {
                ""
            };
            stream.write_all(format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\n{header}Content-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
            let mut bytes = Vec::new();
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                stream.read_to_end(&mut bytes),
            )
            .await
            .unwrap()
            .unwrap();
            String::from_utf8(bytes).unwrap()
        }
        assert!(request(addr, "GET", "/guest/v1/health", false)
            .await
            .starts_with("HTTP/1.1 401 "));
        let expected = if outer_ready().is_ok() {
            "HTTP/1.1 200 "
        } else {
            "HTTP/1.1 503 "
        };
        assert!(request(addr, "GET", "/guest/v1/health", true)
            .await
            .starts_with(expected));
        assert!(request(addr, "POST", "/guest/v1/health", true)
            .await
            .starts_with("HTTP/1.1 405 "));
        for (method, path) in [
            ("GET", "/guest/v1/containers"),
            ("POST", "/guest/v1/containers"),
            ("POST", "/guest/v1/containers/name/start"),
            ("POST", "/guest/v1/containers/name/stop"),
            ("POST", "/guest/v1/containers/name/start-checked"),
            ("DELETE", "/guest/v1/containers/name"),
            ("GET", "/guest/v1/containers/name/remap-proof"),
            ("GET", "/guest/v1/containers/name/logs"),
            ("GET", "/guest/v1/containers/name/security/observe"),
            ("POST", "/guest/v1/containers/name/volumes/observe"),
            ("POST", "/guest/v1/containers/name/exec"),
            ("POST", "/guest/v1/quiesce"),
            ("GET", "/guest/v1/kvm/readonly-observe"),
            ("GET", "/guest/v1/kvm/remap-observe"),
            ("GET", "/guest/v1/debug/whoami-readonly"),
            ("GET", "/guest/v1/debug/cyberchef-readonly"),
            ("POST", "/guest/v1/kvm/app-prefetch"),
            ("POST", "/guest/v1/kvm/app-prefetch-halt"),
        ] {
            assert!(
                request(addr, method, path, true)
                    .await
                    .starts_with("HTTP/1.1 404 "),
                "{path}"
            );
        }
        server.abort();
    }
}

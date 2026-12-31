// SPDX-License-Identifier: AGPL-3.0-only
//! Phase A only: fixed release guest identity. No workload execution.
use super::{check_auth, err_resp, AppState};
use anyhow::{ensure, Result};
use axum::{extract::State, http::{HeaderMap, StatusCode}, response::{IntoResponse, Response}, Json};
use std::{fs::File, io::Read, path::Path};

const VARIANT: &str = "workload_root_remap_v1";
const MAX_MAP: u64 = 128;

fn exact_outer_map(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else { return false; };
    let Some(row) = text.strip_suffix('\n') else { return false; };
    row.bytes().all(|byte| byte.is_ascii_digit() || matches!(byte, b' ' | b'\t')) &&
        row.split_ascii_whitespace().eq(["0", "0", "131072"])
}

fn read_exact(path: &Path) -> Result<()> {
    let mut bytes=Vec::new();
    File::open(path)?.take(MAX_MAP + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= MAX_MAP && exact_outer_map(&bytes), "guest outer identity map mismatch");
    Ok(())
}
pub(super) fn outer_ready() -> Result<()> {
    // All three IDs must be root in the verified parent namespace.
    let (mut r,mut e,mut s)=(u32::MAX,u32::MAX,u32::MAX);
    // SAFETY: libc writes three initialized uid/gid slots.
    ensure!(unsafe {libc::getresuid(&mut r,&mut e,&mut s)}==0 && [r,e,s]==[0;3], "guest outer UID identity mismatch");
    // SAFETY: libc writes three initialized gid slots.
    ensure!(unsafe {libc::getresgid(&mut r,&mut e,&mut s)}==0 && [r,e,s]==[0;3], "guest outer GID identity mismatch");
    read_exact(Path::new("/proc/self/uid_map"))?;
    read_exact(Path::new("/proc/self/gid_map"))?;
    Ok(())
}
fn health_body() -> serde_json::Value {
    // Do not advertise inventory/volume/minimum capability or a remap
    // workload profile until their actual mutation/recovery contract exists.
    serde_json::json!({"status":"ok","agent":"ironcell-guestd","guest_variant":VARIANT})
}
pub(super) async fn health(headers:HeaderMap,State(state):State<AppState>)->Response {
    if let Err(response)=check_auth(&headers,&state) {return response;}
    if outer_ready().is_err() {
        return err_resp(StatusCode::SERVICE_UNAVAILABLE,"guest variant identity not verified".into());
    }
    Json(health_body()).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn exact_single_outer_map_only() {
        assert!(exact_outer_map(b"         0          0     131072\n"));
        for malformed in [b"0 0 65536\n".as_slice(),b"0 1 131072\n",b"1 0 131072\n",b"0 0 131072\n1 2 3\n",
            b"0 0 131072\n\n",b"0 0 131072",b"0 0 131072\r\n",b"0 0 +131072\n",b"+0 0 131072\n",b"0 0 131073\n",b"\xff"] {
            assert!(!exact_outer_map(malformed));
        }
    }
    #[test] fn identity_is_not_a_workload_capability() {
        assert_eq!(health_body(),serde_json::json!({"status":"ok","agent":"ironcell-guestd","guest_variant":"workload_root_remap_v1"}));
    }
    #[tokio::test]
    async fn variant_router_has_only_authenticated_identity_health() {
        use tokio::io::{AsyncReadExt,AsyncWriteExt};
        use ironcell_core::auth::hash_token;
        use std::sync::Arc;
        let state=AppState{token_hash:Arc::new(Some(hash_token("fixture"))),listen_port:9444,
            pids_controller_ready:true,vendor_seccomp_ready:true,mutation_lock:Default::default()};
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr=listener.local_addr().unwrap();
        let server=tokio::spawn(async move{axum::serve(listener,super::super::guest_router(state)).await.unwrap()});
        async fn request(addr:std::net::SocketAddr,method:&str,path:&str,auth:bool)->String{
            let mut socket=tokio::net::TcpStream::connect(addr).await.unwrap();
            let header=if auth{"Authorization: Bearer fixture\r\n"}else{""};
            let text=format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\n{header}Content-Length: 0\r\nConnection: close\r\n\r\n");
            socket.write_all(text.as_bytes()).await.unwrap();let mut result=Vec::new();
            tokio::time::timeout(std::time::Duration::from_secs(5),socket.read_to_end(&mut result)).await.unwrap().unwrap();
            String::from_utf8(result).unwrap()
        }
        let no_auth=request(addr,"GET","/guest/v1/health",false).await;
        assert!(no_auth.starts_with("HTTP/1.1 401 "));
        let identity=request(addr,"GET","/guest/v1/health",true).await;
        let (_,body)=identity.split_once("\r\n\r\n").unwrap();
        if outer_ready().is_ok(){
            assert!(identity.starts_with("HTTP/1.1 200 "));
            assert_eq!(serde_json::from_str::<serde_json::Value>(body).unwrap(),health_body());
        }else{
            assert!(identity.starts_with("HTTP/1.1 503 "));
            assert!(!body.contains(VARIANT));
        }
        for (method,path) in [("POST","/guest/v1/quiesce"),("GET","/guest/v1/containers"),("POST","/guest/v1/containers"),
            ("POST","/guest/v1/containers/name/start"),("POST","/guest/v1/containers/name/stop"),
            ("DELETE","/guest/v1/containers/name"),("GET","/guest/v1/containers/name/logs"),
            ("POST","/guest/v1/containers/name/volumes/observe"),("GET","/guest/v1/kvm/readonly-observe"),
            ("GET","/guest/v1/kvm/remap-observe")]{
            let rejected=request(addr,method,path,true).await;
            assert!(rejected.starts_with("HTTP/1.1 404 "),"{method} {path} exposed");
        }
        server.abort();
    }

}

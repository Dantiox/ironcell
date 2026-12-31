// SPDX-License-Identifier: AGPL-3.0-only
// Actual CLI wire tests with a disposable local Unix socket; no real guest.
use serde_json::{json, Value};
use std::{
    fs,
    io::{Read, Write},
    os::unix::net::UnixListener,
    path::PathBuf,
    process::{Command, Output},
    time::{Duration, Instant},
};

struct Fixture {
    dir: PathBuf,
    listener: UnixListener,
}
impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "ironcell-container-start-cli-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir(&dir).unwrap();
        let listener = UnixListener::bind(dir.join("api.sock")).unwrap();
        listener.set_nonblocking(true).unwrap();
        Self { dir, listener }
    }
    fn cli(&self, name: &str) -> Output {
        Command::new(env!("CARGO_BIN_EXE_ironcellctl"))
            .arg("--api-url")
            .arg(format!("unix://{}", self.dir.join("api.sock").display()))
            .args(["--token", "fixture-operator", "container", "start", name])
            .output()
            .unwrap()
    }
    fn serve(&self, status: u16, result: Value) -> std::thread::JoinHandle<()> {
        let listener = self.listener.try_clone().unwrap();
        std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut socket = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "CLI did not connect");
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("mock listener: {error}"),
                }
            };
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut buffer = Vec::new();
            let mut chunk = [0; 4096];
            loop {
                let n = socket.read(&mut chunk).unwrap();
                assert_ne!(n, 0);
                buffer.extend_from_slice(&chunk[..n]);
                assert!(buffer.len() <= 8192);
                if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                    assert_eq!(end + 4, buffer.len(), "start must have no body");
                    let header = std::str::from_utf8(&buffer[..end]).unwrap();
                    assert!(
                        header.starts_with("POST /v1/containers/typed-fixture/start HTTP/1.1\r\n")
                    );
                    assert!(header
                        .to_ascii_lowercase()
                        .contains("authorization: bearer fixture-operator"));
                    assert!(!header
                        .to_ascii_lowercase()
                        .lines()
                        .any(|line| line.starts_with("content-length:") && !line.ends_with(" 0")));
                    break;
                }
            }
            let response = result.to_string();
            write!(socket,"HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",response.len()).unwrap();
        })
    }
    fn assert_no_extra(&self) {
        assert!(
            matches!(self.listener.accept(),Err(error) if error.kind()==std::io::ErrorKind::WouldBlock),
            "no fallback or repeat"
        );
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}
fn receipt(profile: ironcell_core::RuntimeProfile) -> Value {
    let spec = profile.spec();
    json!({
        "name":"typed-fixture","image":spec.image,"runtime_profile":profile,"cell_name":"iso-typed-fixture","state":"running",
        "ports":[{"host_port":28080,"container_port":spec.container_port,"protocol":"tcp"}],"memory_mib":spec.memory_mib,"vcpus":spec.vcpus,
        "placement":{"cell_name":"iso-typed-fixture","create_new_cell":true,"cell_kind":"isolated","vcpus":2,"memory_mib":1024,
            "reason":"explicit_isolated","risk_score":0,"explanation":"fixture"},
        "created_at":"2026-01-01T00:00:00Z"
    })
}

#[test]
fn explicit_start_exact_wire_and_typed_receipt() {
    use ironcell_core::RuntimeProfile::*;
    for profile in [
        NginxReadonlyV1,
        WhoamiReadonlyV1,
        CyberchefReadonlyV1,
        HttpEchoRemapV1,
    ] {
        let f = Fixture::new();
        let expected = receipt(profile);
        let thread = f.serve(200, expected.clone());
        let reply = f.cli("typed-fixture");
        thread.join().unwrap();
        assert!(
            reply.status.success(),
            "{}",
            String::from_utf8_lossy(&reply.stderr)
        );
        let out: Value = serde_json::from_slice(&reply.stdout).unwrap();
        assert_eq!(out["name"], expected["name"]);
        assert_eq!(out["runtime_profile"], expected["runtime_profile"]);
        assert_eq!(out["state"], "running");
        f.assert_no_extra();
    }
}

#[test]
fn failures_and_mismatched_receipts_never_retry_or_echo_raw_body() {
    use ironcell_core::RuntimeProfile::WhoamiReadonlyV1;
    for status in [400, 401, 403, 404, 405, 409, 429, 502, 503, 504] {
        let f = Fixture::new();
        let thread = f.serve(status, json!({"error":"PRIVATE_RESPONSE_BODY"}));
        let reply = f.cli("typed-fixture");
        thread.join().unwrap();
        assert!(!reply.status.success());
        assert!(reply.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&reply.stderr).contains("PRIVATE_RESPONSE_BODY"));
        f.assert_no_extra();
    }
    for (field, value) in [
        ("runtime_profile", Value::Null),
        ("name", json!("different")),
        ("state", json!("stopped")),
        ("image", json!("wrong")),
        ("last_error", json!("PRIVATE_RESPONSE_BODY")),
        ("volumes", json!(["data:/data"])),
        ("cell_name", json!("wrong-cell")),
    ] {
        let f = Fixture::new();
        let mut bad = receipt(WhoamiReadonlyV1);
        bad[field] = value;
        let thread = f.serve(200, bad);
        let reply = f.cli("typed-fixture");
        thread.join().unwrap();
        assert!(!reply.status.success());
        assert!(reply.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&reply.stderr).contains("PRIVATE_RESPONSE_BODY"));
        f.assert_no_extra();
    }
    let f = Fixture::new();
    let reply = f.cli("../unsafe");
    assert!(!reply.status.success());
    f.assert_no_extra();
}

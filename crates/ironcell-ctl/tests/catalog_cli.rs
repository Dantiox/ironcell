// SPDX-License-Identifier: AGPL-3.0-only
// Actual catalog CLI wire tests using only a disposable Unix socket.
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    os::unix::net::{UnixListener, UnixStream},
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
        let dir =
            std::env::temp_dir().join(format!("ironcell-catalog-cli-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let listener = UnixListener::bind(dir.join("api.sock")).unwrap();
        listener.set_nonblocking(true).unwrap();
        Self { dir, listener }
    }

    fn cli(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_ironcellctl"))
            .arg("--api-url")
            .arg(format!("unix://{}", self.dir.join("api.sock").display()))
            .args(["--token", "fixture-admin", "catalog", "uptime-kuma", "uptime-kuma"])
            .args(args)
            .output()
            .unwrap()
    }

    fn respond(
        &self,
        method: &'static str,
        path: &'static str,
        body: Option<Value>,
        status: u16,
        result: Value,
    ) -> std::thread::JoinHandle<()> {
        let listener = self.listener.try_clone().unwrap();
        std::thread::spawn(move || {
            let start = Instant::now();
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            start.elapsed() < Duration::from_secs(5),
                            "CLI did not connect"
                        );
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("fake API accept: {error}"),
                }
            };
            let (request, request_body) = read_request(&mut stream);
            assert!(request.starts_with(&format!("{method} {path} HTTP/1.1\r\n")));
            assert!(
                request
                    .to_ascii_lowercase()
                    .contains("authorization: bearer fixture-admin")
            );
            assert_eq!(request_body, body);
            let result = result.to_string();
            write!(stream, "HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", result.len(), result).unwrap();
            drop(stream);
            assert!(
                matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
                "unexpected extra request"
            );
        })
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn read_request(stream: &mut UnixStream) -> (String, Option<Value>) {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut bytes = Vec::new();
    let mut buffer = [0; 4096];
    let (end, header, length) = loop {
        let n = stream.read(&mut buffer).unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&buffer[..n]);
        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            let header = String::from_utf8_lossy(&bytes[..end]).into_owned();
            let length = header
                .lines()
                .find_map(|line| {
                    let (key, value) = line.split_once(':')?;
                    key.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            break (end + 4, header, length);
        }
    };
    assert!(length <= 1024);
    while bytes.len() < end + length {
        let n = stream.read(&mut buffer).unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&buffer[..n]);
    }
    (
        header,
        if length == 0 {
            None
        } else {
            Some(serde_json::from_slice(&bytes[end..end + length]).unwrap())
        },
    )
}

fn plan() -> Value {
    json!({ "mode":"live_registered_preview", "maintenance_enabled":false,
        "persistence_healthy":true, "live_guest_checked":false, "note":"fixture",
        "plan_digest":"a".repeat(64), "entries":[{
            "entry":1, "name":"uptime-kuma", "action":"create", "reason":"fixture",
            "registered_cell":null, "registered_state":null, "pending_cell":null,
            "proposed_cell":"iso-uptime-kuma", "creates_cell":true
        }]})
}

fn receipt() -> Value {
    json!({"mode":"checked_registered_apply", "complete":true, "live_guest_checked":false,
        "entries":[{"entry":1,"name":"uptime-kuma","action":"created",
        "reason":"registered_deployment_created","registered_cell":"iso-uptime-kuma",
        "registered_state":"running","pending_cell":null,"failure_status":null}]})
}

#[test]
fn no_default_apply_and_exact_catalog_wire() {
    let f = Fixture::new();
    assert!(!f.cli(&[]).status.success());
    assert!(!f.cli(&["--apply-plan", "invalid"]).status.success());
    assert!(matches!(f.listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock));
    let server = f.respond("POST", "/v1/catalog/uptime-kuma/plan",
        Some(json!({"name":"uptime-kuma","host_port":null})), 200, plan());
    assert!(f.cli(&["--plan"]).status.success());
    server.join().unwrap();
    let digest = "a".repeat(64);
    let server = f.respond("POST", "/v1/catalog/uptime-kuma/apply",
        Some(json!({"name":"uptime-kuma","host_port":23001,"plan_digest":digest})), 200, receipt());
    let out = f.cli(&["--host-port", "23001", "--apply-plan", &digest]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("unauthenticated"));
    server.join().unwrap();
}

#[test]
fn catalog_rejects_reuse_match_and_stale_no_fallback() {
    let f = Fixture::new();
    let mut existing = plan();
    existing["entries"][0]["creates_cell"] = json!(false);
    let server = f.respond("POST", "/v1/catalog/uptime-kuma/plan",
        Some(json!({"name":"uptime-kuma","host_port":null})), 200, existing);
    assert!(!f.cli(&["--plan"]).status.success());
    server.join().unwrap();
    let digest = "b".repeat(64);
    let mut matched = receipt();
    matched["entries"][0]["action"] = json!("matched");
    matched["entries"][0]["reason"] = json!("registered_spec_matches_noop");
    let server = f.respond("POST", "/v1/catalog/uptime-kuma/apply",
        Some(json!({"name":"uptime-kuma","host_port":null,"plan_digest":digest})), 200, matched);
    assert!(!f.cli(&["--apply-plan",&digest]).status.success());
    server.join().unwrap();
    let server = f.respond("POST", "/v1/catalog/uptime-kuma/apply",
        Some(json!({"name":"uptime-kuma","host_port":null,"plan_digest":digest})), 409, json!({"error":"stale"}));
    assert!(!f.cli(&["--apply-plan",&digest]).status.success());
    server.join().unwrap();
}

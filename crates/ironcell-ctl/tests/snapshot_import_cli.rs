// SPDX-License-Identifier: AGPL-3.0-only
// Actual CLI with one disposable Unix HTTP peer. No real snapshots or daemon.
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    os::unix::net::UnixListener,
    path::PathBuf,
    process::{Command, Output},
    time::{Duration, Instant},
};

const DISK: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const MANIFEST: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

struct Fixture {
    dir: PathBuf,
    listener: UnixListener,
}
impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "ironcell-snapshot-import-cli-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir(&dir).unwrap();
        let listener = UnixListener::bind(dir.join("api.sock")).unwrap();
        listener.set_nonblocking(true).unwrap();
        Self { dir, listener }
    }
    fn cli(&self, cell: &str, confirm: bool) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ironcellctl"));
        cmd.arg("--api-url")
            .arg(format!("unix://{}", self.dir.join("api.sock").display()))
            .env("IRONCELL_TOKEN", "fixture-admin")
            .args([
                "snapshot",
                "import",
                cell,
                "first",
                "--expected-sha256",
                DISK,
                "--expected-manifest-sha256",
                MANIFEST,
            ]);
        if confirm {
            cmd.arg("--confirm");
        }
        cmd.output().unwrap()
    }
    fn serve(&self, reply: Vec<u8>) -> std::thread::JoinHandle<()> {
        let listener = self.listener.try_clone().unwrap();
        std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut socket = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "CLI did not connect");
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(e) => panic!("mock listener: {e}"),
                }
            };
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut bytes = Vec::new();
            let mut buf = [0; 4096];
            loop {
                let n = socket.read(&mut buf).unwrap();
                assert_ne!(n, 0);
                bytes.extend_from_slice(&buf[..n]);
                assert!(bytes.len() <= 8192);
                if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                    let header = std::str::from_utf8(&bytes[..end]).unwrap();
                    assert!(
                        header.starts_with(
                            "POST /v1/cells/alpha/snapshots/first/import HTTP/1.1\r\n"
                        )
                    );
                    assert!(header.contains("Authorization: Bearer fixture-admin"));
                    let len = header
                        .lines()
                        .find_map(|line| line.strip_prefix("Content-Length: "))
                        .unwrap()
                        .parse::<usize>()
                        .unwrap();
                    if bytes.len() >= end + 4 + len {
                        assert_eq!(bytes.len(), end + 4 + len);
                        let actual: Value = serde_json::from_slice(&bytes[end + 4..]).unwrap();
                        assert_eq!(
                            actual,
                            json!({"expected_sha256":DISK,"expected_manifest_sha256":MANIFEST})
                        );
                        break;
                    }
                }
            }
            // Oversized/invalid replies may make the CLI close first.
            let _ = socket.write_all(&reply);
        })
    }
    fn no_extra(&self) {
        assert!(
            matches!(self.listener.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock)
        );
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}
fn receipt() -> Value {
    json!({"schema_version":1,"cell_name":"alpha","snapshot_id":"first",
        "cell_created_at":"2026-01-01T00:00:00Z","created_at":"2026-01-02T00:00:00Z",
        "disk_bytes":4096,"sha256":DISK,"cell_config_sha256":MANIFEST,
        "workloads":[{"name":"db","created_at":"2026-01-01T00:00:00Z"}]})
}
fn response(status: u16, content_type: &str, body: &str) -> Vec<u8> {
    format!("HTTP/1.1 {status} Fixture\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).into_bytes()
}
#[test]
fn exact_created_receipt_requires_one_post_and_no_restore() {
    let f = Fixture::new();
    let value = receipt();
    let thread = f.serve(response(201, "application/json", &value.to_string()));
    let output = f.cli("alpha", true);
    thread.join().unwrap();
    assert!(output.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        value
    );
    f.no_extra();
}
#[test]
fn rejects_false_success_wrong_identity_unknown_and_malformed_receipts() {
    let value = receipt();
    let body = value.to_string();
    let mut fixtures = vec![
        response(200, "application/json", &body),
        response(302, "application/json", &body),
        response(201, "text/plain", &body),
        response(
            201,
            "application/json",
            &format!("{{\"unexpected\":\"PRIVATE\",{}", &body[1..]),
        ),
        response(
            201,
            "application/json",
            &format!("{{\"schema_version\":1,{}", &body[1..]),
        ),
        response(201, "application/json", &" ".repeat(512 * 1024)),
    ];
    for (field, wrong) in [
        ("cell_name", json!("other")),
        ("snapshot_id", json!("other")),
        ("sha256", json!(MANIFEST)),
        ("schema_version", json!(2)),
        ("disk_bytes", json!(0)),
        ("cell_config_sha256", json!("PRIVATE")),
        (
            "workloads",
            json!([{"name":"db","created_at":"2026-01-01T00:00:00Z","unexpected":"PRIVATE"}]),
        ),
    ] {
        let mut bad = value.clone();
        bad[field] = wrong;
        fixtures.push(response(201, "application/json", &bad.to_string()));
    }
    let mut truncated = response(201, "application/json", &body);
    truncated.pop();
    fixtures.push(truncated);
    let mut trailing = response(201, "application/json", &body);
    trailing.extend_from_slice(b"PRIVATE");
    fixtures.push(trailing);
    for raw in fixtures {
        let f = Fixture::new();
        let thread = f.serve(raw);
        let out = f.cli("alpha", true);
        thread.join().unwrap();
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("inspect the named snapshot")
                && !err.contains("PRIVATE")
                && !err.contains("fixture-admin")
        );
        f.no_extra();
    }
}
#[test]
fn rejects_unconfirmed_or_invalid_identity_without_contact() {
    let f = Fixture::new();
    assert!(!f.cli("alpha", false).status.success());
    assert!(!f.cli("bad/name", true).status.success());
    f.no_extra();
}

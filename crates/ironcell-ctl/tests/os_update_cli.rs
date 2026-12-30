// SPDX-License-Identifier: AGPL-3.0-only
// Actual CLI/http wire tests using a disposable Unix socket and no OS update.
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
            std::env::temp_dir().join(format!("ironcell-update-cli-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let listener = UnixListener::bind(dir.join("api.sock")).unwrap();
        listener.set_nonblocking(true).unwrap();
        Self { dir, listener }
    }

    fn cli(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_ironcellctl"))
            .arg("--api-url")
            .arg(format!("unix://{}", self.dir.join("api.sock").display()))
            .args(["--token", "fixture-admin", "os-update"])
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

fn report() -> Value {
    json!({
        "state":"ready", "reason":"ok", "booted":{"digest":format!("sha256:{}","a".repeat(64)),"version":"0.1.1"},
        "staged":null, "rollback":{"digest":format!("sha256:{}","b".repeat(64))},
        "update_candidate":{"digest":format!("sha256:{}","c".repeat(64))},
        "boot_order":"default", "can_check":true,"can_stage":true,"can_rollback":true,
        "maintenance_enabled":true,"reboot_required":false,
        "private":"DO_NOT_SHOW"
    })
}

#[test]
fn actual_cli_sends_only_fixed_routes_and_confirmation() {
    for (args, method, path, body) in [
        (vec!["status"], "GET", "/v1/os-update", None),
        (
            vec!["check"],
            "POST",
            "/v1/os-update/check",
            Some(json!({})),
        ),
        (
            vec!["stage", "--yes"],
            "POST",
            "/v1/os-update/stage",
            Some(json!({"confirm":true})),
        ),
        (
            vec!["rollback", "--yes"],
            "POST",
            "/v1/os-update/rollback",
            Some(json!({"confirm":true})),
        ),
    ] {
        let f = Fixture::new();
        let server = f.respond(method, path, body, 200, report());
        let output = f.cli(&args);
        server.join().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let out: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(out["state"], "ready");
        assert_eq!(out["booted"]["version"], "0.1.1");
        assert_eq!(out["reboot_required"], false);
        assert!(out.get("private").is_none());
    }
}

#[test]
fn missing_confirmation_and_arbitrary_update_arguments_never_connect() {
    let f = Fixture::new();
    for args in [
        vec!["stage"],
        vec!["rollback"],
        vec!["stage", "--yes=false"],
        vec!["stage", "--yes", "--image", "example"],
        vec!["reboot"],
    ] {
        let output = f.cli(&args);
        assert!(!output.status.success());
        assert!(
            matches!(f.listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
        );
    }
}

#[test]
fn refusal_or_malformed_status_is_redacted_and_never_retried() {
    let f = Fixture::new();
    let server = f.respond(
        "POST",
        "/v1/os-update/stage",
        Some(json!({"confirm":true})),
        503,
        json!({"error":"DO_NOT_SHOW"}),
    );
    let output = f.cli(&["stage", "--yes"]);
    server.join().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("outcome unconfirmed") && stderr.contains("os-update status"));
    assert!(!stderr.contains("DO_NOT_SHOW"));

    let f = Fixture::new();
    let mut bad = report();
    bad["booted"]["digest"] = json!("DO_NOT_SHOW");
    let server = f.respond("GET", "/v1/os-update", None, 200, bad);
    let output = f.cli(&["status"]);
    server.join().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("DO_NOT_SHOW"));

    let f = Fixture::new();
    let mut bad = report();
    bad.as_object_mut().unwrap().remove("reboot_required");
    let server = f.respond("GET", "/v1/os-update", None, 200, bad);
    let output = f.cli(&["status"]);
    server.join().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}

#[test]
fn unknown_reason_and_invalid_version_not_reflected() {
    let f = Fixture::new();
    let mut status = report();
    status["reason"] = json!("DO_NOT_SHOW");
    status["booted"]["version"] = json!("<DO_NOT_SHOW>");
    let server = f.respond("GET", "/v1/os-update", None, 200, status);
    let output = f.cli(&["status"]);
    server.join().unwrap();
    assert!(output.status.success());
    let out: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(out["reason"], "unknown");
    assert!(out["booted"]["version"].is_null());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("DO_NOT_SHOW"));
}

#[test]
fn cli_preserves_optional_observations_and_rejects_false_verification_claim() {
    let f = Fixture::new();
    let mut observation = report();
    observation["tracked_channel"] = json!("latest");
    observation["next_boot_state"] = json!("download_only");
    observation["candidate_evidence"] = json!("advisory_local_cache");
    observation["release_signature_verified_here"] = json!(false);
    observation["staged"] = observation["booted"].clone();
    observation["can_stage"] = json!(false);
    observation["can_rollback"] = json!(false);
    let server = f.respond("GET", "/v1/os-update", None, 200, observation.clone());
    let output = f.cli(&["status"]);
    server.join().unwrap();
    assert!(output.status.success());
    let out: Value = serde_json::from_slice(&output.stdout).unwrap();
    for field in [
        "tracked_channel",
        "next_boot_state",
        "candidate_evidence",
        "release_signature_verified_here",
    ] {
        assert_eq!(out[field], observation[field]);
    }
    for (field, bad) in [
        ("tracked_channel", json!("SECRET_OR_MALFORMED")),
        ("next_boot_state", json!("queued_update")),
        ("candidate_evidence", json!("not_observed")),
        ("release_signature_verified_here", json!(true)),
    ] {
        let f = Fixture::new();
        let mut malformed = observation.clone();
        malformed[field] = bad;
        let server = f.respond("GET", "/v1/os-update", None, 200, malformed);
        let output = f.cli(&["status"]);
        server.join().unwrap();
        assert!(!output.status.success());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("SECRET_OR_MALFORMED"));
        assert!(output.stdout.is_empty());
    }
}

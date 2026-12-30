// SPDX-License-Identifier: AGPL-3.0-only
//! Exercise the built ironcellctl binary against bounded disposable Unix API
//! fixtures. Real daemon auth/role smoke is also exercised by smoke-api.py.

use serde_json::{json, Value};
use std::{
    io::{Read, Write},
    os::unix::net::UnixListener,
    path::PathBuf,
    process::{Command, Output},
    thread,
    time::{Duration, Instant},
};

const TOKEN: &str = "fixture-secret-bearer";
const PRIVATE: &str = "fixture-secret-/private/location";

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("icsupport-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn metrics() -> Value {
    let pair = json!({"used": 2, "limit": 16, "future_private": PRIVATE});
    json!({
        "allocation": {"cells": pair, "vcpus": pair, "memory_mib": pair, "disk_gib": pair},
        "cells": {"total": 2, "running": 1, "stopped": 1, "degraded": 0, "starting": 0, "other": 0, "name": PRIVATE},
        "containers": {"total": 1, "running": 1, "stopped": 0, "other": 0, "fixture_path": PRIVATE},
        "ports": {"total": 1, "active": 1, "raw_rules": PRIVATE},
        "uptime_secs": 100, "persistence_healthy": true, "maintenance_enabled": false,
        "host": {"load_1m": 0.1, "load_5m": null, "load_15m": 0.3,
            "memory_total_bytes": 100, "memory_available_bytes": 80,
            "state_filesystem_total_bytes": 200, "state_filesystem_available_bytes": 120,
            "future": PRIVATE},
        "node_name": PRIVATE, "logs": PRIVATE, "api_requests": {"future": PRIVATE},
    })
}

fn diagnostics() -> Value {
    json!({
        "ready_for_workloads": false,
        "checks": [
            {"id": "kvm", "status": "pass", "summary": PRIVATE, "token": TOKEN},
            {"id": "guest_asset_policy", "status": "fail", "summary": PRIVATE},
            {"id": PRIVATE, "status": "warn", "summary": PRIVATE},
        ],
        "config": PRIVATE,
    })
}

fn cli(responses: Vec<(&'static str, u16, Vec<u8>)>, raw_json: bool) -> Output {
    let dir = TempDir::new();
    let socket = dir.0.join("api.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let server = thread::spawn(move || {
        for (path, code, body) in responses {
            let deadline = Instant::now() + Duration::from_secs(8);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "CLI did not connect for {path}");
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("fixture accept error: {error}"),
                }
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                assert!(request.len() < 4096);
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            let request = String::from_utf8(request).unwrap();
            assert!(request.starts_with(&format!("GET {path} HTTP/1.1\r\n")));
            assert!(request.contains(&format!("Authorization: Bearer {TOKEN}\r\n")));
            assert!(!request.contains("Content-Length:"));
            let header = format!("HTTP/1.1 {code} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
            stream.write_all(header.as_bytes()).unwrap();
            // The bound intentionally closes an oversized response early.
            let _ = stream.write_all(&body);
        }
    });
    let mut command = Command::new(env!("CARGO_BIN_EXE_ironcellctl"));
    command
        .env_clear()
        .env("IRONCELL_TOKEN", TOKEN)
        .arg("--api-url")
        .arg(format!("unix://{}", socket.display()));
    if raw_json {
        command.arg("--json");
    }
    let output = command.arg("support-bundle").output().unwrap();
    server.join().unwrap();
    output
}

fn json_reply(path: &'static str, code: u16, value: Value) -> (&'static str, u16, Vec<u8>) {
    (path, code, serde_json::to_vec(&value).unwrap())
}

fn assert_failure(output: Output, needle: &str) {
    assert!(!output.status.success());
    assert!(output.stdout.is_empty(), "never return a partial artifact");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains(needle), "{stderr}");
    assert!(!stderr.contains(PRIVATE));
    assert!(!stderr.contains(TOKEN));
}

#[test]
fn actual_cli_whitelists_every_field_and_omits_arbitrary_diagnostics() {
    for raw_json in [false, true] {
        let output = cli(
            vec![
                json_reply("/v1/metrics", 200, metrics()),
                json_reply("/v1/diagnostics", 200, diagnostics()),
            ],
            raw_json,
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stdout.len() <= 16 * 1024);
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(!text.contains(PRIVATE));
        assert!(!text.contains(TOKEN));
        let report: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(report["schema"], 1);
        assert_eq!(
            report["metrics"]["allocation"]["cells"],
            json!({"used": 2, "limit": 16})
        );
        assert_eq!(report["metrics"]["host"]["load_5m"], Value::Null);
        assert_eq!(report["metrics"].as_object().unwrap().len(), 8);
        assert_eq!(report["diagnostics"]["reported_ready_for_workloads"], false);
        let checks = report["diagnostics"]["checks"].as_array().unwrap();
        assert_eq!(checks.len(), 16);
        assert!(checks
            .iter()
            .all(|check| check.as_object().unwrap().len() == 2));
        for (id, status) in [
            ("kvm", "pass"),
            ("guest_asset_policy", "fail"),
            ("firmware", "unknown"),
        ] {
            assert!(checks
                .iter()
                .any(|check| check["id"] == id && check["status"] == status));
        }
    }
}

#[test]
fn actual_cli_denies_auth_and_never_echoes_server_error_body() {
    assert_failure(
        cli(
            vec![json_reply(
                "/v1/metrics",
                401,
                json!({"error": PRIVATE, "token": TOKEN}),
            )],
            false,
        ),
        "HTTP 401",
    );
    assert_failure(
        cli(
            vec![
                json_reply("/v1/metrics", 200, metrics()),
                json_reply(
                    "/v1/diagnostics",
                    403,
                    json!({"error": PRIVATE, "token": TOKEN}),
                ),
            ],
            false,
        ),
        "HTTP 403",
    );
}

#[test]
fn actual_cli_rejects_beyond_limit_and_ambiguous_checks_without_partial_output() {
    assert_failure(
        cli(
            vec![
                json_reply("/v1/metrics", 200, metrics()),
                ("/v1/diagnostics", 200, PRIVATE.repeat(4000).into_bytes()),
            ],
            false,
        ),
        "beyond-limit",
    );
    let mut duplicate = diagnostics();
    duplicate["checks"].as_array_mut().unwrap().push(json!({
        "id": "kvm", "status": "fail", "summary": PRIVATE
    }));
    assert_failure(
        cli(
            vec![
                json_reply("/v1/metrics", 200, metrics()),
                json_reply("/v1/diagnostics", 200, duplicate),
            ],
            false,
        ),
        "duplicate known checks",
    );
}

#[test]
fn actual_cli_excluded_metrics_are_ignored_regardless_of_supported_api_shape() {
    // api_requests is a real additive field in the current API. Support v1
    // neither validates nor exports it, even if the API shape evolves.
    for field in [
        json!({"started": 42, "future": PRIVATE}),
        json!(PRIVATE),
        Value::Null,
    ] {
        let mut response = metrics();
        response["api_requests"] = field;
        let output = cli(
            vec![
                json_reply("/v1/metrics", 200, response),
                json_reply("/v1/diagnostics", 200, diagnostics()),
            ],
            false,
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(report["metrics"].get("api_requests").is_none());
        assert!(!String::from_utf8_lossy(&output.stdout).contains(PRIVATE));
    }
}

#[test]
fn actual_cli_missing_optional_telemetry_maps_null_but_malformed_known_metrics_fail() {
    let mut old = metrics();
    old.as_object_mut().unwrap().remove("host");
    let output = cli(
        vec![
            json_reply("/v1/metrics", 200, old),
            json_reply("/v1/diagnostics", 200, diagnostics()),
        ],
        false,
    );
    assert!(output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let host = report["metrics"]["host"].as_object().unwrap();
    assert_eq!(host.len(), 7);
    assert!(host.values().all(Value::is_null));
    let mut malformed = metrics();
    malformed["allocation"]["cells"]["used"] = json!(PRIVATE);
    assert_failure(
        cli(vec![json_reply("/v1/metrics", 200, malformed)], false),
        "invalid/beyond-limit",
    );
}

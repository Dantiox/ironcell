// SPDX-License-Identifier: AGPL-3.0-only
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    os::unix::net::UnixListener,
    path::PathBuf,
    process::{Command, Output},
    time::Duration,
};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("ironcell-checked-stack-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn wire(status: &str, response: Value, count: usize) -> Output {
    let dir = Fixture::new();
    let socket = dir.0.join("api.sock");
    let file = dir.0.join("stack.toml");
    let mut manifest = String::new();
    for index in 1..=count {
        manifest.push_str(&format!("[[containers]]\nname='app-{index}'\nimage='alpine'\ncommand=['SECRET_COMMAND']\n[containers.env]\nSECRET_KEY='SECRET_VALUE'\n"));
    }
    fs::write(&file, manifest).unwrap();
    let digest = "a".repeat(64);
    let listener = UnixListener::bind(&socket).unwrap();
    let expected = digest.clone();
    let server = std::thread::spawn({
        let status = status.to_owned();
        move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut bytes = Vec::new();
            let mut buf = [0; 4096];
            let (header_end, length) = loop {
                let n = stream.read(&mut buf).unwrap();
                assert_ne!(n, 0);
                bytes.extend_from_slice(&buf[..n]);
                if let Some(i) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                    let header = String::from_utf8_lossy(&bytes[..i]);
                    assert!(header.starts_with("POST /v1/containers/apply HTTP/1.1"));
                    assert!(
                        header
                            .to_ascii_lowercase()
                            .contains("authorization: bearer fixture-operator")
                    );
                    let length: usize = header
                        .lines()
                        .find_map(|line| {
                            let (key, value) = line.split_once(':')?;
                            key.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse().unwrap())
                        })
                        .unwrap();
                    break (i + 4, length);
                }
            };
            while bytes.len() < header_end + length {
                let n = stream.read(&mut buf).unwrap();
                assert_ne!(n, 0);
                bytes.extend_from_slice(&buf[..n]);
            }
            let body: Value =
                serde_json::from_slice(&bytes[header_end..header_end + length]).unwrap();
            assert_eq!(body["plan_digest"], expected);
            assert_eq!(body["containers"].as_array().unwrap().len(), count);
            for item in body["containers"].as_array().unwrap() {
                assert_eq!(item["env"]["SECRET_KEY"], "SECRET_VALUE");
                assert_eq!(item["command"][0], "SECRET_COMMAND");
            }
            let encoded = response.to_string();
            write!(stream, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{encoded}", encoded.len()).unwrap();
        }
    });
    let result = Command::new(env!("CARGO_BIN_EXE_ironcellctl"))
        .arg("--api-url")
        .arg(format!("unix://{}", socket.display()))
        .args(["--token", "fixture-operator", "stack"])
        .arg(file)
        .arg("--apply-plan")
        .arg(digest)
        .output()
        .unwrap();
    server.join().unwrap();
    assert!(!String::from_utf8_lossy(&result.stdout).contains("SECRET_"));
    assert!(!String::from_utf8_lossy(&result.stderr).contains("SECRET_"));
    result
}

fn receipt(complete: bool, entries: Vec<Value>) -> Value {
    json!({"mode":"checked_registered_apply", "complete":complete, "live_guest_checked":false, "entries":entries})
}
fn entry(
    number: u32,
    action: &str,
    reason: &str,
    cell: Option<&str>,
    state: Option<&str>,
    pending: Option<&str>,
    failure: Option<u16>,
) -> Value {
    json!({"entry":number,"name":format!("app-{number}"),"action":action,"reason":reason,
        "registered_cell":cell,"registered_state":state,"pending_cell":pending,"failure_status":failure})
}

#[test]
fn explicit_checked_apply_noop_and_partial_exit_status() {
    let matched = entry(
        1,
        "matched",
        "registered_spec_matches_noop",
        Some("fixture-cell"),
        Some("stopped"),
        None,
        None,
    );
    let result = wire("200 OK", receipt(true, vec![matched.clone()]), 1);
    assert!(result.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&result.stdout).unwrap()["entries"][0]["action"],
        "matched"
    );
    let result = wire(
        "200 OK",
        receipt(
            false,
            vec![
                matched,
                entry(
                    2,
                    "failed",
                    "deployment_failed_or_uncertain",
                    None,
                    None,
                    Some("pending-cell"),
                    Some(503),
                ),
                entry(
                    3,
                    "skipped",
                    "earlier_entry_not_completed",
                    None,
                    None,
                    None,
                    None,
                ),
            ],
        ),
        3,
    );
    assert!(!result.status.success());
    let json: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(json["complete"], false);
    assert_eq!(json["entries"][1]["pending_cell"], "pending-cell");
    assert_eq!(json["entries"][2]["action"], "skipped");
}

#[test]
fn stale_and_malformed_receipts_are_redacted_and_fail_closed() {
    let result = wire("409 Conflict", json!({"error":"SECRET_VALUE"}), 1);
    assert!(!result.status.success() && result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("no entry attempted"));
    let invalid = entry(
        1,
        "matched",
        "SECRET_VALUE",
        Some("fixture-cell"),
        Some("stopped"),
        None,
        None,
    );
    let result = wire("200 OK", receipt(true, vec![invalid]), 1);
    assert!(!result.status.success() && result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("outcome unknown"));
}

#[test]
fn bare_or_invalid_digest_never_constructs_api_client() {
    let dir = Fixture::new();
    let file = dir.0.join("stack.toml");
    fs::write(&file, "[[containers]]\nname='app'\nimage='alpine'\n").unwrap();
    let cli = env!("CARGO_BIN_EXE_ironcellctl");
    for extra in [vec![], vec!["--apply-plan", "NOT_A_DIGEST"]] {
        let result = Command::new(cli)
            .args(["--api-url", "http://127.0.0.1:1", "stack"])
            .arg(&file)
            .args(extra)
            .output()
            .unwrap();
        assert!(!result.status.success());
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(error.contains("no deployment sent"), "{error}");
        assert!(!error.contains("HTTPS"));
    }
    let result = Command::new(cli)
        .arg("stack")
        .arg(&file)
        .args(["--plan", "--apply-plan", &"a".repeat(64)])
        .output()
        .unwrap();
    assert!(!result.status.success());
}

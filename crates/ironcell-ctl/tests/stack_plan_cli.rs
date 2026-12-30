// SPDX-License-Identifier: AGPL-3.0-only
use std::{
    fs,
    io::{Read, Write},
    os::unix::net::UnixListener,
    process::Command,
    time::Duration,
};

#[test]
fn live_plan_cli_uses_only_readonly_route_and_offline_check_remains_distinct() {
    let dir = std::env::temp_dir().join(format!("ironcell-plan-cli-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&dir).unwrap();
    let socket = dir.join("api.sock");
    let file = dir.join("stack.toml");
    fs::write(&file, "[[containers]]\nname='app'\nimage='alpine'\ncommand=['SECRET_COMMAND']\n[containers.env]\nSECRET_KEY='SECRET_VALUE'\n").unwrap();
    let listener = UnixListener::bind(&socket).unwrap();
    let server = std::thread::spawn(move || {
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
                assert!(header.starts_with("POST /v1/containers/plan HTTP/1.1"));
                assert!(header
                    .to_ascii_lowercase()
                    .contains("authorization: bearer fixture-operator"));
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
        let body: serde_json::Value =
            serde_json::from_slice(&bytes[header_end..header_end + length]).unwrap();
        assert_eq!(body["containers"][0]["env"]["SECRET_KEY"], "SECRET_VALUE");
        assert_eq!(body["containers"][0]["command"][0], "SECRET_COMMAND");
        let report = serde_json::json!({
            "mode":"live_registered_preview","maintenance_enabled":false,"persistence_healthy":true,
            "live_guest_checked":false,"note":"advisory","entries":[{"entry":1,"name":"app","action":"create",
            "reason":"fits","registered_cell":null,"registered_state":null,"pending_cell":null,
            "proposed_cell":"fixture-cell","creates_cell":true}]
        }).to_string();
        write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", report.len(), report).unwrap();
    });
    let cli = env!("CARGO_BIN_EXE_ironcellctl");
    let output = Command::new(cli)
        .arg("--api-url")
        .arg(format!("unix://{}", socket.display()))
        .args(["--token", "fixture-operator", "stack"])
        .arg(&file)
        .arg("--plan")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    server.join().unwrap();
    let out = String::from_utf8_lossy(&output.stdout);
    assert!(!out.contains("SECRET_"));
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["entries"][0]["action"],
        "create"
    );
    let offline = Command::new(cli)
        .args(["--api-url", "http://127.0.0.1:1", "stack"])
        .arg(&file)
        .arg("--check")
        .output()
        .unwrap();
    assert!(offline.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&offline.stdout).unwrap()
            ["live_inventory_checked"],
        false
    );
    let incompatible = Command::new(cli)
        .arg("stack")
        .arg(&file)
        .args(["--check", "--plan"])
        .output()
        .unwrap();
    assert!(!incompatible.status.success());
    fs::remove_dir_all(dir).unwrap();
}

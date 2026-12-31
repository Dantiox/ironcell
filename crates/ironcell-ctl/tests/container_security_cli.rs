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
            "ironcell-container-security-cli-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir(&dir).unwrap();
        let listener = UnixListener::bind(dir.join("api.sock")).unwrap();
        listener.set_nonblocking(true).unwrap();
        Self { dir, listener }
    }
    fn cli(&self, name: &str, json: bool) -> Output {
        let mut command=Command::new(env!("CARGO_BIN_EXE_ironcellctl"));
        command.arg("--api-url")
            .arg(format!("unix://{}", self.dir.join("api.sock").display()))
            .env("IRONCELL_TOKEN","fixture-viewer");
        if json { command.arg("--json"); }
        command.args(["container","security",name]).output().unwrap()
    }
    fn serve(&self, status: u16, result: String) -> std::thread::JoinHandle<()> {
        self.serve_raw((status!=0).then(|| format!(
            "HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{result}", result.len()
        ).into_bytes()))
    }
    fn serve_raw(&self, result: Option<Vec<u8>>) -> std::thread::JoinHandle<()> {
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
                    assert_eq!(end + 4, buffer.len(), "observation must have no body");
                    let header = std::str::from_utf8(&buffer[..end]).unwrap();
                    assert!(
                        header.starts_with("GET /v1/containers/typed-fixture/security HTTP/1.1\r\n")
                    );
                    assert!(header
                        .to_ascii_lowercase()
                        .contains("authorization: bearer fixture-viewer"));
                    assert!(!header
                        .to_ascii_lowercase()
                        .lines()
                        .any(|line| line.starts_with("content-length:") && !line.ends_with(" 0")));
                    break;
                }
            }
            if result.is_none() {
                // Deliberately never send a reply. The actual CLI's one
                // request deadline must close this exact connection.
                socket.set_read_timeout(Some(Duration::from_secs(12))).unwrap();
                let mut byte=[0];
                assert_eq!(socket.read(&mut byte).unwrap(),0);
                return;
            }
            let _ = socket.write_all(&result.unwrap());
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
fn observed() -> Value {
    json!({"name":"typed-fixture","status":"observed","reason":"init_process_observed","observation":{
        "version":1,"configured_numeric_identity":"differs",
        "guest_uid_nonzero":false,"guest_gid_nonzero":true,"root_supplementary_group":true,
        "all_capability_sets_zero":false,"no_new_privileges":false,"seccomp_filter":true,"pids_limit_512":false
    }})
}

#[test]
fn explicit_observation_preserves_negative_facts_and_scope() {
    let expected=observed();
    for json in [true,false] {
        let f=Fixture::new();
        let server=f.serve(200,expected.to_string());
        let reply=f.cli("typed-fixture",json);
        server.join().unwrap();
        assert!(reply.status.success());
        assert!(reply.stderr.is_empty());
        if json {
            assert_eq!(serde_json::from_slice::<Value>(&reply.stdout).unwrap(),expected);
        } else {
            let text=String::from_utf8(reply.stdout).unwrap();
            for fragment in [
                "Selected init-process observation: observed","Current Podman configured numeric identity: differs",
                "All four guest UID values nonzero: false","All four guest GID values nonzero: true",
                "Root supplementary group present: true","All five process capability sets zero: false",
                "No new privileges: false","Seccomp filter present: true","own cgroup pids.max equals 512: false",
                "not a policy pass, original request, rootless Podman, or all-descendant proof."
            ] {
                assert!(text.contains(fragment),"missing human-facing fact");
            }
        }
        f.assert_no_extra();
    }
}

#[test]
fn closed_unknown_receipt_is_visible_and_nonzero() {
    for reason in ["node_busy","persistence_unhealthy","pending_deployment","invalid_registry",
        "unsupported_guest_variant","workload_not_running","vmm_unverified","guest_unavailable",
        "guest_capability_unavailable","observation_unverified"] {
        let f=Fixture::new();
        let expected=json!({"name":"typed-fixture","status":"unknown","reason":reason,"observation":null});
        let server=f.serve(200,expected.to_string());
        let reply=f.cli("typed-fixture",true);
        server.join().unwrap();
        assert!(!reply.status.success());
        assert_eq!(serde_json::from_slice::<Value>(&reply.stdout).unwrap(),expected);
        assert!(String::from_utf8_lossy(&reply.stderr).contains("observation unknown"));
        f.assert_no_extra();
    }
    let f=Fixture::new();
    let server=f.serve(200,json!({"name":"typed-fixture","status":"unknown","reason":"node_busy","observation":null}).to_string());
    let reply=f.cli("typed-fixture",false);
    server.join().unwrap();
    assert!(!reply.status.success());
    let text=String::from_utf8(reply.stdout).unwrap();
    assert!(text.contains("Selected init-process observation: unknown") && text.contains("node_busy"));
    assert!(!text.contains("capability sets zero:"));
    f.assert_no_extra();
}

#[test]
fn foreign_unknown_extra_and_malformed_receipts_refused_without_raw_output() {
    let mut malformed=Vec::new();
    for (field,value) in [
        ("name",json!("PRIVATE_RESPONSE_BODY")),("status",json!("pass")),
        ("status",json!("unknown")),("reason",json!("PRIVATE_RESPONSE_BODY")),
        ("reason",json!("node_busy")),("observation",Value::Null),
        ("raw_pid",json!("PRIVATE_RESPONSE_BODY")),
    ] {
        let mut body=observed();body[field]=value;malformed.push(body.to_string());
    }
    for (field,value) in [
        ("version",json!(2)),("guest_uid_nonzero",json!("true")),
        ("configured_numeric_identity",json!("PRIVATE_RESPONSE_BODY")),("raw_pid",json!("PRIVATE_RESPONSE_BODY")),
    ] {
        let mut body=observed();body["observation"][field]=value;malformed.push(body.to_string());
    }
    let mut missing=observed();missing["observation"].as_object_mut().unwrap().remove("seccomp_filter");malformed.push(missing.to_string());
    malformed.push(json!({"name":"typed-fixture","status":"unknown","reason":"node_busy"}).to_string());
    malformed.push(json!({"name":"typed-fixture","status":"unknown","reason":"init_process_observed","observation":null}).to_string());
    let mut duplicate=observed().to_string();duplicate.pop();duplicate.push_str(",\"name\":\"typed-fixture\"}");malformed.push(duplicate);
    malformed.push("PRIVATE_RESPONSE_BODY".into());
    malformed.push("x".repeat(8192));
    for body in malformed {
        let f=Fixture::new();
        let server=f.serve(200,body);
        let reply=f.cli("typed-fixture",true);
        server.join().unwrap();
        assert!(!reply.status.success());
        assert!(reply.stdout.is_empty());
        let failure=String::from_utf8_lossy(&reply.stderr);
        assert!(!failure.contains("PRIVATE_RESPONSE_BODY") && !failure.contains("fixture-viewer"));
        f.assert_no_extra();
    }
}

#[test]
fn errors_and_invalid_names_do_not_emit_partial_results_or_retry() {
    for status in [400,401,403,404,405,409,429,502,503,504] {
        let f=Fixture::new();
        let server=f.serve(status,json!({"error":"PRIVATE_RESPONSE_BODY"}).to_string());
        let reply=f.cli("typed-fixture",true);
        server.join().unwrap();
        assert!(!reply.status.success());
        assert!(reply.stdout.is_empty());
        let failure=String::from_utf8_lossy(&reply.stderr);
        assert!(!failure.contains("PRIVATE_RESPONSE_BODY") && !failure.contains("fixture-viewer"));
        f.assert_no_extra();
    }
    let f=Fixture::new();
    let invalid=f.cli("../private",true);
    assert!(!invalid.status.success());
    assert!(invalid.stdout.is_empty());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("invalid workload name"));
    f.assert_no_extra();
}

#[test]
fn stalled_transport_exits_with_fixed_timeout_and_no_repeat() {
    let f=Fixture::new();
    let server=f.serve(0,String::new());
    let reply=f.cli("typed-fixture",true);
    server.join().unwrap();
    assert!(!reply.status.success());
    assert!(reply.stdout.is_empty());
    assert!(String::from_utf8_lossy(&reply.stderr).contains("security observation timed out; no automatic retry"));
    f.assert_no_extra();
}

fn raw_response(status: &str, headers: &str, body: &str) -> Vec<u8> {
    format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\n{headers}\r\n{body}").into_bytes()
}
fn framed_chunk(body:&str)->String {
    let split=body.len()/2;
    format!("{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",split,&body[..split],body.len()-split,&body[split..])
}

#[test]
fn actual_http_response_requires_exact_200_and_complete_unambiguous_framing() {
    let body=observed().to_string();
    let length=body.len();
    let cl=format!("Content-Length: {length}\r\n");
    let te="Transfer-Encoding: chunked\r\n";
    for accepted in [
        raw_response("200 OK",&cl,&body),
        raw_response("200 OK",te,&framed_chunk(&body)),
    ] {
        let f=Fixture::new();
        let server=f.serve_raw(Some(accepted));
        let reply=f.cli("typed-fixture",true);
        server.join().unwrap();
        assert!(reply.status.success());
        assert_eq!(serde_json::from_slice::<Value>(&reply.stdout).unwrap(),observed());
        f.assert_no_extra();
    }
    let mut invalid=Vec::new();
    for code in ["101 Switching Protocols","204 No Content","302 Found","201 Created"] {
        invalid.push(raw_response(code,&cl,&body));
    }
    // Even otherwise intact JSON cannot escape invalid HTTP framing.
    for headers in [
        "".into(),format!("Content-Length: {}\r\n",length+1),format!("Content-Length: {}\r\n",length-1),
        format!("{cl}content-length: {length}\r\n"),
        format!("{cl}Content-Length: {}\r\n",length+1),
        format!("{cl}{te}"),format!("Content-Length: {length}, {length}\r\n"),
        format!("Content-Length: +{length}\r\n"),format!("Content-Length: 0{length}\r\n"),
        format!("Content-Length : {length}\r\n"),format!(" {cl}"),
        format!("{cl}broken header\r\n"),format!("{cl}X-Injected: PRIVATE_RESPONSE_BODY\x00\r\n"),
        format!("{cl}X-LF: a\nb\r\n"),format!("{cl}Content-Type: application/json\r\n"),
        format!("{cl}Content-Encoding: gzip\r\n"),
        format!("{cl}Connection: Upgrade\r\nUpgrade: websocket\r\n"),
        format!("{cl}Connection: close\r\nConnection: close\r\n"),
        format!("{cl}Connection: content-length\r\n"),
    ] {
        invalid.push(raw_response("200 OK",&headers,&body));
    }
    for coding in ["xchunked","gzip, chunked","chunked, gzip","chunked;foo=x","chunked\r\nTransfer-Encoding: chunked"] {
        invalid.push(raw_response("200 OK",&format!("Transfer-Encoding: {coding}\r\n"),&framed_chunk(&body)));
    }
    let chunk=format!("{length:x}\r\n{body}\r\n");
    for malformed in [
        format!("{chunk}0\r\n"),format!("{chunk}0\r\n\r\nEXTRA"),
        format!("{chunk}0\r\nX-Secret: PRIVATE_RESPONSE_BODY\r\n\r\n"),
        format!("{chunk}0\r\n\r\nHTTP/1.1 200 OK\r\n\r\n"),
        format!("{length:x}\r\n{body}XX0\r\n\r\n"),
        format!("{length:x};hidden=yes\r\n{body}\r\n0\r\n\r\n"),
        format!("{length:x}\r\n{body}\r\n"),format!("{:x}\r\n{body}\r\n0\r\n\r\n",length+1),
        format!("{:x}\r\n{body}",usize::MAX),
        "ffffffffffffffffffffffffffffffff\r\n".into(),
    ] {
        invalid.push(raw_response("200 OK",te,&malformed));
    }
    invalid.push(raw_response("200 OK",&format!("{te}Trailer: X-Secret\r\n"),&framed_chunk(&body)));
    invalid.push(raw_response("200 OK",&cl,&format!("{body} ")));
    invalid.push(raw_response("200 OK",&cl,&body[..body.len()-1]));
    invalid.push(format!("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n{cl}\r\n{body}").into_bytes());
    invalid.push(format!("malformed 200 OK\r\nContent-Type: application/json\r\n{cl}\r\n{body}").into_bytes());
    invalid.push(format!("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{cl}\r\n{body}").into_bytes());
    for bytes in invalid {
        let f=Fixture::new();
        let server=f.serve_raw(Some(bytes));
        let reply=f.cli("typed-fixture",true);
        server.join().unwrap();
        assert!(!reply.status.success());
        assert!(reply.stdout.is_empty());
        let error=String::from_utf8_lossy(&reply.stderr);
        assert!(!error.contains("PRIVATE_RESPONSE_BODY") && !error.contains("fixture-viewer") && !error.contains("panicked"));
        f.assert_no_extra();
    }
}

#[test]
fn connection_configuration_errors_omit_url_tls_paths_and_token() {
    for args in [
        vec!["--api-url","bad://PRIVATE_ENDPOINT_CREDENTIAL@node","container","security","typed-fixture"],
        vec!["--api-url","https://127.0.0.1:9443","--ca-cert","/PRIVATE_TLS_PATH/ca.pem","container","security","typed-fixture"],
        vec!["--api-url","bad://PRIVATE_ENDPOINT_CREDENTIAL@node","container","security","../PRIVATE_NAME"],
    ] {
        let reply=Command::new(env!("CARGO_BIN_EXE_ironcellctl")).env("IRONCELL_TOKEN","PRIVATE_BEARER").args(args).output().unwrap();
        assert!(!reply.status.success());
        assert!(reply.stdout.is_empty());
        let text=String::from_utf8_lossy(&reply.stderr);
        assert!(!text.contains("PRIVATE_ENDPOINT_CREDENTIAL") && !text.contains("PRIVATE_TLS_PATH") &&
            !text.contains("PRIVATE_BEARER") && !text.contains("PRIVATE_NAME"));
        assert!(text.contains("security observation connection configuration invalid") || text.contains("invalid workload name"));
    }
}

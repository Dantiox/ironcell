// SPDX-License-Identifier: AGPL-3.0-only
//! Test-only model, never called by production or a KVM guest. Inputs are
//! synthetic typed projections, not measured Podman/kernel evidence.
use ironcell_core::auth::hash_token;
use serde::{Deserialize, Serialize};

mod adapter;
mod journal;
#[cfg(feature="kvm-memos-object-binding")]
// Intentionally uncalled until the external hosted launch guard is connected.
#[allow(dead_code)]
mod runtime;

#[cfg(feature="kvm-memos-object-binding")]
pub(super) fn startup_disabled() -> anyhow::Result<()> {
    anyhow::bail!("Memos object binding fixture unavailable: hosted guard not connected")
}

const NAME: &str = "memos-binding-fixture";
const MANIFEST: &str = "sha256:5466b9cc0b652b7f93bba3a3e5f4d77fd8552420c6e98ea07508a04d4bcef86a";
const CONFIG: &str = "sha256:a950c1e80f4f9df9baf7f65a21590b076bab594045b588e2b92aea8e155a3eb3";
const ARGS: [&str; 5] = [
    "--data=/var/opt/memos", "--driver=sqlite", "--port=5230",
    "--trusted-proxies=none", "--config-apply=off",
];
const MAX_SAMPLE: usize = 8192;
const ENTRYPOINT:&str="/usr/local/memos/entrypoint.sh";
fn configured_args()->Vec<String>{
    std::iter::once("/usr/local/memos/memos").chain(ARGS).map(String::from).collect()
}


fn full_id(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && value.bytes().any(|b| b != b'0')
}

// A successful, bounded creation subprocess must emit exactly one full
// ID, followed by LF. The syntax cannot distinguish a container from an
// image ID; only command provenance and independent inspection can do that.
fn captured_id(success: bool, bytes: &[u8]) -> Option<String> {
    if !success || bytes.len() != 65 {
        return None;
    }
    let id = std::str::from_utf8(bytes).ok()?.strip_suffix('\n')?;
    full_id(id).then(|| id.to_owned())
}

// Mirror the existing bounded inspect child pattern without changing any
// runtime caller. A separate explicit cancellation channel lets the owner
// reap its exact child before returning an uncertain outcome.
async fn capture_child(
    child: &mut tokio::process::Child,
    deadline: std::time::Duration,
    mut cancel: tokio::sync::oneshot::Receiver<()>,
) -> Option<String> {
    use tokio::io::AsyncReadExt;
    let result = tokio::select! {
        biased;
        _ = &mut cancel => None,
        result = tokio::time::timeout(deadline, async {
            let mut bytes = Vec::with_capacity(66);
            child.stdout.take()?.take(66).read_to_end(&mut bytes).await.ok()?;
            if bytes.len() != 65 {
                return None;
            }
            let status = child.wait().await.ok()?;
            captured_id(status.success(), &bytes)
        }) => result.ok().flatten(),
    };
    if result.is_none() {
        // Only this owned Child is signalled. No PID lookup, conmon or
        // process group operation; the spawn also enables kill_on_drop.
        let _ = child.start_kill();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), child.wait()).await;
    }
    result
}

#[cfg(test)]
fn spawn_capture_fixture(script: &str) -> tokio::process::Child {
    use std::process::Stdio;
    // Fixed test snippets only. No shell, external command, user data or
    // Podman; disregard ambient Python configuration and inherited env.
    tokio::process::Command::new("/usr/bin/python3")
        .args(["-I", "-S", "-c", script])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap()
}

#[tokio::test]
async fn memos_object_actual_child_stdout_is_bounded_and_exit_required() {
    use std::time::Duration;
    let valid = "a".repeat(64);
    for (script, expected) in [
        ("import os; os.write(2,b'x'*262144); os.write(1,b'a'*64+b'\\n')", Some(valid.as_str())),
        ("import os; os.write(1,b'a'*64+b'\\n'); os._exit(1)", None),
        ("import os; os.write(1,b'a'*64+b'\\n'+b'x'*262144)", None),
        ("import os; os.write(1,b'a'*63+b'\\xff\\n')", None),
        ("import os; os.write(1,b'a'*64)", None),
        ("import os; os.write(2,b'a'*64+b'\\n')", None),
    ] {
        let mut child = spawn_capture_fixture(script);
        let (_keep_cancel_open, cancel) = tokio::sync::oneshot::channel();
        let receipt = capture_child(&mut child, Duration::from_secs(5), cancel).await;
        assert_eq!(receipt.as_deref(), expected);
        assert!(child.id().is_none(), "owned fixture child was not reaped");
    }
}

#[tokio::test]
async fn memos_object_actual_child_timeout_and_cancel_reap_without_receipt() {
    use std::time::Duration;
    // Exact 65-byte stdout is not success until the child exits zero.
    let script = "import os,time; os.write(1,b'a'*64+b'\\n'); time.sleep(60)";
    let mut child = spawn_capture_fixture(script);
    let (_keep_cancel_open, cancel) = tokio::sync::oneshot::channel();
    assert!(capture_child(&mut child, Duration::from_millis(100), cancel).await.is_none());
    assert!(child.id().is_none(), "timed-out fixture child was not reaped");

    let mut child = spawn_capture_fixture(script);
    let (send_cancel, cancel) = tokio::sync::oneshot::channel();
    let (receipt, sent) = tokio::join!(
        capture_child(&mut child, Duration::from_secs(5), cancel),
        async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            send_cancel.send(())
        }
    );
    assert!(sent.is_ok());
    assert!(receipt.is_none());
    assert!(child.id().is_none(), "cancelled fixture child was not reaped");
}

// Only fields already projected by checked_start and selected-init inspect;
// mounts are explicitly restricted to the four fields used by volumes.rs.
const FULL_ID_INSPECT_FORMAT: &str = r#"{"id":{{json .ID}},"name":{{json .Name}},"digest":{{json .ImageDigest}},"image_id":{{json .Image}},"pid":{{.State.Pid}},"running":{{json .State.Running}},"status":{{json .State.Status}},"user":{{json .Config.User}},"path":{{json .Path}},"args":{{json .Args}},"mounts":[{{range $i,$m := .Mounts}}{{if $i}},{{end}}{"Type":{{json $m.Type}},"Name":{{json $m.Name}},"Destination":{{json $m.Destination}},"RW":{{json $m.RW}}}{{end}}],"ports":{{json .HostConfig.PortBindings}}}"#;

fn inspect_args(id: &str) -> Option<[&str; 6]> {
    full_id(id).then_some(["--remote=false", "container", "inspect", "--format", FULL_ID_INSPECT_FORMAT, id])
}

#[derive(Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct InspectMount {
    #[serde(rename = "Type")]
    kind: String,
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Destination")]
    destination: String,
    #[serde(rename = "RW")]
    writable: bool,
}

#[derive(Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct InspectPort {
    #[serde(rename = "HostIp")]
    host_ip: String,
    #[serde(rename = "HostPort")]
    host_port: String,
}

#[derive(Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct InspectPorts {
    #[serde(rename = "5230/tcp")]
    bindings: Vec<InspectPort>,
}

#[derive(Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct InspectIdentity {
    id: String,
    name: String,
    digest: String,
    image_id: String,
    pid: u32,
    running: bool,
    status: String,
    user: String,
    path: String,
    args: Vec<String>,
    mounts: Vec<InspectMount>,
    ports: InspectPorts,
}

fn parse_full_id_inspection(id: &str, bytes: &[u8]) -> Option<InspectIdentity> {
    parse_inspection(id, bytes, false)
}

// An offline import need not carry a registry association. Only the
// fixture runtime, which holds a verified raw local image token, can use
// this parser mode; the manifest must be empty or the exact expected pin.
fn parse_inspection(id: &str, bytes: &[u8], offline: bool) -> Option<InspectIdentity> {
    if inspect_args(id).is_none() || bytes.len() > MAX_SAMPLE {
        return None;
    }
    let i: InspectIdentity = serde_json::from_slice(bytes).ok()?;
    let image_id = i.image_id.strip_prefix("sha256:").unwrap_or(&i.image_id);
    if i.id != id || i.id == image_id || i.name != NAME || (i.digest != MANIFEST && !(offline && i.digest.is_empty()))
        || image_id != CONFIG.strip_prefix("sha256:")?
        || i.pid <= 1 || i.pid > i32::MAX as u32 || !i.running || i.status != "running"
        || i.user != "10001:10001" || i.path != ENTRYPOINT
        || i.args != configured_args()
        || i.mounts.as_slice() != [InspectMount { kind: "volume".into(), name: volume_name(),
            destination: "/var/opt/memos".into(), writable: true }]
        || i.ports.bindings.len() != 1
        || !matches!(i.ports.bindings[0].host_ip.as_str(), "" | "0.0.0.0")
        || i.ports.bindings[0].host_port != "5230" {
        return None;
    }
    Some(i)
}

fn same_full_id_inspection(id: &str, first: &[u8], second: &[u8]) -> bool {
    parse_full_id_inspection(id, first).zip(parse_full_id_inspection(id, second))
        .is_some_and(|(first, second)| first == second)
}

#[cfg(test)]
fn inspect_fixture(id: &str) -> serde_json::Value {
    serde_json::json!({
        "id":id, "name":NAME, "digest":MANIFEST, "image_id":CONFIG.strip_prefix("sha256:").unwrap(),
        "pid":123, "running":true, "status":"running", "user":"10001:10001",
        "path":ENTRYPOINT, "args":configured_args(),
        "mounts":[{"Type":"volume","Name":volume_name(),"Destination":"/var/opt/memos","RW":true}],
        "ports":{"5230/tcp":[{"HostIp":"","HostPort":"5230"}]}
    })
}

#[test]
fn memos_full_id_inspect_argv_and_stable_projection() {
    let id = "a".repeat(64);
    assert_eq!(inspect_args(&id).unwrap(),
        ["--remote=false","container","inspect","--format",FULL_ID_INSPECT_FORMAT,&id]);
    for invalid in [NAME, "abc", "--all", "sha256:aaaa", &"0".repeat(64), &"A".repeat(64)] {
        assert!(inspect_args(invalid).is_none());
    }
    let valid = inspect_fixture(&id).to_string();
    assert!(same_full_id_inspection(&id,valid.as_bytes(),valid.as_bytes()));
    let mut prefixed = inspect_fixture(&id);
    prefixed["image_id"] = serde_json::json!(CONFIG);
    let prefixed = prefixed.to_string();
    assert!(same_full_id_inspection(&id,prefixed.as_bytes(),prefixed.as_bytes()));
    assert!(!same_full_id_inspection(&id,valid.as_bytes(),prefixed.as_bytes()));
    let mut moved = inspect_fixture(&id);
    moved["pid"] = serde_json::json!(124);
    assert!(!same_full_id_inspection(&id,valid.as_bytes(),moved.to_string().as_bytes()));
}

#[test]
fn memos_full_id_inspect_rejects_malformed_and_wrong_identity() {
    use serde_json::json;
    let id = "a".repeat(64);
    let original = inspect_fixture(&id);
    let raw = original.to_string();
    for (field, invalid) in [
        ("id", json!("b".repeat(64))), ("name", json!("other")), ("digest", json!(CONFIG)),
        ("image_id", json!(MANIFEST)), ("pid", json!(0)), ("running", json!(false)),
        ("status", json!("exited")), ("user", json!("0:0")), ("path", json!("/bin/sh")),
        ("args", json!([])), ("mounts", json!([])), ("mounts", json!(null)), ("ports", json!(null)),
        ("ports", json!({"5230/tcp":[{"HostIp":"","HostPort":"80"}]})),
        ("ports", json!({"5230/tcp":[{"HostIp":"127.0.0.1","HostPort":"5230"}]})),
        ("ports", json!({"5230/tcp":[{"HostIp":"","HostPort":"5230"}],"80/tcp":[]})),
        ("mounts", json!([{"Type":"bind","Name":volume_name(),"Destination":"/var/opt/memos","RW":true}])),
        ("mounts", json!([{"Type":"volume","Name":"unmanaged","Destination":"/var/opt/memos","RW":true}])),
        ("mounts", json!([{"Type":"volume","Name":volume_name(),"Destination":"/var/opt/memos","RW":false}])),
    ] {
        let mut bad = original.clone();
        bad[field] = invalid;
        assert!(parse_full_id_inspection(&id,bad.to_string().as_bytes()).is_none());
    }
    for malformed in [
        raw.replace("\"pid\":123", "\"pid\":123,\"pid\":123"),
        raw.replace("\"pid\":123", "\"unknown\":1,\"pid\":123"),
        raw.replace("\"HostIp\":\"\"", "\"HostIp\":\"\",\"HostIp\":\"\""),
        raw.replace("\"5230/tcp\":", "\"5230/tcp\":[],\"5230/tcp\":"),
        raw.replace("\"RW\":true", "\"RW\":true,\"Source\":\"private\""),
        format!("{raw}{raw}"),
    ] {
        assert!(parse_full_id_inspection(&id,malformed.as_bytes()).is_none());
    }
    assert!(parse_full_id_inspection(&id,b"\xff").is_none());
    assert!(parse_full_id_inspection(&id,&vec![b' '; MAX_SAMPLE+1]).is_none());
    assert!(parse_full_id_inspection(CONFIG.strip_prefix("sha256:").unwrap(),
        inspect_fixture(CONFIG.strip_prefix("sha256:").unwrap()).to_string().as_bytes()).is_none());
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Mount {
    kind: String,
    name: String,
    destination: String,
    writable: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Port {
    host_ip: String,
    host_port: u16,
    container_port: u16,
    protocol: String,
}

// Planned bounded projection of object/mount/inventory metadata from the
// exact full object ID. No Config.Env, labels, raw mount sources or app data.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ObjectSample {
    id: String,
    name: String,
    manifest_digest: String,
    config_digest: String,
    running: bool,
    status: String,
    pid: u32,
    user: String,
    path: String,
    args: Vec<String>,
    privileged: bool,
    systemd: bool,
    added_caps: u32,
    effective_caps: u32,
    bounding_caps: u32,
    memory_bytes: u64,
    cpu_period: u64,
    cpu_quota: u64,
    pids_limit: u32,
    network_mode: String,
    publish_all: bool,
    mounts: Vec<Mount>,
    ports: Vec<Port>,
    // Independent complete guest inventory projection, including stopped
    // objects. No fallback to inspecting a matching name.
    inventory_ids: Vec<String>,
}

// Planned pinned proc/cgroup observation. These are synthetic inputs here:
// the live implementation must independently obtain them from procfd,
// cgroup2 descriptors and explicit membership reads, not from Podman JSON.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct KernelSample {
    pid: u32,
    start_ticks: u64,
    cgroup_components: Vec<String>,
    cgroup_device: u64,
    cgroup_inode: u64,
    selected_pid_memberships: u32,
    uid: [u32; 4],
    gid: [u32; 4],
    root_supplementary_group: bool,
    five_cap_masks_zero: bool,
    no_new_privileges: bool,
    seccomp_filter: bool,
    pids_limit: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Sample {
    object: ObjectSample,
    kernel: KernelSample,
}

fn parse_sample(bytes: &[u8]) -> Option<Sample> {
    if bytes.is_empty() || bytes.len() > MAX_SAMPLE {
        return None;
    }
    serde_json::from_slice(bytes).ok()
}

fn volume_name() -> String {
    ironcell_core::volumes::parse_volume_claims(&["data:/var/opt/memos".into()])
        .unwrap()[0].storage_name(NAME).unwrap()
}

fn valid_sample(sample: &Sample, id: &str) -> bool {
    let o = &sample.object;
    let k = &sample.kernel;
    full_id(id) && o.id == id && o.name == NAME
        && o.manifest_digest == MANIFEST && o.config_digest == CONFIG
        && o.running && o.status == "running" && o.pid > 1 && o.pid <= i32::MAX as u32
        && o.user == "10001:10001" && o.path == ENTRYPOINT
        && o.args == configured_args()
        && !o.privileged && !o.systemd && o.added_caps == 0
        && o.effective_caps == 0 && o.bounding_caps == 0
        && o.memory_bytes == 512 * 1024 * 1024 && o.cpu_period > 0 && o.cpu_quota == o.cpu_period
        && o.pids_limit == 512 && o.network_mode == "pasta" && !o.publish_all
        && o.mounts.as_slice() == [Mount { kind: "volume".into(), name: volume_name(),
            destination: "/var/opt/memos".into(), writable: true }]
        && o.ports.len() == 1
        && matches!(o.ports[0].host_ip.as_str(), "" | "0.0.0.0")
        && o.ports[0].host_port == 5230 && o.ports[0].container_port == 5230 && o.ports[0].protocol == "tcp"
        && o.inventory_ids.len() == 1 && o.inventory_ids[0] == id
        && k.pid == o.pid && k.start_ticks > 0 && k.cgroup_device > 0 && k.cgroup_inode > 0
        && k.cgroup_components.as_slice() == ["libpod_parent".to_owned(), format!("libpod-{id}")]
        && k.selected_pid_memberships == 1 && k.uid == [10001; 4] && k.gid == [10001; 4]
        && !k.root_supplementary_group && k.five_cap_masks_zero && k.no_new_privileges
        && k.seccomp_filter && k.pids_limit == 512
}

#[derive(Debug, Eq, PartialEq, Serialize)]
struct Receipt {
    version: u32,
    name: &'static str,
    container_id_sha256: String,
    manifest_digest: &'static str,
    config_digest: &'static str,
}

fn receipt(id: &str, first: &[u8], second: &[u8]) -> Option<Receipt> {
    let first = parse_sample(first)?;
    let second = parse_sample(second)?;
    if first != second || !valid_sample(&first, id) || !valid_sample(&second, id) {
        return None;
    }
    Some(Receipt { version: 1, name: NAME, container_id_sha256: hash_token(id),
        manifest_digest: MANIFEST, config_digest: CONFIG })
}

// One-shot state model. A real fixture must fsync Posting BEFORE mutation,
// fail closed on missing/corrupt journal after any previous attempt and never
// issue a new permit on process/guest restart. No persistence is modelled.
#[derive(Debug, Default)]
enum Attempt {
    #[default]
    Fresh,
    Posting,
    Unknown,
    Bound(String),
}
impl Attempt {
    fn begin(&mut self, complete_inventory_empty: bool, verified_fixed_image: bool) -> bool {
        if matches!(self, Self::Fresh) && complete_inventory_empty && verified_fixed_image {
            *self = Self::Posting;
            true
        } else {
            false
        }
    }

    fn cancel(&mut self) {
        if matches!(self, Self::Posting) {
            *self = Self::Unknown;
        }
    }

    fn finish(&mut self, success: bool, stdout: &[u8], first: &[u8], second: &[u8]) -> Option<Receipt> {
        if !matches!(self, Self::Posting) {
            return None;
        }
        // Consume completion even when parsing fails or proof is uncertain.
        // In the actual protocol a lost completion/cancellation stays Posting;
        // it must not be possible to call finish again with a guessed ID.
        *self = Self::Unknown;
        let id = captured_id(success, stdout)?;
        let result = receipt(&id, first, second)?;
        *self = Self::Bound(id);
        Some(result)
    }

    fn proof(&self, first: &[u8], second: &[u8]) -> Option<Receipt> {
        match self {
            Self::Bound(id) if full_id(id) => receipt(id, first, second),
            _ => None,
        }
    }
}

#[cfg(test)]
fn sample(id: &str) -> Sample {
    Sample {
        object: ObjectSample {
            id: id.into(), name: NAME.into(), manifest_digest: MANIFEST.into(), config_digest: CONFIG.into(),
            running: true, status: "running".into(), pid: 123, user: "10001:10001".into(),
            path: ENTRYPOINT.into(), args: configured_args(),
            privileged: false, systemd: false, added_caps: 0, effective_caps: 0, bounding_caps: 0,
            memory_bytes: 512 * 1024 * 1024, cpu_period: 100000, cpu_quota: 100000,
            pids_limit: 512, network_mode: "pasta".into(), publish_all: false,
            mounts: vec![Mount { kind: "volume".into(), name: volume_name(),
                destination: "/var/opt/memos".into(), writable: true }],
            ports: vec![Port { host_ip: "".into(), host_port: 5230, container_port: 5230, protocol: "tcp".into() }],
            inventory_ids: vec![id.into()],
        },
        kernel: KernelSample {
            pid: 123, start_ticks: 100, cgroup_components: vec!["libpod_parent".into(), format!("libpod-{id}")],
            cgroup_device: 37, cgroup_inode: 88, selected_pid_memberships: 1,
            uid: [10001; 4], gid: [10001; 4], root_supplementary_group: false, five_cap_masks_zero: true,
            no_new_privileges: true, seccomp_filter: true, pids_limit: 512,
        },
    }
}
#[cfg(test)]
fn encode(value: &Sample) -> Vec<u8> { serde_json::to_vec(value).unwrap() }

#[test]
fn memos_fixed_catalog_descriptor_matches_model() {
    let request = ironcell_core::catalog::MemosCatalogRequest {
        name: NAME.into(), trusted_host_access_acknowledged: true,
    }.workload().unwrap();
    assert_eq!(request.image, format!("docker.io/neosmemo/memos@{MANIFEST}"));
    assert_eq!(request.user.as_deref(), Some("10001:10001"));
    assert!(request.command.iter().map(String::as_str).eq(ARGS));
    assert_eq!(request.volumes, ["data:/var/opt/memos"]);
    assert_eq!(request.memory_mib, Some(512));
    assert_eq!(request.vcpus, Some(1));
    assert_eq!(request.publication_scope, Some(ironcell_core::PublicationScope::GuestOnly));
    assert!(request.sensitive && !request.privileged && !request.host_network);
    assert!(request.cap_add.is_empty() && request.env.is_empty() && request.devices.is_empty());
    assert_eq!(request.ports.len(), 1);
    assert_eq!(request.ports[0].host_port, 5230);
    assert_eq!(request.ports[0].container_port, 5230);
    assert_eq!(request.ports[0].protocol, "tcp");
}

#[test]
fn memos_object_stdout_is_single_exact_id() {
    let id = "a".repeat(64);
    let valid = format!("{id}\n");
    assert_eq!(captured_id(true, valid.as_bytes()).as_deref(), Some(id.as_str()));
    assert!(captured_id(false, valid.as_bytes()).is_none());
    for wrong in [id.clone(), format!("{id}\r\n"), format!("sha256:{id}\n"),
        format!("{}\n", "A".repeat(64)), format!("{}\n", "0".repeat(64)),
        format!("{id}\n{id}\n"), format!("{NAME}\n"), format!(" {id}\n")] {
        assert!(captured_id(true, wrong.as_bytes()).is_none());
    }
}

#[test]
fn memos_object_no_adoption_after_unknown_or_replacement() {
    let id = "a".repeat(64);
    let other = "b".repeat(64);
    let original = encode(&sample(&id));
    let replacement = encode(&sample(&other));
    let raw = format!("{id}\n");
    let mut attempt = Attempt::default();
    assert!(!attempt.begin(false,true));
    assert!(!attempt.begin(true,false));
    assert!(attempt.proof(&original,&original).is_none());
    assert!(attempt.begin(true,true));
    assert!(!attempt.begin(true,true));
    assert!(attempt.proof(&original,&original).is_none());
    attempt.cancel(); // simulated cancellation before receipt
    assert!(attempt.finish(false,raw.as_bytes(),&original,&original).is_none());
    assert!(attempt.finish(true,raw.as_bytes(),&original,&original).is_none());
    assert!(!attempt.begin(true,true));
    let mut failed = Attempt::default();
    assert!(failed.begin(true,true));
    assert!(failed.finish(false,raw.as_bytes(),&original,&original).is_none());
    assert!(failed.finish(true,raw.as_bytes(),&original,&original).is_none());
    assert!(!failed.begin(true,true));
    let mut good = Attempt::default();
    assert!(good.begin(true,true));
    let expected = good.finish(true,raw.as_bytes(),&original,&original).unwrap();
    assert_eq!(expected.container_id_sha256,hash_token(&id));
    assert!(!serde_json::to_string(&expected).unwrap().contains(&id));
    assert_eq!(good.proof(&original,&original),Some(expected));
    assert!(good.proof(&replacement,&replacement).is_none());
    assert!(good.proof(&original,&replacement).is_none());
    assert!(!good.begin(true,true));
}

#[test]
fn memos_object_metadata_and_kernel_mismatch_never_prove() {
    let id = "a".repeat(64);
    let good = sample(&id);
    let encoded = encode(&good);
    assert!(receipt(&id,&encoded,&encoded).is_some());
    let changes: [fn(&mut Sample); 15] = [
        |s| s.object.manifest_digest = CONFIG.into(),
        |s| s.object.config_digest = MANIFEST.into(),
        |s| s.object.name = "same-image-other-name".into(),
        |s| s.object.running = false,
        |s| s.object.inventory_ids.push("b".repeat(64)),
        |s| s.object.mounts[0].name = "other-volume".into(),
        |s| s.object.ports[0].host_port = 8080,
        |s| s.object.user = "0:0".into(),
        |s| s.kernel.cgroup_components[1] = format!("libpod-{}", "b".repeat(64)),
        |s| s.kernel.selected_pid_memberships = 0,
        |s| s.kernel.uid[0] = 0,
        |s| s.kernel.root_supplementary_group = true,
        |s| s.kernel.five_cap_masks_zero = false,
        |s| s.kernel.no_new_privileges = false,
        |s| s.kernel.seccomp_filter = false,
    ];
    for change in changes {
        let mut bad = good.clone();
        change(&mut bad);
        let bad = encode(&bad);
        assert!(receipt(&id,&bad,&bad).is_none());
        assert!(receipt(&id,&encoded,&bad).is_none());
    }
    let mut reused = good;
    reused.kernel.start_ticks += 1;
    assert!(receipt(&id,&encoded,&encode(&reused)).is_none());
    assert!(receipt(&id,&encoded,&vec![b' '; MAX_SAMPLE+1]).is_none());
    let raw = String::from_utf8(encoded).unwrap();
    for malformed in [raw.replace("\"pid\":123", "\"pid\":123,\"pid\":123"),
        raw.replace("\"pid\":123", "\"raw_env\":\"do-not-read\",\"pid\":123")] {
        assert!(receipt(&id,malformed.as_bytes(),malformed.as_bytes()).is_none());
    }
}

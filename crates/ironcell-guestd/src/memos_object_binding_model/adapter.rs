// SPDX-License-Identifier: AGPL-3.0-only
//! Held fixture-private adapter. Never invokes a command or grants runtime access.
use super::{inspect_args, volume_name, ARGS, CONFIG, MANIFEST, NAME};
use ironcell_core::auth::hash_token;
use serde::{Deserialize, Serialize};
use std::process::Stdio;
use tokio::process::Command;

const MARKER: &str = "memos_object_binding_fixture_v1";
const MAX_RECORD: usize = 4096;
const MAX_IMAGE_EVIDENCE: usize = 8192;

fn hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && value.bytes().any(|b| b != b'0')
}

fn decimal(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && !value.starts_with('0')
        && value.bytes().all(|b| b.is_ascii_digit())
}

pub(super) fn descriptor_sha() -> String {
    let descriptor = ironcell_core::catalog::MemosCatalogRequest {
        name: NAME.into(),
        trusted_host_access_acknowledged: true,
    }
    .workload()
    .unwrap();
    hash_token(&serde_json::to_string(&descriptor).unwrap())
}

// Fixed host generation/spent record contract. The nonce is represented as
// canonical lowercase hex of 32 random bytes, hashed as the 64 ASCII bytes.
// This model validates records, not host provenance/durable persistence.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct SpentRecord {
    schema_version: u32,
    fixture: String,
    source_commit: String,
    run_id: String,
    run_attempt: String,
    generation_sha256: String,
    descriptor_sha256: String,
    phase: String,
}

impl SpentRecord {
    fn new(source: &str, run_id: &str, attempt: &str, nonce: &str) -> Option<Self> {
        if !hex(source, 40) || !decimal(run_id, 20) || !decimal(attempt, 9) || !hex(nonce, 64) {
            return None;
        }
        Some(Self {
            schema_version: 1,
            fixture: MARKER.into(),
            source_commit: source.into(),
            run_id: run_id.into(),
            run_attempt: attempt.into(),
            generation_sha256: hash_token(nonce),
            descriptor_sha256: descriptor_sha(),
            phase: "spent".into(),
        })
    }

    fn accepts(&self, bytes: &[u8]) -> bool {
        bytes.len() <= MAX_RECORD && serde_json::from_slice::<Self>(bytes).is_ok_and(|r| r == *self)
    }
}

// These are *already independently computed* raw byte hashes from the
// fixed source and storage references. A synthetic match is not proof of
// the bytes themselves, their provenance or successful image import.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OfflineEvidence {
    source_manifest_digest: String,
    source_config_digest: String,
    local_manifest_digest: String,
    local_config_digest: String,
    local_content_id: String,
    declared_volumes: Vec<String>,
}

pub(super) fn verified_content_id(bytes: &[u8]) -> Option<OfflineImage> {
    if bytes.len() > MAX_IMAGE_EVIDENCE {
        return None;
    }
    let evidence: OfflineEvidence = serde_json::from_slice(bytes).ok()?;
    if evidence.source_manifest_digest != MANIFEST
        || evidence.local_manifest_digest != MANIFEST
        || evidence.source_config_digest != CONFIG
        || evidence.local_config_digest != CONFIG
        || evidence.local_content_id != CONFIG
        || evidence.declared_volumes.as_slice() != ["/var/opt/memos"]
    {
        return None;
    }
    Some(OfflineImage)
}

// No string-backed alternate image selector or arbitrary argv input.
pub(super) struct OfflineImage;

pub(super) fn local_podman() -> Command {
    let mut command = Command::new("/usr/bin/podman");
    command
        .env_clear()
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .env("HOME", "/root")
        .env("STORAGE_DRIVER", "vfs")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .arg("--remote=false");
    command
}

pub(super) fn run_command(_image: OfflineImage) -> Command {
    let mut command = local_podman();
    command
        .args([
            "run",
            "-d",
            "--log-driver=k8s-file",
            "--network=pasta",
            "--name",
            NAME,
            "--security-opt=no-new-privileges",
            "--systemd=false",
            "--pull=never",
            "--image-volume=ignore",
            "--cap-drop=ALL",
            "--pids-limit=512",
            "--user=10001:10001",
            "--memory=512m",
            "--cpus=1",
            "-p",
            "5230:5230/tcp",
            "--volume",
        ])
        .arg(format!("{}:/var/opt/memos:nocopy", volume_name()))
        .arg(format!(
            "--security-opt=seccomp={}",
            crate::security::VENDOR_SECCOMP_PROFILE
        ))
        .arg(CONFIG)
        .args(ARGS);
    command
}

pub(super) fn inspect_command(id: &str) -> Option<Command> {
    let args = inspect_args(id)?;
    let mut command = local_podman();
    // local_podman already supplies the only --remote=false flag.
    command.args(&args[1..]);
    Some(command)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FixtureReceipt {
    version: u32,
    fixture: String,
    generation_sha256: String,
    descriptor_sha256: String,
    manifest_digest: String,
    config_digest: String,
    object_id_sha256: String,
    offline_content_verified: bool,
    exact_single_object: bool,
    owner_volume_verified: bool,
    guest_port_verified: bool,
    selected_init_verified: bool,
}

#[cfg(feature = "kvm-memos-object-binding")]
pub(super) fn runtime_receipt(generation_sha256: String, id: &str) -> Option<FixtureReceipt> {
    if !hex(&generation_sha256, 64) || !hex(id, 64) {
        return None;
    }
    Some(FixtureReceipt {
        version: 1,
        fixture: MARKER.into(),
        generation_sha256,
        descriptor_sha256: descriptor_sha(),
        manifest_digest: MANIFEST.into(),
        config_digest: CONFIG.into(),
        object_id_sha256: hash_token(id),
        offline_content_verified: true,
        exact_single_object: true,
        owner_volume_verified: true,
        guest_port_verified: true,
        selected_init_verified: true,
    })
}

// Fixed truthful scope: parse a guest receipt against the expected host
// generation, not cryptographic evidence of the booleans. Host independently
// verifies launch/clone and current private guest transport.
fn parse_receipt(spent: &SpentRecord, raw: &[u8]) -> Option<FixtureReceipt> {
    if raw.len() > MAX_RECORD {
        return None;
    }
    let r: FixtureReceipt = serde_json::from_slice(raw).ok()?;
    if r.version != 1
        || r.fixture != MARKER
        || r.generation_sha256 != spent.generation_sha256
        || r.descriptor_sha256 != spent.descriptor_sha256
        || r.manifest_digest != MANIFEST
        || r.config_digest != CONFIG
        || !hex(&r.object_id_sha256, 64)
        || !r.offline_content_verified
        || !r.exact_single_object
        || !r.owner_volume_verified
        || !r.guest_port_verified
        || !r.selected_init_verified
    {
        return None;
    }
    Some(r)
}

#[cfg(test)]
fn offline_fixture() -> serde_json::Value {
    serde_json::json!({"source_manifest_digest":MANIFEST,"source_config_digest":CONFIG,
        "local_manifest_digest":MANIFEST,"local_config_digest":CONFIG,
        "local_content_id":CONFIG,"declared_volumes":["/var/opt/memos"]})
}

#[test]
fn fixed_memos_absolute_run_and_inspect_argv_no_ambient_environment() {
    let command =
        run_command(verified_content_id(offline_fixture().to_string().as_bytes()).unwrap());
    assert_eq!(command.as_std().get_program(), "/usr/bin/podman");
    let argv: Vec<_> = command
        .as_std()
        .get_args()
        .map(|arg| arg.to_str().unwrap())
        .collect();
    let mount = format!("{}:/var/opt/memos:nocopy", volume_name());
    let seccomp = format!(
        "--security-opt=seccomp={}",
        crate::security::VENDOR_SECCOMP_PROFILE
    );
    let mut expected = vec![
        "--remote=false",
        "run",
        "-d",
        "--log-driver=k8s-file",
        "--network=pasta",
        "--name",
        NAME,
        "--security-opt=no-new-privileges",
        "--systemd=false",
        "--pull=never",
        "--image-volume=ignore",
        "--cap-drop=ALL",
        "--pids-limit=512",
        "--user=10001:10001",
        "--memory=512m",
        "--cpus=1",
        "-p",
        "5230:5230/tcp",
        "--volume",
        &mount,
        &seccomp,
        CONFIG,
    ];
    expected.extend(ARGS);
    assert_eq!(argv, expected);
    let env: std::collections::BTreeMap<_, _> = command
        .as_std()
        .get_envs()
        .map(|(k, v)| (k.to_str().unwrap(), v.and_then(|v| v.to_str())))
        .collect();
    assert_eq!(
        env,
        std::collections::BTreeMap::from([
            (
                "PATH",
                Some("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
            ),
            ("HOME", Some("/root")),
            ("STORAGE_DRIVER", Some("vfs")),
            ("LC_ALL", Some("C"))
        ])
    );
    let id = "a".repeat(64);
    let inspect = inspect_command(&id).unwrap();
    assert_eq!(inspect.as_std().get_program(), "/usr/bin/podman");
    assert_eq!(
        inspect
            .as_std()
            .get_args()
            .map(|a| a.to_str().unwrap())
            .collect::<Vec<_>>(),
        inspect_args(&id).unwrap()
    );
    assert!(inspect_command(NAME).is_none());
    assert!(inspect_command("--all").is_none());
}

#[test]
fn offline_pin_contract_rejects_mismatch_and_registry_association_claim() {
    let mut claimed = offline_fixture();
    claimed["declared_volumes"] = serde_json::json!(["/var/opt/memos"]);
    assert!(verified_content_id(claimed.to_string().as_bytes()).is_some());
    for (field, bad) in [
        ("source_manifest_digest", serde_json::json!(CONFIG)),
        ("source_config_digest", serde_json::json!(MANIFEST)),
        ("local_manifest_digest", serde_json::json!("")),
        ("local_config_digest", serde_json::json!(MANIFEST)),
        ("local_content_id", serde_json::json!("memos:latest")),
        ("declared_volumes", serde_json::json!([])),
        ("declared_volumes", serde_json::json!(["/other"])),
        (
            "declared_volumes",
            serde_json::json!(["/var/opt/memos", "/var/opt/memos"]),
        ),
        ("declared_volumes", serde_json::json!(null)),
        ("repo_digests", serde_json::json!([MANIFEST])),
    ] {
        let mut bad_record = offline_fixture();
        bad_record[field] = bad;
        assert!(verified_content_id(bad_record.to_string().as_bytes()).is_none());
    }
    assert!(verified_content_id(&vec![b' '; MAX_IMAGE_EVIDENCE + 1]).is_none());
}

#[test]
fn closed_spent_generation_and_fixture_receipt() {
    let source = "e".repeat(40);
    let nonce = "a".repeat(64);
    let spent = SpentRecord::new(&source, "123", "1", &nonce).unwrap();
    let bytes = serde_json::to_vec(&spent).unwrap();
    assert!(spent.accepts(&bytes));
    assert!(!String::from_utf8_lossy(&bytes).contains(&nonce));
    assert!(!SpentRecord::new(&source, "123", "2", &nonce)
        .unwrap()
        .accepts(&bytes));
    assert!(!SpentRecord::new(&source, "124", "1", &nonce)
        .unwrap()
        .accepts(&bytes));
    assert!(!SpentRecord::new(&source, "123", "1", &"b".repeat(64))
        .unwrap()
        .accepts(&bytes));
    for (run, attempt, n) in [
        ("0123", "1", nonce.as_str()),
        ("123", "01", nonce.as_str()),
        ("123", "0", nonce.as_str()),
        ("123", "1", "arbitrary"),
        ("123", "1", &"0".repeat(64)),
    ] {
        assert!(SpentRecord::new(&source, run, attempt, n).is_none());
    }
    let receipt = FixtureReceipt {
        version: 1,
        fixture: MARKER.into(),
        generation_sha256: spent.generation_sha256.clone(),
        descriptor_sha256: spent.descriptor_sha256.clone(),
        manifest_digest: MANIFEST.into(),
        config_digest: CONFIG.into(),
        object_id_sha256: hash_token(&"b".repeat(64)),
        offline_content_verified: true,
        exact_single_object: true,
        owner_volume_verified: true,
        guest_port_verified: true,
        selected_init_verified: true,
    };
    let raw = serde_json::to_vec(&receipt).unwrap();
    assert_eq!(parse_receipt(&spent, &raw), Some(receipt.clone()));
    let value = serde_json::to_value(&receipt).unwrap();
    for (field, bad) in [
        ("version", serde_json::json!(2)),
        ("fixture", serde_json::json!("ordinary")),
        ("generation_sha256", serde_json::json!("c".repeat(64))),
        ("descriptor_sha256", serde_json::json!("d".repeat(64))),
        ("object_id_sha256", serde_json::json!("0".repeat(64))),
        ("manifest_digest", serde_json::json!(CONFIG)),
        ("config_digest", serde_json::json!(MANIFEST)),
        ("offline_content_verified", serde_json::json!(false)),
        ("exact_single_object", serde_json::json!(false)),
        ("owner_volume_verified", serde_json::json!(false)),
        ("guest_port_verified", serde_json::json!(false)),
        ("selected_init_verified", serde_json::json!(false)),
        ("raw_id", serde_json::json!("b".repeat(64))),
    ] {
        let mut changed = value.clone();
        changed[field] = bad;
        assert!(parse_receipt(&spent, changed.to_string().as_bytes()).is_none());
    }
    let duplicate = String::from_utf8(raw)
        .unwrap()
        .replace("\"version\":1", "\"version\":1,\"version\":1");
    assert!(parse_receipt(&spent, duplicate.as_bytes()).is_none());
    assert!(parse_receipt(&spent, &vec![b' '; MAX_RECORD + 1]).is_none());
}

#[test]
fn fixed_memos_descriptor_sha256_known_vector() {
    // Independent compact JSON reconstructed from the core field order
    // and exact catalog constructor; no trailing newline.
    let wire = r#"{"publication_scope":"guest_only","identity_policy":"non_root_numeric","name":"memos-binding-fixture","image":"docker.io/neosmemo/memos@sha256:5466b9cc0b652b7f93bba3a3e5f4d77fd8552420c6e98ea07508a04d4bcef86a","command":["--data=/var/opt/memos","--driver=sqlite","--port=5230","--trusted-proxies=none","--config-apply=off"],"env":{},"ports":[{"host_port":5230,"container_port":5230,"protocol":"tcp"}],"volumes":["data:/var/opt/memos"],"stack":null,"placement":"isolated","memory_mib":512,"vcpus":1,"privileged":false,"cap_add":[],"user":"10001:10001","host_network":false,"sensitive":true,"devices":[]}"#;
    let descriptor = ironcell_core::catalog::MemosCatalogRequest {
        name: NAME.into(),
        trusted_host_access_acknowledged: true,
    }
    .workload()
    .unwrap();
    assert_eq!(serde_json::to_string(&descriptor).unwrap(), wire);
    assert_eq!(
        descriptor_sha(),
        "1211fb8f5734e8160edb7f6ec25ce5a68e40cf0e58ff01afa9fc8b83a7d4b281"
    );
}

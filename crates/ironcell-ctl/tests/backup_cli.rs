// SPDX-License-Identifier: AGPL-3.0-only
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

struct TestDir(PathBuf);
impl TestDir {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("ironcell-backup-cli-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
}
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn private_dir(path: &Path) {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}
fn private_file(path: &Path, content: &[u8]) {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn offline_cli_verifies_without_api_and_requires_local_root_and_confirmation_for_export() {
    let dir = TestDir::new();
    let state = dir.0.join("state");
    let snapshots = state.join("snapshots");
    let cell = snapshots.join("alpha");
    let source = cell.join("first");
    for path in [&state, &snapshots, &cell, &source] {
        private_dir(path);
    }
    let destination = dir.0.join("destination");
    private_dir(&destination);
    let bytes = b"fixture application bytes";
    let digest = hex::encode(Sha256::digest(bytes));
    private_file(&source.join("rootfs.ext4"), bytes);
    private_file(
        &source.join("manifest.json"),
        serde_json::json!({
            "schema_version":1, "cell_name":"alpha", "snapshot_id":"first",
            "cell_created_at":"2026-01-01T00:00:00Z", "created_at":"2026-01-02T00:00:00Z",
            "disk_bytes":bytes.len(), "sha256":digest, "workloads":[],
            "cell_config_sha256":"a".repeat(64)
        })
        .to_string()
        .as_bytes(),
    );

    let cli = env!("CARGO_BIN_EXE_ironcellctl");
    let verified = Command::new(cli)
        // The regular API rejects this scheme before creating any client.
        .args(["--api-url", "http://127.0.0.1:1", "snapshot", "verify"])
        .arg(&source)
        .arg("--expected-sha256")
        .arg(&digest)
        .output()
        .unwrap();
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&verified.stdout).unwrap();
    assert_eq!(report["verified"], true);
    assert_eq!(report["sha256"], digest);
    assert!(!String::from_utf8_lossy(&verified.stdout).contains("fixture application bytes"));

    let export = |confirm: bool| {
        let mut cmd = Command::new(cli);
        cmd.args([
            "--api-url",
            "http://127.0.0.1:1",
            "snapshot",
            "export",
            "alpha",
            "first",
            "--state-dir",
        ])
        .arg(&state)
        .arg("--destination")
        .arg(&destination);
        if confirm {
            cmd.arg("--confirm");
        }
        cmd.output().unwrap()
    };
    let unconfirmed = export(false);
    assert!(!unconfirmed.status.success());
    assert!(String::from_utf8_lossy(&unconfirmed.stderr).contains("--confirm"));
    assert!(fs::read_dir(&destination).unwrap().next().is_none());

    let confirmed = export(true);
    if unsafe { libc::geteuid() } == 0 {
        assert!(
            confirmed.status.success(),
            "{}",
            String::from_utf8_lossy(&confirmed.stderr)
        );
        assert_eq!(
            fs::read(destination.join("alpha__first/rootfs.ext4")).unwrap(),
            bytes
        );
        let exported = Command::new(cli)
            .args(["--api-url", "http://127.0.0.1:1", "snapshot", "verify"])
            .arg(destination.join("alpha__first"))
            .arg("--expected-sha256")
            .arg(&digest)
            .output()
            .unwrap();
        assert!(
            exported.status.success(),
            "{}",
            String::from_utf8_lossy(&exported.stderr)
        );
        assert!(!export(true).status.success());
    } else {
        assert!(!confirmed.status.success());
        assert!(String::from_utf8_lossy(&confirmed.stderr).contains("local root administrator"));
        assert!(fs::read_dir(&destination).unwrap().next().is_none());
    }
}

#[test]
fn actual_offline_encryption_uses_public_recipient_and_leaves_no_plaintext_stage() {
    // Pre-existing public-only key fixture; no private key or key creation.
    const PUBLIC: &[u8] = include_bytes!("fixtures/bacula-test-public.gpg");
    let dir = TestDir::new();
    let bundle = dir.0.join("bundle");
    let destination = dir.0.join("encrypted");
    private_dir(&bundle);
    private_dir(&destination);
    let bytes = b"dummy application data for encryption regression only";
    let digest = hex::encode(Sha256::digest(bytes));
    private_file(&bundle.join("rootfs.ext4"), bytes);
    let manifest = serde_json::json!({
        "schema_version":1, "cell_name":"alpha", "snapshot_id":"first",
        "cell_created_at":"2026-01-01T00:00:00Z", "created_at":"2026-01-02T00:00:00Z",
        "disk_bytes":bytes.len(), "sha256":digest, "workloads":[],
        "cell_config_sha256":"a".repeat(64)
    })
    .to_string();
    private_file(&bundle.join("manifest.json"), manifest.as_bytes());
    let recipient = dir.0.join("public.gpg");
    private_file(&recipient, PUBLIC);
    let fake_home = dir.0.join("must-not-use-default-keyring");
    private_dir(&fake_home);

    let encrypt = |confirm: bool, key: &Path, max_bytes: u64| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ironcellctl"));
        cmd.args(["--api-url", "http://127.0.0.1:1", "snapshot", "encrypt"])
            .arg(&bundle)
            .arg("--recipient-file")
            .arg(key)
            .arg("--destination")
            .arg(&destination)
            .arg("--max-bytes")
            .arg(max_bytes.to_string())
            .env("GNUPGHOME", &fake_home)
            .env("TAR_OPTIONS", "--invalid-test-option");
        if confirm {
            cmd.arg("--confirm");
        }
        cmd.output().unwrap()
    };
    assert!(!encrypt(false, &recipient, 1024).status.success());
    assert!(!encrypt(true, &recipient, 1).status.success());
    let multiple = dir.0.join("multiple.gpg");
    private_file(&multiple, &[PUBLIC, PUBLIC].concat());
    assert!(!encrypt(true, &multiple, 1024).status.success());
    let malformed = dir.0.join("malformed-public.gpg");
    // Structurally one public packet, but not a usable encryption key.
    // GnuPG must fail closed; this is dummy bytes, not private material.
    private_file(&malformed, &[0xc6, 1, 0]);
    assert!(!encrypt(true, &malformed, 1024).status.success());
    let symlink_recipient = dir.0.join("recipient-link");
    std::os::unix::fs::symlink(&recipient, &symlink_recipient).unwrap();
    assert!(!encrypt(true, &symlink_recipient, 1024).status.success());
    let mut corrupt = bytes.to_vec();
    corrupt[0] ^= 1;
    private_file(&bundle.join("rootfs.ext4"), &corrupt);
    assert!(!encrypt(true, &recipient, 1024).status.success());
    private_file(&bundle.join("rootfs.ext4"), bytes);
    assert!(fs::read_dir(&destination).unwrap().next().is_none());

    let encrypted = encrypt(true, &recipient, 1024);
    assert!(
        encrypted.status.success(),
        "{}",
        String::from_utf8_lossy(&encrypted.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&encrypted.stdout).unwrap();
    assert_eq!(report["encrypted"], true);
    assert_eq!(report["source_verified"], true);
    assert_eq!(report["source_sha256"], digest);
    assert_eq!(
        report["recipient_file_sha256"],
        hex::encode(Sha256::digest(PUBLIC))
    );
    let output = destination.join("alpha__first.tar.gpg");
    let ciphertext = fs::read(&output).unwrap();
    assert_eq!(
        report["ciphertext_sha256"],
        hex::encode(Sha256::digest(&ciphertext))
    );
    assert_eq!(report["ciphertext_bytes"], ciphertext.len());
    assert!(!ciphertext
        .windows(bytes.len())
        .any(|window| window == bytes));
    assert_eq!(
        fs::metadata(&output).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(fs::read_dir(&destination).unwrap().count(), 1);
    assert!(fs::read_dir(&fake_home).unwrap().next().is_none());
    assert_eq!(fs::read(bundle.join("rootfs.ext4")).unwrap(), bytes);
    assert_eq!(
        fs::read_to_string(bundle.join("manifest.json")).unwrap(),
        manifest
    );
    assert!(!encrypt(true, &recipient, 1024).status.success());
    assert_eq!(fs::read(&output).unwrap(), ciphertext);
}

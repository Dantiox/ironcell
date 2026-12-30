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

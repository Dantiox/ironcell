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
    assert_eq!(report["manifest_sha256"], hex::encode(Sha256::digest(fs::read(source.join("manifest.json")).unwrap())));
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
        let bundle=destination.join("alpha__first");
        let manifest=fs::read(bundle.join("manifest.json")).unwrap();
        let manifest_hash=hex::encode(Sha256::digest(&manifest));
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&confirmed.stdout).unwrap()["manifest_sha256"],manifest_hash);
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&exported.stdout).unwrap()["manifest_sha256"],manifest_hash);
        fs::remove_dir_all(&source).unwrap(); // disposable fixture snapshot
        let stage=|confirm:bool| {
            let mut cmd=Command::new(cli);
            cmd.args(["--api-url","http://127.0.0.1:1","snapshot","stage-import"]).arg(&bundle)
                .arg("--state-dir").arg(&state).arg("--expected-sha256").arg(&digest)
                .arg("--expected-manifest-sha256").arg(&manifest_hash);
            if confirm{cmd.arg("--confirm");}
            cmd.output().unwrap()
        };
        assert!(!stage(false).status.success());
        let staged=stage(true);
        assert!(staged.status.success(),"{}",String::from_utf8_lossy(&staged.stderr));
        let report:serde_json::Value=serde_json::from_slice(&staged.stdout).unwrap();
        assert_eq!(report["staged"],true);
        assert_eq!(report["restore_authorized"],false);
        assert_eq!(fs::read(state.join("snapshot-incoming/alpha/first/rootfs.ext4")).unwrap(),bytes);
        assert_eq!(fs::read(state.join("snapshot-incoming/alpha/first/manifest.json")).unwrap(),manifest);
        assert!(!source.exists());
        assert!(!stage(true).status.success());
    } else {
        assert!(!confirmed.status.success());
        assert!(String::from_utf8_lossy(&confirmed.stderr).contains("local root administrator"));
        assert!(fs::read_dir(&destination).unwrap().next().is_none());
        let staged=Command::new(cli)
            .args(["--api-url","http://127.0.0.1:1","snapshot","stage-import"]).arg(&source)
            .arg("--state-dir").arg(&state).arg("--expected-sha256").arg(&digest)
            .arg("--expected-manifest-sha256").arg(hex::encode(Sha256::digest(fs::read(source.join("manifest.json")).unwrap())))
            .arg("--confirm").output().unwrap();
        assert!(!staged.status.success());
        assert!(String::from_utf8_lossy(&staged.stderr).contains("local root administrator"));
        assert!(!state.join("snapshot-incoming").exists());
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

    // Exercise the new read-only verification against actual GnuPG output,
    // preserving the distinction between transport checks and decryption.
    let trusted = hex::encode(Sha256::digest(&ciphertext));
    let verify = |file: &Path, expected: &str, max_bytes: u64| {
        Command::new(env!("CARGO_BIN_EXE_ironcellctl"))
            .args([
                "--api-url",
                "http://127.0.0.1:1",
                "snapshot",
                "verify-encrypted",
            ])
            .arg(file)
            .arg("--expected-sha256")
            .arg(expected)
            .arg("--max-bytes")
            .arg(max_bytes.to_string())
            .env("GNUPGHOME", &fake_home)
            .output()
            .unwrap()
    };
    let max = 1024 * 1024;
    let verified = verify(&output, &trusted, max);
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&verified.stdout).unwrap();
    assert_eq!(
        envelope["ciphertext_digest_matched_independent_value"],
        true
    );
    assert_eq!(envelope["packet_framing_checked"], true);
    assert_eq!(envelope["ciphertext_sha256"], trusted);
    assert_eq!(envelope["ciphertext_bytes"], ciphertext.len());
    for fact in [
        "aead_authentication_verified",
        "recipient_key_verified",
        "plaintext_verified",
        "restore_authorized",
    ] {
        assert_eq!(envelope[fact], false);
    }
    assert!(envelope["declared_encryption"]
        .as_str()
        .unwrap()
        .ends_with("aes256_ocb"));
    assert!(!verify(&output, &"1".repeat(64), max).status.success());
    assert!(!verify(&output, &trusted, 1).status.success());
    let tamper = destination.join("tamper.gpg");
    let mut altered = ciphertext.clone();
    *altered.last_mut().unwrap() ^= 1;
    private_file(&tamper, &altered);
    assert!(!verify(&tamper, &trusted, max).status.success());
    // An attacker-supplied recomputed digest does not authenticate AEAD:
    // correctly framed altered payload can pass this transport check only.
    let altered_trusted = hex::encode(Sha256::digest(&altered));
    let framing_only = verify(&tamper, &altered_trusted, max);
    assert!(framing_only.status.success());
    let framing_only: serde_json::Value = serde_json::from_slice(&framing_only.stdout).unwrap();
    assert_eq!(framing_only["aead_authentication_verified"], false);
    altered.pop();
    private_file(&tamper, &altered);
    assert!(
        !verify(&tamper, &hex::encode(Sha256::digest(&altered)), max)
            .status
            .success()
    );
    let mut appended = ciphertext.clone();
    appended.push(0);
    private_file(&tamper, &appended);
    assert!(
        !verify(&tamper, &hex::encode(Sha256::digest(&appended)), max)
            .status
            .success()
    );
    let alias = destination.join("alias.gpg");
    std::os::unix::fs::symlink(&output, &alias).unwrap();
    assert!(!verify(&alias, &trusted, max).status.success());
    fs::remove_file(&alias).unwrap();
    fs::hard_link(&output, &alias).unwrap();
    assert!(!verify(&output, &trusted, max).status.success());
    fs::remove_file(&alias).unwrap();
    fs::remove_file(&tamper).unwrap();
    assert!(fs::read_dir(&fake_home).unwrap().next().is_none());
    assert_eq!(fs::read_dir(&destination).unwrap().count(), 1);
    assert_eq!(fs::read(&output).unwrap(), ciphertext);
}

#[test]
fn encrypted_backup_recovers_actual_disposable_recipient_and_logical_archive() {
    // Separate recovery-side implementation and synthetic private key.
    // The production CLI still accepts only public encryption recipients.
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts/test-encrypted-backup-recovery.py");
    let output = Command::new("/usr/bin/python3")
        .arg("-B")
        .arg(script)
        .arg("--cli")
        .arg(env!("CARGO_BIN_EXE_ironcellctl"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "synthetic encrypted recovery acceptance failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout)
        .contains("PASS synthetic recipient AES-256 OCB decrypt"));
}

#[test]
fn offline_import_plan_checks_claims_without_authorizing_or_mutating_restore() {
    let dir = TestDir::new();
    let bundle = dir.0.join("bundle");
    private_dir(&bundle);
    let bytes = b"fixture application bytes";
    let digest = hex::encode(Sha256::digest(bytes));
    let manifest = serde_json::json!({
        "schema_version":1, "cell_name":"alpha", "snapshot_id":"first",
        "cell_created_at":"2026-01-01T00:00:00Z", "created_at":"2026-01-02T00:00:00Z",
        "disk_bytes":bytes.len(), "sha256":digest, "workloads":[
            {"name":"db","created_at":"2026-01-01T00:01:00Z"}
        ], "cell_config_sha256":"a".repeat(64)
    })
    .to_string();
    let manifest_digest = hex::encode(Sha256::digest(manifest.as_bytes()));
    private_file(&bundle.join("rootfs.ext4"), bytes);
    private_file(&bundle.join("manifest.json"), manifest.as_bytes());
    let run = |extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_ironcellctl"))
            .args(["--api-url", "http://127.0.0.1:1", "snapshot", "plan-import"])
            .arg(&bundle)
            .args(extra)
            .output()
            .unwrap()
    };
    let length = bytes.len().to_string();
    let config_hash = "a".repeat(64);
    let invalid = "b".repeat(64);
    let basic = [
        "--expected-sha256",
        &digest,
        "--target-cell",
        "alpha",
        "--target-disk-bytes",
        &length,
    ];
    let report = |output: std::process::Output| {
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!String::from_utf8_lossy(&output.stdout).contains("fixture application bytes"));
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    let partial = report(run(&basic));
    assert_eq!(
        partial["source_disk_digest_matched_independent_value"],
        true
    );
    assert_eq!(
        partial["source_manifest_digest_matched_independent_value"],
        false
    );
    assert_eq!(
        partial["target_identity_origin"],
        "operator_declared_not_observed"
    );
    assert_eq!(
        partial["target_identity_checks"]["workload_inventory"],
        "unknown"
    );
    assert_eq!(partial["all_identity_checks_match"], false);
    assert_eq!(partial["import_supported"], false);
    assert_eq!(partial["restore_authorized"], false);
    assert!(partial["blockers"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!(
            "source_manifest_digest_not_independently_supplied"
        )));

    let full = [
        basic.as_slice(),
        &[
            "--expected-manifest-sha256",
            &manifest_digest,
            "--target-created-at",
            "2026-01-01T00:00:00Z",
            "--target-config-sha256",
            &config_hash,
            "--target-workload",
            "db=2026-01-01T00:01:00Z",
        ],
    ]
    .concat();
    let complete = report(run(&full));
    assert_eq!(
        complete["source_manifest_digest_matched_independent_value"],
        true
    );
    assert_eq!(complete["all_identity_checks_match"], true);
    assert_eq!(complete["restore_authorized"], false);
    assert!(complete["blockers"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!("portable_import_not_implemented")));
    let mismatch = report(run(&[
        "--expected-sha256",
        &digest,
        "--target-cell",
        "beta",
        "--target-disk-bytes",
        "1024",
        "--target-created-at",
        "2026-01-02T00:00:00Z",
        "--target-config-sha256",
        &invalid,
        "--target-empty-workloads",
    ]));
    for field in [
        "cell_name",
        "disk_bytes",
        "cell_created_at",
        "cell_config_sha256",
        "workload_inventory",
    ] {
        assert_eq!(mismatch["target_identity_checks"][field], "mismatch");
    }
    assert!(!run(&basic[2..]).status.success()); // no independently supplied disk digest
    assert!(!run(&[
        "--expected-sha256",
        &invalid,
        "--target-cell",
        "alpha",
        "--target-disk-bytes",
        &length
    ])
    .status
    .success());
    assert!(
        !run(&[basic.as_slice(), &["--expected-manifest-sha256", &invalid]].concat())
            .status
            .success()
    );
    assert!(
        !run(&[basic.as_slice(), &["--target-workload", "db=bad"]].concat())
            .status
            .success()
    );
    assert!(!run(&[
        basic.as_slice(),
        &[
            "--target-workload",
            "db=2026-01-01T00:01:00Z",
            "--target-workload",
            "db=2026-01-01T00:01:00Z"
        ]
    ]
    .concat())
    .status
    .success());
    assert!(!run(&[
        basic.as_slice(),
        &[
            "--target-workload",
            "db=2026-01-01T00:01:00Z",
            "--target-empty-workloads"
        ]
    ]
    .concat())
    .status
    .success());
    assert!(!run(&[basic.as_slice(), &["--max-bytes", "1"]].concat())
        .status
        .success());

    // A changed but syntactically valid manifest can still match the disk
    // checksum. Independent manifest digest checking refuses the change.
    private_file(
        &bundle.join("manifest.json"),
        manifest.replace("first", "other").as_bytes(),
    );
    assert!(!run(&full).status.success());
    private_file(&bundle.join("manifest.json"), manifest.as_bytes());
    assert_eq!(fs::read(bundle.join("rootfs.ext4")).unwrap(), bytes);
    assert_eq!(
        fs::read(bundle.join("manifest.json")).unwrap(),
        manifest.as_bytes()
    );
    assert_eq!(fs::read_dir(&bundle).unwrap().count(), 2);
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
}

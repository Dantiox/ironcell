// SPDX-License-Identifier: AGPL-3.0-only
use std::{
    ffi::CString,
    fs,
    os::unix::{ffi::OsStrExt, fs::symlink},
    path::{Path, PathBuf},
    process::{Command, Output},
};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("ironcell-config-check-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn file(&self, name: &str, content: impl AsRef<[u8]>) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, content).unwrap();
        path
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn invoke(path: &Path) -> Output {
    // Invalid global connection inputs must never be used by this command.
    Command::new(env!("CARGO_BIN_EXE_ironcellctl"))
        .args([
            "--api-url",
            "http://127.0.0.1:1",
            "--token",
            "SECRET_BEARER",
            "--client-key",
            "/SECRET_CLIENT_KEY",
            "--ca-cert",
            "/SECRET_CA",
        ])
        .arg("config")
        .arg("check")
        .arg(path)
        .output()
        .unwrap()
}

fn successful(path: &Path) -> serde_json::Value {
    let output = invoke(path);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("SECRET_"));
    serde_json::from_slice(&output.stdout).unwrap()
}

fn failure(path: &Path) {
    let output = invoke(path);
    assert!(
        !output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("SECRET_"));
}

#[test]
fn shipped_examples_and_defaults_validate() {
    let f = Fixture::new();
    for content in [
        "",
        include_str!("../../../config/config.toml"),
        include_str!("../../../config/ironcell.example.toml"),
    ] {
        let report = successful(&f.file("input.toml", content));
        assert_eq!(report["schema"], 1);
        assert_eq!(report["mode"], "offline_config_check");
        assert_eq!(report["live_node_checked"], false);
        assert_eq!(report["referenced_files_checked"], false);
        assert_eq!(report["network"]["guest_address_slots"], 231);
        assert_eq!(report["network"]["egress_policy"], "unrestricted");
    }
}

#[test]
fn explicit_egress_policy_is_projected_and_unknown_rejected() {
    let f = Fixture::new();
    let content = "[network]\negress_policy = 'internet_only'\n";
    let input = f.file("input.toml", content);
    let report = successful(&input);
    assert_eq!(report["network"]["egress_policy"], "internet_only");
    assert_eq!(report["live_node_checked"], false);
    assert_eq!(fs::read_to_string(input).unwrap(), content);
    failure(&f.file("input.toml", "[network]\negress_policy = 'SECRET_INVALID'"));
}

#[test]
fn strict_redacted_validation_does_not_read_or_write_referenced_files() {
    let f = Fixture::new();
    let config = format!(
        "node_name = 'SECRET_NODE'\nstate_dir = '{}/SECRET_STATE'\n",
        f.0.display()
    );
    let config = format!(
        "{config}\n[api]\nlisten_tcp = true\nweb_ui_enabled = true\n        tcp_addr = '0.0.0.0:12345'\nclient_ca_cert = '{}/SECRET_CA'\n        tls_key = '{}/SECRET_KEY'\nmax_tcp_connections = 5000\n        [auth]\nbootstrap_token_file = '{}/SECRET_TOKEN'\ntrust_unix_socket = true\n        [capacity]\nmax_cells = 0\n[snapshots]\nmax_snapshots_per_cell = 0\n",
        f.0.display(),
        f.0.display(),
        f.0.display()
    );
    let input = f.file("SECRET_INPUT.toml", &config);
    let result = successful(&input);
    assert_eq!(result["management"]["https_enabled"], true);
    assert_eq!(result["management"]["https_non_loopback"], true);
    assert_eq!(result["management"]["web_ui_active"], true);
    assert_eq!(result["management"]["client_certificate_required"], true);
    assert_eq!(result["management"]["unix_bearer_required"], false);
    assert_eq!(result["management"]["effective_max_tcp_connections"], 4096);
    assert_eq!(result["capacity"]["max_cells"], 0);
    assert_eq!(
        result["placement"]["shared_default_fits_empty_budget"],
        false
    );
    assert_eq!(result["snapshots"]["creation_enabled"], false);
    assert!(
        result["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w == "tcp_connections_clamped")
    );
    assert_eq!(fs::read_to_string(input).unwrap(), config);
    assert_eq!(fs::read_dir(&f.0).unwrap().count(), 1);
}

#[test]
fn malformed_duplicate_unknown_and_version_fields_are_redacted() {
    let f = Fixture::new();
    for content in [
        "node_name = 'SECRET_VALUE",
        "node_name = 'SECRET_ONE'\nnode_name = 'SECRET_TWO'",
        "SECRET_UNKNOWN = 'SECRET_VALUE'",
        "[api]\nSECRET_UNKNOWN = 'SECRET_VALUE'",
        "schema_version = 999",
        "[auth]\ntrust_unix_socket = 'SECRET_VALUE'",
        "capacity = 'SECRET_VALUE'",
        "[network.bridge_name]\nSECRET_FIELD = 'SECRET_VALUE'",
    ] {
        failure(&f.file("SECRET_INPUT.toml", content));
    }
}

#[test]
fn rejects_invalid_policy_and_network_combinations() {
    let f = Fixture::new();
    for content in [
        "[api]\ntcp_addr = 'SECRET_VALUE'",
        "[api]\ntcp_addr = '127.0.0.1:9444'",
        "[runtime]\nguest_agent_port = 9443",
        "[network]\nbridge_name = 'SECRET_BRIDGE_NAME_TOO_LONG'",
        "[network]\nbridge_name = 'same'\nexternal_interface = 'same'",
        "[network]\nnft_table = 'bad;SECRET_VALUE'",
        "[network]\nbridge_cidr = '10.77.1.1/24'",
        "[network]\nbridge_cidr = '10.77.0.11/24'",
        "[network]\ndhcp_start_octet=200\ndhcp_end_octet=100",
        "[network]\ndhcp_end_octet=255",
        "[placement]\nshared_memory_mib = 255",
        "[placement]\nisolated_vcpus = 0",
        "[placement]\ndefault_disk_gib = 1",
        "audit_rotated_files = 17",
        "audit_max_file_bytes = 255",
        "[auth]\nbootstrap_token_file = '/etc/ironcell/auth/token.sha256'",
        "[runtime]\nrun_dir = '/SECRET_VALUE/../other'",
    ] {
        failure(&f.file("SECRET_INPUT.toml", content));
    }
}

#[test]
fn rejects_symlink_directory_fifo_oversized_and_non_utf8() {
    let f = Fixture::new();
    let plain = f.file("plain", "");
    let link = f.0.join("SECRET_LINK");
    symlink(plain, &link).unwrap();
    failure(&link);
    failure(&f.0);
    let fifo = f.0.join("SECRET_FIFO");
    let path = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    failure(&fifo);
    failure(&f.file("SECRET_OVERSIZED", vec![b' '; 256 * 1024 + 1]));
    failure(&f.file("SECRET_UTF8", [0xff]));
    failure(&f.0.join("SECRET_MISSING"));
}

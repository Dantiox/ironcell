// SPDX-License-Identifier: AGPL-3.0-only
//! Declarative host configuration (`/etc/ironcell/config.toml`).

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Non-standard HTTPS API port chosen for remote administration.
pub const DEFAULT_API_PORT: u16 = 9443;
/// Internal guest agent port inside each microVM on the private bridge.
pub const DEFAULT_GUEST_AGENT_PORT: u16 = 9444;
/// Audit retention defaults: active file plus four rotations, 8 MiB each.
pub const DEFAULT_AUDIT_MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;
pub const DEFAULT_AUDIT_ROTATED_FILES: usize = 4;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub node_name: String,
    pub api: ApiConfig,
    pub auth: AuthConfig,
    pub runtime: RuntimeConfig,
    pub network: NetworkConfig,
    pub placement: PlacementConfig,
    pub capacity: CapacityConfig,
    pub snapshots: SnapshotConfig,
    pub audit_log_path: PathBuf,
    /// Maximum bytes per active/rotated audit file, 256..=64 MiB.
    pub audit_max_file_bytes: u64,
    /// Number of retained archives, 1..=16 (in addition to the active file).
    pub audit_rotated_files: usize,
    pub state_dir: PathBuf,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            node_name: "ironcell-node".to_string(),
            api: ApiConfig::default(),
            auth: AuthConfig::default(),
            runtime: RuntimeConfig::default(),
            network: NetworkConfig::default(),
            placement: PlacementConfig::default(),
            capacity: CapacityConfig::default(),
            snapshots: SnapshotConfig::default(),
            audit_log_path: PathBuf::from("/var/log/ironcell/audit.jsonl"),
            audit_max_file_bytes: DEFAULT_AUDIT_MAX_FILE_BYTES,
            audit_rotated_files: DEFAULT_AUDIT_ROTATED_FILES,
            state_dir: PathBuf::from("/var/lib/ironcell"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiConfig {
    /// Unix socket path for local privileged access (0660).
    pub unix_socket: PathBuf,
    /// Enable TLS-protected TCP listener for remote management/TUI testing.
    pub listen_tcp: bool,
    /// Opt in to the static admin UI on the existing HTTPS listener.
    /// Never installs any web routes on the Unix socket.
    pub web_ui_enabled: bool,
    /// Allow the authenticated admin API to contact the fixed root host OS updater socket.
    pub host_update_enabled: bool,
    /// Bind address for TCP HTTPS listener (non-standard port 9443 by default).
    pub tcp_addr: String,
    /// Path to PEM certificate (auto-generated on first boot if missing).
    pub tls_cert: PathBuf,
    /// Path to PEM private key (auto-generated on first boot if missing, 0600).
    pub tls_key: PathBuf,
    /// Optional client CA PEM bundle. When HTTPS is enabled and this is set,
    /// a validated client certificate is mandatory in addition to Bearer auth.
    pub client_ca_cert: Option<PathBuf>,
    /// Runtime metadata file exposing certificate fingerprint and ports.
    pub info_file: PathBuf,
    /// Max HTTP request body size in bytes (NIST SC-5 basic DoS guard).
    pub max_body_bytes: usize,
    /// Max requests per minute per source IP on TCP API.
    pub rate_limit_per_min: u32,
    /// Maximum number of concurrent remote connections, including TLS handshake.
    pub max_tcp_connections: usize,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            unix_socket: PathBuf::from("/run/ironcell/api.sock"),
            listen_tcp: false,
            web_ui_enabled: false,
            host_update_enabled: false,
            tcp_addr: format!("127.0.0.1:{DEFAULT_API_PORT}"),
            tls_cert: PathBuf::from("/etc/ironcell/tls/cert.pem"),
            tls_key: PathBuf::from("/etc/ironcell/tls/key.pem"),
            client_ca_cert: None,
            info_file: PathBuf::from("/run/ironcell/api.info"),
            max_body_bytes: 1024 * 1024,
            rate_limit_per_min: 180,
            max_tcp_connections: 128,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthConfig {
    /// File storing only the SHA-256 hex hash of the active bearer token (0600).
    pub token_hash_file: PathBuf,
    /// File written once on first bootstrap containing the plaintext token (0600).
    /// Operator should read it via `ironcell-setup` / `ironcellctl` and delete or rotate it.
    pub bootstrap_token_file: PathBuf,
    /// Allow unauthenticated access on the local Unix socket (peer UID gated by FS perms 0660).
    /// TCP requests ALWAYS require a valid bearer token.
    pub trust_unix_socket: bool,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            token_hash_file: PathBuf::from("/etc/ironcell/auth/token.sha256"),
            bootstrap_token_file: PathBuf::from("/etc/ironcell/auth/bootstrap-token"),
            trust_unix_socket: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RuntimeConfig {
    /// Path to static Cloud Hypervisor binary (never QEMU).
    pub cloud_hypervisor_bin: PathBuf,
    /// Path to ch-remote binary.
    pub ch_remote_bin: PathBuf,
    /// Path to guest Linux kernel image (`vmlinux` or compatible bzImage/ELF).
    pub guest_kernel: PathBuf,
    /// Path to base guest root filesystem image (`rootfs.ext4`) with podman + ironcell-guestd.
    pub guest_rootfs: PathBuf,
    /// Optional fallback firmware (`hypervisor-fw` or `CLOUDHV.fd`) for custom boot images.
    pub firmware_path: PathBuf,
    /// Directory for per-VM API sockets and runtime state.
    pub run_dir: PathBuf,
    /// Port used by `ironcell-guestd` inside each microVM.
    pub guest_agent_port: u16,
    /// Seconds to wait for guest agent readiness after VM boot.
    pub guest_boot_timeout_secs: u64,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            cloud_hypervisor_bin: PathBuf::from("/usr/bin/cloud-hypervisor"),
            ch_remote_bin: PathBuf::from("/usr/bin/ch-remote"),
            guest_kernel: PathBuf::from("/usr/share/ironcell/guest/vmlinux"),
            guest_rootfs: PathBuf::from("/usr/share/ironcell/guest/rootfs.ext4"),
            firmware_path: PathBuf::from("/usr/share/ironcell/firmware/hypervisor-fw"),
            run_dir: PathBuf::from("/run/ironcell/vms"),
            guest_agent_port: DEFAULT_GUEST_AGENT_PORT,
            guest_boot_timeout_secs: 45,
        }
    }
}

/// Node-wide IPv4 forwarding policy for guest-origin traffic.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressPolicy {
    /// Historical forwarding behaviour; bridge and host isolation still apply.
    #[default]
    Unrestricted,
    /// Deny conservative fixed special-use/private destination ranges.
    InternetOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkConfig {
    /// Bridge interface name on the host.
    pub bridge_name: String,
    /// Bridge CIDR address (host acts as gateway for microVMs).
    pub bridge_cidr: String,
    /// IP prefix for allocating guest VM addresses (e.g. `10.77.0.`).
    pub subnet_prefix: String,
    /// First host octet allocated to guest microVMs.
    pub dhcp_start_octet: u8,
    /// Last host octet allocated to guest microVMs.
    pub dhcp_end_octet: u8,
    /// nftables table name managed exclusively by IronCell.
    pub nft_table: String,
    /// Enable automatic DNAT/forward rules when containers expose ports.
    pub auto_port_forward: bool,
    /// External interface name (optional; empty means match any non-bridge incoming iface).
    pub external_interface: String,
    pub egress_policy: EgressPolicy,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            bridge_name: "irbr0".to_string(),
            bridge_cidr: "10.77.0.1/24".to_string(),
            subnet_prefix: "10.77.0".to_string(),
            dhcp_start_octet: 10,
            dhcp_end_octet: 240,
            nft_table: "ironcell".to_string(),
            auto_port_forward: true,
            external_interface: String::new(),
            egress_policy: EgressPolicy::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PlacementConfig {
    /// Default vCPUs allocated to a new shared microVM.
    pub shared_vcpus: u32,
    /// Default RAM (MiB) allocated to a new shared microVM.
    pub shared_memory_mib: u64,
    /// Maximum number of containers packed into one shared microVM.
    pub shared_max_containers: usize,
    /// Default vCPUs allocated to an isolated/dedicated microVM.
    pub isolated_vcpus: u32,
    /// Default RAM (MiB) allocated to an isolated/dedicated microVM.
    pub isolated_memory_mib: u64,
    /// Default disk image size (GiB) cloned/created per microVM.
    pub default_disk_gib: u64,
    /// Risk score threshold at or above which `auto` placement isolates a container in its own VM.
    pub isolate_risk_threshold: u32,
    /// Memory request (MiB) at or above which `auto` placement isolates a container in its own VM.
    pub isolate_memory_threshold_mib: u64,
}

impl Default for PlacementConfig {
    fn default() -> Self {
        Self {
            shared_vcpus: 2,
            shared_memory_mib: 1024,
            shared_max_containers: 6,
            isolated_vcpus: 2,
            isolated_memory_mib: 1024,
            default_disk_gib: 8,
            isolate_risk_threshold: 40,
            isolate_memory_threshold_mib: 512,
        }
    }
}

/// Hard logical allocation caps across all persisted cells. These are not
/// inferred from physical host resources and do not replace host sizing.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct CapacityConfig {
    pub max_cells: u64,
    pub max_vcpus: u64,
    pub max_memory_mib: u64,
    pub max_disk_gib: u64,
}

impl Default for CapacityConfig {
    fn default() -> Self {
        Self {
            max_cells: 32,
            max_vcpus: 64,
            max_memory_mib: 32768,
            max_disk_gib: 256,
        }
    }
}

/// Per-cell limits on newly published named offline snapshots. Counts use
/// all existing snapshots in the cell's directory (including older cell
/// incarnations) and logical disk bytes, not sparse physical allocation.
/// Zero in either dimension disables new creation without deleting anything.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct SnapshotConfig {
    pub max_snapshots_per_cell: u64,
    pub max_logical_bytes_per_cell: u64,
}

impl Default for SnapshotConfig {
    fn default() -> Self {
        Self {
            max_snapshots_per_cell: 4,
            max_logical_bytes_per_cell: 32 * (1 << 30),
        }
    }
}

impl Config {
    pub fn load_from_path(path: &std::path::Path) -> Result<Self, String> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read config {}: {e}", path.display()))?;
        toml::from_str(&content)
            .map_err(|e| format!("failed to parse config {}: {e}", path.display()))
    }

    pub fn load_or_default(path: &std::path::Path) -> Result<Self, String> {
        if path.exists() {
            Self::load_from_path(path)
        } else {
            Ok(Self::default())
        }
    }

    pub fn to_toml_pretty(&self) -> Result<String, String> {
        toml::to_string_pretty(self).map_err(|e| format!("failed to serialize config: {e}"))
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn management_is_local_until_enabled() {
        let cfg = Config::default();
        assert!(!cfg.api.listen_tcp);
        assert!(!cfg.api.web_ui_enabled);
        assert!(cfg.api.tcp_addr.starts_with("127.0.0.1:"));
        assert!(!cfg.auth.trust_unix_socket);
        assert_eq!(cfg.api.max_tcp_connections, 128);
        let shipped: Config = toml::from_str(include_str!("../../../config/config.toml")).unwrap();
        assert!(!shipped.api.listen_tcp);
        assert!(!shipped.api.web_ui_enabled);
        let example: Config = toml::from_str(include_str!("../../../config/ironcell.example.toml")).unwrap();
        assert!(!example.api.web_ui_enabled);
        let explicit: Config = toml::from_str("[api]\nweb_ui_enabled = true").unwrap();
        assert!(explicit.api.web_ui_enabled);
        assert!(!explicit.api.listen_tcp); // Opting in never opens a listener.
        let legacy: Config = toml::from_str("[api]\nlisten_tcp = true").unwrap();
        assert!(!legacy.api.web_ui_enabled);
        assert!(!shipped.auth.trust_unix_socket);
        assert!(cfg.api.client_ca_cert.is_none());
        assert!(shipped.api.client_ca_cert.is_none());
        let client_ca: Config = toml::from_str("[api]\nclient_ca_cert = \"/etc/ironcell/client-ca.pem\"").unwrap();
        assert_eq!(client_ca.api.client_ca_cert, Some(PathBuf::from("/etc/ironcell/client-ca.pem")));
    }

    #[test]
    fn egress_policy_is_closed_and_legacy_compatible() {
        let legacy: Config = toml::from_str("[network]\nauto_port_forward = true").unwrap();
        assert_eq!(legacy.network.egress_policy, EgressPolicy::Unrestricted);
        let explicit: Config = toml::from_str("[network]\negress_policy = \"internet_only\"").unwrap();
        assert_eq!(explicit.network.egress_policy, EgressPolicy::InternetOnly);
        assert!(toml::from_str::<Config>("[network]\negress_policy = \"invalid\"").is_err());
        assert_eq!(serde_json::to_value(explicit.network.egress_policy).unwrap(), "internet_only");
    }

    #[test]
    fn snapshot_limits_default_and_explicit_zero() {
        let old: Config = toml::from_str("node_name = \"old\"").unwrap();
        assert_eq!(old.snapshots, SnapshotConfig::default());
        let shipped: Config = toml::from_str(include_str!("../../../config/config.toml")).unwrap();
        let example: Config = toml::from_str(include_str!("../../../config/ironcell.example.toml")).unwrap();
        assert_eq!(shipped.snapshots, SnapshotConfig::default());
        assert_eq!(example.snapshots, SnapshotConfig::default());
        let custom: Config = toml::from_str("[snapshots]\nmax_snapshots_per_cell = 0\nmax_logical_bytes_per_cell = 123").unwrap();
        assert_eq!(custom.snapshots, SnapshotConfig { max_snapshots_per_cell: 0, max_logical_bytes_per_cell: 123 });
    }

    #[test]
    fn allocation_caps_default_and_explicit_zero() {
        let old: Config = toml::from_str("node_name = \"old\"").unwrap();
        assert_eq!(old.capacity, CapacityConfig::default());
        let shipped: Config = toml::from_str(include_str!("../../../config/config.toml")).unwrap();
        assert_eq!(shipped.capacity, CapacityConfig::default());
        let example: Config = toml::from_str(include_str!("../../../config/ironcell.example.toml")).unwrap();
        assert_eq!(example.capacity, CapacityConfig::default());
        let custom: Config = toml::from_str("[capacity]\nmax_cells = 0\nmax_vcpus = 10").unwrap();
        assert_eq!(custom.capacity, CapacityConfig { max_cells: 0, max_vcpus: 10, ..Default::default() });
    }
}

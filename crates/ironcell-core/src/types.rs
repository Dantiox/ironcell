// SPDX-License-Identifier: AGPL-3.0-only
//! Shared REST API request/response DTOs.

use crate::placement::{PlacementDecision, PlacementMode};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CellKind {
    Shared,
    Stack,
    Isolated,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CellState {
    Stopped,
    Starting,
    Running,
    Degraded,
    /// Interrupted launch with no durable process identity. No online clear.
    RecoveryRequired,
}

/// Linux process identity across daemon restarts; a PID alone is not safe.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub boot_id: String,
    pub start_ticks: u64,
}

/// Persistent cell guest artifact selection. Not a caller-selectable workload mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestVariant {
    #[default]
    Standard,
    WorkloadRootRemapV1,
    DisjointNumericEchoReleaseV1,
    DisjointNumericEchoSealedV1,
}
impl GuestVariant {
    pub fn is_standard(&self) -> bool { *self == Self::Standard }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestBundlePin {
    pub manifest_sha256: String,
    pub kernel_sha256: String,
    pub rootfs_sha256: String,
}
impl GuestBundlePin {
    pub fn valid(&self) -> bool {
        [&self.manifest_sha256,&self.kernel_sha256,&self.rootfs_sha256].into_iter()
            .all(|s|s.len()==64 && s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)))
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CellInfo {
    #[serde(default, skip_serializing_if = "GuestVariant::is_standard")]
    pub guest_variant: GuestVariant,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_bundle_pin: Option<GuestBundlePin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remap_owner: Option<String>,
    pub name: String,
    pub kind: CellKind,
    pub state: CellState,
    pub vcpus: u32,
    pub memory_mib: u64,
    pub reserved_memory_mib: u64,
    pub disk_gib: u64,
    pub ip_address: Option<String>,
    pub socket_path: String,
    pub pid: Option<u32>,
    #[serde(default)]
    pub process_identity: Option<ProcessIdentity>,
    pub container_count: usize,
    /// Names awaiting explicit uncertain-deployment reconciliation, derived
    /// from the daemon's durable markers for inspection responses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_deployments: Vec<String>,
    /// Durable logical owner of retained guest-local volume data, even after workload deletion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_owner: Option<String>,
    pub created_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateCellRequest {
    pub name: String,
    #[serde(default = "default_cell_kind")]
    pub kind: CellKind,
    #[serde(default = "default_vcpus")]
    pub vcpus: u32,
    #[serde(default = "default_mem")]
    pub memory_mib: u64,
    #[serde(default = "default_disk")]
    pub disk_gib: u64,
}

fn default_cell_kind() -> CellKind {
    CellKind::Isolated
}
fn default_vcpus() -> u32 {
    2
}
fn default_mem() -> u64 {
    1024
}
fn default_disk() -> u64 {
    8
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortMapping {
    pub host_port: u16,
    pub container_port: u16,
    #[serde(default = "default_proto")]
    pub protocol: String,
}

fn default_proto() -> String {
    "tcp".to_string()
}

/// Guest health protocol capability for the zero-capability default.
pub const MINIMAL_CAPABILITIES_VERSION: u64 = 1;

/// Fixed PID limit for newly created guest workloads. The authenticated
/// guest health capability advertises this exact value; it is not a request option.
pub const FIXED_WORKLOAD_PIDS_LIMIT: u64 = 512;

/// Guest capability version for the fixed packaged vendor seccomp profile
/// and disabled automatic systemd mode on new Podman containers.
pub const VENDOR_SECCOMP_POLICY_VERSION: u64 = 1;

/// Exact reviewed OCI child, not a mutable tag or multiarch index.
pub const NGINX_READONLY_IMAGE: &str = "docker.io/nginx/nginx-unprivileged@sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8";
pub const NGINX_READONLY_PROFILE_VERSION: u64 = 1;
pub const WHOAMI_READONLY_IMAGE:&str="ghcr.io/traefik/whoami@sha256:4f90b33ddca9c4d4f06527070d6e503b16d71016edea036842be2a84e60c91cb";
pub const WHOAMI_READONLY_CONFIG_DIGEST:&str="sha256:6fee7566e4273ee6078f08e167e36434b35f72152232a5e6f1446288817dabe5";
pub const WHOAMI_READONLY_PROFILE_VERSION:u64=1;
pub const CYBERCHEF_READONLY_IMAGE:&str="ghcr.io/gchq/cyberchef@sha256:5b13e8c8bd766da40d9905987a6dc84059975535aa1f313bc82fe668ce3b9947";
pub const CYBERCHEF_READONLY_MANIFEST_DIGEST:&str="sha256:5b13e8c8bd766da40d9905987a6dc84059975535aa1f313bc82fe668ce3b9947";
pub const CYBERCHEF_READONLY_CONFIG_DIGEST:&str="sha256:c21d0616c2f70dbfc4298ed914ad945528a7b3b6d9ad9b5116a80b09f520226a";
pub const CYBERCHEF_READONLY_PROFILE_VERSION:u64=1;
pub const HTTP_ECHO_REMAP_IMAGE:&str="docker.io/hashicorp/http-echo@sha256:2c213d6c05a0f68adfe9c7fe1a78a314e5c4fee783e2ee8592d49f10d0c4513f";
pub const HTTP_ECHO_REMAP_MANIFEST_DIGEST:&str="sha256:2c213d6c05a0f68adfe9c7fe1a78a314e5c4fee783e2ee8592d49f10d0c4513f";
pub const HTTP_ECHO_REMAP_CONFIG_DIGEST:&str="sha256:04fa556e62bddac2a783622a3cccc35d6d5c599199eecf75b6b4f2bc76c8c825";
pub const HTTP_ECHO_REMAP_PROFILE_VERSION:u64=1;

/// Deliberately closed set of reviewed runtime policies. No caller-supplied
/// mount path, tmpfs options, flags or arbitrary image read-only mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeProfile {
    NginxReadonlyV1,
    WhoamiReadonlyV1,
    HttpEchoRemapV1,
    CyberchefReadonlyV1,
}
/// Canonical immutable request descriptor, not a caller-supplied policy.
#[derive(Debug,Clone,Copy)]
pub struct RuntimeProfileSpec {
    pub name:&'static str,
    pub image:&'static str,
    pub config_digest:&'static str,
    pub command:&'static [&'static str],
    pub user:Option<&'static str>,
    pub identity_policy:Option<IdentityPolicy>,
    pub health_key:&'static str,
    pub health_version:u64,
    pub memory_mib:u64,
    pub vcpus:u32,
    pub container_port:u16,
}
impl RuntimeProfile {
    pub fn spec(self)->RuntimeProfileSpec{
        match self {
            Self::NginxReadonlyV1=>RuntimeProfileSpec{
                name:"nginx_readonly_v1",image:NGINX_READONLY_IMAGE,
                config_digest:"sha256:005e8888e201134b2cc14026d226638eb1ff8e3f011360b3cdd707c4c66cf4f1",
                command:&[],user:None,identity_policy:None,
                health_key:"nginx_readonly_profile",health_version:NGINX_READONLY_PROFILE_VERSION,
                memory_mib:128,vcpus:1,container_port:8080,
            },
            Self::WhoamiReadonlyV1=>RuntimeProfileSpec{
                name:"whoami_readonly_v1",image:WHOAMI_READONLY_IMAGE,
                config_digest:WHOAMI_READONLY_CONFIG_DIGEST,
                command:&["--port=8080"],user:Some("65534:65534"),identity_policy:Some(IdentityPolicy::NonRootNumeric),
                health_key:"whoami_readonly_profile",health_version:WHOAMI_READONLY_PROFILE_VERSION,
                memory_mib:128,vcpus:1,container_port:8080,
            },
            Self::CyberchefReadonlyV1=>RuntimeProfileSpec{
                name:"cyberchef_readonly_v1",image:CYBERCHEF_READONLY_IMAGE,
                config_digest:CYBERCHEF_READONLY_CONFIG_DIGEST,
                command:&[],user:Some("101:101"),identity_policy:Some(IdentityPolicy::NonRootNumeric),
                health_key:"cyberchef_readonly_profile",health_version:CYBERCHEF_READONLY_PROFILE_VERSION,
                memory_mib:128,vcpus:1,container_port:8080,
            },
            Self::HttpEchoRemapV1=>RuntimeProfileSpec{
                name:"http_echo_remap_v1",image:HTTP_ECHO_REMAP_IMAGE,
                config_digest:HTTP_ECHO_REMAP_CONFIG_DIGEST,
                command:&[],user:Some("0:0"),identity_policy:Some(IdentityPolicy::RemappedRootAcknowledged),
                health_key:"http_echo_remap_profile",health_version:HTTP_ECHO_REMAP_PROFILE_VERSION,
                memory_mib:128,vcpus:1,container_port:5678,
            },
        }
    }
}


/// Prospective identity contract; absent remains representable for legacy exact hashes.
pub const EXPLICIT_IDENTITY_POLICY_VERSION: u64 = 1;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityPolicy {
    NonRootNumeric,
    ImageUserAcknowledged,
    ExplicitUserAcknowledged,
    RemappedRootAcknowledged,
}

/// Bounded authenticated guest observation. Never expose the private
/// container ID fingerprint through the public host management API.
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemapEvidence {
    pub profile:RuntimeProfile,
    pub version:u64,
    pub container_id_sha256:String,
    pub manifest_digest:String,
    pub config_digest:String,
    pub outer_uid_count:u32,
    pub outer_gid_count:u32,
    pub child_uid_base:u32,
    pub child_gid_base:u32,
    pub child_uid_count:u32,
    pub child_gid_count:u32,
    pub guest_uid:u32,
    pub guest_gid:u32,
    pub distinct_user_namespace:bool,
    pub zero_capabilities:bool,
    pub no_new_privileges:bool,
    pub seccomp_filter:bool,
    pub pids_limit:u32,
}
impl RemapEvidence {
    pub fn valid(&self)->bool{
        self.profile==RuntimeProfile::HttpEchoRemapV1 && self.version==HTTP_ECHO_REMAP_PROFILE_VERSION
        && self.container_id_sha256.len()==64
        && self.container_id_sha256.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))
        && self.manifest_digest==HTTP_ECHO_REMAP_MANIFEST_DIGEST && self.config_digest==HTTP_ECHO_REMAP_CONFIG_DIGEST
        && self.outer_uid_count==131072 && self.outer_gid_count==131072
        && self.child_uid_base==65536 && self.child_gid_base==65536
        && self.child_uid_count==65536 && self.child_gid_count==65536
        && self.guest_uid==65536 && self.guest_gid==65536
        && self.distinct_user_namespace && self.zero_capabilities && self.no_new_privileges && self.seccomp_filter
        && self.pids_limit==crate::FIXED_WORKLOAD_PIDS_LIMIT as u32
    }
}

/// Explicitly requested, allowlisted capabilities; none are granted by IronCell by default.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ContainerCapability {
    Chown,
    Setuid,
    Setgid,
    Fowner,
    #[serde(rename = "NET_BIND_SERVICE")]
    NetBindService,
}

impl ContainerCapability {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Chown => "CHOWN",
            Self::Setuid => "SETUID",
            Self::Setgid => "SETGID",
            Self::Fowner => "FOWNER",
            Self::NetBindService => "NET_BIND_SERVICE",
        }
    }
}

/// Host publication policy; absent is the historical node-wide DNAT policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicationScope { GuestOnly }

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeployContainerRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publication_scope: Option<PublicationScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_policy: Option<IdentityPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_profile: Option<RuntimeProfile>,
    pub name: String,
    pub image: String,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub ports: Vec<PortMapping>,
    #[serde(default)]
    pub volumes: Vec<String>,
    #[serde(default)]
    pub stack: Option<String>,
    #[serde(default)]
    pub placement: PlacementMode,
    #[serde(default)]
    pub memory_mib: Option<u64>,
    #[serde(default)]
    pub vcpus: Option<u32>,
    #[serde(default)]
    pub privileged: bool,
    #[serde(default)]
    pub cap_add: Vec<ContainerCapability>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub host_network: bool,
    #[serde(default)]
    pub sensitive: bool,
    #[serde(default)]
    pub devices: Vec<String>,
}

fn is_false(value:&bool)->bool{!*value}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publication_scope: Option<PublicationScope>,
    /// Proof only of the host request-level co-location admission policy.
    #[serde(default, skip_serializing_if = "is_false")]
    pub colocation_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_profile: Option<RuntimeProfile>,
    pub name: String,
    pub image: String,
    pub cell_name: String,
    pub state: String,
    pub ports: Vec<PortMapping>,
    /// Validated workload-local guest volume mounts; retained in durable inventory.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<String>,
    #[serde(default)]
    pub stack: Option<String>,
    pub memory_mib: u64,
    /// Effective requested CPU limit; absent in legacy inventory and therefore
    /// unknown for new co-location admission (not assumed to be one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcpus: Option<u32>,
    pub placement: PlacementDecision,
    pub created_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortForwardRule {
    pub host_port: u16,
    pub container_port: u16,
    pub protocol: String,
    pub cell_name: String,
    pub target_ip: String,
    pub container_name: String,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostChecks {
    pub kvm_available: bool,
    pub cloud_hypervisor_present: bool,
    pub guest_kernel_present: bool,
    pub guest_rootfs_present: bool,
    pub firmware_present: bool,
    pub nftables_present: bool,
    pub qemu_absent: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeStatus {
    pub node_name: String,
    pub version: String,
    pub uptime_secs: u64,
    pub api_tcp_addr: Option<String>,
    pub api_unix_socket: String,
    pub tls_fingerprint_sha256: Option<String>,
    pub cells_total: usize,
    pub cells_running: usize,
    pub containers_total: usize,
    pub port_forwards_total: usize,
    pub checks: HostChecks,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenRotateResponse {
    pub token: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchDeployRequest {
    pub containers: Vec<DeployContainerRequest>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchDeployResponse {
    pub deployed: Vec<ContainerInfo>,
    pub errors: Vec<BatchDeployError>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchDeployError {
    pub name: String,
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiErrorBody {
    pub error: String,
    pub request_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestRunRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_policy: Option<IdentityPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_profile: Option<RuntimeProfile>,
    pub name: String,
    pub image: String,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub ports: Vec<PortMapping>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<String>,
    #[serde(default)]
    pub memory_mib: Option<u64>,
    #[serde(default)]
    pub vcpus: Option<u32>,
    #[serde(default)]
    pub privileged: bool,
    #[serde(default)]
    pub cap_add: Vec<ContainerCapability>,
    #[serde(default)]
    pub user: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestContainerSummary {
    pub name: String,
    pub image: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestLogsResponse {
    pub name: String,
    pub logs: String,
}

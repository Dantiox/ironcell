// SPDX-License-Identifier: AGPL-3.0-only
//! Strict, read-only preflight of a configuration copy. Never follows any
//! paths named by the config and never constructs an API client.
use anyhow::{Result, anyhow, ensure};
use ironcell_core::{
    Config, EgressPolicy, NetworkConfig,
    capacity::{AllocationUsage, CellAllocation},
};
use serde::Serialize;
use std::{
    fs::OpenOptions,
    io::Read,
    net::{Ipv4Addr, SocketAddr},
    os::unix::{ffi::OsStrExt, fs::OpenOptionsExt},
    path::{Component, Path},
};

const MAX_CONFIG_BYTES: u64 = 256 * 1024;

#[derive(Serialize)]
pub(crate) struct Report {
    schema: u8,
    mode: &'static str,
    live_node_checked: bool,
    referenced_files_checked: bool,
    management: Management,
    network: Network,
    capacity: Capacity,
    placement: Placement,
    snapshots: Snapshots,
    audit: Audit,
    warnings: Vec<&'static str>,
}

#[derive(Serialize)]
struct Management {
    https_enabled: bool,
    https_non_loopback: bool,
    web_ui_active: bool,
    client_certificate_required: bool,
    unix_bearer_required: bool,
    max_body_bytes: usize,
    rate_limit_per_min: u32,
    effective_max_tcp_connections: usize,
}

#[derive(Serialize)]
struct Network {
    guest_address_slots: u16,
    auto_port_forward: bool,
    external_interface_restricted: bool,
    egress_policy: EgressPolicy,
}

#[derive(Serialize)]
struct Capacity {
    max_cells: u64,
    max_vcpus: u64,
    max_memory_mib: u64,
    max_disk_gib: u64,
}

#[derive(Serialize)]
struct Placement {
    shared_vcpus: u32,
    shared_memory_mib: u64,
    shared_max_containers: usize,
    isolated_vcpus: u32,
    isolated_memory_mib: u64,
    default_disk_gib: u64,
    isolate_risk_threshold: u32,
    isolate_memory_threshold_mib: u64,
    shared_default_fits_empty_budget: bool,
    isolated_default_fits_empty_budget: bool,
}

#[derive(Serialize)]
struct Snapshots {
    max_snapshots_per_cell: u64,
    max_logical_bytes_per_cell: u64,
    creation_enabled: bool,
}

#[derive(Serialize)]
struct Audit {
    max_file_bytes: u64,
    rotated_files: usize,
}

fn strict_keys(value: &toml::Value, schema: &toml::Value) -> Result<()> {
    match (value.as_table(), schema.as_table()) {
        (Some(fields), Some(known)) => {
            for (key, value) in fields {
                let schema = known.get(key).ok_or_else(|| {
                    anyhow!("unknown configuration field; field names and values omitted")
                })?;
                strict_keys(value, schema)?;
            }
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err(anyhow!("invalid configuration structure; values omitted"));
        }
        (None, None) => {}
    }
    Ok(())
}

pub(crate) fn read(path: &Path) -> Result<Config> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| anyhow!("cannot open configuration input; path omitted"))?;
    let metadata = file
        .metadata()
        .map_err(|_| anyhow!("cannot inspect configuration input; path omitted"))?;
    ensure!(
        metadata.is_file(),
        "configuration input must be a regular file"
    );
    ensure!(
        metadata.len() <= MAX_CONFIG_BYTES,
        "configuration input exceeds 256 KiB"
    );
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| anyhow!("cannot read configuration input; path omitted"))?;
    ensure!(
        bytes.len() as u64 <= MAX_CONFIG_BYTES,
        "configuration input exceeds 256 KiB"
    );
    let content = std::str::from_utf8(&bytes)
        .map_err(|_| anyhow!("configuration must be UTF-8; values omitted"))?;
    let value: toml::Value = toml::from_str(content)
        .map_err(|_| anyhow!("invalid or duplicate TOML field; values omitted"))?;
    // The core Config schema supplies its own defaults. Serializable defaults
    // cover every current field except the optional TLS client CA path.
    let mut example = Config::default();
    example.api.client_ca_cert = Some("/schema-only".into());
    let schema = toml::Value::try_from(example)
        .map_err(|_| anyhow!("internal configuration schema unavailable"))?;
    strict_keys(&value, &schema)?;
    value
        .try_into::<Config>()
        .map_err(|_| anyhow!("invalid configuration value type or range; values omitted"))
}

fn valid_ifname(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

// Mirrors the daemon's pure network::validate_network constraints without
// invoking network or modifying the daemon's live parser/startup.
fn guest_slots(cfg: &NetworkConfig) -> Result<u16> {
    ensure!(
        valid_ifname(&cfg.bridge_name),
        "invalid bridge interface name"
    );
    ensure!(
        cfg.external_interface.is_empty()
            || (valid_ifname(&cfg.external_interface) && cfg.external_interface != cfg.bridge_name),
        "invalid external interface name"
    );
    ensure!(
        !cfg.nft_table.is_empty()
            && cfg.nft_table.len() <= 64
            && cfg.nft_table.as_bytes()[0].is_ascii_alphabetic()
            && cfg
                .nft_table
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_'),
        "invalid nft table name"
    );
    let base: Ipv4Addr = format!("{}.0", cfg.subnet_prefix)
        .parse()
        .map_err(|_| anyhow!("invalid guest subnet"))?;
    let (gateway, prefix) = cfg
        .bridge_cidr
        .split_once('/')
        .ok_or_else(|| anyhow!("bridge requires /24 CIDR"))?;
    let gateway: Ipv4Addr = gateway
        .parse()
        .map_err(|_| anyhow!("invalid guest gateway"))?;
    ensure!(
        prefix == "24" && gateway.octets()[..3] == base.octets()[..3],
        "bridge CIDR must match the configured guest /24"
    );
    let octet = gateway.octets()[3];
    ensure!(
        octet != 0
            && octet != 255
            && cfg.dhcp_start_octet > 0
            && cfg.dhcp_end_octet < 255
            && cfg.dhcp_start_octet <= cfg.dhcp_end_octet
            && !(cfg.dhcp_start_octet..=cfg.dhcp_end_octet).contains(&octet),
        "invalid guest address range"
    );
    Ok(u16::from(cfg.dhcp_end_octet) - u16::from(cfg.dhcp_start_octet) + 1)
}

pub(crate) fn check(cfg: &Config) -> Result<Report> {
    let mut warnings = Vec::new();
    let api = &cfg.api;
    let addr: SocketAddr = api
        .tcp_addr
        .parse()
        .map_err(|_| anyhow!("invalid API socket address"))?;
    ensure!(
        addr.port() != 0
            && cfg.runtime.guest_agent_port != 0
            && addr.port() != cfg.runtime.guest_agent_port
            && cfg.runtime.guest_agent_port != ironcell_core::config::DEFAULT_API_PORT,
        "invalid or overlapping control ports"
    );
    if api.web_ui_enabled && !api.listen_tcp {
        warnings.push("web_ui_inactive_without_https");
    }
    if api.client_ca_cert.is_some() && !api.listen_tcp {
        warnings.push("client_ca_inactive_without_https");
    }
    if api.listen_tcp && !addr.ip().is_loopback() {
        warnings.push("https_non_loopback_exposure");
    }
    if cfg.auth.trust_unix_socket {
        warnings.push("unix_socket_bearer_bypass_enabled");
    }
    if api.max_body_bytes == 0 {
        warnings.push("api_body_limit_zero");
    }
    if api.rate_limit_per_min == 0 {
        warnings.push("tcp_rate_limit_zero");
    }
    if !(1..=4096).contains(&api.max_tcp_connections) {
        warnings.push("tcp_connections_clamped");
    }
    if cfg.runtime.guest_boot_timeout_secs == 0 {
        warnings.push("guest_boot_timeout_zero");
    }
    ensure!(
        std::time::Instant::now()
            .checked_add(std::time::Duration::from_secs(
                cfg.runtime.guest_boot_timeout_secs
            ))
            .is_some(),
        "guest boot timeout out of representable range"
    );

    // Pure lexical checks only. The daemon must verify actual file identities,
    // ownership, permissions and contents at startup.
    let mut paths = vec![
        cfg.audit_log_path.as_path(),
        cfg.state_dir.as_path(),
        api.unix_socket.as_path(),
        api.tls_key.as_path(),
        api.tls_cert.as_path(),
        api.info_file.as_path(),
        cfg.auth.token_hash_file.as_path(),
        cfg.auth.bootstrap_token_file.as_path(),
        cfg.runtime.cloud_hypervisor_bin.as_path(),
        cfg.runtime.ch_remote_bin.as_path(),
        cfg.runtime.guest_kernel.as_path(),
        cfg.runtime.guest_rootfs.as_path(),
        cfg.runtime.firmware_path.as_path(),
        cfg.runtime.run_dir.as_path(),
    ];
    if let Some(path) = api.client_ca_cert.as_deref() {
        paths.push(path);
    }
    for path in &paths {
        ensure!(
            !path.as_os_str().is_empty()
                && !path.as_os_str().as_bytes().contains(&0)
                && !path
                    .components()
                    .any(|part| matches!(part, Component::ParentDir)),
            "invalid configuration path; path omitted"
        );
    }
    if paths.iter().any(|path| !path.is_absolute()) {
        warnings.push("relative_paths_not_resolved");
    }
    // A writable socket, info, token, or audit file must not directly alias
    // another declared file/directory. No filesystem resolution is performed.
    for (index, path) in paths.iter().enumerate() {
        ensure!(
            !paths[..index].contains(path),
            "overlapping configured paths; paths omitted"
        );
    }
    ensure!(
        cfg.audit_log_path.file_name().is_some()
            && (256..=64 * 1024 * 1024).contains(&cfg.audit_max_file_bytes)
            && (1..=16).contains(&cfg.audit_rotated_files),
        "invalid audit path or retention limits"
    );

    let slots = guest_slots(&cfg.network)?;
    let limits = &cfg.capacity;
    if limits.max_cells > u64::from(slots) {
        warnings.push("cell_budget_exceeds_guest_address_pool");
    }
    let p = &cfg.placement;
    let shared = CellAllocation::new(p.shared_vcpus, p.shared_memory_mib, p.default_disk_gib)
        .map_err(|_| anyhow!("invalid shared default cell allocation"))?;
    let isolated = CellAllocation::new(p.isolated_vcpus, p.isolated_memory_mib, p.default_disk_gib)
        .map_err(|_| anyhow!("invalid isolated default cell allocation"))?;
    let fits = |cell| {
        AllocationUsage::default()
            .with_cell(cell)
            .and_then(|usage| usage.check(limits))
            .is_ok()
    };
    let shared_fits = fits(shared);
    let isolated_fits = fits(isolated);
    if !shared_fits {
        warnings.push("shared_default_exceeds_empty_node_budget");
    }
    if !isolated_fits {
        warnings.push("isolated_default_exceeds_empty_node_budget");
    }
    if p.shared_max_containers == 0 {
        warnings.push("shared_container_limit_zero");
    }
    let snaps = &cfg.snapshots;
    Ok(Report {
        schema: 1,
        mode: "offline_config_check",
        live_node_checked: false,
        referenced_files_checked: false,
        management: Management {
            https_enabled: api.listen_tcp,
            https_non_loopback: api.listen_tcp && !addr.ip().is_loopback(),
            web_ui_active: api.listen_tcp && api.web_ui_enabled,
            client_certificate_required: api.listen_tcp && api.client_ca_cert.is_some(),
            unix_bearer_required: !cfg.auth.trust_unix_socket,
            max_body_bytes: api.max_body_bytes,
            rate_limit_per_min: api.rate_limit_per_min,
            effective_max_tcp_connections: api.max_tcp_connections.clamp(1, 4096),
        },
        network: Network {
            guest_address_slots: slots,
            auto_port_forward: cfg.network.auto_port_forward,
            external_interface_restricted: !cfg.network.external_interface.is_empty(),
            egress_policy: cfg.network.egress_policy,
        },
        capacity: Capacity {
            max_cells: limits.max_cells,
            max_vcpus: limits.max_vcpus,
            max_memory_mib: limits.max_memory_mib,
            max_disk_gib: limits.max_disk_gib,
        },
        placement: Placement {
            shared_vcpus: p.shared_vcpus,
            shared_memory_mib: p.shared_memory_mib,
            shared_max_containers: p.shared_max_containers,
            isolated_vcpus: p.isolated_vcpus,
            isolated_memory_mib: p.isolated_memory_mib,
            default_disk_gib: p.default_disk_gib,
            isolate_risk_threshold: p.isolate_risk_threshold,
            isolate_memory_threshold_mib: p.isolate_memory_threshold_mib,
            shared_default_fits_empty_budget: shared_fits,
            isolated_default_fits_empty_budget: isolated_fits,
        },
        snapshots: Snapshots {
            max_snapshots_per_cell: snaps.max_snapshots_per_cell,
            max_logical_bytes_per_cell: snaps.max_logical_bytes_per_cell,
            creation_enabled: snaps.max_snapshots_per_cell != 0
                && snaps.max_logical_bytes_per_cell != 0,
        },
        audit: Audit {
            max_file_bytes: cfg.audit_max_file_bytes,
            rotated_files: cfg.audit_rotated_files,
        },
        warnings,
    })
}

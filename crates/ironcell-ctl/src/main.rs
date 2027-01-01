// SPDX-License-Identifier: AGPL-3.0-only
//! `ironcellctl` — API-driven CLI, with explicit local offline check/export tools.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use ironcell_client::ApiClient;
use ironcell_core::credentials::{CredentialId, CredentialRole, IssueCredentialRequest};
use ironcell_core::{
    CellKind, CreateCellRequest, DeployContainerRequest, PlacementMode,
    PortMapping,
};
use std::path::PathBuf;

mod backup;
mod config_check;
mod os_update;
mod security_observation;
mod stack;
mod support;

#[derive(Parser, Debug)]
#[command(name = "ironcellctl", about = "IronCell API-driven hypervisor CLI")]
struct Cli {
    /// API endpoint URL (`unix:///run/ironcell/api.sock` or `https://host:9443`).
    #[arg(long, env = "IRONCELL_API_URL", default_value = "unix:///run/ironcell/api.sock")]
    api_url: String,

    /// Bearer token for authentication (falls back to bootstrap-token file on local Unix socket).
    #[arg(long, env = "IRONCELL_TOKEN")]
    token: Option<String>,

    /// Path to CA / self-signed server certificate PEM for remote HTTPS.
    #[arg(long, env = "IRONCELL_CA_CERT")]
    ca_cert: Option<PathBuf>,

    /// Expected SHA-256 certificate fingerprint for pinned HTTPS connection.
    #[arg(long, env = "IRONCELL_TLS_PIN")]
    tls_pin: Option<String>,
    /// Optional client certificate chain PEM (mTLS; requires client key and TLS pin).
    #[arg(long, env = "IRONCELL_CLIENT_CERT")]
    client_cert: Option<PathBuf>,
    /// Optional client private key PEM (mTLS; must pair with client certificate).
    #[arg(long, env = "IRONCELL_CLIENT_KEY")]
    client_key: Option<PathBuf>,

    /// Output raw JSON.
    #[arg(long)]
    json: bool,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Check API liveness.
    Health,
    /// Show node status, host checks, and TLS fingerprint.
    Status,
    /// Inspect logical node allocation budgets and workload totals.
    Metrics,
    /// Inspect read-only node preflight and operational diagnostics.
    Diagnostics,
    /// Collect a strictly redacted support report as JSON on stdout (no upload).
    SupportBundle,
    /// Manage Cloud Hypervisor microVM cells.
    Cell {
        #[command(subcommand)]
        action: CellCmd,
    },
    /// Deploy and manage Podman containers auto-placed into microVMs.
    Container {
        #[command(subcommand)]
        action: ContainerCmd,
    },
    /// Check, plan or explicitly apply a declarative TOML stack.
    Stack {
        /// Path to TOML file with `[[containers]]` entries.
        file: PathBuf,
        /// Validate and preview the stack offline, without contacting the API.
        #[arg(long)]
        check: bool,
        /// Compare the manifest against registered live node state (no deployment).
        #[arg(long, conflicts_with = "check")]
        plan: bool,
        /// Apply the exact reviewed live plan digest; no automatic retry or rollback.
        #[arg(long, conflicts_with_all = ["check", "plan"])]
        apply_plan: Option<String>,
        /// Read the target node's policy from a local configuration copy (check only).
        #[arg(long, requires = "check")]
        policy_config: Option<PathBuf>,
    },
    /// Apply a fixed tested catalog preset through an explicit checked plan.
    Catalog {
        #[command(subcommand)]
        action: CatalogCmd,
    },
    /// Validate a local node configuration copy without contacting or changing a daemon.
    Config {
        #[command(subcommand)]
        action: ConfigCmd,
    },
    /// Show active nftables port-forwarding rules.
    Ports,
    /// Show recent NIST-style JSONL audit events.
    Audit {
        #[arg(long, default_value_t = 30)]
        limit: usize,
        /// Return one bounded JSON history page, suitable for private export.
        #[arg(long, alias = "export")]
        page: bool,
        /// Continue older retained records from the prior page's next_cursor.
        #[arg(long, requires = "page")]
        before: Option<String>,
    },
    /// Inspect or change the node's durable maintenance admission freeze.
    Maintenance {
        #[command(subcommand)]
        action: MaintenanceCmd,
    },
    /// Manage signed host OS updates; no automatic reboot. Administrator only.
    OsUpdate {
        #[command(subcommand)]
        action: os_update::OsUpdateCmd,
    },
    /// Manage private, local, offline snapshots of stopped cells.
    Snapshot {
        #[command(subcommand)]
        action: SnapshotCmd,
    },
    /// Token management.
    Token {
        #[command(subcommand)]
        action: TokenCmd,
    },
}

#[derive(Subcommand, Debug)]
enum CellCmd {
    List,
    /// Observe host VMM process RSS and cumulative CPU time (not guest usage).
    Metrics,
    Create {
        name: String,
        #[arg(long, default_value = "isolated")]
        kind: String,
        #[arg(long, default_value_t = 2)]
        vcpus: u32,
        #[arg(long, default_value_t = 1024)]
        memory_mib: u64,
        #[arg(long, default_value_t = 8)]
        disk_gib: u64,
    },
    Start { name: String },
    Stop { name: String },
    Delete { name: String },
}

#[derive(Subcommand, Debug)]
enum CatalogCmd {
    /// Uptime Kuma (pinned), dedicated fresh cell only; retained data recovery is manual.
    UptimeKuma {
        /// New instance name.
        name: String,
        /// Optional TCP publication on the node. First app setup is unauthenticated.
        #[arg(long)]
        host_port: Option<u16>,
        /// Obtain a read-only checked catalog plan.
        #[arg(long)]
        plan: bool,
        /// Apply the exact reviewed catalog plan.
        #[arg(long, conflicts_with = "plan")]
        apply_plan: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum ContainerCmd {
    List,
    Deploy {
        /// Container name (`[a-z0-9-]+`).
        #[arg(long)]
        name: String,
        /// OCI image reference.
        #[arg(long)]
        image: String,
        /// Optional stack name for automatic microVM grouping.
        #[arg(long)]
        stack: Option<String>,
        /// Placement policy: auto | shared | isolated | named:<cell>.
        #[arg(long, default_value = "auto")]
        placement: String,
        /// Port forward `HOST:CONTAINER[/proto]`, repeatable.
        #[arg(long = "port")]
        ports: Vec<String>,
        /// Bind one TCP port inside the isolated guest only; no node DNAT or automatic public promotion.
        #[arg(long, requires="ports")]
        guest_only: bool,
        /// Guest-only named volume NAME:/container/data (repeatable; requires explicit isolated placement).
        #[arg(long = "volume")]
        volumes: Vec<String>,
        /// Memory request in MiB.
        #[arg(long)]
        memory_mib: Option<u64>,
        /// Explicit nonzero numeric UID:GID, or acknowledged compatibility override.
        #[arg(long)]
        user: Option<String>,
        /// Acknowledge image USER may be UID 0; requires explicit isolated placement.
        #[arg(long, conflicts_with = "user")]
        allow_image_user: bool,
        /// Acknowledge named/root USER override risk; requires explicit isolated placement.
        #[arg(long, requires = "user")]
        acknowledge_user_override: bool,
        /// Explicitly allow CHOWN, SETUID, SETGID, FOWNER or NET_BIND_SERVICE (none by default).
        #[arg(long, value_delimiter = ',')]
        cap_add: Vec<String>,
        /// Mark workload sensitive to force isolation in auto mode.
        #[arg(long)]
        sensitive: bool,
        /// Unsupported: privileged execution is rejected.
        #[arg(long)]
        privileged: bool,
    },
    /// Start an existing supported typed container in its running cell (no redeploy).
    Start { name: String },
    Stop { name: String },
    Delete { name: String },
    Logs { name: String },
    /// Observe selected ordinary init-process facts once (Viewer+; not a policy or rootless attestation).
    Security { name: String },
}

#[derive(Subcommand, Debug)]
enum ConfigCmd {
    /// Check schema and policy, output a redacted JSON summary.
    Check { file: PathBuf },
}

#[derive(Subcommand, Debug)]
enum MaintenanceCmd {
    Status,
    Enable,
    Disable,
}

#[derive(Subcommand, Debug)]
enum SnapshotCmd {
    /// List metadata for a cell's local snapshots.
    List { cell: String },
    /// Copy and verify a stopped cell's disk.
    Create { cell: String, id: String },
    /// Restore a verified snapshot to the same stopped cell; keep prior disk.
    Restore {
        cell: String,
        id: String,
        /// Explicitly confirm replacement of the current cell disk.
        #[arg(long)]
        confirm: bool,
    },
    /// Root-only local export of an existing offline snapshot to private storage; never uses the API.
    Export {
        cell: String,
        id: String,
        /// Local daemon state tree, not a remote API path.
        #[arg(long, default_value = "/var/lib/ironcell")]
        state_dir: PathBuf,
        /// Existing private, root-owned destination directory (absolute, without symlinks).
        #[arg(long)]
        destination: PathBuf,
        /// Confirm writing a plaintext, sensitive workload disk copy.
        #[arg(long)]
        confirm: bool,
        /// Maximum logical disk bytes to copy, default 32 GiB; hard maximum 1 TiB.
        #[arg(long, default_value_t = backup::DEFAULT_MAX_BYTES)]
        max_bytes: u64,
    },
    /// Verify a private exported bundle offline; does not read tokens or contact the API.
    Verify {
        /// Absolute path of the exported two-file bundle, without symlinks.
        bundle: PathBuf,
        /// Maximum logical disk bytes to hash, default 32 GiB; hard maximum 1 TiB.
        #[arg(long, default_value_t = backup::DEFAULT_MAX_BYTES)]
        max_bytes: u64,
        /// Optional independently trusted SHA-256 digest recorded at export.
        #[arg(long)]
        expected_sha256: Option<String>,
    },
    /// Verify transport digest and encrypted packet framing only; no key/decryption.
    VerifyEncrypted {
        /// Absolute path of the private ciphertext archive.
        archive: PathBuf,
        /// Independently trusted ciphertext SHA-256 from the encryption receipt.
        #[arg(long)]
        expected_sha256: String,
        /// Maximum ciphertext bytes to read, including archive overhead.
        #[arg(long, default_value_t = backup::DEFAULT_MAX_CIPHERTEXT_BYTES)]
        max_bytes: u64,
    },
    /// Root-only local staging of a verified off-node bundle; no daemon or live disk access.
    StageImport {
        bundle: PathBuf,
        #[arg(long, default_value="/var/lib/ironcell")]
        state_dir: PathBuf,
        #[arg(long)]
        expected_sha256: String,
        #[arg(long)]
        expected_manifest_sha256: String,
        #[arg(long)]
        confirm: bool,
        #[arg(long, default_value_t=backup::DEFAULT_MAX_BYTES)]
        max_bytes: u64,
    },
    /// Publish an already staged backup as a local snapshot of the same stopped cell.
    Import {
        cell:String,
        id:String,
        #[arg(long)]
        expected_sha256:String,
        #[arg(long)]
        expected_manifest_sha256:String,
        #[arg(long)]
        confirm:bool,
    },
    /// Read-only portable restore preflight against operator-declared target identity.
    PlanImport {
        /// Absolute path of the private, decrypted two-file bundle.
        bundle: PathBuf,
        /// Independently trusted disk SHA-256 (required).
        #[arg(long)]
        expected_sha256: String,
        /// Independently trusted exact manifest.json file SHA-256, if available.
        #[arg(long)]
        expected_manifest_sha256: Option<String>,
        /// Declared target cell name, not read from a daemon.
        #[arg(long)]
        target_cell: String,
        /// Declared exact current target disk logical length in bytes.
        #[arg(long)]
        target_disk_bytes: u64,
        /// Declared cell incarnation timestamp (RFC3339).
        #[arg(long)]
        target_created_at: Option<chrono::DateTime<chrono::Utc>>,
        /// Declared exact daemon allocation fingerprint.
        #[arg(long)]
        target_config_sha256: Option<String>,
        /// Complete declared inventory (repeat for every workload NAME=RFC3339).
        #[arg(long, conflicts_with = "target_empty_workloads")]
        target_workload: Vec<String>,
        /// Declare an empty target inventory, rather than unknown.
        #[arg(long)]
        target_empty_workloads: bool,
        /// Maximum logical bytes to hash, default 32 GiB; hard maximum 1 TiB.
        #[arg(long, default_value_t = backup::DEFAULT_MAX_BYTES)]
        max_bytes: u64,
    },
    /// Encrypt a verified local bundle to an existing public OpenPGP recipient (GnuPG AEAD).
    Encrypt {
        /// Absolute, private exported bundle containing manifest.json and rootfs.ext4.
        bundle: PathBuf,
        /// Existing binary transferable OpenPGP public key (one primary key); never secret keys.
        #[arg(long)]
        recipient_file: PathBuf,
        /// Existing private local destination directory; no overwrite.
        #[arg(long)]
        destination: PathBuf,
        /// Confirm this public recipient and creation of an encrypted archive.
        #[arg(long)]
        confirm: bool,
        /// Maximum logical disk bytes, default 32 GiB; hard maximum 1 TiB.
        #[arg(long, default_value_t = backup::DEFAULT_MAX_BYTES)]
        max_bytes: u64,
    },
    /// Permanently delete a named local snapshot only. Does not remove the cell disk.
    Delete {
        cell: String,
        id: String,
        /// Explicitly confirm removal of this snapshot.
        #[arg(long)]
        confirm: bool,
    },
}

#[derive(Subcommand, Debug)]
enum TokenCmd {
    /// Show current bootstrap token (if not yet deleted/rotated) and TLS fingerprint.
    Info,
    /// Rotate API bearer token and invalidate the previous one.
    Rotate,
    /// Issue a finite-lived credential (the plaintext secret is returned once).
    Issue {
        #[arg(long)]
        label: String,
        #[arg(long, value_enum)]
        role: CliCredentialRole,
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=2592000))]
        ttl_seconds: u64,
    },
    /// List metadata for scoped credentials (never their plaintext or hashes).
    List,
    /// Revoke exactly one scoped credential by its UUID.
    Revoke { id: CredentialId },
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum CliCredentialRole { Viewer, Operator, Admin }

impl From<CliCredentialRole> for CredentialRole {
    fn from(role: CliCredentialRole) -> Self {
        match role {
            CliCredentialRole::Viewer => Self::Viewer,
            CliCredentialRole::Operator => Self::Operator,
            CliCredentialRole::Admin => Self::Admin,
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    // These explicitly local commands must not construct an API client,
    // read a bootstrap token, or use remote connection credentials.
    if let Cmd::Snapshot { action } = &cli.cmd {
        match action {
            SnapshotCmd::Export { cell, id, state_dir, destination, confirm, max_bytes } => {
                anyhow::ensure!(*confirm, "export writes a plaintext sensitive snapshot copy; use protected storage and pass --confirm");
                let report = backup::export(cell, id, state_dir, destination, *max_bytes)?;
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Ok(());
            }
            SnapshotCmd::Verify { bundle, max_bytes, expected_sha256 } => {
                let report = backup::verify(bundle, *max_bytes, expected_sha256.as_deref())?;
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Ok(());
            }
            SnapshotCmd::VerifyEncrypted { archive, expected_sha256, max_bytes } => {
                let report = backup::verify_encrypted(archive, expected_sha256, *max_bytes)?;
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Ok(());
            }
            SnapshotCmd::StageImport { bundle,state_dir,expected_sha256,expected_manifest_sha256,confirm,max_bytes } => {
                anyhow::ensure!(*confirm,"staging writes a plaintext sensitive snapshot copy; pass --confirm");
                let report=backup::stage_import(bundle,state_dir,*max_bytes,expected_sha256,expected_manifest_sha256)?;
                println!("{}",serde_json::to_string_pretty(&report)?);
                return Ok(());
            }
            SnapshotCmd::PlanImport { bundle, expected_sha256, expected_manifest_sha256, target_cell, target_disk_bytes, target_created_at, target_config_sha256, target_workload, target_empty_workloads, max_bytes } => {
                let target = backup::PlanTarget {
                    cell: target_cell,
                    disk_bytes: *target_disk_bytes,
                    created_at: *target_created_at,
                    config_sha256: target_config_sha256.as_deref(),
                    workloads: target_workload,
                    empty_workloads: *target_empty_workloads,
                };
                let report = backup::plan_import(bundle, *max_bytes, expected_sha256, expected_manifest_sha256.as_deref(), target)?;
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Ok(());
            }
            SnapshotCmd::Encrypt { bundle, recipient_file, destination, confirm, max_bytes } => {
                anyhow::ensure!(*confirm, "confirm the trusted public recipient and encrypted archive destination with --confirm");
                let report = backup::encrypt(bundle, recipient_file, destination, *max_bytes)?;
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Ok(());
            }
            _ => {}
        }
    }
    if let Cmd::Config { action: ConfigCmd::Check { file } } = &cli.cmd {
        let config = config_check::read(file)?;
        let report = config_check::check(&config)?;
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    if let Cmd::Stack { file, check: true, policy_config, .. } = &cli.cmd {
        let request = stack::read(file)?;
        let (config, policy) = match policy_config {
            Some(path) => (ironcell_core::Config::load_from_path(path)
                .map_err(|_| anyhow::anyhow!("invalid policy configuration; values omitted"))?, "provided_config"),
            None => (ironcell_core::Config::default(), "defaults"),
        };
        println!("{}", serde_json::to_string_pretty(&stack::preflight(&request, &config, policy)?)?);
        return Ok(());
    }
    if let Cmd::Stack { check: false, plan: false, apply_plan, .. } = &cli.cmd {
        let digest = apply_plan.as_deref().ok_or_else(|| anyhow::anyhow!(
            "stack requires --check, --plan, or --apply-plan DIGEST; no deployment sent"))?;
        anyhow::ensure!(stack::valid_plan_digest(digest), "invalid plan digest; no deployment sent");
    }
    if let Cmd::Catalog { action: CatalogCmd::UptimeKuma { name, host_port, plan, apply_plan } } = &cli.cmd {
        anyhow::ensure!(*plan || apply_plan.is_some(), "catalog requires --plan or --apply-plan DIGEST; no deployment sent");
        if let Some(digest) = apply_plan {
            anyhow::ensure!(stack::valid_plan_digest(digest), "invalid catalog plan digest; no deployment sent");
        }
        ironcell_core::catalog::KumaCatalogRequest { name: name.clone(), host_port: *host_port }.workload()
            .map_err(|_| anyhow::anyhow!("invalid catalog name or host port; no deployment sent"))?;
    }
    let is_security = if let Cmd::Container { action: ContainerCmd::Security { name } } = &cli.cmd {
        ironcell_core::validate_container_name(name).map_err(|_| anyhow::anyhow!("invalid workload name"))?;
        true
    } else { false };
    if cli.api_url.starts_with("http://") {
        anyhow::bail!("remote administration requires HTTPS");
    }
    let token = cli.token.or_else(|| {
        (cli.api_url == "unix:///run/ironcell/api.sock").then(try_read_local_bootstrap_token).flatten()
    });
    let is_support = matches!(&cli.cmd, Cmd::SupportBundle);
    let client = ApiClient::new_with_client_identity(
        &cli.api_url,
        token,
        cli.ca_cert.as_deref(),
        cli.tls_pin.as_deref(),
        cli.client_cert.as_deref(),
        cli.client_key.as_deref(),
    ).map_err(|error| {
        if is_support {
            anyhow::anyhow!("support bundle connection configuration invalid; no report produced")
        } else if is_security {
            anyhow::anyhow!("security observation connection configuration invalid; values omitted")
        } else {
            error
        }
    })?;

    match cli.cmd {
        Cmd::SupportBundle => {
            use std::io::Write;
            let report = support::collect(&client).await?;
            std::io::stdout().lock().write_all(&report)?;
        }
        Cmd::Health => {
            let h = client.health().await?;
            println!("{}", serde_json::to_string_pretty(&h)?);
        }
        Cmd::Status => {
            let s = client.status().await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&s)?);
            } else {
                println!("Node:        {} (v{})", s.node_name, s.version);
                println!("Uptime:      {}s", s.uptime_secs);
                println!("Unix API:    {}", s.api_unix_socket);
                println!("HTTPS API:   {}", s.api_tcp_addr.as_deref().unwrap_or("disabled"));
                println!(
                    "TLS SHA256:  {}",
                    s.tls_fingerprint_sha256.as_deref().unwrap_or("n/a")
                );
                println!(
                    "Workloads:   {} cells ({} running), {} containers, {} port forwards",
                    s.cells_total, s.cells_running, s.containers_total, s.port_forwards_total
                );
                println!("Checks:");
                println!("  /dev/kvm:         {}", flag(s.checks.kvm_available));
                println!("  cloud-hypervisor: {}", flag(s.checks.cloud_hypervisor_present));
                println!("  guest kernel:     {}", flag(s.checks.guest_kernel_present));
                println!("  guest rootfs:     {}", flag(s.checks.guest_rootfs_present));
                println!("  firmware:         {}", flag(s.checks.firmware_present));
                println!("  nftables:         {}", flag(s.checks.nftables_present));
                println!("  QEMU absent:      {}", flag(s.checks.qemu_absent));
            }
        }
        Cmd::Metrics => {
            let metrics = client.metrics().await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&metrics)?);
            } else {
                println!("Logical node allocations (not physical utilization):");
                for (label, usage) in [
                    ("Cells", &metrics.allocation.cells),
                    ("vCPU", &metrics.allocation.vcpus),
                    ("RAM (MiB)", &metrics.allocation.memory_mib),
                    ("Disk (GiB)", &metrics.allocation.disk_gib),
                ] {
                    let suffix = if usage.used > usage.limit { " (OVER LIMIT)" } else { "" };
                    println!("  {label:<12} {:>12} / {:<12}{suffix}", usage.used, usage.limit);
                }
                println!("Measured Linux host (not per-cell usage):");
                let load = |value: Option<f64>| value.map(|v| format!("{v:.2}")).unwrap_or_else(|| "unknown".into());
                let gib = |value: Option<u64>| value.map(|v| format!("{:.2} GiB", v as f64 / (1_u64 << 30) as f64)).unwrap_or_else(|| "unknown".into());
                println!("  Load 1/5/15m: {} / {} / {}", load(metrics.host.load_1m), load(metrics.host.load_5m), load(metrics.host.load_15m));
                println!("  Memory available / total: {} / {}", gib(metrics.host.memory_available_bytes), gib(metrics.host.memory_total_bytes));
                println!("  State filesystem available / total: {} / {}", gib(metrics.host.state_filesystem_available_bytes), gib(metrics.host.state_filesystem_total_bytes));
                println!("Cells: {} total, {} running, {} stopped, {} degraded/recovery-required, {} starting, {} other",
                    metrics.cells.total, metrics.cells.running, metrics.cells.stopped, metrics.cells.degraded,
                    metrics.cells.starting, metrics.cells.other);
                println!("Containers: {} total, {} running, {} stopped, {} other",
                    metrics.containers.total, metrics.containers.running, metrics.containers.stopped, metrics.containers.other);
                println!("Ports: {} active / {} total", metrics.ports.active, metrics.ports.total);
                println!("Persistence healthy: {}; maintenance enabled: {}; uptime: {}s",
                    metrics.persistence_healthy, metrics.maintenance_enabled, metrics.uptime_secs);
            }
        }
        Cmd::Diagnostics => {
            let diagnostics = client.diagnostics().await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&diagnostics)?);
            } else {
                println!("Workload preflight ready: {}", diagnostics.ready_for_workloads);
                for check in diagnostics.checks {
                    println!("  {:?}: {} — {}", check.status, check.id, check.summary);
                }
                println!("Preflight is not a guarantee of workload success or upgrade safety.");
            }
        }
        Cmd::Cell { action } => match action {
            CellCmd::List => {
                let cells = client.list_cells().await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&cells)?);
                } else if cells.is_empty() {
                    println!("No cells yet.");
                } else {
                    println!("{:<18} {:<10} {:<10} {:<14} {:<6} {:<8} CONTAINERS", "NAME", "KIND", "STATE", "IP", "VCPU", "RAM(M)");
                    for c in cells {
                        println!(
                            "{:<18} {:<10} {:<10} {:<14} {:<6} {:<8} {}",
                            c.name,
                            format!("{:?}", c.kind).to_lowercase(),
                            format!("{:?}", c.state).to_lowercase(),
                            c.ip_address.as_deref().unwrap_or("-"),
                            c.vcpus,
                            c.memory_mib,
                            c.container_count
                        );
                    }
                }
            }
            CellCmd::Metrics => {
                let rows = client.cell_metrics().await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rows)?);
                } else {
                    println!("Host VMM process observations; not guest memory or application utilization.");
                    println!("{:<48} {:<20} CPU TIME (ms, cumulative)", "CELL", "VMM RSS (bytes)");
                    for row in rows {
                        if let Some(vmm) = row.vmm {
                            println!("{:<48} {:<20} {}", row.name, vmm.rss_bytes, vmm.cpu_time_ms);
                        } else {
                            println!("{:<48} {:<20} unknown", row.name, "unknown");
                        }
                    }
                }
            }
            CellCmd::Create { name, kind, vcpus, memory_mib, disk_gib } => {
                let kind = match kind.as_str() {
                    "shared" => CellKind::Shared,
                    "stack" => CellKind::Stack,
                    _ => CellKind::Isolated,
                };
                let c = client
                    .create_cell(&CreateCellRequest {
                        name,
                        kind,
                        vcpus,
                        memory_mib,
                        disk_gib,
                    })
                    .await?;
                println!("{}", serde_json::to_string_pretty(&c)?);
            }
            CellCmd::Start { name } => {
                let c = client.cell_action(&name, "start").await?;
                println!("{}", serde_json::to_string_pretty(&c)?);
            }
            CellCmd::Stop { name } => {
                let c = client.cell_action(&name, "stop").await?;
                println!("{}", serde_json::to_string_pretty(&c)?);
            }
            CellCmd::Delete { name } => {
                client.delete_cell(&name).await?;
                println!("Deleted cell '{name}'");
            }
        },
        Cmd::Container { action } => match action {
            ContainerCmd::List => {
                let items = client.list_containers().await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&items)?);
                } else if items.is_empty() {
                    println!("No containers yet.");
                } else {
                    println!("{:<18} {:<16} {:<10} {:<24} PLACEMENT", "NAME", "CELL", "STATE", "IMAGE");
                    for c in items {
                        println!(
                            "{:<18} {:<16} {:<10} {:<24} {}",
                            c.name, c.cell_name, c.state, c.image, if c.publication_scope.is_some(){format!("{}; guest-only listener (no node DNAT)",c.placement.explanation)}else{c.placement.explanation}
                        );
                    }
                }
            }
            ContainerCmd::Deploy {
                name,
                image,
                stack,
                placement,
                ports,
                guest_only,
                volumes,
                memory_mib,
                sensitive,
                user,
                allow_image_user,
                acknowledge_user_override,
                cap_add,
                privileged,
            } => {
                let parsed_ports = ports
                    .iter()
                    .map(|p| parse_port(p))
                    .collect::<Result<Vec<_>>>()?;
                let mode = parse_placement(&placement);
                ironcell_core::volumes::parse_volume_claims(&volumes)?;
                anyhow::ensure!(volumes.is_empty() || mode == PlacementMode::Isolated, "named volumes require --placement isolated");
                let req = DeployContainerRequest { publication_scope:guest_only.then_some(ironcell_core::PublicationScope::GuestOnly),
                    identity_policy: if allow_image_user { Some(ironcell_core::IdentityPolicy::ImageUserAcknowledged) }
                    else if acknowledge_user_override { Some(ironcell_core::IdentityPolicy::ExplicitUserAcknowledged) } else { None },
                    runtime_profile: None,
                    name,
                    image,
                    command: vec![],
                    env: Default::default(),
                    ports: parsed_ports,
                    volumes,
                    stack,
                    placement: mode,
                    memory_mib,
                    vcpus: None,
                    user,
                    cap_add: cap_add.into_iter().map(|name| {
                        serde_json::from_value(serde_json::Value::String(name.to_ascii_uppercase()))
                    }).collect::<serde_json::Result<_>>()?,
                    privileged,
                    host_network: false,
                    sensitive,
                    devices: vec![],
                };
                ironcell_core::validate::validate_workload_identity(req.user.as_deref(), &req.cap_add)?;
                anyhow::ensure!(!guest_only || (req.placement==PlacementMode::Isolated && req.ports.len()==1 && req.ports[0].protocol=="tcp"),"guest-only requires --placement isolated and exactly one TCP port");
                if guest_only { eprintln!("Guest-only listener requested; no node DNAT or operator setup tunnel is provided."); }
                if req.identity_policy.is_some() {
                    eprintln!("Acknowledged USER compatibility may run as UID 0 inside a dedicated microVM; no automatic privilege fallback.");
                } else if req.user.as_deref().is_none_or(|u| !ironcell_core::validate::numeric_non_root(u)) {
                    eprintln!("New deployments require explicit nonzero numeric --user UID:GID or acknowledged USER compatibility with --placement isolated; legacy exact reapply remains supported.");
                }
                let res = client.deploy_container(&req).await?;
                println!("{}", serde_json::to_string_pretty(&res)?);
                if let Some(error) = res.last_error {
                    anyhow::bail!("{error}");
                }
            }
            ContainerCmd::Start { name } => {
                ironcell_core::validate::validate_container_name(&name)?;
                let result = client.start_container(&name).await.map_err(|error| {
                    let status=error.downcast_ref::<ironcell_client::ApiHttpError>().map(|e|e.status);
                    anyhow::anyhow!(match status {
                        Some(401 | 403) => "container start not authorized",
                        Some(400 | 404 | 405) => "container start rejected or unsupported; no deploy fallback",
                        Some(409) => "container start conflict or unsupported existing object; refresh inventory before another explicit action",
                        Some(429) => "container start rate limited; inspect inventory before another explicit action",
                        _ => "container start result unconfirmed; inspect inventory and ports before another explicit action; no automatic retry",
                    })
                })?;
                println!("{}", serde_json::to_string_pretty(&result)?);
            }
            ContainerCmd::Stop { name } => {
                let res = client.stop_container(&name).await?;
                println!("{}", serde_json::to_string_pretty(&res)?);
            }
            ContainerCmd::Delete { name } => {
                client.delete_container(&name).await?;
                println!("Deleted container '{name}'");
            }
            ContainerCmd::Security { name } => security_observation::execute(&client, &name, cli.json).await?,
            ContainerCmd::Logs { name } => {
                let res = client.container_logs(&name).await?;
                println!("{}", res.logs);
            }
        },
        Cmd::Stack { file, plan: true, .. } => {
            let req = stack::read(&file)?;
            let report = tokio::time::timeout(std::time::Duration::from_secs(30), client.plan_stack(&req))
                .await.map_err(|_| anyhow::anyhow!("stack plan request timed out"))?
                .map_err(|_| anyhow::anyhow!("stack plan request failed; check daemon version, operator credentials, connectivity and manifest size"))?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if report.maintenance_enabled || !report.persistence_healthy || report.entries.iter().any(|e| matches!(e.action, ironcell_core::stack_plan::PlanAction::Conflict | ironcell_core::stack_plan::PlanAction::Unknown)) {
                anyhow::bail!("stack plan has conflicts, unknowns, or admission is blocked");
            }
        }
        Cmd::Stack { file, apply_plan: Some(plan_digest), .. } => {
            let req = stack::read(&file)?;
            anyhow::ensure!((1..=128).contains(&req.containers.len()), "checked apply requires 1 to 128 entries; no deployment sent");
            let body = ironcell_core::stack_plan::CheckedStackApplyRequest { plan_digest, containers: req.containers };
            let report = tokio::time::timeout(std::time::Duration::from_secs(30 * 60), client.apply_checked_stack(&body))
                .await.map_err(|_| anyhow::anyhow!("checked apply timed out; outcome unknown; inspect inventory and obtain a fresh plan before retrying"))?
                .map_err(stack::checked_apply_error)?;
            stack::validate_apply_report(&body, &report)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.complete {
                anyhow::bail!("checked apply incomplete; inspect the reported outcomes and inventory, then obtain a fresh plan");
            }
        }
        Cmd::Catalog { action: CatalogCmd::UptimeKuma { name, host_port, plan, apply_plan } } => {
            use ironcell_core::{catalog::{KumaCatalogApply, KumaCatalogRequest}, stack_plan::{ApplyAction, CheckedStackApply, CheckedStackApplyRequest, PlanAction, StackPlan}};
            let body = KumaCatalogRequest { name, host_port };
            let workload = body.workload().map_err(|_| anyhow::anyhow!("invalid catalog request"))?;
            let expected = ironcell_core::placement::decide_placement(&workload, &[], &ironcell_core::Config::default().placement).cell_name;
            if host_port.is_some() {
                eprintln!("Uptime Kuma's first HTTP setup is unauthenticated. Publish only to a trusted private network; create your app administrator immediately.");
            }
            if plan {
                eprintln!("Fixed Uptime Kuma preset: {} | isolated, 1 vCPU / 1024 MiB | UID:GID 1000:1000 | data:/app/data | sensitive workload. Publication: {}",
                    ironcell_core::catalog::KUMA_IMAGE, host_port.map_or_else(|| "none".into(), |port| format!("{port}:3001/tcp")));
                let report: StackPlan = tokio::time::timeout(std::time::Duration::from_secs(30),
                    client.request_with_response_limit("POST", "/v1/catalog/uptime-kuma/plan", Some(&body), 256 * 1024))
                    .await.map_err(|_| anyhow::anyhow!("catalog plan timed out"))?
                    .map_err(|_| anyhow::anyhow!("catalog plan unavailable; check daemon version and role"))?;
                anyhow::ensure!(report.mode == "live_registered_preview" && !report.live_guest_checked && report.entries.len() == 1
                    && report.entries[0].entry == 1 && report.entries[0].name.as_deref() == Some(&body.name), "invalid catalog plan response");
                println!("{}", serde_json::to_string_pretty(&report)?);
                let entry = &report.entries[0];
                anyhow::ensure!(!report.maintenance_enabled && report.persistence_healthy
                    && report.plan_digest.as_deref().is_some_and(stack::valid_plan_digest)
                    && entry.action == PlanAction::Create && entry.creates_cell == Some(true)
                    && entry.registered_cell.is_none() && entry.registered_state.is_none() && entry.pending_cell.is_none()
                    && entry.proposed_cell.as_deref() == Some(&expected), "catalog requires a fresh isolated cell; retained data recovery is manual");
            } else {
                let plan_digest = apply_plan.expect("catalog mode checked");
                let request = KumaCatalogApply { name: body.name, host_port, plan_digest: plan_digest.clone() };
                let report: CheckedStackApply = tokio::time::timeout(std::time::Duration::from_secs(30 * 60),
                    client.request_with_response_limit("POST", "/v1/catalog/uptime-kuma/apply", Some(&request), 256 * 1024))
                    .await.map_err(|_| anyhow::anyhow!("catalog apply timed out; outcome unknown; inspect inventory, no automatic retry"))?
                    .map_err(stack::checked_apply_error)?;
                stack::validate_apply_report(&CheckedStackApplyRequest { plan_digest, containers: vec![workload] }, &report)?;
                anyhow::ensure!(!report.complete || report.entries[0].action == ApplyAction::Created
                    && report.entries[0].registered_cell.as_deref() == Some(&expected), "invalid catalog receipt; inspect inventory before retrying");
                println!("{}", serde_json::to_string_pretty(&report)?);
                anyhow::ensure!(report.complete, "catalog apply incomplete; inspect retained data and inventory; no automatic retry or rollback");
            }
        }
        Cmd::Stack { .. } => unreachable!("offline and explicit stack modes handled before API construction"),
        Cmd::Config { .. } => unreachable!("offline configuration handled before API construction"),
        Cmd::Ports => {
            let rules = client.list_ports().await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rules)?);
            } else if rules.is_empty() {
                println!("No port forwards configured.");
            } else {
                for r in rules {
                    println!(
                        "{}:{} -> {}:{} (container port {}, cell={}, container={}, active={})",
                        r.protocol, r.host_port, r.target_ip, r.host_port, r.container_port, r.cell_name, r.container_name, r.active
                    );
                }
            }
        }
        Cmd::Audit { limit, page, before } => {
            if page {
                let history = client.audit_page(limit, before.as_deref()).await?;
                println!("{}", serde_json::to_string_pretty(&history)?);
                return Ok(());
            }
            let events = client.audit_events(limit).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&events)?);
            } else {
                for e in events {
                    println!(
                        "{} [{}] {:?} actor={} src={} target={} {}",
                        e.ts.to_rfc3339(),
                        e.action,
                        e.outcome,
                        e.actor,
                        e.source,
                        e.target,
                        e.detail.unwrap_or_default()
                    );
                }
            }
        }
        Cmd::Maintenance { action } => {
            let status = match action {
                MaintenanceCmd::Status => client.maintenance_status().await?,
                MaintenanceCmd::Enable => client.set_maintenance(true).await?,
                MaintenanceCmd::Disable => client.set_maintenance(false).await?,
            };
            println!("{}", serde_json::to_string_pretty(&status)?);
        }
        Cmd::OsUpdate { action } => os_update::execute(&client, action).await?,
        Cmd::Snapshot { action } => match action {
            SnapshotCmd::List { cell } => {
                println!("{}", serde_json::to_string_pretty(&client.list_snapshots(&cell).await?)?);
            }
            SnapshotCmd::Create { cell, id } => {
                println!("{}", serde_json::to_string_pretty(&client.create_snapshot(&cell, &id).await?)?);
            }
            SnapshotCmd::Restore { cell, id, confirm } => {
                if !confirm {
                    anyhow::bail!("restore replaces the current stopped-cell disk; review the snapshot and pass --confirm");
                }
                println!("{}", serde_json::to_string_pretty(&client.restore_snapshot(&cell, &id).await?)?);
            }
            SnapshotCmd::Import {cell,id,expected_sha256,expected_manifest_sha256,confirm} => {
                anyhow::ensure!(confirm,"import publishes a local snapshot only; pass --confirm");
                ironcell_core::validate_cell_name(&cell)?;
                ironcell_core::validate_cell_name(&id)?;
                let valid=|value:&str| value.len()==64 && value.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b));
                anyhow::ensure!(valid(&expected_sha256)&&valid(&expected_manifest_sha256),"both digests must be 64 lowercase hexadecimal characters");
                let response:ironcell_core::management::SnapshotMetadata=client.request("POST",&format!("/v1/cells/{cell}/snapshots/{id}/import"),Some(&serde_json::json!({"expected_sha256":expected_sha256,"expected_manifest_sha256":expected_manifest_sha256}))).await?;
                println!("{}",serde_json::to_string_pretty(&response)?);
            }
            SnapshotCmd::StageImport{..} | SnapshotCmd::Export { .. } | SnapshotCmd::Verify { .. } | SnapshotCmd::Encrypt { .. } | SnapshotCmd::PlanImport { .. } | SnapshotCmd::VerifyEncrypted { .. } => unreachable!("offline backup commands handled before API construction"),
            SnapshotCmd::Delete { cell, id, confirm } => {
                if !confirm {
                    anyhow::bail!("deletion permanently removes this named snapshot; review the snapshot and pass --confirm");
                }
                client.delete_snapshot(&cell, &id).await?;
                println!("{}", serde_json::json!({"deleted": true, "cell_name": cell, "snapshot_id": id}));
            }
        },
        Cmd::Token { action } => match action {
            TokenCmd::Info => {
                let info = std::fs::read_to_string("/run/ironcell/api.info")
                    .unwrap_or_else(|_| "api.info not found (is ironcelld running?)".to_string());
                println!("{info}");
                if let Ok(tok) = std::fs::read_to_string("/etc/ironcell/auth/bootstrap-token") {
                    println!("Bootstrap token: {}", tok.trim());
                } else {
                    println!("Bootstrap token: already removed/rotated (only SHA-256 hash stored).");
                }
            }
            TokenCmd::Rotate => {
                let res = client.rotate_token().await?;
                println!("New token: {}\n{}", res.token, res.note);
            }
            TokenCmd::Issue { label, role, ttl_seconds } => {
                let res = client.issue_credential(&IssueCredentialRequest { label, role: role.into(), ttl_seconds }).await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else {
                    println!("Credential: {} ({})", res.credential.id, res.credential.role);
                    println!("Expires: {}", res.credential.expires_at);
                    println!("Token (shown only once): {}", res.token);
                }
            }
            TokenCmd::List => {
                let credentials = client.list_credentials().await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&credentials)?);
                } else if credentials.is_empty() {
                    println!("No scoped credentials.");
                } else {
                    for item in credentials {
                        println!("{}  {}  {}  expires {}", item.id, item.label, item.role, item.expires_at);
                    }
                }
            }
            TokenCmd::Revoke { id } => {
                client.revoke_credential(id).await?;
                if cli.json {
                    println!("{}", serde_json::json!({"id": id, "revoked": true}));
                } else {
                    println!("Revoked scoped credential {id}");
                }
            }
        },
    }
    Ok(())
}

fn try_read_local_bootstrap_token() -> Option<String> {
    std::fs::read_to_string("/etc/ironcell/auth/bootstrap-token")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn parse_port(spec: &str) -> Result<PortMapping> {
    let (ports_part, proto) = match spec.split_once('/') {
        Some((p, pr)) => (p, pr.to_ascii_lowercase()),
        None => (spec, "tcp".to_string()),
    };
    let (host, container) = ports_part
        .split_once(':')
        .with_context(|| format!("invalid port '{spec}'; expected HOST:CONTAINER[/proto]"))?;
    Ok(PortMapping {
        host_port: host.parse().context("invalid host port")?,
        container_port: container.parse().context("invalid container port")?,
        protocol: proto,
    })
}

fn parse_placement(s: &str) -> PlacementMode {
    if let Some(name) = s.strip_prefix("named:") {
        return PlacementMode::Named(name.to_string());
    }
    match s {
        "shared" => PlacementMode::Shared,
        "isolated" => PlacementMode::Isolated,
        _ => PlacementMode::Auto,
    }
}

fn flag(b: bool) -> &'static str {
    if b { "OK" } else { "MISSING" }
}

#[cfg(test)]
mod audit_cli_tests {
    use super::*;
    #[test]
    fn cursor_requires_paged_export_and_alias_is_supported() {
        assert!(Cli::try_parse_from(["ironcellctl", "audit", "--before", "cursor"]).is_err());
        let cli = Cli::try_parse_from(["ironcellctl", "audit", "--export", "--before", "cursor", "--limit", "12"]).unwrap();
        assert!(matches!(cli.cmd, Cmd::Audit { limit: 12, page: true, before: Some(ref cursor) } if cursor == "cursor"));
        let cli = Cli::try_parse_from(["ironcellctl", "audit"]).unwrap();
        assert!(matches!(cli.cmd, Cmd::Audit { limit: 30, page: false, before: None }));
    }
}

#[cfg(test)]
mod volume_cli_tests {
    use super::*;
    #[test]
    fn guest_only_flag_requires_port(){
        let base=["ironcellctl","container","deploy","--name","x","--image","alpine","--guest-only"];
        assert!(Cli::try_parse_from(base).is_err());
        let cli=Cli::try_parse_from(base.into_iter().chain(["--port","18080:8080","--placement","isolated"])).unwrap();
        assert!(matches!(cli.cmd,Cmd::Container{action:ContainerCmd::Deploy{guest_only:true,..}}));
    }

    #[test]
    fn repeatable_volume_claims_are_parsed_as_container_arguments() {
        let cli = Cli::try_parse_from([
            "ironcellctl", "container", "deploy", "--name", "example", "--image", "alpine",
            "--placement", "isolated", "--volume", "one:/data", "--volume", "two:/app",
        ]).unwrap();
        assert!(matches!(cli.cmd, Cmd::Container { action: ContainerCmd::Deploy { placement, volumes, .. } }
            if placement == "isolated" && volumes == ["one:/data", "two:/app"]));
    }
}

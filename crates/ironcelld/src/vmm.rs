// SPDX-License-Identifier: AGPL-3.0-only
//! Cloud Hypervisor microVM lifecycle manager (strictly QEMU-free).

use crate::network::{create_tap, delete_tap, mac_for_cell, tap_name_for_cell};
use anyhow::{bail, Context, Result};
use ironcell_client::ApiClient;
use ironcell_core::auth::hash_token;
use ironcell_core::{CellInfo, CellState, Config, HostChecks};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::process::Command;
use tracing::{info, warn};

/// Probes host readiness for Cloud Hypervisor microVMs and confirms QEMU is absent.
pub fn probe_host_checks(cfg: &Config) -> HostChecks {
    let kvm_available = Path::new("/dev/kvm").exists();
    let cloud_hypervisor_present = cfg.runtime.cloud_hypervisor_bin.exists();
    let guest_kernel_present = cfg.runtime.guest_kernel.exists();
    let guest_rootfs_present = cfg.runtime.guest_rootfs.exists();
    let firmware_present = cfg.runtime.firmware_path.exists();
    let nftables_present = which_exists("nft");
    let qemu_absent = !["qemu-system-x86_64", "qemu-system-aarch64", "qemu-kvm", "qemu-img"]
        .iter()
        .any(|b| which_exists(b));

    HostChecks {
        kvm_available,
        cloud_hypervisor_present,
        guest_kernel_present,
        guest_rootfs_present,
        firmware_present,
        nftables_present,
        qemu_absent,
    }
}

fn which_exists(bin: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| dir.join(bin).exists())
}

pub fn cell_disk_path(cfg: &Config, name: &str) -> PathBuf {
    cfg.state_dir.join("vms").join(name).join("rootfs.ext4")
}

pub fn cell_log_path(cfg: &Config, name: &str) -> PathBuf {
    cfg.state_dir.join("vms").join(name).join("console.log")
}

pub fn cell_socket_path(cfg: &Config, name: &str) -> PathBuf {
    cfg.runtime.run_dir.join(format!("{name}.sock"))
}

/// Starts a Cloud Hypervisor microVM for the given cell using direct kernel boot.
pub async fn start_microvm(
    cfg: &Config,
    cell: &mut CellInfo,
    guest_token: &str,
) -> Result<()> {
    let checks = probe_host_checks(cfg);
    if !checks.kvm_available {
        bail!(
            "/dev/kvm is unavailable. Enable nested virtualization on the host VM (e.g. -enable-kvm -cpu host)"
        );
    }
    if !checks.cloud_hypervisor_present {
        bail!(
            "Cloud Hypervisor binary missing at {}",
            cfg.runtime.cloud_hypervisor_bin.display()
        );
    }
    if !checks.guest_kernel_present || !checks.guest_rootfs_present {
        bail!(
            "guest kernel ({}) or rootfs ({}) missing",
            cfg.runtime.guest_kernel.display(),
            cfg.runtime.guest_rootfs.display()
        );
    }

    let vm_dir = cfg.state_dir.join("vms").join(&cell.name);
    tokio::fs::create_dir_all(&vm_dir).await?;
    tokio::fs::create_dir_all(&cfg.runtime.run_dir).await?;

    let disk_path = cell_disk_path(cfg, &cell.name);
    if !disk_path.exists() {
        // Clone base guest rootfs image (reflink if supported by btrfs/xfs, falls back to copy).
        let reflink_ok = Command::new("cp")
            .args([
                "--reflink=auto",
                cfg.runtime.guest_rootfs.to_str().unwrap_or_default(),
                disk_path.to_str().unwrap_or_default(),
            ])
            .status()
            .await
            .map(|s| s.success())
            .unwrap_or(false);
        if !reflink_ok {
            tokio::fs::copy(&cfg.runtime.guest_rootfs, &disk_path)
                .await
                .context("copy base guest rootfs")?;
        }
    }

    let guest_ip = cell
        .ip_address
        .clone()
        .context("cell missing allocated guest IP")?;
    let gateway_ip = cfg
        .network
        .bridge_cidr
        .split('/')
        .next()
        .unwrap_or("10.77.0.1");
    let tap = tap_name_for_cell(&cell.name);
    create_tap(&cfg.network, &tap).await?;
    let mac = mac_for_cell(&cell.name);

    let sock = cell_socket_path(cfg, &cell.name);
    if sock.exists() {
        let _ = tokio::fs::remove_file(&sock).await;
    }

    let token_hash = hash_token(guest_token);
    let cmdline = format!(
        "console=ttyS0 root=/dev/vda rw panic=1 ip={guest_ip}::{gateway_ip}:255.255.255.0:{name}:eth0:off ironcell.ip={guest_ip}/24 ironcell.gw={gateway_ip} ironcell.token_hash={token_hash}",
        name = cell.name
    );

    let log_file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(cell_log_path(cfg, &cell.name))
        .context("open VM console log")?;
    let err_file = log_file.try_clone()?;

    let mut cmd = Command::new(&cfg.runtime.cloud_hypervisor_bin);
    cmd.arg("--api-socket")
        .arg(&sock)
        .arg("--kernel")
        .arg(&cfg.runtime.guest_kernel)
        .arg("--cmdline")
        .arg(&cmdline)
        .arg("--disk")
        .arg(format!("path={}", disk_path.display()))
        .arg("--cpus")
        .arg(format!("boot={}", cell.vcpus))
        .arg("--memory")
        .arg(format!("size={}M", cell.memory_mib))
        .arg("--net")
        .arg(format!("tap={tap},mac={mac}"))
        .arg("--serial")
        .arg("file=/dev/null")
        .arg("--console")
        .arg("off")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(log_file))
        .stderr(std::process::Stdio::from(err_file));

    let child = cmd
        .spawn()
        .with_context(|| format!("spawn cloud-hypervisor for cell '{}'", cell.name))?;
    let pid = child.id();
    cell.pid = pid;
    cell.state = CellState::Starting;
    cell.socket_path = sock.display().to_string();
    cell.last_error = None;
    info!(cell = %cell.name, pid = ?pid, ip = %guest_ip, "started Cloud Hypervisor microVM");

    // Wait briefly for guest agent readiness.
    let agent_url = format!("http://{guest_ip}:{}", cfg.runtime.guest_agent_port);
    let client = ApiClient::new(&agent_url, Some(guest_token.to_string()), None, None)?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(cfg.runtime.guest_boot_timeout_secs);
    let mut ready = false;
    while tokio::time::Instant::now() < deadline {
        if client
            .request::<(), serde_json::Value>("GET", "/guest/v1/health", None)
            .await
            .is_ok()
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    if ready {
        cell.state = CellState::Running;
        info!(cell = %cell.name, "guest agent ready");
    } else {
        cell.state = CellState::Degraded;
        cell.last_error = Some(format!(
            "VM spawned (pid={pid:?}) but guest agent did not respond within {}s; inspect {}",
            cfg.runtime.guest_boot_timeout_secs,
            cell_log_path(cfg, &cell.name).display()
        ));
        warn!(cell = %cell.name, "guest agent timed out during boot");
    }

    Ok(())
}

/// Gracefully stops a Cloud Hypervisor microVM via `ch-remote` (fallback SIGTERM).
pub async fn stop_microvm(cfg: &Config, cell: &mut CellInfo) {
    let sock = Path::new(&cell.socket_path);
    if sock.exists() && cfg.runtime.ch_remote_bin.exists() {
        let _ = Command::new(&cfg.runtime.ch_remote_bin)
            .args(["--api-socket", &cell.socket_path, "shutdown"])
            .output()
            .await;
        tokio::time::sleep(Duration::from_millis(600)).await;
    }
    if let Some(pid) = cell.pid {
        let _ = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .output()
            .await;
    }
    let tap = tap_name_for_cell(&cell.name);
    delete_tap(&tap).await;
    let _ = tokio::fs::remove_file(sock).await;
    cell.pid = None;
    cell.state = CellState::Stopped;
}

/// Cleans up per-cell persistent disk directory when deleting a cell.
pub async fn delete_cell_storage(cfg: &Config, name: &str) {
    let vm_dir = cfg.state_dir.join("vms").join(name);
    let _ = tokio::fs::remove_dir_all(vm_dir).await;
}

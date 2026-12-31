// SPDX-License-Identifier: AGPL-3.0-only
//! Cloud Hypervisor microVM lifecycle manager (strictly QEMU-free).

use crate::network::{bind_guest_identity, create_tap, delete_tap, mac_for_cell, tap_name_for_cell};
use anyhow::{bail, Context, Result};
use ironcell_client::ApiClient;
use ironcell_core::auth::hash_token;
use ironcell_core::{CellInfo, CellState, Config, HostChecks, ProcessIdentity};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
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
    allow_disk_initialization: bool,
) -> Result<()> {
    anyhow::ensure!(cell.state != CellState::RecoveryRequired,
        "interrupted VM launch; operator reconciliation required");
    let remap=!cell.guest_variant.is_standard();
    let disk_path=cell_disk_path(cfg,&cell.name);
    if remap {
        anyhow::ensure!(cell.guest_bundle_pin.as_ref().is_some_and(ironcell_core::GuestBundlePin::valid)
            && cell.remap_owner.is_some(),"remap cell lacks exact guest bundle pin");
        // Fresh clone only; an unexpected existing disk is not an owned variant.
        anyhow::ensure!(if allow_disk_initialization {
            matches!(std::fs::symlink_metadata(&disk_path),Err(e) if e.kind()==io::ErrorKind::NotFound)
        } else {std::fs::symlink_metadata(&disk_path).is_ok_and(|m|m.is_file())},
            "remap disk missing, unexpected, or uncertain; refusing reinitialization");
    }
    anyhow::ensure!(allow_disk_initialization || disk_path.is_file(),
        "existing cell disk missing; refusing reinitialization");
    let verified_guest=if remap{crate::guest_assets::verify_for_variant(&cfg.runtime,cell.guest_variant).await?}else{crate::guest_assets::verify_for_spawn(&cfg.runtime).await?};
    if remap {
        anyhow::ensure!(Some(verified_guest.pin()?)==cell.guest_bundle_pin,"remap guest bundle changed; refusing fallback");
    }
    let kernel=verified_guest.kernel();
    let rootfs=verified_guest.rootfs();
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
    verified_guest.unchanged()?;
    let vm_dir = cfg.state_dir.join("vms").join(&cell.name);
    tokio::fs::create_dir_all(&vm_dir).await?;
    tokio::fs::create_dir_all(&cfg.runtime.run_dir).await?;

    if !disk_path.exists() {
        // Recheck at the clone boundary in case an established disk vanished
        // after the caller's initial validation. Never replace retained data.
        anyhow::ensure!(allow_disk_initialization,
            "existing cell disk missing; refusing reinitialization");
        // Only publish a complete image. Never truncate an existing guest disk.
        let tmp = vm_dir.join("rootfs.ext4.new");
        let size = cell.disk_gib.checked_mul(1 << 30).context("disk size overflow")?;
        if size < tokio::fs::metadata(&rootfs).await?.len() {
            bail!("requested disk is smaller than the guest image");
        }
        // A pre-existing incomplete clone is unowned; never overwrite it.
        anyhow::ensure!(
            matches!(std::fs::symlink_metadata(&tmp), Err(ref error) if error.kind() == io::ErrorKind::NotFound),
            "incomplete or uninspectable guest disk clone exists; operator reconciliation required"
        );
        verified_guest.unchanged()?;
        let status = Command::new("cp")
            .arg("--reflink=auto")
            .arg(&rootfs)
            .arg(&tmp)
            .status().await.context("copy base guest rootfs")?;
        if !status.success() {
            bail!("failed to clone guest image ({status})");
        }
        if let Err(error) = verified_guest.unchanged() {
            // This invocation created the clone. Never publish bytes if
            // the verified source bundle changed while copying them.
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(error);
        }
        tokio::fs::OpenOptions::new().write(true).open(&tmp).await?.set_len(size).await?;
        let output = Command::new("resize2fs").arg(&tmp).output().await
            .context("grow guest filesystem")?;
        if !output.status.success() {
            bail!("resize2fs failed: {}", String::from_utf8_lossy(&output.stderr));
        }
        tokio::fs::rename(tmp, &disk_path).await?;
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
    let mac = mac_for_cell(&cell.name);
    let sock = cell_socket_path(cfg, &cell.name);
    anyhow::ensure!(!sock.exists(), "unowned VMM socket; refusing to replace");


    let token_hash = hash_token(guest_token);
    let cmdline = format!(
        "console=ttyS0 root=/dev/vda rw panic=1 rootwait ironcell.port={port} ironcell.ip={guest_ip}/24 ironcell.gw={gateway_ip} ironcell.token_hash={token_hash}",
        port = cfg.runtime.guest_agent_port
    );

    let log_file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(cell_log_path(cfg, &cell.name))
        .context("open VM console log")?;
    let err_file = log_file.try_clone()?;
    verified_guest.unchanged()?;
    create_tap(&cfg.network, &tap, &guest_ip, &mac).await?;
    if let Err(error) = verified_guest.unchanged() {
        let _ = delete_tap(&cfg.network, &tap).await;
        return Err(error);
    }

    let mut cmd = Command::new(&cfg.runtime.cloud_hypervisor_bin);
    cmd.arg("--api-socket")
        .arg(&sock)
        .arg("--kernel")
        .arg(&kernel)
        .arg("--cmdline")
        .arg(&cmdline)
        .arg("--disk")
        .arg(format!("path={},image_type=raw", disk_path.display()))
        .arg("--cpus")
        .arg(format!("boot={}", cell.vcpus))
        .arg("--memory")
        .arg(format!("size={}M", cell.memory_mib))
        .arg("--net")
        .arg(format!("tap={tap},mac={mac}"))
        .arg("--serial")
        .arg(format!("file={}", vm_dir.join("serial.log").display()))
        .arg("--console")
        .arg("off")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(log_file))
        .stderr(std::process::Stdio::from(err_file));

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => {
            let _ = delete_tap(&cfg.network, &tap).await;
            return Err(e).context("spawn cloud-hypervisor");
        }
    };
    let pid = child.id().context("VMM child has no PID")?;
    let identity = match process_identity(pid) {
        Ok(identity) => identity,
        Err(e) => {
            // Tokio owns this child directly; no stored PID lookup is used.
            let _ = child.kill().await;
            let _ = delete_tap(&cfg.network, &tap).await;
            return Err(e).context("capture VMM process identity");
        }
    };
    cell.pid = Some(pid);
    cell.process_identity = Some(identity);
    cell.state = CellState::Starting;
    cell.socket_path = sock.display().to_string();
    cell.last_error = None;
    info!(cell = %cell.name, pid, ip = %guest_ip, "started Cloud Hypervisor microVM");

    // Wait briefly for guest agent readiness.
    let agent_url = format!("http://{guest_ip}:{}", cfg.runtime.guest_agent_port);
    let client = ApiClient::new(&agent_url, Some(guest_token.to_string()), None, None)?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(cfg.runtime.guest_boot_timeout_secs);
    let mut ready = false;
    while tokio::time::Instant::now() < deadline {
        if let Some(status) = child.try_wait()? {
            cell.pid = None;
            cell.process_identity = None;
            let _ = delete_tap(&cfg.network, &tap).await;
            let _ = tokio::fs::remove_file(&sock).await;
            bail!("VMM exited before readiness: {status}");
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if tokio::time::timeout(remaining.min(Duration::from_secs(2)), client
            .request_with_response_limit::<(), serde_json::Value>("GET", "/guest/v1/health", None, 64*1024)).await
            .is_ok_and(|result|result.is_ok_and(|health| if remap {
                health["guest_variant"]=="workload_root_remap_v1" && health["http_echo_remap_profile"]==1
            } else {health["guest_variant"].is_null()}))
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
            "VM spawned (pid={pid}) but guest agent did not respond within {}s; inspect {}",
            cfg.runtime.guest_boot_timeout_secs,
            cell_log_path(cfg, &cell.name).display()
        ));
        warn!(cell = %cell.name, "guest agent timed out during boot");
    }

    Ok(())
}

fn process_identity(pid: u32) -> io::Result<ProcessIdentity> {
    let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim().to_owned();
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    // The comm field may contain spaces and parentheses; field 3 follows the
    // final closing parenthesis, and starttime is field 22.
    let start_ticks = stat.rsplit_once(')').and_then(|(_, tail)| tail.split_whitespace().nth(19))
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid process stat"))?;
    Ok(ProcessIdentity { boot_id, start_ticks })
}

fn open_owned_process(pid: u32, expected: &ProcessIdentity) -> Result<Option<OwnedFd>> {
    anyhow::ensure!(pid > 1 && pid <= i32::MAX as u32, "invalid VMM process ID");
    // Open a stable kernel process handle before checking identity. The
    // signal below always targets that handle, never a recycled numeric PID.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if fd < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) { return Ok(None); }
        return Err(err).context("open VMM pidfd");
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    let observed = match process_identity(pid) {
        Ok(identity) => identity,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).context("verify VMM process identity"),
    };
    anyhow::ensure!(&observed == expected, "persisted VMM process identity does not match; refusing to signal");
    Ok(Some(fd))
}

pub fn recover_process_identity(cfg: &Config, cell: &CellInfo) -> Result<bool> {
    anyhow::ensure!(cell.state != CellState::RecoveryRequired
        && !(cell.state==CellState::Starting && cell.pid.is_none()),
        "interrupted VM launch; operator reconciliation required");
    let Some(pid) = cell.pid else { return Ok(false); };
    let Some(expected) = cell.process_identity.as_ref() else {
        if !Path::new(&format!("/proc/{pid}")).exists() &&
           !cell_socket_path(cfg, &cell.name).exists() { return Ok(false); }
        anyhow::bail!("legacy VMM lacks process identity; operator reconciliation required");
    };
    let current_boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    if current_boot.trim() != expected.boot_id {
        // /run is ephemeral across boot; do not touch an unexpected socket.
        anyhow::ensure!(!cell_socket_path(cfg, &cell.name).exists(), "unexpected socket after reboot");
        return Ok(false);
    }
    match open_owned_process(pid, expected)? {
        Some(fd) => Ok(!pidfd_exited(&fd)?),
        None => {
            anyhow::ensure!(!cell_socket_path(cfg, &cell.name).exists(), "stale VMM socket; reconcile before restart");
            Ok(false)
        }
    }
}

/// Restore anti-spoof rules for a verified VMM surviving daemon restart.
pub async fn restore_cell_network(cfg: &Config, cell: &CellInfo) -> Result<()> {
    anyhow::ensure!(recover_process_identity(cfg, cell)?, "VMM identity no longer verified");
    if !cell.guest_variant.is_standard(){
        let bundle=crate::guest_assets::verify_for_variant(&cfg.runtime,cell.guest_variant).await?;
        anyhow::ensure!(Some(bundle.pin()?)==cell.guest_bundle_pin,"remap guest bundle changed; refusing fallback");
    }
    let tap = tap_name_for_cell(&cell.name);
    let mac = mac_for_cell(&cell.name);
    let ip = cell.ip_address.as_deref().context("missing cell IP")?;
    bind_guest_identity(&cfg.network, &tap, ip, &mac).await
}

fn pidfd_exited(fd: &OwnedFd) -> io::Result<bool> {
    let mut entry = libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    let rc = unsafe { libc::poll(&mut entry, 1, 0) };
    if rc < 0 { return Err(io::Error::last_os_error()); }
    if entry.revents & libc::POLLNVAL != 0 { return Err(io::Error::other("invalid pidfd")); }
    Ok(rc > 0 && entry.revents & (libc::POLLIN | libc::POLLHUP) != 0)
}

fn signal_pidfd(fd: &OwnedFd, signal: libc::c_int) -> io::Result<()> {
    let rc = unsafe { libc::syscall(libc::SYS_pidfd_send_signal, fd.as_raw_fd(), signal, std::ptr::null::<libc::siginfo_t>(), 0) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ESRCH) { return Err(err); }
    }
    Ok(())
}

async fn wait_exited(fd: &OwnedFd, timeout: Duration) -> Result<bool> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if pidfd_exited(fd)? { return Ok(true); }
        if tokio::time::Instant::now() >= deadline { return Ok(false); }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Stop only the VMM whose boot ID/start time was captured at launch. Never
/// remove runtime resources or claim success until the verified process exits.
pub async fn stop_microvm(cfg: &Config, cell: &mut CellInfo) -> Result<()> {
    anyhow::ensure!(cell.state != CellState::RecoveryRequired
        && !(cell.state==CellState::Starting && cell.pid.is_none()),
        "interrupted VM launch; operator reconciliation required");
    let sock = cell_socket_path(cfg, &cell.name);
    anyhow::ensure!(Path::new(&cell.socket_path) == sock, "unexpected VMM socket path");
    if let Some(pid) = cell.pid {
        let expected = cell.process_identity.as_ref().context("legacy VMM lacks process identity; operator reconciliation required")?;
        if let Some(fd) = open_owned_process(pid, expected)? {
            if !pidfd_exited(&fd)? && sock.exists() && cfg.runtime.ch_remote_bin.exists() {
                let mut cmd = Command::new(&cfg.runtime.ch_remote_bin);
                cmd.args(["--api-socket", &cell.socket_path, "shutdown"]).kill_on_drop(true);
                let _ = tokio::time::timeout(Duration::from_secs(3), cmd.output()).await;
            }
            if !wait_exited(&fd, Duration::from_secs(5)).await? {
                signal_pidfd(&fd, libc::SIGTERM)?;
                anyhow::ensure!(wait_exited(&fd, Duration::from_secs(5)).await?, "verified VMM did not exit; operator intervention required");
            }
        }
    } else {
        anyhow::ensure!(!sock.exists(), "unowned VMM socket; refusing cleanup");
        let tap = tap_name_for_cell(&cell.name);
        anyhow::ensure!(!Path::new("/sys/class/net").join(&tap).exists(), "unowned TAP; refusing cleanup");
        cell.state = CellState::Stopped;
        return Ok(());
    }
    let tap = tap_name_for_cell(&cell.name);
    delete_tap(&cfg.network, &tap).await?;
    match tokio::fs::remove_file(&sock).await {
        Ok(()) => {},
        Err(e) if e.kind() == io::ErrorKind::NotFound => {},
        Err(e) => return Err(e).context("remove VMM socket"),
    }
    cell.pid = None;
    cell.process_identity = None;
    cell.last_error = None;
    cell.state = CellState::Stopped;
    Ok(())
}

/// Cleans up per-cell persistent disk directory when deleting a cell.
pub async fn delete_cell_storage(cfg: &Config, name: &str) -> Result<()> {
    let vm_dir = cfg.state_dir.join("vms").join(name);
    match tokio::fs::remove_dir_all(vm_dir).await {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).context("remove cell storage"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn stale_process_identity_is_rejected_without_signaling() {
        let mut child = Command::new("sleep").arg("60").kill_on_drop(true).spawn().unwrap();
        let pid = child.id().unwrap();
        let actual = process_identity(pid).unwrap();
        let mut stale = actual.clone();
        stale.start_ticks = stale.start_ticks.saturating_add(1);
        assert!(open_owned_process(pid, &stale).is_err());
        assert!(child.try_wait().unwrap().is_none());
        let fd = open_owned_process(pid, &actual).unwrap().unwrap();
        assert!(!pidfd_exited(&fd).unwrap());
        signal_pidfd(&fd, libc::SIGTERM).unwrap();
        assert!(wait_exited(&fd, Duration::from_secs(2)).await.unwrap());
        child.wait().await.unwrap();
    }
}

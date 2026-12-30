// SPDX-License-Identifier: AGPL-3.0-only
//! `ironcell-setup` — guided first-boot configurator in the spirit of `archinstall`.
//! Walks the administrator through node identity, API port/TLS exposure,
//! auto-placement limits, declarative config import/export, and service activation.

use anyhow::{Context, Result};
use clap::Parser;
use ironcell_core::Config;
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Parser, Debug)]
#[command(
    name = "ironcell-setup",
    about = "Guided IronCell first-boot setup wizard"
)]
struct Args {
    /// Target config path to write.
    #[arg(long, default_value = "/etc/ironcell/config.toml")]
    config: PathBuf,
    /// Optional declarative TOML config to import non-interactively.
    #[arg(long)]
    import: Option<PathBuf>,
    /// Reconcile API port rules in the default firewalld zone.
    #[arg(long, conflicts_with = "import")]
    sync_firewall: bool,
}

fn main() -> Result<()> {
    let args = Args::parse();
    if args.sync_firewall {
        return sync_firewall(&args.config);
    }

    println!("============================================================");
    println!(
        "  IronCell OS Setup Wizard ({}) — QEMU-Free Hypervisor",
        env!("CARGO_PKG_VERSION")
    );
    println!("  Base: secureblue IoT + Cloud Hypervisor + Podman microVMs");
    println!("============================================================\n");

    if let Some(import_path) = &args.import {
        let cfg = Config::load_from_path(import_path).map_err(anyhow::Error::msg)?;
        write_config(&args.config, &cfg)?;
        println!(
            "Imported declarative config from {} -> {}",
            import_path.display(),
            args.config.display()
        );
        restart_service_if_systemd()?;
        print_connection_hint(&cfg);
        return Ok(());
    }

    print_hardware_preflight();

    let mut cfg = Config::load_or_default(&args.config).map_err(anyhow::Error::msg)?;

    cfg.node_name = prompt_default("1/5 Node hostname/label", &cfg.node_name)?;
    let enable_tcp = prompt_yes_no(
        "2/5 Enable remote HTTPS API listener for host TUI testing?",
        cfg.api.listen_tcp,
    )?;
    cfg.api.listen_tcp = enable_tcp;
    if enable_tcp {
        let current = api_address(&cfg)?;
        let port: u16 = prompt_default("    HTTPS API port", &current.port().to_string())?
            .parse()
            .context("invalid HTTPS API port")?;
        let bind_ip: IpAddr = prompt_default("    Bind address", &current.ip().to_string())?
            .parse()
            .context("invalid HTTPS bind address")?;
        cfg.api.tcp_addr = SocketAddr::new(bind_ip, port).to_string();
    }

    let shared_mem = prompt_default(
        "3/5 Shared microVM RAM (MiB)",
        &cfg.placement.shared_memory_mib.to_string(),
    )?;
    cfg.placement.shared_memory_mib = shared_mem.parse().unwrap_or(1024);

    let max_ctrs = prompt_default(
        "    Max containers per shared microVM before rollover",
        &cfg.placement.shared_max_containers.to_string(),
    )?;
    cfg.placement.shared_max_containers = max_ctrs.parse().unwrap_or(6);

    let auto_fwd = prompt_yes_no(
        "4/5 Enable automatic nftables port forwarding for containers?",
        cfg.network.auto_port_forward,
    )?;
    cfg.network.auto_port_forward = auto_fwd;

    let save = prompt_yes_no(
        &format!("5/5 Write configuration to {}?", args.config.display()),
        true,
    )?;
    if save {
        write_config(&args.config, &cfg)?;
        println!("Saved {}", args.config.display());
        if prompt_yes_no("Start/restart ironcelld.service now?", true)? {
            restart_service_if_systemd()?;
        }
    } else {
        println!("Aborted without modifying {}.", args.config.display());
        return Ok(());
    }

    print_connection_hint(&cfg);
    Ok(())
}

fn print_hardware_preflight() {
    println!("[Preflight Check]");
    let checks = [
        ("/dev/kvm", Path::new("/dev/kvm").exists()),
        (
            "cloud-hypervisor",
            Path::new("/usr/bin/cloud-hypervisor").exists(),
        ),
        (
            "guest vmlinux",
            Path::new("/usr/share/ironcell/guest/vmlinux").exists(),
        ),
        (
            "guest rootfs.ext4",
            Path::new("/usr/share/ironcell/guest/rootfs.ext4").exists(),
        ),
        (
            "hypervisor-fw",
            Path::new("/usr/share/ironcell/firmware/hypervisor-fw").exists(),
        ),
        (
            "no qemu-system-x86_64",
            !Path::new("/usr/bin/qemu-system-x86_64").exists(),
        ),
    ];
    for (label, ok) in checks {
        println!("  [{}] {label}", if ok { "OK" } else { "!!" });
    }
    println!();
}

fn write_config(path: &Path, cfg: &Config) -> Result<()> {
    if cfg.api.listen_tcp {
        api_address(cfg)?;
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let toml_text = cfg.to_toml_pretty().map_err(anyhow::Error::msg)?;
    std::fs::write(path, toml_text).with_context(|| format!("write {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn restart_service_if_systemd() -> Result<()> {
    for (action, unit) in [
        ("enable", "ironcelld.service"),
        ("reload-or-restart", "ironcell-network.service"),
        ("restart", "ironcelld.service"),
    ] {
        let status = Command::new("systemctl")
            .args([action, unit])
            .status()
            .context("configuration saved, failed to run systemctl")?;
        if !status.success() {
            anyhow::bail!("configuration saved, systemctl {action} {unit} failed ({status})");
        }
    }
    println!("ironcelld.service enabled and restarted.");
    Ok(())
}

fn api_address(cfg: &Config) -> Result<SocketAddr> {
    let addr: SocketAddr = cfg
        .api
        .tcp_addr
        .parse()
        .context("expected IP:port or [IPv6]:port")?;
    anyhow::ensure!(addr.port() != 0, "API port must be nonzero");
    Ok(addr)
}

// Keep separate ownership records so a user-supplied rule survives a port change.
// Runtime settings reset on boot, while permanent settings survive firewalld restarts.
fn sync_firewall(path: &Path) -> Result<()> {
    let cfg = Config::load_from_path(path).map_err(anyhow::Error::msg)?;
    let desired = if cfg.api.listen_tcp {
        let addr = api_address(&cfg)?;
        let ip = addr.ip().to_canonical();
        (!ip.is_loopback()).then_some(addr.port())
    } else {
        None
    };
    if !Command::new("systemctl")
        .args(["is-active", "--quiet", "firewalld"])
        .status()?
        .success()
    {
        eprintln!("firewalld inactive, skipping IronCell API port synchronization");
        return Ok(());
    }

    let zone_output = Command::new("firewall-cmd")
        .arg("--get-default-zone")
        .output()?;
    anyhow::ensure!(
        zone_output.status.success(),
        "could not query default firewalld zone"
    );
    let zone = std::str::from_utf8(&zone_output.stdout)?.trim();
    anyhow::ensure!(!zone.is_empty(), "empty firewalld zone");
    let permanent_state = path.with_extension("firewall-permanent");
    let runtime_state = path.with_extension("firewall-runtime");
    let target = desired.map(|port| format!("{zone} {port}"));

    for (state, permanent) in [(&permanent_state, true), (&runtime_state, false)] {
        let previous = match std::fs::read_to_string(state) {
            Ok(value) => Some(value),
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(err) => return Err(err.into()),
        };
        if let Some(old) = &previous {
            if Some(old) != target.as_ref() {
                let (old_zone, old_port) = old.split_once(' ').context("invalid firewall state")?;
                let port: u16 = old_port.parse()?;
                if firewall_rule(old_zone, port, permanent, "query")? {
                    firewall_rule(old_zone, port, permanent, "remove")?;
                }
                std::fs::remove_file(state)?;
            }
        }
        if let (Some(port), Some(rule)) = (desired, &target) {
            if !firewall_rule(zone, port, permanent, "query")? {
                std::fs::write(state, rule)?;
                firewall_rule(zone, port, permanent, "add")?;
            }
        }
    }
    Ok(())
}

fn firewall_rule(zone: &str, port: u16, permanent: bool, action: &str) -> Result<bool> {
    let mut cmd = Command::new("firewall-cmd");
    if permanent {
        cmd.arg("--permanent");
    }
    let result = cmd
        .arg(format!("--zone={zone}"))
        .arg(format!("--{action}-port={port}/tcp"))
        .output()?;
    match result.status.code() {
        Some(0) => Ok(true),
        Some(1) if action == "query" => Ok(false),
        _ => anyhow::bail!(
            "firewalld {action} {zone} {port}/tcp failed: {}",
            String::from_utf8_lossy(&result.stderr)
        ),
    }
}

fn print_connection_hint(cfg: &Config) {
    println!("\n[Next Steps]");
    println!("  Local CLI:  ironcellctl status");
    println!("  Local TUI:  ironcell-tui");
    if cfg.api.listen_tcp {
        println!("\n  Remote TUI/API (from host with forwarded port):");
        if let Ok(info) = std::fs::read_to_string(&cfg.api.info_file) {
            println!("  {}", info.trim());
        }
        println!(
            "  ironcell-tui --api-url https://<VM_IP>:{} --token <TOKEN> --tls-pin <SHA256>",
            cfg.api.tcp_addr.rsplit(':').next().unwrap_or("9443")
        );
        println!(
            "  Bootstrap token file (0600): {}",
            cfg.auth.bootstrap_token_file.display()
        );
    }
}

fn prompt_default(label: &str, default: &str) -> Result<String> {
    print!("{label} [{default}]: ");
    io::stdout().flush()?;
    let mut buf = String::new();
    io::stdin().read_line(&mut buf)?;
    let trimmed = buf.trim();
    if trimmed.is_empty() {
        Ok(default.to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

fn prompt_yes_no(label: &str, default_yes: bool) -> Result<bool> {
    let hint = if default_yes { "Y/n" } else { "y/N" };
    print!("{label} [{hint}]: ");
    io::stdout().flush()?;
    let mut buf = String::new();
    io::stdin().read_line(&mut buf)?;
    match buf.trim().to_ascii_lowercase().as_str() {
        "" => Ok(default_yes),
        "y" | "yes" => Ok(true),
        "n" | "no" => Ok(false),
        _ => Ok(default_yes),
    }
}

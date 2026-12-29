// SPDX-License-Identifier: AGPL-3.0-only
//! `ironcell-setup` — guided first-boot configurator in the spirit of `archinstall`.
//! Walks the administrator through node identity, API port/TLS exposure,
//! auto-placement limits, declarative config import/export, and service activation.

use anyhow::{Context, Result};
use clap::Parser;
use ironcell_core::{Config, DEFAULT_API_PORT};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Parser, Debug)]
#[command(name = "ironcell-setup", about = "Guided IronCell first-boot setup wizard")]
struct Args {
    /// Target config path to write.
    #[arg(long, default_value = "/etc/ironcell/config.toml")]
    config: PathBuf,
    /// Optional declarative TOML config to import non-interactively.
    #[arg(long)]
    import: Option<PathBuf>,
}

fn main() -> Result<()> {
    let args = Args::parse();

    println!("============================================================");
    println!("  IronCell OS Setup Wizard (alpha) — QEMU-Free Hypervisor");
    println!("  Base: secureblue IoT + Cloud Hypervisor + Podman microVMs");
    println!("============================================================\n");

    if let Some(import_path) = &args.import {
        let cfg = Config::load_from_path(import_path).map_err(anyhow::Error::msg)?;
        write_config(&args.config, &cfg)?;
        println!("Imported declarative config from {} -> {}", import_path.display(), args.config.display());
        restart_service_if_systemd()?;
        print_connection_hint(&cfg);
        return Ok(());
    }

    print_hardware_preflight();

    let mut cfg = Config::load_or_default(&args.config).map_err(anyhow::Error::msg)?;

    cfg.node_name = prompt_default("1/5 Node hostname/label", &cfg.node_name)?;
    let enable_tcp = prompt_yes_no("2/5 Enable remote HTTPS API listener for host TUI testing?", cfg.api.listen_tcp)?;
    cfg.api.listen_tcp = enable_tcp;
    if enable_tcp {
        let port_str = prompt_default("    HTTPS API port (non-standard recommended)", &DEFAULT_API_PORT.to_string())?;
        let port: u16 = port_str.parse().unwrap_or(DEFAULT_API_PORT);
        let bind_ip = prompt_default("    Bind address", "0.0.0.0")?;
        cfg.api.tcp_addr = format!("{bind_ip}:{port}");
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
        ("cloud-hypervisor", Path::new("/usr/bin/cloud-hypervisor").exists()),
        ("guest vmlinux", Path::new("/usr/share/ironcell/guest/vmlinux").exists()),
        ("guest rootfs.ext4", Path::new("/usr/share/ironcell/guest/rootfs.ext4").exists()),
        ("hypervisor-fw", Path::new("/usr/share/ironcell/firmware/hypervisor-fw").exists()),
        ("no qemu-system-x86_64", !Path::new("/usr/bin/qemu-system-x86_64").exists()),
    ];
    for (label, ok) in checks {
        println!("  [{}] {label}", if ok { "OK" } else { "!!" });
    }
    println!();
}

fn write_config(path: &Path, cfg: &Config) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let toml_text = cfg.to_toml_pretty().map_err(anyhow::Error::msg)?;
    std::fs::write(path, toml_text)
        .with_context(|| format!("write {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn restart_service_if_systemd() -> Result<()> {
    for action in ["enable", "restart"] {
        let status = Command::new("systemctl")
            .args([action, "ironcelld.service"])
            .status()
            .context("configuration saved, failed to run systemctl")?;
        if !status.success() {
            anyhow::bail!("configuration saved, systemctl {action} failed ({status})");
        }
    }
    println!("ironcelld.service enabled and restarted.");
    Ok(())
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
        println!("  ironcell-tui --api-url https://<VM_IP>:{} --token <TOKEN> --tls-pin <SHA256>", cfg.api.tcp_addr.rsplit(':').next().unwrap_or("9443"));
        println!("  Bootstrap token file (0600): {}", cfg.auth.bootstrap_token_file.display());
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

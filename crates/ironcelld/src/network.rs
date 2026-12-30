// SPDX-License-Identifier: AGPL-3.0-only
//! Host bridge, TAP device management, and nftables DNAT auto-port-forwarding.
//! Every command uses explicit argv arrays (no shell interpolation).

use anyhow::{bail, Context, Result};
use ironcell_core::{NetworkConfig, PortForwardRule};
use std::collections::BTreeSet;
use tokio::process::Command;
use tracing::info;

/// Allocates the first unused guest IP from the configured /24 pool.
pub fn allocate_guest_ip(cfg: &NetworkConfig, used_ips: &BTreeSet<String>) -> Result<String> {
    for octet in cfg.dhcp_start_octet..=cfg.dhcp_end_octet {
        let ip = format!("{}.{octet}", cfg.subnet_prefix);
        if !used_ips.contains(&ip) {
            return Ok(ip);
        }
    }
    bail!(
        "no free guest IPs left in {}.{}..={}",
        cfg.subnet_prefix,
        cfg.dhcp_start_octet,
        cfg.dhcp_end_octet
    )
}

/// Generates a deterministic, locally-administered unicast MAC address for a cell.
pub fn mac_for_cell(name: &str) -> String {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(name.as_bytes());
    format!(
        "02:49:43:{:02x}:{:02x}:{:02x}",
        h[0], h[1], h[2]
    )
}

/// Derives a valid Linux TAP interface name (<= 15 chars).
pub fn tap_name_for_cell(name: &str) -> String {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(name.as_bytes());
    format!("irtap-{:02x}{:02x}{:02x}{:02x}", h[0], h[1], h[2], h[3])
}

/// Ensures the host bridge and dedicated nftables table exist (best effort).
pub async fn ensure_bridge_and_nft(cfg: &NetworkConfig) -> Result<()> {
    let link_check = Command::new("ip")
        .args(["link", "show", &cfg.bridge_name])
        .output()
        .await;
    let bridge_exists = link_check.map(|o| o.status.success()).unwrap_or(false);
    if !bridge_exists {
        run_checked("ip", &["link", "add", "name", &cfg.bridge_name, "type", "bridge"]).await?;
        run_checked("ip", &["addr", "add", &cfg.bridge_cidr, "dev", &cfg.bridge_name]).await?;
        run_checked("ip", &["link", "set", &cfg.bridge_name, "up"]).await?;
        info!(bridge = %cfg.bridge_name, cidr = %cfg.bridge_cidr, "created IronCell bridge");
    }

    // Enable IPv4 forwarding so microVMs can reach registries and DNAT forwards work.
    let _ = tokio::fs::write("/proc/sys/net/ipv4/ip_forward", b"1\n").await;

    let nft_rules = format!(
        "add table inet {t}\n\
         add chain inet {t} prerouting {{ type nat hook prerouting priority dstnat; policy accept; }}\n\
         add chain inet {t} postrouting {{ type nat hook postrouting priority srcnat; policy accept; }}\n\
         add chain inet {t} forward {{ type filter hook forward priority filter; policy accept; }}\n",
        t = cfg.nft_table
    );
    let mut child = Command::new("nft")
        .arg("-f")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .spawn()
        .context("spawn nft")?;
    if let Some(mut stdin) = child.stdin.take() {
        use tokio::io::AsyncWriteExt;
        stdin.write_all(nft_rules.as_bytes()).await?;
    }
    let status = child.wait().await?;
    if !status.success() {
        bail!("nft base table initialization failed with status {status}");
    }

    // Ensure masquerading for outbound traffic from the guest subnet.
    let subnet_cidr = format!("{}.0/24", cfg.subnet_prefix);
    let masq_check = Command::new("nft")
        .args(["list", "chain", "inet", &cfg.nft_table, "postrouting"])
        .output()
        .await;
    let already_masq = masq_check
        .map(|o| String::from_utf8_lossy(&o.stdout).contains(&subnet_cidr))
        .unwrap_or(false);
    if !already_masq {
        let _ = run_checked(
            "nft",
            &[
                "add",
                "rule",
                "inet",
                &cfg.nft_table,
                "postrouting",
                "ip",
                "saddr",
                &subnet_cidr,
                "oifname",
                "!=",
                &cfg.bridge_name,
                "masquerade",
            ],
        )
        .await;
    }

    Ok(())
}

pub async fn create_tap(cfg: &NetworkConfig, tap: &str) -> Result<()> {
    let exists = Command::new("ip")
        .args(["link", "show", tap])
        .output()
        .await
        .map(|o| o.status.success())
        .unwrap_or(false);
    if exists { bail!("TAP already exists; refusing to reuse unowned interface"); }
    run_checked("ip", &["tuntap", "add", "dev", tap, "mode", "tap"]).await?;
    let setup = async {
        run_checked("ip", &["link", "set", tap, "master", &cfg.bridge_name]).await?;
        run_checked("ip", &["link", "set", tap, "up"]).await
    }.await;
    if setup.is_err() { let _ = delete_tap(tap).await; }
    setup
}

pub async fn delete_tap(tap: &str) -> Result<()> {
    let out = Command::new("ip").args(["link", "show", tap]).output().await
        .context("inspect TAP before removal")?;
    if !out.status.success() {
        // Interface lookup returns a nonzero status if the device is absent.
        // Confirm by checking the kernel interface directory rather than
        // masking permission or other ip command errors.
        if !std::path::Path::new("/sys/class/net").join(tap).exists() { return Ok(()); }
        bail!("could not inspect existing TAP: {}", String::from_utf8_lossy(&out.stderr));
    }
    run_checked("ip", &["link", "delete", tap]).await
}

/// Applies nftables DNAT + forward rules for a container port forward.
pub async fn apply_port_forward(cfg: &NetworkConfig, rule: &PortForwardRule) -> Result<()> {
    if !cfg.auto_port_forward {
        return Ok(());
    }
    let comment = format!(
        "ic:{}:{}:{}:{}",
        rule.cell_name, rule.container_name, rule.protocol, rule.host_port
    );
    let target = format!("{}:{}", rule.target_ip, rule.container_port);

    let mut dnat_args = vec![
        "add",
        "rule",
        "inet",
        &cfg.nft_table,
        "prerouting",
    ];
    let ext = cfg.external_interface.trim();
    if !ext.is_empty() {
        dnat_args.extend(["iifname", ext]);
    }
    let host_port_s = rule.host_port.to_string();
    let comment_arg = format!("\"{comment}\"");
    dnat_args.extend([
        &rule.protocol,
        "dport",
        &host_port_s,
        "dnat",
        "ip",
        "to",
        &target,
        "comment",
        &comment_arg,
    ]);
    run_checked("nft", &dnat_args).await?;

    let container_port_s = rule.container_port.to_string();
    run_checked(
        "nft",
        &[
            "add",
            "rule",
            "inet",
            &cfg.nft_table,
            "forward",
            "ip",
            "daddr",
            &rule.target_ip,
            &rule.protocol,
            "dport",
            &container_port_s,
            "accept",
            "comment",
            &comment_arg,
        ],
    )
    .await?;
    Ok(())
}

/// Removes nftables rules tagged with the container/cell comment handle.
pub async fn remove_port_forward(cfg: &NetworkConfig, rule: &PortForwardRule) {
    let needle = format!(
        "ic:{}:{}:{}:{}",
        rule.cell_name, rule.container_name, rule.protocol, rule.host_port
    );
    for chain in ["prerouting", "forward"] {
        let Ok(out) = Command::new("nft")
            .args(["-a", "list", "chain", "inet", &cfg.nft_table, chain])
            .output()
            .await
        else {
            continue;
        };
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if line.contains(&needle) {
                if let Some(handle) = line.split("# handle ").nth(1).map(str::trim) {
                    let _ = run_checked(
                        "nft",
                        &["delete", "rule", "inet", &cfg.nft_table, chain, "handle", handle],
                    )
                    .await;
                }
            }
        }
    }
}

async fn run_checked(bin: &str, args: &[&str]) -> Result<()> {
    let output = Command::new(bin)
        .args(args)
        .output()
        .await
        .with_context(|| format!("failed to spawn {bin} {args:?}"))?;
    if !output.status.success() {
        bail!(
            "{bin} {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

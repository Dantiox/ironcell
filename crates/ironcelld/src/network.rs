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
    validate_network(cfg)?;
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

fn valid_ifname(name: &str) -> bool {
    !name.is_empty() && name.len() <= 15 && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn validate_network(cfg: &NetworkConfig) -> Result<()> {
    anyhow::ensure!(valid_ifname(&cfg.bridge_name), "invalid bridge interface name");
    anyhow::ensure!(cfg.external_interface.is_empty() || (valid_ifname(&cfg.external_interface) &&
        cfg.external_interface != cfg.bridge_name), "invalid external interface name");
    anyhow::ensure!(!cfg.nft_table.is_empty() && cfg.nft_table.len() <= 64 &&
        cfg.nft_table.as_bytes()[0].is_ascii_alphabetic() &&
        cfg.nft_table.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'), "invalid nft table name");
    let base: std::net::Ipv4Addr = format!("{}.0", cfg.subnet_prefix).parse().context("invalid guest subnet")?;
    let (gateway, prefix) = cfg.bridge_cidr.split_once('/').context("bridge requires /24 CIDR")?;
    let gateway: std::net::Ipv4Addr = gateway.parse().context("invalid guest gateway")?;
    anyhow::ensure!(prefix == "24" && gateway.octets()[..3] == base.octets()[..3],
        "bridge CIDR must match the configured guest /24");
    let octet = gateway.octets()[3];
    anyhow::ensure!(octet != 0 && octet != 255 && cfg.dhcp_start_octet > 0 &&
        cfg.dhcp_end_octet < 255 && cfg.dhcp_start_octet <= cfg.dhcp_end_octet &&
        !(cfg.dhcp_start_octet..=cfg.dhcp_end_octet).contains(&octet), "invalid guest address range");
    Ok(())
}

fn base_rules(cfg: &NetworkConfig, replace: bool) -> Result<String> {
    validate_network(cfg)?;
    let t = &cfg.nft_table;
    let bridge = &cfg.bridge_name;
    let subnet = format!("{}.0/24", cfg.subnet_prefix);
    let mut script = if replace { format!("delete table inet {t}\n") } else { String::new() };
    script.push_str(&format!(r#"add table inet {t}
add chain inet {t} prerouting {{ type nat hook prerouting priority dstnat; policy accept; }}
add chain inet {t} postrouting {{ type nat hook postrouting priority srcnat; policy accept; }}
add chain inet {t} input {{ type filter hook input priority filter; policy accept; }}
add chain inet {t} forward {{ type filter hook forward priority filter; policy accept; }}
add chain inet {t} published
add rule inet {t} input iifname "{bridge}" ct state established,related accept
add rule inet {t} input iifname "{bridge}" drop
add rule inet {t} forward iifname "{bridge}" oifname "{bridge}" drop
add rule inet {t} forward iifname "{bridge}" meta nfproto != ipv4 drop
add rule inet {t} forward oifname "{bridge}" meta nfproto != ipv4 drop
add rule inet {t} forward iifname "{bridge}" ct state invalid drop
add rule inet {t} forward oifname "{bridge}" ct state invalid drop
add rule inet {t} forward iifname "{bridge}" ip saddr != {subnet} drop
add rule inet {t} forward oifname "{bridge}" ct state established,related accept
add rule inet {t} forward oifname "{bridge}" jump published
add rule inet {t} forward oifname "{bridge}" drop
add rule inet {t} postrouting iifname "{bridge}" ip saddr {subnet} oifname != "{bridge}" masquerade
"#));
    Ok(script)
}

async fn nft_batch(script: &str) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    let mut child = Command::new("nft").args(["-f", "-"])
        .stdin(std::process::Stdio::piped()).stderr(std::process::Stdio::inherit())
        .kill_on_drop(true).spawn().context("spawn nft")?;
    child.stdin.take().context("nft stdin unavailable")?.write_all(script.as_bytes()).await?;
    let status = child.wait().await?;
    anyhow::ensure!(status.success(), "nft atomic batch failed: {status}");
    Ok(())
}

/// The daemon exclusively owns its configured nft table. A restart installs a
/// closed baseline; publishing is not inferred from stale persisted records.
pub async fn ensure_bridge_and_nft(cfg: &NetworkConfig) -> Result<()> {
    validate_network(cfg)?;
    let link_check = Command::new("ip").args(["link", "show", &cfg.bridge_name]).output().await
        .context("inspect configured bridge")?;
    if !link_check.status.success() {
        run_checked("ip", &["link", "add", "name", &cfg.bridge_name, "type", "bridge"]).await?;
    }
    let detail = Command::new("ip").args(["-j", "-d", "link", "show", &cfg.bridge_name])
        .output().await.context("inspect bridge type")?;
    let links: serde_json::Value = serde_json::from_slice(&detail.stdout).context("decode bridge type")?;
    anyhow::ensure!(detail.status.success() && links[0]["linkinfo"]["info_kind"] == "bridge",
        "configured interface is not a Linux bridge");
    run_checked("ip", &["addr", "replace", &cfg.bridge_cidr, "dev", &cfg.bridge_name]).await?;
    // Install policy before bringing the bridge up or enabling forwarding.
    let listing = Command::new("nft").args(["list", "tables"]).output().await.context("inspect nft table inventory")?;
    anyhow::ensure!(listing.status.success(), "unable to inspect nft table inventory");
    let expected = format!("table inet {}", cfg.nft_table);
    let replace = String::from_utf8_lossy(&listing.stdout).lines().any(|line| line.trim() == expected);
    nft_batch(&base_rules(cfg, replace)?).await?;
    run_checked("ip", &["link", "set", &cfg.bridge_name, "up"]).await?;
    tokio::fs::write("/proc/sys/net/ipv4/ip_forward", b"1\n").await.context("enable IPv4 forwarding")?;
    info!(bridge = %cfg.bridge_name, "configured isolated IronCell network");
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
        // Isolated bridge ports cannot forward directly to other isolated
        // ports; routed traffic is separately filtered by the inet chain.
        run_checked("bridge", &["link", "set", "dev", tap, "isolated", "on"]).await?;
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
        let all = Command::new("ip").args(["-j", "link", "show"]).output().await?;
        anyhow::ensure!(all.status.success(), "cannot inspect network interfaces");
        let links: Vec<serde_json::Value> = serde_json::from_slice(&all.stdout)?;
        if !links.iter().any(|link| link["ifname"] == tap) { return Ok(()); }
        bail!("could not inspect existing TAP: {}", String::from_utf8_lossy(&out.stderr));
    }
    run_checked("ip", &["link", "delete", tap]).await
}

fn port_rules(cfg: &NetworkConfig, rule: &PortForwardRule) -> Result<String> {
    validate_network(cfg)?;
    ironcell_core::validate::validate_cell_name(&rule.cell_name)?;
    ironcell_core::validate::validate_container_name(&rule.container_name)?;
    let ip: std::net::Ipv4Addr = rule.target_ip.parse().context("invalid target guest IP")?;
    let network: std::net::Ipv4Addr = format!("{}.0", cfg.subnet_prefix).parse()?;
    anyhow::ensure!(ip.octets()[..3] == network.octets()[..3], "port target outside managed guest subnet");
    anyhow::ensure!(rule.host_port > 0 && rule.container_port > 0 && matches!(rule.protocol.as_str(), "tcp" | "udp"),
        "invalid port forward");
    let t = &cfg.nft_table;
    let comment = format!("ic:{}:{}:{}:{}", rule.cell_name, rule.container_name, rule.protocol, rule.host_port);
    let iface = if cfg.external_interface.is_empty() {
        format!(r#"iifname != "{}""#, cfg.bridge_name)
    } else {
        format!(r#"iifname "{}""#, cfg.external_interface)
    };
    Ok(format!(r#"add rule inet {t} prerouting {iface} fib daddr type local {proto} dport {host} dnat ip to {ip}:{guest} comment "{comment}"
add rule inet {t} published ct status dnat ip daddr {ip} {proto} dport {guest} ct original proto-dst {host} accept comment "{comment}"
"#, proto=rule.protocol, host=rule.host_port, guest=rule.container_port))
}

/// Install both rules in one nft transaction (no partial DNAT publication).
pub async fn apply_port_forward(cfg: &NetworkConfig, rule: &PortForwardRule) -> Result<()> {
    anyhow::ensure!(cfg.auto_port_forward, "automatic port forwarding is disabled");
    nft_batch(&port_rules(cfg, rule)?).await
}

/// Atomically remove exactly matching rules, not substring matches.
pub async fn remove_port_forward(cfg: &NetworkConfig, rule: &PortForwardRule) -> Result<()> {
    validate_network(cfg)?;
    ironcell_core::validate::validate_cell_name(&rule.cell_name)?;
    ironcell_core::validate::validate_container_name(&rule.container_name)?;
    let needle = format!(r#"comment "ic:{}:{}:{}:{}""#, rule.cell_name, rule.container_name, rule.protocol, rule.host_port);
    let mut script = String::new();
    for chain in ["prerouting", "published"] {
        let out = Command::new("nft").args(["-a", "list", "chain", "inet", &cfg.nft_table, chain])
            .output().await.context("read IronCell firewall rules")?;
        anyhow::ensure!(out.status.success(), "cannot inspect managed firewall chain {chain}");
        for line in String::from_utf8_lossy(&out.stdout).lines().filter(|line| line.contains(&needle)) {
            let handle: u64 = line.split("# handle ").nth(1).context("missing nft handle")?.trim().parse()?;
            script.push_str(&format!("delete rule inet {} {chain} handle {handle}\n", cfg.nft_table));
        }
    }
    if !script.is_empty() { nft_batch(&script).await?; }
    Ok(())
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


#[cfg(test)]
mod tests {
    use super::*;
    /// Real nftables and packet-path test. Never execute in the host network
    /// namespace: caller must create a new unprivileged user+network namespace
    /// and supply the outer network namespace identifier as an explicit guard.
    #[tokio::test]
    #[ignore = "requires explicit disposable network namespace; use scripts/test-network-namespace.sh"]
    async fn real_network_namespace_policy() {
        let outer = std::env::var("IRONCELL_OUTER_NETNS").expect("missing outer namespace guard");
        let namespace = std::fs::read_link("/proc/self/ns/net").unwrap();
        assert_ne!(namespace.to_string_lossy(), outer);
        assert!(unsafe { libc::geteuid() } == 0);
        let cfg = NetworkConfig {
            bridge_name: "icbrtest".into(),
            nft_table: "ic_test".into(),
            external_interface: "icext".into(),
            ..NetworkConfig::default()
        };
        // Prove the transaction only replaces the designated table.
        run_checked("nft", &["add", "table", "inet", "unrelated_test"]).await.unwrap();
        ensure_bridge_and_nft(&cfg).await.unwrap();
        ensure_bridge_and_nft(&cfg).await.unwrap();
        run_checked("nft", &["list", "table", "inet", "unrelated_test"]).await.unwrap();
        let rule = PortForwardRule {
            host_port: 18080, container_port: 18080, protocol: "tcp".into(),
            cell_name: "test".into(), container_name: "service".into(), target_ip: "10.77.0.10".into(), active: false,
        };
        apply_port_forward(&cfg, &rule).await.unwrap();
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/network-packet-fixture.sh");
        let result = Command::new("bash").arg(fixture).status().await.unwrap();
        assert!(result.success(), "real packet-path checks failed");
        remove_port_forward(&cfg, &rule).await.unwrap();
        let out = Command::new("nft").args(["list", "table", "inet", "ic_test"]).output().await.unwrap();
        assert!(out.status.success());
        assert!(!String::from_utf8_lossy(&out.stdout).contains("ic:test:service"));
    }

    #[test]
    fn firewall_baseline_does_not_remove_other_tables() {
        let cfg = NetworkConfig::default();
        let script = base_rules(&cfg, true).unwrap();
        assert!(script.starts_with("delete table inet ironcell\n"));
        assert!(!script.contains("flush ruleset"));
        assert!(script.contains(r#"iifname "irbr0" oifname "irbr0" drop"#));
        assert!(script.contains(r#"iifname "irbr0" drop"#));
        assert!(script.contains(r#"oifname "irbr0" jump published"#));
        assert!(script.contains(r#"oifname "irbr0" drop"#));
    }

    #[test]
    fn published_rule_requires_local_destination_and_original_port() {
        let mut cfg = NetworkConfig::default();
        cfg.external_interface = "eth0".into();
        let mut rule = PortForwardRule {
            host_port: 8080, container_port: 80, protocol: "tcp".into(),
            cell_name: "test".into(), target_ip: "10.77.0.10".into(), container_name: "workload".into(), active: false,
        };
        let script = port_rules(&cfg, &rule).unwrap();
        assert!(script.contains(r#"iifname "eth0" fib daddr type local tcp dport 8080"#));
        assert!(script.contains("ct status dnat ip daddr 10.77.0.10 tcp dport 80 ct original proto-dst 8080"));
        rule.target_ip = "192.0.2.1".into();
        assert!(port_rules(&cfg, &rule).is_err());
    }

    #[test]
    fn invalid_network_configuration_does_not_generate_commands() {
        let mut cfg = NetworkConfig::default();
        cfg.nft_table = "bad;flush ruleset".into();
        assert!(base_rules(&cfg, false).is_err());
        cfg = NetworkConfig::default();
        cfg.dhcp_start_octet = 1;
        assert!(allocate_guest_ip(&cfg, &BTreeSet::new()).is_err());
    }
}

// SPDX-License-Identifier: AGPL-3.0-only
//! Host bridge, TAP device management, and nftables DNAT auto-port-forwarding.
//! Every command uses explicit argv arrays (no shell interpolation).

use anyhow::{bail, Context, Result};
use ironcell_core::{EgressPolicy, NetworkConfig, PortForwardRule};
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

// Conservative fixed IPv4 special-use ranges. Some individually globally
// reachable exceptions within these aggregates are deliberately denied.
const NON_PUBLIC_IPV4: &str = "0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4";

fn base_rules(cfg: &NetworkConfig, replace: bool, replace_bridge: bool) -> Result<String> {
    validate_network(cfg)?;
    let t = &cfg.nft_table;
    let bridge = &cfg.bridge_name;
    let subnet = format!("{}.0/24", cfg.subnet_prefix);
    let mut script = if replace { format!("delete table inet {t}\n") } else { String::new() };
    if replace_bridge {
        script.push_str(&format!("delete table bridge {t}\n"));
    }
    let egress = match cfg.egress_policy {
        EgressPolicy::Unrestricted => String::new(),
        EgressPolicy::InternetOnly => format!(r#"add rule inet {t} forward iifname "{bridge}" ct direction reply ct status dnat jump published_reply
add rule inet {t} forward iifname "{bridge}" ct direction reply ct status dnat counter drop
add rule inet {t} forward iifname "{bridge}" ct direction original ct original ip daddr {{ {NON_PUBLIC_IPV4} }} counter drop
add rule inet {t} forward iifname "{bridge}" ip daddr {{ {NON_PUBLIC_IPV4} }} counter drop
add rule inet {t} forward iifname "{bridge}" fib daddr type != unicast counter drop
"#),
    };
    script.push_str(&format!(r#"add table bridge {t}
add chain bridge {t} prerouting {{ type filter hook prerouting priority -300; policy accept; }}
add chain bridge {t} cell_ingress
add rule bridge {t} prerouting meta ibrname "{bridge}" jump cell_ingress
add rule bridge {t} prerouting meta ibrname "{bridge}" counter drop
add table inet {t}
add chain inet {t} prerouting {{ type nat hook prerouting priority dstnat; policy accept; }}
add chain inet {t} postrouting {{ type nat hook postrouting priority srcnat; policy accept; }}
add chain inet {t} input {{ type filter hook input priority filter; policy accept; }}
add chain inet {t} forward {{ type filter hook forward priority filter; policy accept; }}
add chain inet {t} published
add chain inet {t} published_reply
add rule inet {t} input iifname "{bridge}" ct state established,related accept
add rule inet {t} input iifname "{bridge}" drop
add rule inet {t} forward iifname "{bridge}" oifname "{bridge}" drop
add rule inet {t} forward iifname "{bridge}" meta nfproto != ipv4 drop
add rule inet {t} forward oifname "{bridge}" meta nfproto != ipv4 drop
add rule inet {t} forward iifname "{bridge}" ct state invalid drop
add rule inet {t} forward oifname "{bridge}" ct state invalid drop
add rule inet {t} forward iifname "{bridge}" ip saddr != {subnet} drop
{egress}add rule inet {t} forward oifname "{bridge}" ct status dnat jump published
add rule inet {t} forward oifname "{bridge}" ct status dnat drop
add rule inet {t} forward oifname "{bridge}" ct state established,related accept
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
    let write = match child.stdin.take() {
        Some(mut stdin) => stdin.write_all(script.as_bytes()).await.context("write nft batch"),
        None => Err(anyhow::anyhow!("nft stdin unavailable")),
    };
    if let Err(error) = write {
        // Reap the child before a serialized port mutation releases its
        // lock. A pipe error must not leave a late process racing cleanup.
        let _ = child.kill().await;
        let _ = child.wait().await;
        return Err(error);
    }
    let status = child.wait().await?;
    anyhow::ensure!(status.success(), "nft atomic batch failed: {status}");
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
struct BridgeMac {
    ifindex: u64,
    address: String,
}

fn parsed_mac(value: &str) -> Option<[u8; 6]> {
    let parts: Vec<_> = value.split(':').collect();
    if parts.len() != 6 || parts.iter().any(|part| part.len() != 2 || !part.bytes().all(|c| c.is_ascii_hexdigit())) {
        return None;
    }
    let mut bytes = [0; 6];
    for (out, part) in bytes.iter_mut().zip(parts) { *out = u8::from_str_radix(part, 16).ok()?; }
    Some(bytes)
}

fn link_inventory(raw: &[u8]) -> Result<Vec<serde_json::Value>> {
    anyhow::ensure!(raw.len() <= 4 * 1024 * 1024, "network link inventory is too large");
    let links: Vec<serde_json::Value> = serde_json::from_slice(raw).context("decode network link inventory")?;
    let mut names = BTreeSet::new();
    let mut indices = BTreeSet::new();
    for link in &links {
        let name = link["ifname"].as_str().context("missing network link name")?;
        let index = link["ifindex"].as_u64().context("missing network link index")?;
        anyhow::ensure!(index > 0 && names.insert(name) && indices.insert(index), "ambiguous network link inventory");
    }
    Ok(links)
}

fn bridge_mac_candidate(bridge: &str, links: &[serde_json::Value], known_taps: &BTreeSet<String>) -> Result<BridgeMac> {
    let link = links.iter().find(|link| link["ifname"] == bridge).context("configured bridge missing")?;
    anyhow::ensure!(link["linkinfo"]["info_kind"] == "bridge" && link["link_type"] == "ether" && link["master"].is_null(),
        "configured interface is not an independent Ethernet bridge");
    let mac = link["address"].as_str().and_then(parsed_mac).context("invalid bridge MAC")?;
    anyhow::ensure!(mac != [0; 6] && mac[0] & 1 == 0 && mac[..3] != [0x02, 0x49, 0x43],
        "bridge MAC is not a valid unicast address distinct from reserved guest identities");
    let mut inherited_port = false;
    for other in links.iter().filter(|other| other["ifname"] != bridge) {
        let attached = other["master"] == bridge;
        if attached {
            let name = other["ifname"].as_str().context("missing bridge port name")?;
            anyhow::ensure!(known_taps.contains(name) && other["linkinfo"]["info_kind"] == "tun" &&
                other["linkinfo"]["info_data"]["type"] == "tap", "unregistered or non-TAP bridge port; operator reconciliation required");
        }
        if other["address"].as_str().and_then(parsed_mac) == Some(mac) {
            // Linux's automatic bridge MAC may be inherited from one of its
            // existing registered host TAPs. Pin that same value; an unrelated
            // duplicate or a second duplicate port is not a valid identity.
            anyhow::ensure!(attached && !inherited_port, "bridge MAC collides with another network link");
            inherited_port = true;
        }
    }
    Ok(BridgeMac { ifindex: link["ifindex"].as_u64().context("missing bridge index")?,
        address: mac.map(|byte| format!("{byte:02x}")).join(":") })
}

fn validate_existing_bridge_gateway(cfg: &NetworkConfig, raw: &[u8], ifindex: u64) -> Result<()> {
    anyhow::ensure!(raw.len() <= 64 * 1024, "bridge address inventory too large");
    let addresses: Vec<serde_json::Value> = serde_json::from_slice(raw).context("decode bridge address inventory")?;
    anyhow::ensure!(addresses.len() == 1 && addresses[0]["ifname"] == cfg.bridge_name && addresses[0]["ifindex"] == ifindex,
        "ambiguous bridge address inventory");
    let ipv4 = addresses[0]["addr_info"].as_array().context("missing bridge address inventory")?;
    let (gateway, _) = cfg.bridge_cidr.split_once('/').context("missing configured bridge gateway")?;
    anyhow::ensure!(ipv4.len() == 1 && ipv4[0]["family"] == "inet" && ipv4[0]["local"] == gateway && ipv4[0]["prefixlen"] == 24,
        "existing bridge has unexpected IPv4 ownership; operator reconciliation required");
    Ok(())
}

async fn inspect_links() -> Result<Vec<serde_json::Value>> {
    let output = Command::new("ip").args(["-j", "-d", "link", "show"]).output().await.context("inspect network links")?;
    anyhow::ensure!(output.status.success(), "unable to inspect network links");
    link_inventory(&output.stdout)
}

fn bridge_pin_argv<'a>(bridge: &'a str, mac: &'a BridgeMac) -> [&'a str; 6] {
    ["link", "set", "dev", bridge, "address", &mac.address]
}

/// The daemon exclusively owns its configured nft table. A restart installs a
/// closed baseline; publishing is not inferred from stale persisted records.
pub async fn ensure_bridge_and_nft(cfg: &NetworkConfig, known_taps: &BTreeSet<String>) -> Result<()> {
    validate_network(cfg)?;
    let mut links = inspect_links().await?;
    let fresh = !links.iter().any(|link| link["ifname"] == cfg.bridge_name);
    if fresh {
        run_checked("ip", &["link", "add", "name", &cfg.bridge_name, "type", "bridge"]).await?;
        links = inspect_links().await?;
    }
    let mac = bridge_mac_candidate(&cfg.bridge_name, &links, known_taps)?;
    if !fresh {
        let addresses = Command::new("ip").args(["-j", "-4", "addr", "show", "dev", &cfg.bridge_name]).output().await
            .context("inspect existing bridge address")?;
        anyhow::ensure!(addresses.status.success(), "unable to inspect existing bridge address");
        validate_existing_bridge_gateway(cfg, &addresses.stdout, mac.ifindex)?;
    }
    // Explicitly setting even unchanged bytes marks NET_ADDR_SET; the
    // kernel no longer changes bridge_id when lower-MAC ports join/leave.
    run_checked("ip", &bridge_pin_argv(&cfg.bridge_name, &mac)).await?;
    let verified = bridge_mac_candidate(&cfg.bridge_name, &inspect_links().await?, known_taps)?;
    anyhow::ensure!(verified == mac, "bridge identity changed while pinning MAC");
    run_checked("ip", &["addr", "replace", &cfg.bridge_cidr, "dev", &cfg.bridge_name]).await?;
    // Install policy before bringing the bridge up or enabling forwarding.
    let listing = Command::new("nft").args(["list", "tables"]).output().await.context("inspect nft table inventory")?;
    anyhow::ensure!(listing.status.success(), "unable to inspect nft table inventory");
    let tables = String::from_utf8_lossy(&listing.stdout);
    let exists = |family: &str| {
        let expected = format!("table {family} {}", cfg.nft_table);
        tables.lines().any(|line| line.trim() == expected)
    };
    nft_batch(&base_rules(cfg, exists("inet"), exists("bridge"))?).await?;
    run_checked("ip", &["link", "set", &cfg.bridge_name, "up"]).await?;
    tokio::fs::write("/proc/sys/net/ipv4/ip_forward", b"1\n").await.context("enable IPv4 forwarding")?;
    info!(bridge = %cfg.bridge_name, "configured isolated IronCell network");
    Ok(())
}

/// Parse an address once and ensure it is a member of the allocatable pool,
/// excluding the bridge itself and subnet/broadcast addresses.
pub(crate) fn guest_address(cfg: &NetworkConfig, ip: &str) -> Result<std::net::Ipv4Addr> {
    validate_network(cfg)?;
    let address: std::net::Ipv4Addr = ip.parse().context("invalid guest IP")?;
    let network: std::net::Ipv4Addr = format!("{}.0", cfg.subnet_prefix).parse()?;
    anyhow::ensure!(
        address.octets()[..3] == network.octets()[..3]
            && (cfg.dhcp_start_octet..=cfg.dhcp_end_octet).contains(&address.octets()[3]),
        "guest address outside allocatable pool"
    );
    Ok(address)
}

/// Rules bind the physical bridge port (both index and name), the assigned
/// Ethernet source and the assigned IPv4/ARP sender. Unknown ingress, IPv6,
/// VLAN-tagged packets and non-IPv4/ARP EtherTypes are denied by prerouting.
fn identity_rules(cfg: &NetworkConfig, tap: &str, index: u32, ip: &str, mac: &str) -> Result<String> {
    let ip = guest_address(cfg, ip)?;
    anyhow::ensure!(valid_ifname(tap) && index != 0, "invalid guest interface");
    let bytes: Vec<_> = mac.split(':').collect();
    anyhow::ensure!(bytes.len() == 6 && bytes.iter().all(|b| b.len() == 2 && b.bytes().all(|c| c.is_ascii_hexdigit())), "invalid guest MAC");
    let first = u8::from_str_radix(bytes[0], 16)?;
    anyhow::ensure!(first & 1 == 0 && mac != "00:00:00:00:00:00", "guest MAC must be unicast");
    let t = &cfg.nft_table;
    let match_port = format!(r#"meta iif {index} iifname "{tap}" ether saddr {mac}"#);
    let comment = format!(r#"comment "ic:identity:{tap}""#);
    Ok(format!(r#"add rule bridge {t} cell_ingress {match_port} ether type ip ip saddr {ip} counter accept {comment}
add rule bridge {t} cell_ingress {match_port} ether type arp arp operation {{ request, reply }} arp saddr ether {mac} arp saddr ip {ip} counter accept {comment}
add rule bridge {t} cell_ingress {match_port} ether type arp arp operation request arp saddr ether {mac} arp saddr ip 0.0.0.0 arp daddr ip {ip} counter accept {comment}
"#))
}

/// Delete matching rules by exact comment, using handles in a single batch.
async fn removal_batch(cfg: &NetworkConfig, family: &str, chains: &[&str], comment: &str) -> Result<String> {
    let needle = format!(r#"comment "{comment}""#);
    let mut script = String::new();
    for chain in chains {
        let out = Command::new("nft").args(["-a", "list", "chain", family, &cfg.nft_table, chain])
            .output().await.context("read IronCell firewall rules")?;
        anyhow::ensure!(out.status.success(), "cannot inspect managed firewall chain {family}/{chain}");
        for line in String::from_utf8_lossy(&out.stdout).lines().filter(|line| line.contains(&needle)) {
            let handle: u64 = line.split("# handle ").nth(1).context("missing nft handle")?.trim().parse()?;
            script.push_str(&format!("delete rule {family} {} {chain} handle {handle}\n", cfg.nft_table));
        }
    }
    Ok(script)
}

/// Install or restore a port's identity atomically. The device must already
/// be attached to the managed bridge; only the VMM recovery path may restore
/// a preexisting TAP after verifying its process ownership.
pub async fn bind_guest_identity(cfg: &NetworkConfig, tap: &str, ip: &str, mac: &str) -> Result<()> {
    anyhow::ensure!(valid_ifname(tap), "invalid guest interface");
    let detail = Command::new("ip").args(["-j", "link", "show", "dev", tap])
        .output().await.context("inspect guest interface")?;
    anyhow::ensure!(detail.status.success(), "cannot inspect guest interface {tap}");
    let links: Vec<serde_json::Value> = serde_json::from_slice(&detail.stdout)?;
    let link = links.first().context("missing guest interface")?;
    anyhow::ensure!(links.len() == 1 && link["ifname"] == tap && link["master"] == cfg.bridge_name,
        "guest interface is not attached to the managed bridge");
    let index = u32::try_from(link["ifindex"].as_u64().context("missing interface index")?)?;
    // Enforce isolation on both new and recovered ports before authorization.
    run_checked("bridge", &["link", "set", "dev", tap, "isolated", "on"]).await?;
    let mut script = removal_batch(cfg, "bridge", &["cell_ingress"], &format!("ic:identity:{tap}")).await?;
    script.push_str(&identity_rules(cfg, tap, index, ip, mac)?);
    nft_batch(&script).await
}

pub async fn create_tap(cfg: &NetworkConfig, tap: &str, ip: &str, mac: &str) -> Result<()> {
    // Validate before creating any host interface.
    identity_rules(cfg, tap, 1, ip, mac)?;
    let exists = Command::new("ip")
        .args(["link", "show", tap])
        .output()
        .await
        .map(|o| o.status.success())
        .unwrap_or(false);
    if exists { bail!("TAP already exists; refusing to reuse unowned interface"); }
    run_checked("ip", &["tuntap", "add", "dev", tap, "mode", "tap"]).await?;
    let setup = async {
        let links = inspect_links().await?;
        let bridge_link = links.iter().find(|link| link["ifname"] == cfg.bridge_name).context("bridge missing before TAP attach")?;
        let tap_link = links.iter().find(|link| link["ifname"] == tap).context("new TAP missing before attach")?;
        anyhow::ensure!(bridge_link["linkinfo"]["info_kind"] == "bridge" && bridge_link["master"].is_null(),
            "configured bridge changed before TAP attach");
        let bridge_address = bridge_link["address"].as_str().and_then(parsed_mac).context("invalid bridge MAC")?;
        let tap_address = tap_link["address"].as_str().and_then(parsed_mac).context("invalid new TAP MAC")?;
        anyhow::ensure!(bridge_address != [0; 6] && bridge_address[0] & 1 == 0 &&
            bridge_address[..3] != [0x02, 0x49, 0x43], "invalid bridge MAC before TAP attach");
        anyhow::ensure!(tap_address != [0; 6] && tap_address[0] & 1 == 0 && bridge_address != tap_address,
            "new TAP MAC is invalid or collides with pinned bridge");
        run_checked("ip", &["link", "set", tap, "master", &cfg.bridge_name]).await?;
        // Isolated bridge ports cannot forward directly to other isolated
        // ports; routed traffic is separately filtered by the inet chain.
        bind_guest_identity(cfg, tap, ip, mac).await?;
        run_checked("ip", &["link", "set", tap, "up"]).await
    }.await;
    if setup.is_err() { let _ = delete_tap(cfg, tap).await; }
    setup
}

pub async fn delete_tap(cfg: &NetworkConfig, tap: &str) -> Result<()> {
    validate_network(cfg)?;
    anyhow::ensure!(valid_ifname(tap), "invalid guest interface");
    // Revoke the authorization first, including if the device has disappeared.
    let script = removal_batch(cfg, "bridge", &["cell_ingress"], &format!("ic:identity:{tap}")).await?;
    if !script.is_empty() { nft_batch(&script).await?; }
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
    let ip = guest_address(cfg, &rule.target_ip)?;
    anyhow::ensure!(rule.host_port > 0 && rule.container_port > 0 && matches!(rule.protocol.as_str(), "tcp" | "udp"),
        "invalid port forward");
    let t = &cfg.nft_table;
    let comment = format!("ic:{}:{}:{}:{}", rule.cell_name, rule.container_name, rule.protocol, rule.host_port);
    let iface = if cfg.external_interface.is_empty() {
        format!(r#"iifname != "{}""#, cfg.bridge_name)
    } else {
        format!(r#"iifname "{}""#, cfg.external_interface)
    };
    let mut rules = format!(r#"add rule inet {t} prerouting {iface} fib daddr type local {proto} dport {host} dnat ip to {ip}:{guest} comment "{comment}"
add rule inet {t} published {iface} ct status dnat ip daddr {ip} {proto} dport {guest} ct original proto-dst {host} accept comment "{comment}"
"#, proto=rule.protocol, host=rule.host_port, guest=rule.host_port);
    if cfg.egress_policy == EgressPolicy::InternetOnly {
        let reply_iface = iface.replacen("iifname", "oifname", 1);
        // Only the reply to a currently published mapping may bypass the
        // destination deny, never arbitrary established guest-origin flows.
        rules.push_str(&format!(r#"add rule inet {t} published_reply {reply_iface} fib daddr type unicast ct direction reply ct status dnat ip saddr {ip} {proto} sport {guest} ct original proto-dst {host} accept comment "{comment}"
"#, proto=rule.protocol, host=rule.host_port, guest=rule.host_port));
    }
    Ok(rules)
}

// A caller can disconnect while nft is committing. Keep publication and
// withdrawal ordered until the actual subprocess operation returns, even
// when the initiating HTTP future is dropped.
static PORT_MUTATION_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn serialized_port_mutation<F, Fut>(operation: F) -> Result<()>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<()>> + Send + 'static,
{
    let guard = tokio::time::timeout(std::time::Duration::from_secs(10), PORT_MUTATION_LOCK.lock())
        .await.context("managed port operation still in progress")?;
    tokio::spawn(async move {
        let _guard = guard;
        operation().await
    }).await.context("managed port operation task failed")?
}

/// Install both rules in one nft transaction (no partial DNAT publication).
pub async fn apply_port_forward(cfg: &NetworkConfig, rule: &PortForwardRule) -> Result<()> {
    anyhow::ensure!(cfg.auto_port_forward, "automatic port forwarding is disabled");
    let script = port_rules(cfg, rule)?;
    serialized_port_mutation(move || async move { nft_batch(&script).await }).await
}

/// Atomically remove exactly matching rules, not substring matches.
pub async fn remove_port_forward(cfg: &NetworkConfig, rule: &PortForwardRule) -> Result<()> {
    validate_network(cfg)?;
    ironcell_core::validate::validate_cell_name(&rule.cell_name)?;
    ironcell_core::validate::validate_container_name(&rule.container_name)?;
    anyhow::ensure!(matches!(rule.protocol.as_str(), "tcp" | "udp"), "invalid port protocol");
    let comment = format!("ic:{}:{}:{}:{}", rule.cell_name, rule.container_name, rule.protocol, rule.host_port);
    let cfg = cfg.clone();
    serialized_port_mutation(move || async move {
        let script = removal_batch(&cfg, "inet", &["prerouting", "published", "published_reply"], &comment).await?;
        if !script.is_empty() { nft_batch(&script).await?; }
        Ok(())
    }).await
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
    #[tokio::test]
    async fn canceled_publication_cannot_be_overtaken_by_pending_withdrawal() {
        use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
        use tokio::sync::oneshot;
        let published = Arc::new(AtomicBool::new(false));
        let (entered_tx, entered_rx) = oneshot::channel();
        let (finish_tx, finish_rx) = oneshot::channel();
        let flag = published.clone();
        let launching = tokio::spawn(serialized_port_mutation(move || async move {
            entered_tx.send(()).unwrap();
            finish_rx.await.unwrap();
            flag.store(true, Ordering::SeqCst);
            Ok(())
        }));
        entered_rx.await.unwrap();
        // Simulate cancellation of deploy handler as the nft transaction
        // is still in flight. Its actual work must keep the port lock.
        launching.abort();
        assert!(launching.await.unwrap_err().is_cancelled());
        let flag = published.clone();
        let mut cleanup = tokio::spawn(serialized_port_mutation(move || async move {
            assert!(flag.swap(false, Ordering::SeqCst), "withdrawal overtook canceled publication");
            Ok(())
        }));
        assert!(tokio::time::timeout(std::time::Duration::from_millis(100), &mut cleanup).await.is_err());
        finish_tx.send(()).unwrap();
        cleanup.await.unwrap().unwrap();
        assert!(!published.load(Ordering::SeqCst));
    }

    /// Real nftables and packet-path test. Never execute in the host network
    /// namespace: caller must create a new unprivileged user+network namespace
    /// and supply the outer network namespace identifier as an explicit guard.
    #[tokio::test]
    #[ignore = "requires explicit disposable network namespace; use scripts/test-network-namespace.sh"]
    async fn real_network_namespace_policy() {
        real_network_namespace(EgressPolicy::Unrestricted).await;
    }

    #[tokio::test]
    #[ignore = "requires explicit disposable network namespace; use scripts/test-network-namespace.sh"]
    async fn real_network_namespace_internet_only() {
        real_network_namespace(EgressPolicy::InternetOnly).await;
    }

    async fn real_network_namespace(egress_policy: EgressPolicy) {
        let outer = std::env::var("IRONCELL_OUTER_NETNS").expect("missing outer namespace guard");
        let namespace = std::fs::read_link("/proc/self/ns/net").unwrap();
        assert_ne!(namespace.to_string_lossy(), outer);
        assert!(unsafe { libc::geteuid() } == 0);
        let cfg = NetworkConfig {
            bridge_name: "icbrtest".into(),
            nft_table: "ic_test".into(),
            external_interface: "icext".into(),
            egress_policy,
            ..NetworkConfig::default()
        };
        // Prove the transaction only replaces the designated table.
        run_checked("nft", &["add", "table", "inet", "unrelated_test"]).await.unwrap();
        run_checked("nft", &["add", "table", "bridge", "unrelated_test"]).await.unwrap();
        ensure_bridge_and_nft(&cfg, &BTreeSet::new()).await.unwrap();
        ensure_bridge_and_nft(&cfg, &BTreeSet::new()).await.unwrap();
        run_checked("nft", &["list", "table", "inet", "unrelated_test"]).await.unwrap();
        run_checked("nft", &["list", "table", "bridge", "unrelated_test"]).await.unwrap();
        // Create veth pairs before the fixture moves the peers. Bind actual
        // physical ingress identities using the same Rust function as TAPs.
        for (outer, inner, ip, mac) in [
            ("icv1", "icg1", "10.77.0.10", "02:49:43:01:00:01"),
            ("icv2", "icg2", "10.77.0.11", "02:49:43:01:00:02"),
        ] {
            run_checked("ip", &["link", "add", outer, "type", "veth", "peer", "name", inner]).await.unwrap();
            run_checked("ip", &["link", "set", outer, "master", &cfg.bridge_name]).await.unwrap();
            run_checked("bridge", &["link", "set", "dev", outer, "isolated", "on"]).await.unwrap();
            bind_guest_identity(&cfg, outer, ip, mac).await.unwrap();
            bind_guest_identity(&cfg, outer, ip, mac).await.unwrap();
            run_checked("ip", &["link", "set", outer, "up"]).await.unwrap();
        }
        let out = Command::new("nft").args(["list", "chain", "bridge", "ic_test", "cell_ingress"]).output().await.unwrap();
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout).matches("ic:identity:").count(), 6);
        let rule = PortForwardRule {
            host_port: 18080, container_port: 80, protocol: "tcp".into(),
            cell_name: "test".into(), container_name: "service".into(), target_ip: "10.77.0.10".into(), active: false,
        };
        apply_port_forward(&cfg, &rule).await.unwrap();
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/network-packet-fixture.sh");
        let mut command = Command::new("bash");
        command.arg(fixture).kill_on_drop(true).env("IRONCELL_TEST_EGRESS_POLICY", match egress_policy {
            EgressPolicy::Unrestricted => "unrestricted",
            EgressPolicy::InternetOnly => "internet_only",
        });
        if egress_policy == EgressPolicy::InternetOnly {
            // Coordinate actual Rust atomic removal while a published TCP
            // connection remains open in the independently guarded fixture.
            struct SignalDir(std::path::PathBuf);
            impl Drop for SignalDir {
                fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
            }
            let temp = Command::new("mktemp").args(["-d", "/tmp/ironcell-egress-test.XXXXXXXX"]).output().await.unwrap();
            assert!(temp.status.success());
            let signals = SignalDir(std::path::PathBuf::from(String::from_utf8(temp.stdout).unwrap().trim()));
            assert!(signals.0.is_dir());
            command.env("IRONCELL_TEST_PUBLICATION_SIGNAL_DIR", &signals.0);
            let mut child = command.spawn().unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(90), async {
                loop {
                    assert!(child.try_wait().unwrap().is_none(), "packet fixture exited before publication removal");
                    if signals.0.join("ready").is_file() { break; }
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            }).await.expect("packet fixture readiness deadline");
            remove_port_forward(&cfg, &rule).await.unwrap();
            let out = Command::new("nft").args(["list", "table", "inet", "ic_test"]).output().await.unwrap();
            assert!(out.status.success());
            assert!(!String::from_utf8_lossy(&out.stdout).contains("ic:test:service"));
            std::fs::write(signals.0.join("removed"), b"removed\n").unwrap();
            let result = tokio::time::timeout(std::time::Duration::from_secs(30), child.wait()).await
                .expect("packet fixture completion deadline").unwrap();
            assert!(result.success(), "real packet-path checks failed");
        } else {
            let result = command.status().await.unwrap();
            assert!(result.success(), "real packet-path checks failed");
            remove_port_forward(&cfg, &rule).await.unwrap();
        }
        let out = Command::new("nft").args(["list", "table", "inet", "ic_test"]).output().await.unwrap();
        assert!(out.status.success());
        assert!(!String::from_utf8_lossy(&out.stdout).contains("ic:test:service"));
        delete_tap(&cfg, "icv1").await.unwrap();
        delete_tap(&cfg, "icv2").await.unwrap();
        let out = Command::new("nft").args(["list", "chain", "bridge", "ic_test", "cell_ingress"]).output().await.unwrap();
        assert!(out.status.success());
        assert!(!String::from_utf8_lossy(&out.stdout).contains("ic:identity:"));
    }

    async fn fixture_bridge_identity(bridge: &str) -> BridgeMac {
        let links = inspect_links().await.unwrap();
        let link = links.iter().find(|item| item["ifname"] == bridge).unwrap();
        assert_eq!(link["linkinfo"]["info_kind"], "bridge");
        assert_eq!(link["link_type"], "ether");
        assert!(link["master"].is_null());
        BridgeMac {
            ifindex: link["ifindex"].as_u64().unwrap(),
            address: link["address"].as_str().unwrap().to_owned(),
        }
    }

    async fn fixture_tap(cfg: &NetworkConfig, name: &str, address: &str, ip: &str, guest_mac: &str) {
        run_checked("ip", &["tuntap", "add", "dev", name, "mode", "tap"]).await.unwrap();
        run_checked("ip", &["link", "set", "dev", name, "address", address]).await.unwrap();
        run_checked("ip", &["link", "set", name, "master", &cfg.bridge_name]).await.unwrap();
        run_checked("bridge", &["link", "set", "dev", name, "isolated", "on"]).await.unwrap();
        bind_guest_identity(cfg, name, ip, guest_mac).await.unwrap();
        run_checked("ip", &["link", "set", name, "up"]).await.unwrap();
        // Exercise the real rtnetlink ownership shape, not synthetic JSON.
        let links = inspect_links().await.unwrap();
        let link = links.iter().find(|item| item["ifname"] == name).unwrap();
        assert_eq!(link["master"], cfg.bridge_name);
        assert_eq!(link["linkinfo"]["info_kind"], "tun");
        assert_eq!(link["linkinfo"]["info_data"]["type"], "tap");
        assert_eq!(link["address"], address);
    }

    async fn fixture_unrelated_snapshot() -> Vec<Vec<u8>> {
        let mut result = Vec::new();
        for family in ["inet", "bridge"] {
            let out = Command::new("nft").args(["-j", "list", "table", family, "unrelated_mac"])
                .output().await.unwrap();
            assert!(out.status.success());
            result.push(out.stdout);
        }
        result
    }

    async fn fixture_wait_bridge_phase(child: &mut tokio::process::Child, signals: &std::path::Path, phase: u32) {
        tokio::time::timeout(std::time::Duration::from_secs(20), async {
            loop {
                if signals.join(format!("ack-{phase}")).is_file() { break; }
                assert!(child.try_wait().unwrap().is_none(), "bridge packet fixture exited early");
                tokio::time::sleep(std::time::Duration::from_millis(40)).await;
            }
        }).await.expect("bridge packet fixture phase deadline");
    }

    /// Real disposable bridge MAC freshness/legacy/restart test with TAP
    /// ownership and continuous existing TCP+UDP/ARP cache observations.
    #[tokio::test]
    #[ignore = "requires explicit disposable network namespace; use scripts/test-network-namespace.sh"]
    async fn real_network_namespace_bridge_mac() {
        let outer = std::env::var("IRONCELL_OUTER_NETNS").expect("missing outer namespace guard");
        assert_ne!(std::fs::read_link("/proc/self/ns/net").unwrap().to_string_lossy(), outer);
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let mut cfg = NetworkConfig {
            bridge_name: "icbrmac".into(), nft_table: "ic_mac_test".into(),
            external_interface: "icext".into(), ..NetworkConfig::default()
        };
        // Unhooked unrelated chains and rules must remain byte-identical.
        for family in ["inet", "bridge"] {
            run_checked("nft", &["add", "table", family, "unrelated_mac"]).await.unwrap();
            run_checked("nft", &["add", "chain", family, "unrelated_mac", "sentinel"]).await.unwrap();
            run_checked("nft", &["add", "rule", family, "unrelated_mac", "sentinel", "counter"]).await.unwrap();
        }
        let unrelated = fixture_unrelated_snapshot().await;
        let mut known = BTreeSet::new();
        // Fresh bridge is pinned before any interface joins it.
        ensure_bridge_and_nft(&cfg, &known).await.unwrap();
        let fresh = fixture_bridge_identity(&cfg.bridge_name).await;
        let low = "00:00:00:00:00:01";
        let high = "fe:ff:ff:ff:ff:ff";
        let bytes = parsed_mac(&fresh.address).unwrap();
        assert!(parsed_mac(low).unwrap() < bytes && bytes < parsed_mac(high).unwrap());
        println!("PASS fresh managed bridge MAC pinned");

        // Data continuity uses a veth pair; genuine registered TAPs exercise
        // topology changes. Startup must refuse the non-TAP data fixture
        // until it is removed, exactly as with a foreign production port.
        run_checked("ip", &["link", "add", "icvmac", "type", "veth", "peer", "name", "icgmac"]).await.unwrap();
        run_checked("ip", &["link", "set", "icvmac", "master", &cfg.bridge_name]).await.unwrap();
        run_checked("bridge", &["link", "set", "dev", "icvmac", "isolated", "on"]).await.unwrap();
        bind_guest_identity(&cfg, "icvmac", "10.77.0.10", "02:49:43:01:00:01").await.unwrap();
        run_checked("ip", &["link", "set", "icvmac", "up"]).await.unwrap();
        assert_eq!(fixture_bridge_identity(&cfg.bridge_name).await, fresh);
        struct SignalDir(std::path::PathBuf);
        impl Drop for SignalDir {
            fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
        }
        let temp = Command::new("mktemp").args(["-d", "/tmp/ironcell-bridge-mac.XXXXXXXX"])
            .output().await.unwrap();
        assert!(temp.status.success());
        let signals = SignalDir(std::path::PathBuf::from(String::from_utf8(temp.stdout).unwrap().trim()));
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/network-bridge-mac-fixture.sh");
        let mut child = Command::new("bash").arg(fixture).arg(&signals.0).arg(&fresh.address)
            .kill_on_drop(true).spawn().unwrap();
        fixture_wait_bridge_phase(&mut child, &signals.0, 0).await;

        fixture_tap(&cfg, "irtap-maclow", low, "10.77.0.11", "02:49:43:01:00:02").await;
        known.insert("irtap-maclow".to_owned());
        assert_eq!(fixture_bridge_identity(&cfg.bridge_name).await, fresh);
        std::fs::write(signals.0.join("go-1"), b"1").unwrap();
        fixture_wait_bridge_phase(&mut child, &signals.0, 1).await;

        fixture_tap(&cfg, "irtap-machigh", high, "10.77.0.12", "02:49:43:01:00:03").await;
        known.insert("irtap-machigh".to_owned());
        assert_eq!(fixture_bridge_identity(&cfg.bridge_name).await, fresh);
        assert!(ensure_bridge_and_nft(&cfg, &known).await.is_err(), "foreign attached veth accepted");
        assert_eq!(fixture_bridge_identity(&cfg.bridge_name).await, fresh);
        assert_eq!(fixture_unrelated_snapshot().await, unrelated);
        std::fs::write(signals.0.join("go-2"), b"2").unwrap();
        fixture_wait_bridge_phase(&mut child, &signals.0, 2).await;

        delete_tap(&cfg, "irtap-maclow").await.unwrap();
        known.remove("irtap-maclow");
        assert_eq!(fixture_bridge_identity(&cfg.bridge_name).await, fresh);
        std::fs::write(signals.0.join("go-3"), b"3").unwrap();
        fixture_wait_bridge_phase(&mut child, &signals.0, 3).await;

        delete_tap(&cfg, "irtap-machigh").await.unwrap();
        known.remove("irtap-machigh");
        assert_eq!(fixture_bridge_identity(&cfg.bridge_name).await, fresh);
        std::fs::write(signals.0.join("go-4"), b"4").unwrap();
        fixture_wait_bridge_phase(&mut child, &signals.0, 4).await;
        assert!(tokio::time::timeout(std::time::Duration::from_secs(10), child.wait())
            .await.unwrap().unwrap().success());
        println!("PASS established TCP/UDP and guest gateway neighbor across lower/higher TAP attach/delete");
        println!("PASS unregistered non-TAP restart refused without breaking live data");

        delete_tap(&cfg, "icvmac").await.unwrap();
        // A genuine registered TAP survives a baseline restart and its MAC
        // cannot replace the original bridge identity.
        fixture_tap(&cfg, "irtap-maclow", low, "10.77.0.11", "02:49:43:01:00:02").await;
        known.insert("irtap-maclow".to_owned());
        assert_eq!(bridge_mac_candidate(&cfg.bridge_name, &inspect_links().await.unwrap(), &known).unwrap(), fresh);
        assert!(ensure_bridge_and_nft(&cfg, &BTreeSet::new()).await.is_err(), "unregistered TAP accepted");
        ensure_bridge_and_nft(&cfg, &known).await.unwrap();
        assert_eq!(fixture_bridge_identity(&cfg.bridge_name).await, fresh);
        assert_eq!(fixture_unrelated_snapshot().await, unrelated);
        delete_tap(&cfg, "irtap-maclow").await.unwrap();
        run_checked("ip", &["link", "delete", &cfg.bridge_name]).await.unwrap();
        run_checked("nft", &["delete", "table", "inet", &cfg.nft_table]).await.unwrap();
        run_checked("nft", &["delete", "table", "bridge", &cfg.nft_table]).await.unwrap();
        println!("PASS registered TAP restart preserves pinned fresh identity");

        // Legacy bridge existed before daemon startup and inherited the MAC
        // from one genuine host TAP. Startup must pin those same bytes,
        // never replace them with a new arbitrary MAC.
        cfg.bridge_name = "icbrlegacy".into();
        cfg.nft_table = "ic_mac_legacy".into();
        run_checked("ip", &["link", "add", "name", &cfg.bridge_name, "type", "bridge"]).await.unwrap();
        run_checked("ip", &["addr", "add", &cfg.bridge_cidr, "dev", &cfg.bridge_name]).await.unwrap();
        run_checked("ip", &["tuntap", "add", "dev", "irtap-macold", "mode", "tap"]).await.unwrap();
        let inherited = "06:12:34:56:78:9a";
        run_checked("ip", &["link", "set", "dev", "irtap-macold", "address", inherited]).await.unwrap();
        run_checked("ip", &["link", "set", "irtap-macold", "master", &cfg.bridge_name]).await.unwrap();
        run_checked("ip", &["link", "set", &cfg.bridge_name, "up"]).await.unwrap();
        let legacy = fixture_bridge_identity(&cfg.bridge_name).await;
        assert_eq!(legacy.address, inherited, "legacy bridge did not inherit registered host TAP MAC");
        known.clear();
        assert!(ensure_bridge_and_nft(&cfg, &known).await.is_err(), "unregistered legacy TAP accepted");
        known.insert("irtap-macold".to_owned());
        ensure_bridge_and_nft(&cfg, &known).await.unwrap();
        assert_eq!(fixture_bridge_identity(&cfg.bridge_name).await, legacy);
        fixture_tap(&cfg, "irtap-maclow", low, "10.77.0.11", "02:49:43:01:00:02").await;
        known.insert("irtap-maclow".to_owned());
        assert_eq!(fixture_bridge_identity(&cfg.bridge_name).await, legacy);
        fixture_tap(&cfg, "irtap-machigh", high, "10.77.0.12", "02:49:43:01:00:03").await;
        known.insert("irtap-machigh".to_owned());
        assert_eq!(fixture_bridge_identity(&cfg.bridge_name).await, legacy);
        ensure_bridge_and_nft(&cfg, &known).await.unwrap();
        assert_eq!(fixture_bridge_identity(&cfg.bridge_name).await, legacy);
        for tap in ["irtap-maclow", "irtap-machigh", "irtap-macold"] {
            delete_tap(&cfg, tap).await.unwrap();
            assert_eq!(fixture_bridge_identity(&cfg.bridge_name).await, legacy);
        }
        known.clear();
        ensure_bridge_and_nft(&cfg, &known).await.unwrap();
        assert_eq!(fixture_bridge_identity(&cfg.bridge_name).await, legacy);
        assert_eq!(fixture_unrelated_snapshot().await, unrelated);
        println!("PASS legacy inherited identity preserved through pin/restart and port withdrawal");
        println!("PASS unrelated nft policy unchanged");
    }

    #[test]
    fn bridge_mac_pin_preserves_bytes_and_checks_ownership() {
        let cfg = NetworkConfig::default();
        let mut links = vec![serde_json::json!({"ifindex":4,"ifname":"irbr0","link_type":"ether",
            "address":"06:AB:cd:01:02:03","linkinfo":{"info_kind":"bridge"}}),
            serde_json::json!({"ifindex":1,"ifname":"lo","address":"00:00:00:00:00:00"})];
        let known = BTreeSet::from(["irtap-1234".to_owned()]);
        let mac = bridge_mac_candidate(&cfg.bridge_name, &links, &known).unwrap();
        assert_eq!(mac.ifindex, 4);
        assert_eq!(bridge_pin_argv(&cfg.bridge_name, &mac),
            ["link","set","dev","irbr0","address","06:ab:cd:01:02:03"]);
        // Legacy auto MAC can equal exactly one registered attached host TAP.
        links.push(serde_json::json!({"ifindex":8,"ifname":"irtap-1234","master":"irbr0",
            "address":"06:ab:cd:01:02:03","linkinfo":{"info_kind":"tun","info_data":{"type":"tap"}}}));
        assert_eq!(bridge_mac_candidate(&cfg.bridge_name, &links, &known).unwrap(), mac);
        assert!(bridge_mac_candidate(&cfg.bridge_name, &links, &BTreeSet::new()).is_err());
        let mut wrong = links.clone();
        wrong[2]["linkinfo"]["info_data"]["type"] = serde_json::json!("tun");
        assert!(bridge_mac_candidate(&cfg.bridge_name, &wrong, &known).is_err());
        let mut unrelated = links.clone();
        unrelated.push(serde_json::json!({"ifindex":9,"ifname":"eth0","address":"06:ab:cd:01:02:03"}));
        assert!(bridge_mac_candidate(&cfg.bridge_name, &unrelated, &known).is_err());
        for invalid in ["00:00:00:00:00:00","ff:ff:ff:ff:ff:ff","01:02:03:04:05:06","02:49:43:aa:bb:cc","junk"] {
            let mut bad = links.clone();
            bad[0]["address"] = serde_json::json!(invalid);
            assert!(bridge_mac_candidate(&cfg.bridge_name, &bad, &known).is_err());
        }
        let mut bad = links.clone();
        bad[0]["master"] = serde_json::json!("eth0");
        assert!(bridge_mac_candidate(&cfg.bridge_name, &bad, &known).is_err());
        let mut duplicate = links.clone();
        duplicate.push(links[0].clone());
        assert!(link_inventory(&serde_json::to_vec(&duplicate).unwrap()).is_err());
    }

    #[test]
    fn existing_bridge_requires_exact_configured_gateway() {
        let cfg = NetworkConfig::default();
        let valid = br#"[{"ifindex":4,"ifname":"irbr0","addr_info":[{"family":"inet","local":"10.77.0.1","prefixlen":24}]}]"#;
        assert!(validate_existing_bridge_gateway(&cfg, valid, 4).is_ok());
        assert!(validate_existing_bridge_gateway(&cfg, valid, 5).is_err());
        for invalid in [
            br#"[{"ifindex":4,"ifname":"irbr0","addr_info":[]}]"#.as_slice(),
            br#"[{"ifindex":4,"ifname":"irbr0","addr_info":[{"family":"inet","local":"10.77.0.2","prefixlen":24}]}]"#,
            br#"[{"ifindex":4,"ifname":"irbr0","addr_info":[{"family":"inet","local":"10.77.0.1","prefixlen":25}]}]"#,
            br#"[{"ifindex":4,"ifname":"irbr0","addr_info":[{"family":"inet","local":"10.77.0.1","prefixlen":24},{"family":"inet","local":"10.77.0.2","prefixlen":24}]}]"#,
        ] {
            assert!(validate_existing_bridge_gateway(&cfg, invalid, 4).is_err());
        }
    }

    #[test]
    fn firewall_baseline_does_not_remove_other_tables() {
        let cfg = NetworkConfig::default();
        let script = base_rules(&cfg, true, true).unwrap();
        assert!(script.starts_with("delete table inet ironcell\ndelete table bridge ironcell\n"));
        assert!(!script.contains("flush ruleset"));
        assert!(script.contains(r#"iifname "irbr0" oifname "irbr0" drop"#));
        assert!(script.contains(r#"iifname "irbr0" drop"#));
        assert!(script.contains(r#"oifname "irbr0" ct status dnat jump published"#));
        assert!(script.contains(r#"meta ibrname "irbr0" counter drop"#));
        assert!(script.contains(r#"oifname "irbr0" drop"#));
    }

    #[test]
    fn published_rule_requires_local_destination_and_original_port() {
        let cfg = NetworkConfig { external_interface: "eth0".into(), ..Default::default() };
        let mut rule = PortForwardRule {
            host_port: 8080, container_port: 80, protocol: "tcp".into(),
            cell_name: "test".into(), target_ip: "10.77.0.10".into(), container_name: "workload".into(), active: false,
        };
        let script = port_rules(&cfg, &rule).unwrap();
        assert!(script.contains(r#"iifname "eth0" fib daddr type local tcp dport 8080"#));
        assert!(script.contains("ct status dnat ip daddr 10.77.0.10 tcp dport 8080 ct original proto-dst 8080"));
        rule.target_ip = "192.0.2.1".into();
        assert!(port_rules(&cfg, &rule).is_err());
    }

    #[test]
    fn internet_only_filters_egress_before_ingress_established_accept() {
        let cfg = NetworkConfig { egress_policy: EgressPolicy::InternetOnly, ..Default::default() };
        let script = base_rules(&cfg, false, false).unwrap();
        let reply = script.find(r#"iifname "irbr0" ct direction reply ct status dnat jump published_reply"#).unwrap();
        let stale = script.find(r#"iifname "irbr0" ct direction reply ct status dnat counter drop"#).unwrap();
        let original = script.find(r#"iifname "irbr0" ct direction original ct original ip daddr {"#).unwrap();
        let current = script.find(r#"iifname "irbr0" ip daddr {"#).unwrap();
        let unicast = script.find(r#"iifname "irbr0" fib daddr type != unicast counter drop"#).unwrap();
        let established = script.find(r#"oifname "irbr0" ct state established,related accept"#).unwrap();
        assert!(reply < stale && stale < original && original < current && current < unicast && unicast < established);
        for prefix in ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
            "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
            "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
            "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"] {
            assert!(NON_PUBLIC_IPV4.split(", ").any(|item| item == prefix));
        }
        assert_eq!(script.matches(NON_PUBLIC_IPV4).count(), 2);
        let legacy = base_rules(&NetworkConfig::default(), false, false).unwrap();
        assert!(!legacy.contains("jump published_reply"));
        assert!(!legacy.contains("100.64.0.0/10"));
    }

    #[test]
    fn restricted_reply_only_matches_current_publication_tuple() {
        let cfg = NetworkConfig { egress_policy: EgressPolicy::InternetOnly,
            external_interface: "eth0".into(), ..Default::default() };
        let rule = PortForwardRule { host_port: 8080, container_port: 80, protocol: "tcp".into(),
            cell_name: "test".into(), container_name: "workload".into(),
            target_ip: "10.77.0.10".into(), active: false };
        let script = port_rules(&cfg, &rule).unwrap();
        assert!(script.contains(r#"published_reply oifname "eth0" fib daddr type unicast ct direction reply ct status dnat ip saddr 10.77.0.10 tcp sport 8080 ct original proto-dst 8080 accept comment "ic:test:workload:tcp:8080""#));
        assert_eq!(script.matches("ic:test:workload:tcp:8080").count(), 3);
        assert_eq!(port_rules(&NetworkConfig::default(), &rule).unwrap().matches("ic:test:workload:tcp:8080").count(), 2);
        let all_ifaces = NetworkConfig { external_interface: String::new(), ..cfg };
        assert!(port_rules(&all_ifaces, &rule).unwrap().contains(r#"published_reply oifname != "irbr0""#));
    }

    #[test]
    fn ingress_identity_is_bound_to_physical_port_mac_and_ip() {
        let cfg = NetworkConfig::default();
        let rules = identity_rules(&cfg, "irtap-test", 42, "10.77.0.10", "02:49:43:01:00:01").unwrap();
        assert!(rules.contains(r#"meta iif 42 iifname "irtap-test" ether saddr 02:49:43:01:00:01 ether type ip ip saddr 10.77.0.10"#));
        assert!(rules.contains("arp saddr ether 02:49:43:01:00:01 arp saddr ip 10.77.0.10"));
        assert!(identity_rules(&cfg, "irtap-test", 42, "10.77.0.1", "02:49:43:01:00:01").is_err());
        assert!(identity_rules(&cfg, "irtap-test", 42, "10.77.0.10", "ff:ff:ff:ff:ff:ff").is_err());
        assert!(identity_rules(&cfg, "bad;name", 42, "10.77.0.10", "02:49:43:01:00:01").is_err());
        assert!(identity_rules(&cfg, "irtap-test", 0, "10.77.0.10", "02:49:43:01:00:01").is_err());
    }

    #[test]
    fn invalid_network_configuration_does_not_generate_commands() {
        let mut cfg = NetworkConfig { nft_table: "bad;flush ruleset".into(), ..Default::default() };
        assert!(base_rules(&cfg, false, false).is_err());
        cfg = NetworkConfig::default();
        cfg.dhcp_start_octet = 1;
        assert!(allocate_guest_ip(&cfg, &BTreeSet::new()).is_err());
    }
}

// Held pure registry acquisition planner; no production call site.
#[cfg(test)]
mod registry_acquisition;

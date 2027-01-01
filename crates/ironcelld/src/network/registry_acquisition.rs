// SPDX-License-Identifier: AGPL-3.0-only
//! Held, pure proposed acquisition policy. Not linked in production.
//! No DNS resolver, kernel command, API, or live lease manager lives here.
use super::{guest_address, mac_for_cell, tap_name_for_cell, valid_ifname, validate_network};
use anyhow::{Result, ensure};
use ironcell_core::NetworkConfig;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

const IMAGE: &str = "docker.io/hashicorp/http-echo@sha256:2c213d6c05a0f68adfe9c7fe1a78a314e5c4fee783e2ee8592d49f10d0c4513f";
const HOSTS: [&str; 3] = [
    "auth.docker.io",
    "registry-1.docker.io",
    "production.cloudfront.docker.com",
];
const DNS: [&str; 2] = ["1.1.1.1", "8.8.8.8"];
const MAX_PER_HOST: usize = 16;
const MAX_TOTAL: usize = 48;
const MAX_SECONDS: u32 = 120;

#[derive(Clone, Debug)]
struct Binding {
    owner: String,
    cell: String,
    image: String,
    guest: String,
    tap: String,
    tap_index: u32,
    mac: String,
    uplink: String,
    uplink_index: u32,
    /// Reserved nonzero conntrack epoch. Future integration must allocate a
    /// unique unused mark and fence reuse across daemon/process/IP lifetimes.
    mark: u32,
}

#[derive(Clone, Debug)]
struct ClosedFence {
    table: String,
    bridge: String,
    guest: Ipv4Addr,
    binding: Binding,
    tag: String,
}

#[derive(Debug)]
struct Lease {
    fence: ClosedFence,
    tls: BTreeSet<Ipv4Addr>,
    seconds: u32,
}

fn public_ipv4(text: &str) -> Result<Ipv4Addr> {
    let ip: Ipv4Addr = text.parse()?;
    ensure!(ip.to_string() == text, "noncanonical IPv4 address");
    // Match the exact numeric Echo release fixture's conservative exclusions.
    let reject = [
        ("0.0.0.0", 8),
        ("10.0.0.0", 8),
        ("100.64.0.0", 10),
        ("127.0.0.0", 8),
        ("169.254.0.0", 16),
        ("172.16.0.0", 12),
        ("192.0.0.0", 24),
        ("192.0.2.0", 24),
        ("192.31.196.0", 24),
        ("192.52.193.0", 24),
        ("192.88.99.0", 24),
        ("192.168.0.0", 16),
        ("192.175.48.0", 24),
        ("198.18.0.0", 15),
        ("198.51.100.0", 24),
        ("203.0.113.0", 24),
        ("224.0.0.0", 4),
        ("240.0.0.0", 4),
    ];
    let value = u32::from(ip);
    for (network, bits) in reject {
        let start = u32::from(network.parse::<Ipv4Addr>()?);
        let mask = u32::MAX << (32 - bits);
        ensure!(value & mask != start & mask, "nonpublic IPv4 destination");
    }
    Ok(ip)
}

impl ClosedFence {
    /// Pure validation, not a witness of actual VMM or kernel identity.
    /// The future caller must obtain these fields from a durable canonical
    /// fresh isolated owner's registry and a still-down verified TAP, not
    /// from a request, guest or DNS response.
    fn checked(cfg: &NetworkConfig, binding: Binding) -> Result<Self> {
        validate_network(cfg)?;
        ironcell_core::validate::validate_container_name(&binding.owner)?;
        ensure!(
            binding.cell == ironcell_core::placement::isolated_cell_name(&binding.owner),
            "noncanonical isolated owner"
        );
        ensure!(binding.image == IMAGE, "unsupported fixed image");
        ensure!(
            binding.tap == tap_name_for_cell(&binding.cell)
                && binding.mac == mac_for_cell(&binding.cell),
            "noncanonical physical identity"
        );
        ensure!(
            binding.tap_index > 0
                && binding.uplink_index > 0
                && binding.tap_index != binding.uplink_index,
            "invalid interface indexes"
        );
        ensure!(
            valid_ifname(&binding.uplink)
                && binding.uplink != cfg.bridge_name
                && binding.uplink != binding.tap
                && (cfg.external_interface.is_empty() || binding.uplink == cfg.external_interface),
            "invalid explicit uplink"
        );
        ensure!(binding.mark != 0, "missing acquisition epoch");
        let guest = guest_address(cfg, &binding.guest)?;
        ensure!(
            guest.to_string() == binding.guest,
            "noncanonical guest address"
        );
        let tag = format!(
            "ra_{}",
            hex::encode(&Sha256::digest(binding.cell.as_bytes())[..8])
        );
        Ok(Self {
            table: cfg.nft_table.clone(),
            bridge: cfg.bridge_name.clone(),
            guest,
            binding,
            tag,
        })
    }

    /// Proposed exact owner-scoped rules. Both timed sets start empty, so
    /// routed traffic is always denied until a distinct atomic lease opens.
    /// Do not execute: nft/kernel syntax, hook order and tuple semantics
    /// require separate actual disposable integration acceptance.
    fn render_closed(&self) -> String {
        let t = &self.table;
        let b = &self.bridge;
        let ip = self.guest;
        let tag = &self.tag;
        let mut out = format!(
            "add set inet {t} {tag}_tls {{ type ipv4_addr; flags timeout; }}\n\
             add set inet {t} {tag}_dns {{ type ipv4_addr; flags timeout; }}\n\
             add chain inet {t} {tag}_out\n\
             add chain inet {t} {tag}_in\n\
             add rule inet {t} {tag}_out ct status dnat counter drop\n\
             add rule inet {t} {tag}_in ct status dnat counter drop\n"
        );
        let mark = self.binding.mark;
        let uplink = &self.binding.uplink;
        let idx = self.binding.uplink_index;
        for (set, proto, port) in [("tls", "tcp", 443), ("dns", "udp", 53), ("dns", "tcp", 53)] {
            let new_syn = if proto == "tcp" {
                " tcp flags & (fin|syn|rst|ack) == syn"
            } else {
                ""
            };
            // Every packet requires a still-live timed set membership, even
            // once conntrack is established. Mark a new exact original flow
            // only; no related, DNAT, stale mark, or wildcard exception.
            let orig = format!(
                "meta oif {idx} oifname \"{uplink}\" fib daddr type unicast ct direction original ip saddr {ip} ip daddr @{tag}_{set} {proto} dport {port} ct original ip saddr {ip} ct original ip daddr @{tag}_{set} ct original proto-dst {port}"
            );
            out.push_str(&format!(
                "add rule inet {t} {tag}_out {orig} ct state new{new_syn} ct mark 0 ct mark set {mark} counter accept\n\
                 add rule inet {t} {tag}_out {orig} ct state {{ new, established }} ct mark {mark} counter accept\n"));
            let reply = format!(
                "meta iif {idx} iifname \"{uplink}\" ct direction reply ct state established ip daddr {ip} ip saddr @{tag}_{set} {proto} sport {port} ct original ip saddr {ip} ct original ip daddr @{tag}_{set} ct original proto-dst {port} ct mark {mark}"
            );
            out.push_str(&format!(
                "add rule inet {t} {tag}_in {reply} counter accept\n"
            ));
        }
        // Terminal verdict before existing generic established forwarding.
        out.push_str(&format!(
            "add rule inet {t} {tag}_out counter drop\n\
             add rule inet {t} {tag}_in counter drop\n\
             insert rule inet {t} forward iifname \"{b}\" ip saddr {ip} jump {tag}_out\n\
             insert rule inet {t} forward oifname \"{b}\" ip daddr {ip} jump {tag}_in\n"
        ));
        out
    }

    /// Additional physical fence atop existing exact identity_rules. This
    /// does not grant anything: wrong index/MAC/IP or non-IP/ARP is denied
    /// before the ordinary identity chain accepts; the ordinary ARP rules
    /// remain authoritative. Install while TAP is down.
    fn render_physical(&self) -> String {
        let t = &self.table;
        let tap = &self.binding.tap;
        let idx = self.binding.tap_index;
        let mac = &self.binding.mac;
        let ip = self.guest;
        format!(
            "insert rule bridge {t} cell_ingress iifname \"{tap}\" meta iif != {idx} counter drop\n\
             insert rule bridge {t} cell_ingress iifname \"{tap}\" ether saddr != {mac} counter drop\n\
             insert rule bridge {t} cell_ingress iifname \"{tap}\" ether type ip ip saddr != {ip} counter drop\n\
             insert rule bridge {t} cell_ingress iifname \"{tap}\" ether type != {{ ip, arp }} counter drop\n"
        )
    }

    fn lease(&self, answers: &BTreeMap<String, Vec<String>>, seconds: u32) -> Result<Lease> {
        ensure!(
            (1..=MAX_SECONDS).contains(&seconds),
            "invalid lease duration"
        );
        ensure!(
            answers.len() == HOSTS.len() && HOSTS.iter().all(|host| answers.contains_key(*host)),
            "unexpected registry authority"
        );
        let mut tls = BTreeSet::new();
        let mut total = 0usize;
        for host in HOSTS {
            let entries = &answers[host];
            ensure!(
                !entries.is_empty() && entries.len() <= MAX_PER_HOST,
                "registry address count"
            );
            total = total
                .checked_add(entries.len())
                .ok_or_else(|| anyhow::anyhow!("registry address count"))?;
            let mut seen = BTreeSet::new();
            for text in entries {
                let address = public_ipv4(text)?;
                // Avoid overlap even if the configured guest /24 is global.
                ensure!(
                    address.octets()[..3] != self.guest.octets()[..3],
                    "registry address overlaps guest network"
                );
                ensure!(seen.insert(address), "duplicate authority address");
                tls.insert(address);
            }
        }
        ensure!(total <= MAX_TOTAL, "registry address count");
        for text in DNS {
            ensure!(
                public_ipv4(text)?.octets()[..3] != self.guest.octets()[..3],
                "DNS overlaps guest network"
            );
        }
        Ok(Lease {
            fence: self.clone(),
            tls,
            seconds,
        })
    }

    /// Owner-scoped set flush ONLY, not a table or global ruleset flush.
    /// Leave permanent deny chains and physical identity fence intact.
    fn render_revoke(&self) -> String {
        let t = &self.table;
        let tag = &self.tag;
        format!("flush set inet {t} {tag}_tls\nflush set inet {t} {tag}_dns\n")
    }
}

impl Lease {
    fn render_tls_open(&self) -> String {
        let t = &self.fence.table;
        let tag = &self.fence.tag;
        let n = self.seconds;
        let tls = self
            .tls
            .iter()
            .map(|ip| format!("{ip} timeout {n}s"))
            .collect::<Vec<_>>()
            .join(", ");
        format!("add element inet {t} {tag}_tls {{ {tls} }}\n")
    }

    fn render_open(&self) -> String {
        let t = &self.fence.table;
        let tag = &self.fence.tag;
        let n = self.seconds;
        let dns = DNS
            .iter()
            .map(|ip| format!("{ip} timeout {n}s"))
            .collect::<Vec<_>>()
            .join(", ");
        // One nft transaction, no DNS refresh or widening; kernel expiry
        // does not depend on a still-running daemon. Opening is single-use
        // by future lifecycle control, NOT a method which enforces that.
        format!(
            "{}add element inet {t} {tag}_dns {{ {dns} }}\n",
            self.render_tls_open()
        )
    }
}

// Pure acceptance oracle for future packet tests. The kernel fixture must
// establish physical and conntrack evidence; these inputs are not assertions
// accepted from a workload. This models intended behavior, not nft execution.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Direction {
    Original,
    Reply,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Transport {
    Tcp,
    Udp,
    Other,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum FlowState {
    New,
    Established,
    Other,
}
#[derive(Clone, Copy)]
struct Packet {
    direction: Direction,
    transport: Transport,
    state: FlowState,
    source: std::net::IpAddr,
    destination: std::net::IpAddr,
    source_port: u16,
    destination_port: u16,
    original_source: std::net::IpAddr,
    original_destination: std::net::IpAddr,
    original_source_port: u16,
    original_destination_port: u16,
    mark: u32,
    dnat: bool,
    physical_verified: bool,
    exact_uplink: bool,
    unicast: bool,
    syn: bool,
}

impl Lease {
    fn accepts(&self, packet: Packet, elapsed: u32, revoked: bool) -> bool {
        if revoked
            || elapsed >= self.seconds
            || packet.dnat
            || !packet.physical_verified
            || !packet.exact_uplink
            || !packet.unicast
        {
            return false;
        }
        let (std::net::IpAddr::V4(origin), std::net::IpAddr::V4(target)) =
            (packet.original_source, packet.original_destination)
        else {
            return false;
        };
        if origin != self.fence.guest {
            return false;
        }
        let allowed = match (packet.transport, packet.original_destination_port) {
            (Transport::Tcp, 443) => self.tls.contains(&target),
            (Transport::Tcp | Transport::Udp, 53) => DNS
                .iter()
                .any(|ip| ip.parse::<Ipv4Addr>().ok() == Some(target)),
            _ => false,
        };
        if !allowed {
            return false;
        }
        match packet.direction {
            Direction::Original => {
                packet.source == packet.original_source
                    && packet.destination == packet.original_destination
                    && packet.source_port == packet.original_source_port
                    && packet.destination_port == packet.original_destination_port
                    && ((packet.mark == self.fence.binding.mark
                        && matches!(packet.state, FlowState::New | FlowState::Established))
                        || (packet.mark == 0
                            && packet.state == FlowState::New
                            && (packet.transport != Transport::Tcp || packet.syn)))
            }
            Direction::Reply => {
                packet.source == packet.original_destination
                    && packet.destination == packet.original_source
                    && packet.source_port == packet.original_destination_port
                    && packet.destination_port == packet.original_source_port
                    && packet.mark == self.fence.binding.mark
                    && packet.state == FlowState::Established
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn binding(owner: &str) -> Binding {
        let cell = ironcell_core::placement::isolated_cell_name(owner);
        Binding {
            owner: owner.into(),
            cell: cell.clone(),
            image: IMAGE.into(),
            guest: "10.77.0.100".into(),
            tap: tap_name_for_cell(&cell),
            tap_index: 17,
            mac: mac_for_cell(&cell),
            uplink: "eth0".into(),
            uplink_index: 5,
            mark: 91,
        }
    }
    fn answers() -> BTreeMap<String, Vec<String>> {
        HOSTS
            .into_iter()
            .zip(["44.192.1.3", "54.160.1.2", "13.226.1.2"])
            .map(|(h, ip)| (h.into(), vec![ip.into()]))
            .collect()
    }
    // Actual packet-fixture bridge: deliberately ignored, fixed hosted
    // namespace contract, only emits rendered text. The Python fixture
    // owns every topology change and nft invocation.
    fn safe_fixture_directory(path: &std::path::Path) -> bool {
        let Some(name) = path.file_name().and_then(|x| x.to_str()) else {
            return false;
        };
        let Some(suffix) = name.strip_prefix("ironcell-registry-lease.") else {
            return false;
        };
        path.as_os_str() == std::path::Path::new("/tmp").join(name).as_os_str()
            && suffix.len() == 8
            && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
    }
    fn safe_namespace(value: &str) -> bool {
        value
            .strip_prefix("net:[")
            .and_then(|x| x.strip_suffix(']'))
            .is_some_and(|x| {
                !x.is_empty()
                    && x.len() <= 20
                    && x.bytes().all(|b| b.is_ascii_digit())
                    && x.parse::<u64>().is_ok_and(|n| n > 0 && n.to_string() == x)
            })
    }
    #[test]
    fn packet_emitter_guard_rejects_nonfixed_directory_and_namespace() {
        use std::path::Path;
        assert!(safe_fixture_directory(Path::new(
            "/tmp/ironcell-registry-lease.Abc123XY"
        )));
        for bad in [
            "/tmp/ironcell-registry-lease.short",
            "/tmp/ironcell-registry-lease.Abc123X!",
            "/tmp/other.Abc123XY",
            "/home/ironcell-registry-lease.Abc123XY",
            "/tmp/../tmp/ironcell-registry-lease.Abc123XY",
            "/tmp/./ironcell-registry-lease.Abc123XY",
            "/tmp//ironcell-registry-lease.Abc123XY",
            "ironcell-registry-lease.Abc123XY",
            "/tmp/a/ironcell-registry-lease.Abc123XY",
        ] {
            assert!(!safe_fixture_directory(Path::new(bad)));
        }
        assert!(safe_namespace("net:[4026531992]"));
        for bad in [
            "net:[]",
            "net:[-1]",
            "net:[01]",
            "net:[0]",
            "net:[1];foo",
            "net:[1/2]",
            "net:[123456789012345678901]",
            "pid:[1]",
        ] {
            assert!(!safe_namespace(bad));
        }
    }

    #[tokio::test]
    #[ignore = "exclusive real hosted disposable registry acquisition packet fixture emitter"]
    async fn real_registry_acquisition_packet_planner() -> Result<()> {
        use anyhow::Context;
        use std::io::Write;
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        use std::path::Path;
        ensure!(
            std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true")
                && std::env::var("GITHUB_EVENT_NAME").as_deref() == Ok("workflow_dispatch")
                && std::env::var("RUNNER_ENVIRONMENT").as_deref() == Ok("github-hosted")
                && std::env::var("IRONCELL_REGISTRY_PACKET_FIXTURE").as_deref() == Ok("fixture-v1"),
            "requires exclusive hosted registry packet fixture"
        );
        // SAFETY: geteuid has no pointer arguments.
        ensure!(
            unsafe { libc::geteuid() } == 0,
            "requires disposable fixture root"
        );
        let outer = std::env::var("IRONCELL_REGISTRY_PACKET_OUTER_NETNS")?;
        let current = std::fs::read_link("/proc/self/ns/net")?;
        let current = current
            .to_str()
            .context("unexpected current network namespace")?;
        ensure!(
            safe_namespace(&outer) && safe_namespace(current) && current != outer,
            "refusing outer network namespace"
        );
        let dir_path = std::env::var("IRONCELL_REGISTRY_PACKET_DIR")?;
        let path = Path::new(&dir_path);
        ensure!(
            safe_fixture_directory(path),
            "invalid fixed fixture directory"
        );
        let directory = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        let metadata = directory.metadata()?;
        ensure!(
            metadata.uid() == 0 && metadata.mode() & 0o7777 == 0o700,
            "fixture directory must be private root-owned"
        );
        let fd_path = std::path::PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
        ensure!(
            std::fs::read_dir(&fd_path)?.next().is_none(),
            "fixture directory must be empty"
        );
        let (mark, seconds) = match std::env::var("IRONCELL_REGISTRY_PACKET_PHASE").as_deref() {
            Ok("revoke") => (91, 30),
            Ok("expiry") => (92, 8),
            _ => anyhow::bail!("invalid fixed packet phase"),
        };

        let cfg = NetworkConfig {
            bridge_name: "icbrtest".into(),
            nft_table: "ic_test".into(),
            external_interface: "icext".into(),
            egress_policy: ironcell_core::EgressPolicy::Unrestricted,
            ..Default::default()
        };
        let mut target = binding("echo");
        let sibling = binding("sibling");
        target.uplink = cfg.external_interface.clone();
        target.mark = mark;
        let links = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            super::super::inspect_links(),
        )
        .await
        .context("fixture link observation timed out")??;
        let expected: BTreeSet<_> = [
            "lo",
            cfg.bridge_name.as_str(),
            target.tap.as_str(),
            sibling.tap.as_str(),
            target.uplink.as_str(),
        ]
        .into_iter()
        .collect();
        let actual: BTreeSet<_> = links.iter().filter_map(|x| x["ifname"].as_str()).collect();
        ensure!(
            actual == expected,
            "unexpected disposable network interfaces"
        );
        let link = |name: &str| {
            links
                .iter()
                .find(|x| x["ifname"].as_str() == Some(name))
                .context("missing fixed interface")
        };
        let bridge = link(&cfg.bridge_name)?;
        ensure!(
            bridge["linkinfo"]["info_kind"] == "bridge" && bridge["master"].is_null(),
            "invalid fixture bridge"
        );
        let index = |name: &str, master: Option<&str>| -> Result<u32> {
            let value = link(name)?;
            ensure!(
                value["linkinfo"]["info_kind"] == "veth"
                    && value["link_type"] == "ether"
                    && value["master"].as_str() == master,
                "invalid fixture veth identity"
            );
            ensure!(
                value["flags"]
                    .as_array()
                    .is_some_and(|flags| !flags.iter().any(|flag| flag == "UP")),
                "fixture veth must be down before rule rendering"
            );
            let index = u32::try_from(
                value["ifindex"]
                    .as_u64()
                    .context("missing interface index")?,
            )?;
            ensure!(index > 0, "invalid interface index");
            Ok(index)
        };
        target.tap_index = index(&target.tap, Some(&cfg.bridge_name))?;
        target.uplink_index = index(&target.uplink, None)?;
        let sibling_index = index(&sibling.tap, Some(&cfg.bridge_name))?;
        let fence = ClosedFence::checked(&cfg, target)?;
        let lease = fence.lease(&answers(), seconds)?;
        let mut identities = super::super::identity_rules(
            &cfg,
            &fence.binding.tap,
            fence.binding.tap_index,
            &fence.binding.guest,
            &fence.binding.mac,
        )?;
        identities.push_str(&super::super::identity_rules(
            &cfg,
            &sibling.tap,
            sibling_index,
            "10.77.0.101",
            &sibling.mac,
        )?);
        let files = [
            ("base.nft", super::super::base_rules(&cfg, false, false)?),
            ("identities.nft", identities),
            ("closed.nft", fence.render_closed()),
            ("physical.nft", fence.render_physical()),
            ("open.nft", lease.render_open()),
            ("revoke.nft", fence.render_revoke()),
        ];
        for (name, contents) in files {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(fd_path.join(name))?;
            file.write_all(contents.as_bytes())?;
            file.sync_all()?;
        }
        directory.sync_all()?;
        // Never run nft or print raw rule contents from this ignored helper.
        Ok(())
    }

    // Separate sealed release fixture; reuses the actual reviewed planner,
    // with an observed CH TAP rather than the synthetic veth packet test.
    const SEALED_OWNER: &str = "numeric-echo-acceptance";
    const SEALED_BRIDGE: &str = "icnumbr0";
    const SEALED_TABLE: &str = "ic_numseal";
    const SEALED_UPLINK: &str = "icnumup0";
    const SEALED_MARK: u32 = 93;

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ResolvedAuthorities {
        #[serde(rename = "auth.docker.io")]
        auth: Vec<String>,
        #[serde(rename = "registry-1.docker.io")]
        registry: Vec<String>,
        #[serde(rename = "production.cloudfront.docker.com")]
        cdn: Vec<String>,
    }
    fn parse_authorities(raw: &[u8]) -> Result<BTreeMap<String, Vec<String>>> {
        ensure!(
            !raw.is_empty() && raw.len() <= 8192,
            "invalid bounded authority input"
        );
        let value: ResolvedAuthorities =
            serde_json::from_slice(raw).map_err(|_| anyhow::anyhow!("invalid authority input"))?;
        Ok(HOSTS
            .into_iter()
            .zip([value.auth, value.registry, value.cdn])
            .map(|(h, ips)| (h.into(), ips))
            .collect())
    }
    fn safe_sealed_directory(path: &std::path::Path) -> bool {
        let Some(name) = path.file_name().and_then(|x| x.to_str()) else {
            return false;
        };
        let Some(suffix) = name.strip_prefix("ironcell-sealed-registry.") else {
            return false;
        };
        path.as_os_str() == std::path::Path::new("/tmp").join(name).as_os_str()
            && suffix.len() == 8
            && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
    }
    fn source_sha(value: &str) -> bool {
        value.len() == 40
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }
    fn sealed_config() -> NetworkConfig {
        NetworkConfig {
            bridge_name: SEALED_BRIDGE.into(),
            nft_table: SEALED_TABLE.into(),
            external_interface: SEALED_UPLINK.into(),
            egress_policy: ironcell_core::EgressPolicy::Unrestricted,
            ..Default::default()
        }
    }
    fn sealed_binding(tap_index: u32, uplink_index: u32) -> Binding {
        let mut b = binding(SEALED_OWNER);
        b.tap_index = tap_index;
        b.uplink = SEALED_UPLINK.into();
        b.uplink_index = uplink_index;
        b.mark = SEALED_MARK;
        b
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum SealedMode {
        Legacy,
        PinnedPrepare,
        PinnedRefresh,
    }

    impl SealedMode {
        fn pinned(self) -> bool {
            self != Self::Legacy
        }

        fn selector(self) -> &'static str {
            match self {
                Self::Legacy => "fixture-v1",
                Self::PinnedPrepare => "fixture-pinned-dns-v2-prepare",
                Self::PinnedRefresh => "fixture-pinned-dns-v2-refresh",
            }
        }
    }

    const PINNED_DNS_MODE: &str = "pinned_hosts_no_dns";

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PinnedLeaseInput {
        version: u32,
        kernel_seconds: u32,
        dns_mode: String,
    }

    fn parse_pinned_lease(raw: &[u8]) -> Result<u32> {
        ensure!(
            !raw.is_empty() && raw.len() <= 256,
            "invalid bounded pinned lease input"
        );
        let value: PinnedLeaseInput = serde_json::from_slice(raw)
            .map_err(|_| anyhow::anyhow!("invalid pinned lease input"))?;
        ensure!(
            value.version == 1
                && value.dns_mode == PINNED_DNS_MODE
                && (1..=MAX_SECONDS).contains(&value.kernel_seconds),
            "invalid pinned lease contract"
        );
        Ok(value.kernel_seconds)
    }

    fn validate_pinned_authorities(answers: &BTreeMap<String, Vec<String>>) -> Result<()> {
        // The common Lease validator checks exact hosts, public addresses,
        // cardinality, duplicates and guest overlap. The new receipt also
        // has a single canonical numeric ordering per *individual* authority.
        for entries in answers.values() {
            let ips = entries
                .iter()
                .map(|text| public_ipv4(text))
                .collect::<Result<Vec<_>>>()?;
            ensure!(
                ips.windows(2).all(|pair| pair[0] < pair[1]),
                "noncanonical pinned authority ordering"
            );
        }
        Ok(())
    }

    /// Expected kernel facts for independent readback, not observed facts.
    /// No raw command/response/guest credential appears in this receipt.
    #[derive(serde::Serialize)]
    struct SealedExpected {
        version: u32,
        source: String,
        owner: String,
        cell: String,
        image: String,
        table: String,
        bridge: String,
        bridge_ifindex: u32,
        tap: String,
        tap_ifindex: u32,
        guest_mac: String,
        guest_ipv4: String,
        host_ipv4: String,
        uplink: String,
        uplink_ifindex: u32,
        mark: u32,
        lease_seconds: u32,
        tls_set: String,
        dns_set: String,
        out_chain: String,
        in_chain: String,
        tls_ipv4: Vec<String>,
        dns_ipv4: Vec<&'static str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        dns_mode: Option<&'static str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        authority_ipv4: Option<BTreeMap<String, Vec<String>>>,
        forward_scope_anchor_order: [&'static str; 2],
        out_rule_count: u32,
        in_rule_count: u32,
        physical_drop_rule_count: u32,
        tls_out_counter_rule_indexes: [u32; 2],
        tls_in_counter_rule_index: u32,
    }
    fn sealed_expected(source: &str, bridge_index: u32, lease: &Lease) -> Result<SealedExpected> {
        sealed_expected_for(source, bridge_index, lease, None)
    }

    fn sealed_expected_for(
        source: &str,
        bridge_index: u32,
        lease: &Lease,
        pinned: Option<&BTreeMap<String, Vec<String>>>,
    ) -> Result<SealedExpected> {
        ensure!(
            source_sha(source)
                && bridge_index > 0
                && bridge_index != lease.fence.binding.tap_index
                && bridge_index != lease.fence.binding.uplink_index,
            "invalid expected renderer identity"
        );
        let f = &lease.fence;
        let b = &f.binding;
        ensure!(
            b.owner == SEALED_OWNER
                && f.bridge == SEALED_BRIDGE
                && f.table == SEALED_TABLE
                && b.uplink == SEALED_UPLINK
                && b.mark == SEALED_MARK
                && (1..=MAX_SECONDS).contains(&lease.seconds)
                && (pinned.is_some() || lease.seconds == MAX_SECONDS),
            "unexpected sealed renderer binding"
        );
        if let Some(answers) = pinned {
            validate_pinned_authorities(answers)?;
            ensure!(
                lease.fence.lease(answers, lease.seconds)?.tls == lease.tls,
                "pinned authority receipt differs from lease"
            );
        }
        Ok(SealedExpected {
            version: if pinned.is_some() { 2 } else { 1 },
            source: source.into(),
            owner: b.owner.clone(),
            cell: b.cell.clone(),
            image: b.image.clone(),
            table: f.table.clone(),
            bridge: f.bridge.clone(),
            bridge_ifindex: bridge_index,
            tap: b.tap.clone(),
            tap_ifindex: b.tap_index,
            guest_mac: b.mac.clone(),
            guest_ipv4: f.guest.to_string(),
            host_ipv4: "10.77.0.1".into(),
            uplink: b.uplink.clone(),
            uplink_ifindex: b.uplink_index,
            mark: b.mark,
            lease_seconds: lease.seconds,
            tls_set: format!("{}_tls", f.tag),
            dns_set: format!("{}_dns", f.tag),
            out_chain: format!("{}_out", f.tag),
            in_chain: format!("{}_in", f.tag),
            tls_ipv4: lease.tls.iter().map(ToString::to_string).collect(),
            dns_ipv4: if pinned.is_some() {
                Vec::new()
            } else {
                DNS.to_vec()
            },
            dns_mode: pinned.map(|_| PINNED_DNS_MODE),
            authority_ipv4: pinned.cloned(),
            forward_scope_anchor_order: ["in", "out"],
            out_rule_count: 8,
            in_rule_count: 5,
            physical_drop_rule_count: 4,
            tls_out_counter_rule_indexes: [1, 2],
            tls_in_counter_rule_index: 1,
        })
    }

    #[test]
    fn sealed_renderer_exact_expected_and_strict_addresses() {
        let raw = serde_json::to_vec(&answers()).unwrap();
        let parsed = parse_authorities(&raw).unwrap();
        let fence = ClosedFence::checked(&sealed_config(), sealed_binding(17, 5)).unwrap();
        let lease = fence.lease(&parsed, MAX_SECONDS).unwrap();
        let e = serde_json::to_value(sealed_expected(&"a".repeat(40), 9, &lease).unwrap()).unwrap();
        assert_eq!(e["owner"], SEALED_OWNER);
        assert_eq!(e["tap"], "irtap-57957a82");
        assert_eq!(e["guest_mac"], "02:49:43:57:95:7a");
        assert_eq!(e["tls_set"], "ra_57957a827bb7c196_tls");
        assert_eq!(e["out_chain"], "ra_57957a827bb7c196_out");
        assert_eq!(e["lease_seconds"], 120);
        assert_eq!(e["tls_out_counter_rule_indexes"], serde_json::json!([1, 2]));
        assert_eq!(
            e["forward_scope_anchor_order"],
            serde_json::json!(["in", "out"])
        );
        assert_eq!(
            e["tls_ipv4"],
            serde_json::json!(["13.226.1.2", "44.192.1.3", "54.160.1.2"])
        );
        assert_eq!(
            fence
                .render_closed()
                .lines()
                .filter(|l| l.starts_with("add rule") && l.contains("_out "))
                .count(),
            8
        );
        assert_eq!(
            fence
                .render_closed()
                .lines()
                .filter(|l| l.starts_with("add rule") && l.contains("_in "))
                .count(),
            5
        );
        assert!(sealed_expected(&"A".repeat(40), 9, &lease).is_err());
        assert!(sealed_expected(&"a".repeat(40), 17, &lease).is_err());
        for malformed in [b"{}".as_slice(),b"[]",b"null",b"{\"auth.docker.io\":[],\"auth.docker.io\":[],\"registry-1.docker.io\":[],\"production.cloudfront.docker.com\":[]}",
            b"{\"auth.docker.io\":[],\"registry-1.docker.io\":[],\"production.cloudfront.docker.com\":[],\"extra\":[]}"]{
            assert!(parse_authorities(malformed).is_err());
        }
        let mut oversized = raw.clone();
        oversized.resize(8193, b' ');
        assert!(parse_authorities(&oversized).is_err());
        use std::path::Path;
        assert!(safe_sealed_directory(Path::new(
            "/tmp/ironcell-sealed-registry.Abcd1234"
        )));
        assert!(!safe_sealed_directory(Path::new(
            "/tmp/ironcell-registry-lease.Abcd1234"
        )));
        assert!(!safe_sealed_directory(Path::new(
            "/tmp/../tmp/ironcell-sealed-registry.Abcd1234"
        )));
    }

    #[test]
    fn pinned_sealed_renderer_keeps_dns_closed_and_legacy_bytes() {
        let answers = answers();
        let fence = ClosedFence::checked(&sealed_config(), sealed_binding(17, 5)).unwrap();
        let legacy = fence.lease(&answers, MAX_SECONDS).unwrap();
        let original = legacy.render_open();
        assert_eq!(
            original,
            concat!(
                "add element inet ic_numseal ra_57957a827bb7c196_tls { 13.226.1.2 timeout 120s, 44.192.1.3 timeout 120s, 54.160.1.2 timeout 120s }\n",
                "add element inet ic_numseal ra_57957a827bb7c196_dns { 1.1.1.1 timeout 120s, 8.8.8.8 timeout 120s }\n"
            )
        );
        let v1 =
            serde_json::to_value(sealed_expected(&"a".repeat(40), 9, &legacy).unwrap()).unwrap();
        assert_eq!(v1["version"], 1);
        assert_eq!(v1["dns_ipv4"], serde_json::json!(DNS));
        assert!(v1.get("dns_mode").is_none());
        assert!(v1.get("authority_ipv4").is_none());

        for seconds in [1, 17, 120] {
            let lease = fence.lease(&answers, seconds).unwrap();
            let open = lease.render_tls_open();
            assert_eq!(
                open,
                lease.render_open().lines().next().unwrap().to_owned() + "\n"
            );
            assert_eq!(open.lines().count(), 1);
            assert!(!open.contains("_dns"));
            assert_eq!(open.matches(&format!("timeout {seconds}s")).count(), 3);
            // The common closed/physical rules and explicit two-set revoke
            // are still the single actual renderer; nothing is omitted there.
            let expected = serde_json::to_value(
                sealed_expected_for(&"a".repeat(40), 9, &lease, Some(&answers)).unwrap(),
            )
            .unwrap();
            assert_eq!(expected["version"], 2);
            assert_eq!(expected["dns_mode"], PINNED_DNS_MODE);
            assert_eq!(expected["dns_ipv4"], serde_json::json!([]));
            assert_eq!(expected["authority_ipv4"], serde_json::json!(answers));
            assert_eq!(expected["lease_seconds"], seconds);
            assert_eq!(
                fence.render_revoke(),
                "flush set inet ic_numseal ra_57957a827bb7c196_tls\nflush set inet ic_numseal ra_57957a827bb7c196_dns\n"
            );
            let mut projected = expected;
            let fields = projected.as_object_mut().unwrap();
            fields.remove("dns_mode");
            fields.remove("authority_ipv4");
            fields.insert("version".into(), serde_json::json!(1));
            fields.insert("dns_ipv4".into(), serde_json::json!(DNS));
            fields.insert("lease_seconds".into(), serde_json::json!(120));
            assert_eq!(projected, v1);
        }
    }

    #[test]
    fn pinned_sealed_renderer_strict_duration_and_authority_inputs() {
        for seconds in [1, 17, 120] {
            let raw = serde_json::to_vec(&serde_json::json!({
                "version":1,"kernel_seconds":seconds,"dns_mode":PINNED_DNS_MODE
            }))
            .unwrap();
            assert_eq!(parse_pinned_lease(&raw).unwrap(), seconds);
        }
        for raw in [
            br#"{"version":1,"kernel_seconds":0,"dns_mode":"pinned_hosts_no_dns"}"#.as_slice(),
            br#"{"version":1,"kernel_seconds":121,"dns_mode":"pinned_hosts_no_dns"}"#,
            br#"{"version":1,"kernel_seconds":-1,"dns_mode":"pinned_hosts_no_dns"}"#,
            br#"{"version":1,"kernel_seconds":1.0,"dns_mode":"pinned_hosts_no_dns"}"#,
            br#"{"version":1,"kernel_seconds":true,"dns_mode":"pinned_hosts_no_dns"}"#,
            br#"{"version":1,"kernel_seconds":1,"kernel_seconds":2,"dns_mode":"pinned_hosts_no_dns"}"#,
            br#"{"version":1,"kernel_seconds":1,"dns_mode":"dns_enabled"}"#,
            br#"{"version":1,"kernel_seconds":1,"dns_mode":"pinned_hosts_no_dns","extra":0}"#,
            br#"{"version":2,"kernel_seconds":1,"dns_mode":"pinned_hosts_no_dns"}"#,
        ] {
            assert!(parse_pinned_lease(raw).is_err());
        }
        assert!(parse_pinned_lease(&[b' '; 257]).is_err());
        let fence = ClosedFence::checked(&sealed_config(), sealed_binding(17, 5)).unwrap();
        let mut reordered = answers();
        reordered.insert(HOSTS[0].into(), vec!["54.160.1.2".into(), "8.8.4.4".into()]);
        assert!(fence.lease(&reordered, 17).is_ok()); // legacy unchanged
        assert!(validate_pinned_authorities(&reordered).is_err());
        let mut changed = answers();
        let lease = fence.lease(&changed, 17).unwrap();
        changed.insert(HOSTS[0].into(), vec!["8.8.4.4".into()]);
        assert!(sealed_expected_for(&"a".repeat(40), 9, &lease, Some(&changed)).is_err());
        assert!(sealed_expected(&"a".repeat(40), 9, &lease).is_err());
    }

    #[tokio::test]
    #[ignore = "exclusive real sealed numeric Echo hosted registry renderer only"]
    async fn real_sealed_registry_acquisition_renderer() -> Result<()> {
        render_sealed_fixture(SealedMode::Legacy).await
    }

    #[tokio::test]
    #[ignore = "exclusive real sealed numeric Echo pinned DNS hosted renderer only"]
    async fn real_sealed_registry_acquisition_pinned_dns_renderer() -> Result<()> {
        let selector = std::env::var("IRONCELL_SEALED_REGISTRY_RENDERER")?;
        let mode = match selector.as_str() {
            "fixture-pinned-dns-v2-prepare" => SealedMode::PinnedPrepare,
            "fixture-pinned-dns-v2-refresh" => SealedMode::PinnedRefresh,
            _ => anyhow::bail!("unexpected sealed pinned renderer selector"),
        };
        render_sealed_fixture(mode).await
    }

    async fn render_sealed_fixture(mode: SealedMode) -> Result<()> {
        use anyhow::Context;
        use std::io::{Read, Write};
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        use std::path::Path;
        ensure!(
            std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true")
                && std::env::var("GITHUB_EVENT_NAME").as_deref() == Ok("workflow_dispatch")
                && std::env::var("RUNNER_ENVIRONMENT").as_deref() == Ok("github-hosted")
                && std::env::var("GITHUB_REPOSITORY").as_deref() == Ok("Dantiox/ironcell")
                && std::env::var("GITHUB_REF").as_deref() == Ok("refs/heads/feat/ironcell-roadmap")
                && std::env::var("GITHUB_REF_TYPE").as_deref() == Ok("branch")
                && std::env::var("IRONCELL_SEALED_REGISTRY_RENDERER").as_deref()
                    == Ok(mode.selector()),
            "requires exclusive sealed hosted renderer"
        );
        let source = std::env::var("GITHUB_SHA")?;
        ensure!(
            source_sha(&source)
                && std::env::var("EXPECTED_SEALED_SOURCE").as_deref() == Ok(source.as_str()),
            "unexpected sealed fixture source"
        );
        // SAFETY: geteuid has no pointer arguments.
        ensure!(
            unsafe { libc::geteuid() } == 0,
            "requires disposable fixture root"
        );
        let outer = std::env::var("IRONCELL_SEALED_REGISTRY_OUTER_NETNS")?;
        let current = std::fs::read_link("/proc/self/ns/net")?;
        let current = current
            .to_str()
            .context("unexpected current network namespace")?;
        let init = std::fs::read_link("/proc/1/ns/net")?;
        ensure!(
            safe_namespace(&outer)
                && safe_namespace(current)
                && current != outer
                && init.to_str() != Some(current),
            "refusing outer network namespace"
        );
        let dir_path = std::env::var("IRONCELL_SEALED_REGISTRY_DIR")?;
        let path = Path::new(&dir_path);
        ensure!(
            safe_sealed_directory(path),
            "invalid fixed sealed directory"
        );
        let directory = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        let metadata = directory.metadata()?;
        ensure!(
            metadata.uid() == 0 && metadata.mode() & 0o7777 == 0o700,
            "sealed fixture directory must be private root-owned"
        );
        let fd_path = std::path::PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
        let entries = std::fs::read_dir(&fd_path)?
            .map(|entry| entry.map(|file| file.file_name()))
            .collect::<std::io::Result<BTreeSet<_>>>()?;
        let expected_inputs = if mode.pinned() {
            ["addresses.json", "lease.json"].as_slice()
        } else {
            ["addresses.json"].as_slice()
        };
        let expected_entries: BTreeSet<_> = expected_inputs
            .iter()
            .map(|name| std::ffi::OsString::from(*name))
            .collect();
        ensure!(entries == expected_entries, "unexpected fixture inputs");
        let read_input = |name: &str, limit: u64| -> Result<Vec<u8>> {
            let input = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(fd_path.join(name))?;
            let meta = input.metadata()?;
            ensure!(
                meta.is_file()
                    && meta.uid() == 0
                    && meta.mode() & 0o7777 == 0o600
                    && meta.nlink() == 1
                    && meta.len() <= limit,
                "invalid private renderer input"
            );
            let mut raw = Vec::new();
            input.take(limit + 1).read_to_end(&mut raw)?;
            ensure!(raw.len() as u64 <= limit, "private renderer input bound");
            Ok(raw)
        };
        let answers = parse_authorities(&read_input("addresses.json", 8192)?)?;
        let seconds = if mode.pinned() {
            validate_pinned_authorities(&answers)?;
            parse_pinned_lease(&read_input("lease.json", 256)?)?
        } else {
            MAX_SECONDS
        };
        let cfg = sealed_config();
        let mut b = sealed_binding(1, 2);
        let links = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            super::super::inspect_links(),
        )
        .await
        .context("sealed link observation timed out")??;
        let expected: BTreeSet<_> = [
            "lo",
            cfg.bridge_name.as_str(),
            b.tap.as_str(),
            b.uplink.as_str(),
        ]
        .into_iter()
        .collect();
        let actual: BTreeSet<_> = links.iter().filter_map(|x| x["ifname"].as_str()).collect();
        ensure!(actual == expected, "unexpected sealed namespace interfaces");
        let link = |name: &str| {
            links
                .iter()
                .find(|x| x["ifname"].as_str() == Some(name))
                .context("missing fixed interface")
        };
        let bridge = link(SEALED_BRIDGE)?;
        ensure!(
            bridge["linkinfo"]["info_kind"] == "bridge" && bridge["master"].is_null(),
            "invalid sealed bridge"
        );
        let bridge_index =
            u32::try_from(bridge["ifindex"].as_u64().context("missing bridge index")?)?;
        let bridge_mac = bridge["address"]
            .as_str()
            .and_then(super::super::parsed_mac)
            .context("invalid bridge MAC")?;
        ensure!(
            bridge_mac != [0; 6] && bridge_mac[0] & 1 == 0 && bridge_mac[..3] != [0x02, 0x49, 0x43],
            "invalid sealed bridge MAC"
        );
        let index = |name: &str, master: Option<&str>, down: bool| -> Result<u32> {
            let value = link(name)?;
            ensure!(
                value["linkinfo"]["info_kind"] == "tun"
                    && value["linkinfo"]["info_data"]["type"] == "tap"
                    && value["link_type"] == "ether"
                    && value["master"].as_str() == master,
                "invalid sealed TAP identity"
            );
            ensure!(
                !down
                    || value["flags"]
                        .as_array()
                        .is_some_and(|flags| !flags.iter().any(|flag| flag == "UP")),
                "guest TAP must be down before rendering"
            );
            let index = u32::try_from(
                value["ifindex"]
                    .as_u64()
                    .context("missing interface index")?,
            )?;
            ensure!(index > 0, "invalid interface index");
            Ok(index)
        };
        // The preboot mode still requires TAP down. The refresh mode emits
        // only inert bytes after independent caller proof of the same VMM
        // and closed policy; require an actually up TAP and bridge, never
        // create/modify any topology or execute the rendered files here.
        let refresh = mode == SealedMode::PinnedRefresh;
        b.tap_index = index(&b.tap, Some(SEALED_BRIDGE), !refresh)?;
        if refresh {
            for value in [link(&b.tap)?, bridge] {
                ensure!(
                    value["flags"]
                        .as_array()
                        .is_some_and(|flags| flags.iter().any(|flag| flag == "UP")),
                    "pinned refresh requires active exact topology"
                );
            }
        }
        b.uplink_index = index(&b.uplink, None, false)?;
        let mut cmd = tokio::process::Command::new("ip");
        cmd.args(["-j", "-4", "addr", "show", "dev", SEALED_BRIDGE])
            .kill_on_drop(true);
        let address =
            tokio::time::timeout(std::time::Duration::from_secs(5), cmd.output()).await??;
        ensure!(
            address.status.success() && address.stdout.len() <= 65536,
            "bridge address observation failed"
        );
        super::super::validate_existing_bridge_gateway(
            &cfg,
            &address.stdout,
            u64::from(bridge_index),
        )?;
        let fence = ClosedFence::checked(&cfg, b)?;
        let lease = fence.lease(&answers, seconds)?;
        let expected = if mode.pinned() {
            sealed_expected_for(&source, bridge_index, &lease, Some(&answers))?
        } else {
            sealed_expected(&source, bridge_index, &lease)?
        };
        let identities = super::super::identity_rules(
            &cfg,
            &fence.binding.tap,
            fence.binding.tap_index,
            &fence.binding.guest,
            &fence.binding.mac,
        )?;
        let expected_json = serde_json::to_string(&expected)?;
        let files = [
            ("base.nft", super::super::base_rules(&cfg, false, false)?),
            ("identities.nft", identities),
            ("closed.nft", fence.render_closed()),
            ("physical.nft", fence.render_physical()),
            (
                "open.nft",
                if mode.pinned() {
                    lease.render_tls_open()
                } else {
                    lease.render_open()
                },
            ),
            ("revoke.nft", fence.render_revoke()),
            ("expected.json", expected_json),
        ];
        for (name, contents) in files {
            ensure!(contents.len() <= 16384, "sealed renderer output bound");
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(fd_path.join(name))?;
            file.write_all(contents.as_bytes())?;
            file.sync_all()?;
        }
        directory.sync_all()?;
        // Never run nft, CH, DNS, shell, or print binding/addresses.
        Ok(())
    }

    #[test]
    fn exact_owner_and_physical_binding() {
        let cfg = NetworkConfig::default();
        for owner in [
            "echo",
            "one---two",
            "long-name-12345678901234567890123456789012345",
        ] {
            let b = binding(owner);
            let fence = ClosedFence::checked(&cfg, b.clone()).unwrap();
            let physical = fence.render_physical();
            assert!(physical.contains(&format!("iifname \"{}\" meta iif != 17", b.tap)));
            assert!(physical.contains(&format!("ether saddr != {}", b.mac)));
            assert!(physical.contains("ether type ip ip saddr != 10.77.0.100"));
            assert!(physical.contains("ether type != { ip, arp } counter drop"));
            assert!(!physical.contains(" accept"));
        }
        let modifies: [fn(&mut Binding); 9] = [
            |b: &mut Binding| b.cell = "different".into(),
            |b| b.image = "wrong".into(),
            |b| b.tap = "other".into(),
            |b| b.mac = "00:00:00:00:00:00".into(),
            |b| b.tap_index = 0,
            |b| b.uplink_index = b.tap_index,
            |b| b.uplink = "eth0\";flush ruleset".into(),
            |b| b.mark = 0,
            |b| b.guest = "127.0.0.1".into(),
        ];
        for modify in modifies {
            let mut b = binding("echo");
            modify(&mut b);
            assert!(ClosedFence::checked(&cfg, b).is_err());
        }
    }
    #[test]
    fn closed_then_bounded_open_then_exact_revoke() {
        let fence = ClosedFence::checked(&NetworkConfig::default(), binding("echo")).unwrap();
        let closed = fence.render_closed();
        let tag = &fence.tag;
        assert!(closed.contains("flags timeout"));
        assert!(!closed.contains("add element"));
        assert_eq!(closed.matches("ct status dnat counter drop").count(), 2);
        assert_eq!(closed.matches("ct direction original").count(), 6);
        assert_eq!(
            closed
                .matches("ct direction reply ct state established")
                .count(),
            3
        );
        assert_eq!(
            closed.matches("ct original ip saddr 10.77.0.100").count(),
            9
        );
        assert_eq!(closed.matches("ct mark 91 counter accept").count(), 6);
        assert_eq!(closed.matches("ct mark 0 ct mark set 91").count(), 3);
        assert_eq!(closed.matches("tcp dport 443").count(), 2);
        assert_eq!(closed.matches("udp dport 53").count(), 2);
        assert_eq!(closed.matches("tcp dport 53").count(), 2);
        assert_eq!(closed.matches("tcp sport 443").count(), 1);
        assert_eq!(closed.matches("udp sport 53").count(), 1);
        assert_eq!(closed.matches("tcp sport 53").count(), 1);
        assert_eq!(closed.matches("fib daddr type unicast").count(), 6);
        assert_eq!(closed.matches("meta oif 5 oifname \"eth0\"").count(), 6);
        assert_eq!(closed.matches("meta iif 5 iifname \"eth0\"").count(), 3);
        assert!(closed.contains(&format!("{tag}_out counter drop\n")));
        assert!(closed.contains(&format!("{tag}_in counter drop\n")));
        assert_eq!(closed.matches("insert rule").count(), 2);
        assert!(!closed.contains("related"));
        assert!(!closed.contains("flush"));
        let lease = fence.lease(&answers(), MAX_SECONDS).unwrap();
        let open = lease.render_open();
        assert_eq!(open.lines().count(), 2);
        assert_eq!(open.matches("timeout 120s").count(), 5);
        assert!(open.contains("1.1.1.1 timeout 120s, 8.8.8.8 timeout 120s"));
        assert!(!open.contains("accept"));
        assert_eq!(
            fence.render_revoke(),
            format!(
                "flush set inet {} {tag}_tls\nflush set inet {} {tag}_dns\n",
                fence.table, fence.table
            )
        );
        assert_ne!(
            fence.tag,
            ClosedFence::checked(&NetworkConfig::default(), binding("sibling"))
                .unwrap()
                .tag
        );
    }
    #[test]
    fn exact_tuple_and_expiry_oracle_denies_stale_ipv6_and_nearby_flows() {
        let fence = ClosedFence::checked(&NetworkConfig::default(), binding("echo")).unwrap();
        let lease = fence.lease(&answers(), 10).unwrap();
        let guest = "10.77.0.100".parse().unwrap();
        let remote = "44.192.1.3".parse().unwrap();
        let fresh = Packet {
            direction: Direction::Original,
            transport: Transport::Tcp,
            state: FlowState::New,
            source: guest,
            destination: remote,
            source_port: 34567,
            destination_port: 443,
            original_source: guest,
            original_destination: remote,
            original_source_port: 34567,
            original_destination_port: 443,
            mark: 0,
            dnat: false,
            physical_verified: true,
            exact_uplink: true,
            unicast: true,
            syn: true,
        };
        assert!(lease.accepts(fresh, 0, false));
        let established = Packet {
            mark: 91,
            state: FlowState::Established,
            syn: false,
            ..fresh
        };
        assert!(lease.accepts(established, 9, false));
        let reply = Packet {
            direction: Direction::Reply,
            source: remote,
            destination: guest,
            source_port: 443,
            destination_port: 34567,
            ..established
        };
        assert!(lease.accepts(reply, 9, false));
        for packet in [fresh, established, reply] {
            assert!(!lease.accepts(packet, 10, false));
            assert!(!lease.accepts(packet, 0, true));
            for bad in [
                Packet {
                    dnat: true,
                    ..packet
                },
                Packet {
                    physical_verified: false,
                    ..packet
                },
                Packet {
                    exact_uplink: false,
                    ..packet
                },
                Packet {
                    unicast: false,
                    ..packet
                },
                Packet { mark: 92, ..packet },
                Packet {
                    state: FlowState::Other,
                    ..packet
                },
                Packet {
                    transport: Transport::Other,
                    ..packet
                },
                Packet {
                    original_source: "10.77.0.101".parse().unwrap(),
                    ..packet
                },
                Packet {
                    original_destination: "::1".parse().unwrap(),
                    ..packet
                },
                Packet {
                    original_destination: "127.0.0.1".parse().unwrap(),
                    ..packet
                },
                Packet {
                    original_destination_port: 80,
                    ..packet
                },
                Packet {
                    source: "::1".parse().unwrap(),
                    ..packet
                },
            ] {
                assert!(!lease.accepts(bad, 0, false));
            }
        }
        assert!(!lease.accepts(Packet { mark: 0, ..reply }, 0, false));
        assert!(!lease.accepts(
            Packet {
                source_port: 53,
                ..reply
            },
            0,
            false
        ));
        assert!(!lease.accepts(
            Packet {
                destination_port: 34568,
                ..reply
            },
            0,
            false
        ));
        assert!(!lease.accepts(
            Packet {
                syn: false,
                ..fresh
            },
            0,
            false
        ));
        // DNS is only fixed resolver/port; use either TCP or UDP.
        let dns = "1.1.1.1".parse().unwrap();
        let dns_packet = Packet {
            destination: dns,
            original_destination: dns,
            destination_port: 53,
            original_destination_port: 53,
            ..fresh
        };
        assert!(lease.accepts(dns_packet, 0, false));
        assert!(lease.accepts(
            Packet {
                transport: Transport::Udp,
                syn: false,
                ..dns_packet
            },
            0,
            false
        ));
        let wrong_dns = "9.9.9.9".parse().unwrap();
        assert!(!lease.accepts(
            Packet {
                destination: wrong_dns,
                original_destination: wrong_dns,
                ..dns_packet
            },
            0,
            false
        ));
        assert!(!lease.accepts(
            Packet {
                transport: Transport::Udp,
                ..fresh
            },
            0,
            false
        ));
    }
    #[test]
    fn exact_resolved_public_address_contract() {
        let fence = ClosedFence::checked(&NetworkConfig::default(), binding("echo")).unwrap();
        for text in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.0.0.1",
            "192.31.196.1",
            "192.52.193.1",
            "192.175.48.1",
            "192.168.1.1",
            "198.18.0.1",
            "203.0.113.1",
            "224.0.0.1",
            "255.255.255.255",
            "1.01.1.1",
            "::1",
            "8.8.8.8;flush ruleset",
        ] {
            let mut a = answers();
            a.insert(HOSTS[0].into(), vec![text.into()]);
            assert!(fence.lease(&a, 10).is_err(), "{text}");
        }
        let mut a = answers();
        a.insert("evil.com".into(), vec!["8.8.8.8".into()]);
        assert!(fence.lease(&a, 10).is_err());
        let mut a = answers();
        a.remove(HOSTS[0]);
        assert!(fence.lease(&a, 10).is_err());
        let mut a = answers();
        a.insert(HOSTS[0].into(), vec![]);
        assert!(fence.lease(&a, 10).is_err());
        let mut a = answers();
        a.insert(HOSTS[0].into(), vec!["8.8.8.8".into(); 17]);
        assert!(fence.lease(&a, 10).is_err());
        let mut a = answers();
        a.insert(HOSTS[0].into(), vec!["8.8.8.8".into(); 2]);
        assert!(fence.lease(&a, 10).is_err());
        assert!(fence.lease(&answers(), 0).is_err());
        assert!(fence.lease(&answers(), 121).is_err());
        // Shared public endpoint addresses are de-duplicated in the kernel
        // set, never treated as proof of unique hostname ownership.
        let mut a = answers();
        a.insert(HOSTS[0].into(), a[HOSTS[1]].clone());
        assert_eq!(fence.lease(&a, 1).unwrap().tls.len(), 2);
    }
}

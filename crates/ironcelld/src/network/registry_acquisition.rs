// SPDX-License-Identifier: AGPL-3.0-only
//! Held, pure proposed acquisition policy. Not linked in production.
//! No DNS resolver, kernel command, API, or live lease manager lives here.
use super::{guest_address, mac_for_cell, tap_name_for_cell, valid_ifname, validate_network};
use anyhow::{ensure, Result};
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
            let orig=format!("meta oif {idx} oifname \"{uplink}\" fib daddr type unicast ct direction original ip saddr {ip} ip daddr @{tag}_{set} {proto} dport {port} ct original ip saddr {ip} ct original ip daddr @{tag}_{set} ct original proto-dst {port}");
            out.push_str(&format!(
                "add rule inet {t} {tag}_out {orig} ct state new{new_syn} ct mark 0 ct mark set {mark} counter accept\n\
                 add rule inet {t} {tag}_out {orig} ct state {{ new, established }} ct mark {mark} counter accept\n"));
            let reply=format!("meta iif {idx} iifname \"{uplink}\" ct direction reply ct state established ip daddr {ip} ip saddr @{tag}_{set} {proto} sport {port} ct original ip saddr {ip} ct original ip daddr @{tag}_{set} ct original proto-dst {port} ct mark {mark}");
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
             insert rule bridge {t} cell_ingress iifname \"{tap}\" ether type != {{ ip, arp }} counter drop\n")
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
    fn render_open(&self) -> String {
        let t = &self.fence.table;
        let tag = &self.fence.tag;
        let n = self.seconds;
        let tls = self
            .tls
            .iter()
            .map(|ip| format!("{ip} timeout {n}s"))
            .collect::<Vec<_>>()
            .join(", ");
        let dns = DNS
            .iter()
            .map(|ip| format!("{ip} timeout {n}s"))
            .collect::<Vec<_>>()
            .join(", ");
        // One nft transaction, no DNS refresh or widening; kernel expiry
        // does not depend on a still-running daemon. Opening is single-use
        // by future lifecycle control, NOT a method which enforces that.
        format!("add element inet {t} {tag}_tls {{ {tls} }}\nadd element inet {t} {tag}_dns {{ {dns} }}\n")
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

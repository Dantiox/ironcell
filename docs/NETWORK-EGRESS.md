# Node-wide routed IPv4 egress policy (opt-in)

The default `unrestricted` preserves previous routed IPv4 access, **not** unrestricted
host/cross-cell access: the existing physical TAP/MAC/source-IP/ARP checks, bridge
isolation, guest-to-host new-connection denial and managed ingress policy remain.
All workload profiles share one node firewall, including ordinary, read-only and
remapped-root cells. Containers within the same cell are not individual network
policy subjects.

To opt in on an existing node, review workload dependencies and edit the local
administrator-controlled configuration (not an API call):

```toml
[network]
egress_policy = "internet_only"
```

Use `ironcellctl config check FILE` to validate and display the configured enum
before an administrator-controlled maintenance restart of ironcelld after stopping
applications/cells that depend on the network (publication may be briefly withdrawn). This command
does not inspect live nftables or prove enforcement. The daemon installs the policy
in the existing atomic nftables table replacement and then restores verified
publication rules; invalid enum values fail configuration parsing. No migration
or silent opt-in for existing installations; restore `unrestricted` intentionally
if private dependencies are needed. Older daemon binaries that do not recognize this
configuration field might ignore it; do not treat an OS downgrade as preserving this
policy. Verify running version and policy after upgrades/rollback.

## Boundary

With `internet_only`, guest-origin forwarded IPv4 traffic to the following fixed,
conservative ranges is denied, both before/after destination translation:
`0/8`, `10/8`, `100.64/10`, `127/8`, `169.254/16`, `172.16/12`,
`192.0.0/24`, `192.0.2/24`, `192.88.99/24`, `192.168/16`,
`198.18/15`, `198.51.100/24`, `203.0.113/24`, `224/4`, `240/4`.
This includes typical IPv4 link-local cloud metadata, documentation and broadcast
ranges, and intentionally denies some individual public exceptions in the
aggregates. Non-unicast destinations are also denied by the route-type check.
The destination rules apply to established guest-origin flows too. There is no
generic established-connection outbound exemption.

A legitimate reply to a managed, currently published inbound DNAT flow is
allowed only in conntrack reply direction, from the exact published cell IP and
protocol/port, to a unicast destination on the configured ingress interface
(now egress), with the original published port. Removing a publication removes
this reply rule with the other rules atomically; already-established DNAT replies
cannot use the withdrawn exception. Original-direction private flows are never
allowed by a publication rule. Existing host and IPv6 policies remain unchanged.

This is an IPv4 destination policy, **not** a proof of Internet-only physical
routing, app-level authorization, no exfiltration, DNS filtering, publisher
trust, or project tenancy. A public address can serve a proxy or internally routed
service. Private DNS resolvers, registry mirrors, device discovery, LAN APIs and
other private endpoints will become unavailable to guest-origin traffic. The
guest's existing resolver configuration and public registry availability must be
checked before enabling; no fallback to weaker firewall policy or DNS changes
are automatic. Managed inbound TCP/UDP publishing is independent of this
restriction; no direct private-destination allowlist is provided.

## Acceptance

Offline enum, rule-generation, ordering and publication-tuple tests cover both
modes. The ignored real packet fixture must run in its guarded disposable
namespace, not the host network, and cover private/special denial, public
synthetic egress, valid private-client publication reply and stale publication
withdrawal, along with existing anti-spoof, host/cross-cell and unrelated nftables
table isolation. The separate hosted normal KVM gate must validate public
registry/DNS and workload lifecycle before making a broader operational claim.
No installed host or live network has been modified by these tests.

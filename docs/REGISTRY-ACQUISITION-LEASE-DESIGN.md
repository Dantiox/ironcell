# Held host-only registry acquisition policy proposal

Status: pure test-only planner/renderer at base 6009e40. It is not linked
into the release daemon; no API, durable schema, network command, guest
change, real DNS lookup or lease execution is present. The generated
nft text is a proposed policy to validate in an isolated kernel gate,
not an accepted nftables syntax/ordering/conntrack contract.

The fixed reviewed numeric Echo release fixture proved a private slirp
namespace can acquire its exact Docker Hub image with bounded public IPs,
then revoke forwarding before start. This is not a production bridge
or installed-host acceptance.

## Closed scope and renderer

Only the exact previously reviewed numeric Echo immutable reference,
one fresh dedicated isolated canonical owner, no host-published port,
and one explicit verified uplink are envisaged. The typed planner
validates canonical allocated IPv4, isolated owner-derived cell name,
deterministic TAP name and guest MAC, nonzero distinct physical interface
indexes, safe names and a nonzero lease mark. Validation is not a witness
that a TAP, VMM or owner actually exists. Those must be established by
production lifecycle code under the mutation lock, not API inputs.

A permanent IPv4 routed fence is proposed before the generic forward
accepts, with out/in chains that terminate in drop. Inbound and outbound
leases both require the exact verified uplink name/index, direction,
current packet and original conntrack association to the guest and an
allowed tuple, with no DNAT/related-flow exception. A fresh exact
original flow is marked only if unmarked; later packets/replies require
that mark and still-live timed set membership. No ordinary policy is
replaced and no other cell's tuple is intentionally affected.
Physical validation also supplies an additional drop-only bridge
guard for the exact TAP name, verified index, MAC and IPv4, rejects
IPv6/non-IPv4/ARP and retains existing isolated ARP/identity behavior.
The existing bridge policy is required; the renderer never substitutes
a broad bridge accept. Host-initiated guest-agent traffic uses existing
host input/output paths (not this forwarded lease); no new host service
or public DNAT rule is created.

Fixed registry authority names are auth.docker.io, registry-1.docker.io,
production.cloudfront.docker.com. Each reviewed host resolution supplies
1–16 canonical public A addresses, at most 48 total, no extra names or
private/special-use/multicast IPv4, no overlap with the guest subnet.
Shared valid addresses are de-duplicated. No DNS or route is queried by
the planner. The production resolver must use a bounded authenticated/
trusted resolution path, validate returned A addresses and TTL, handle
missing/malformed/expired answers as denial and never widen or refresh
in an active lease. Current packaged guest resolvers are fixed
1.1.1.1/8.8.8.8; the narrow packet list allows only these addresses
UDP/TCP53 and exact reviewed A addresses TCP443 during acquisition.
DNS to these public resolvers does not restrict question names.
A shared CDN IP does not authenticate a hostname, URL, repository or
path; this is a destination/port lease, not an application-layer
registry firewall. Normal guest TLS and immutable OCI digest validation
remain essential. Unexpected CDN changes or a pull exceeding the
lease fail closed; there is no mutable fallback.

One atomic opening transaction populates only that owner's previously
empty timeout sets (1–120 seconds). The existing deadline is not renewed.
One atomic closing transaction flushes only those two exact named sets;
the permanent drop guards remain. No global ruleset/table flush,
conntrack-wide cleanup, wildcard route, DNS proxy, or host policy change.
The kernel—not a daemon timer alone—must enforce expiry on every packet
including established traffic. Closing must be verified before reporting
acquisition complete. A future mark allocator must prove no collision
with host conntrack-mark usage or a stale same-address generation; no
mark is currently reserved or allocated by this pure renderer. If exact
conntrack matching or mark coexistence cannot be proven, hold this design
and do not weaken packet checks.

## Lifecycle gates before any activation

Existing deployment creates/boots the target before its durable workload
reservation. A new sticky state schema and exact scope/owner/image ledger
must instead persist and fence a new scoped cell **before** its first
network side effect. Install closed routed guards before TAP creation;
create TAP down, verify physical identity/master and install physical
guard before bringing it up. Existing generic omitted scope/hashes stay
unchanged. No migration of existing workloads, no reopening on start,
snapshot restore, same-owner recovery, maintenance or daemon restart.
On startup, install complete closed guards for all durable scoped owners
before restoring their ordinary TAP identity; new rules must never
interpret an unverified/missing owner as default unrestricted. Schema
older readers must refuse the newer state. Revoke and verify before
stop/delete/reassignment, never clear permanent owner fence until
confirmed destruction; IP, TAP and conntrack mark reuse must fail closed
if identity or removal is uncertain.

Before a single opening, verify same current VMM process and TAP
generation, exact owner and empty durable and real guest inventory,
maintenance off and persistence healthy, under mutation lock and a
serialized kernel transaction. The renderer does not yet enforce
one-shot allocation, time of opening, collision checks across owners,
kernel receipt, daemon crash handling or rollback. The future caller must
make the actual kernel command cancellation-safe and reconcile its
commit outcome. Durable pending remains on ambiguous guest/lease result;
do not retry, adopt a different owner or expose a port. If a normal revoke
fails, retain quarantine and block all further use until the exact
permanent deny is verified. Kernel expiry bounds the remaining window
even if a daemon crashes. No online fence removal or blanket security
claim.

Current ordinary guest POST combines pull and execution. It cannot
establish that no app sends traffic during acquisition. A future
separate fixed pull-only guest capability must verify exact cache/image
identity and absence of workload/volume effects, then revoke and verify
the lease, then run only the exact cached object with no-pull policy.
Without that real split, do not claim application egress never occurred
or expose a general-purpose acquisition API.

Required actual disposable packet gate: real production bridge/TAP with
two unrelated cells, positive exact DNS/443 original+reply transport,
negative nonmember/private/wrong port/direction/source/malformed
IPv4/IPv6/sibling, same-name replaced TAP index and incorrect MAC/IP;
unrelated ordinary cell continues normal policy. Hold an established TCP
connection through close and prove packets reach the drop path in both
directions, zero new accepted bytes, then prove stale tuple/mark cannot
reopen. Kernel expiry after daemon kill and restart/retained recovery
remain closed. Simulate cancellation after actual kernel commit and
unknown removal, no public DNAT, no global nft/conntrack changes.
Verify exact nft JSON and actual traffic, not merely rule strings or
successful command exit. Only then run fixed reviewed release image
pull/revoke/cache-only lifecycle separately on hosted disposable KVM.

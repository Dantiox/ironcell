# Held Memos runtime contract (not an executable driver)

This component follows the exact standard 65536-map fixture design and preboot
receipt, but intentionally has **no executable entry point**, network commands,
VM launch, HTTP client, or cleanup commands. The pure contract tests do not
establish actual kernel observations. Do not wire it into a workflow before an
independent driver supplies and validates the following evidence.

- Host outer guard: exact existing `kvm-memos-spent.py::hosted_identity/reserve`
  and independently selected preboot source/asset pins. Future execution must
  be hosted manual first attempt, root in a freshly owned `unshare --net --`
  child, with sanitized fixed env and outer namespace identity passed over a
  guarded private channel; no uplink, slirp, forwarding, DNAT or host policy
  changes. No fixture command outside that namespace.
- Network: reuse actual `kvm-direct-app-paired-probe.py::verify_guard_probe,tap`
  rules, fixed `icapp0`, host 192.0.2.1/30, guest 192.0.2.2/30, no guest
  default gateway. Require namespace distinct from original and PID1; disable
  IPv4/IPv6 forwarding and IPv6 in the child namespace. Validate each actual
  interface/index/type/master, canonical addresses, all IPv4/IPv6 routing
  tables and policy rules, and complete nft rule readback (not merely a table
  name/counter). The pure projection removes only explicitly validated
  loopback routes/address records; no unrecognized rows can be dropped.
  Synthetic deny witness precedes TAP install; actual device guard and zero
  external-attempt counter are re-read across the proof. Normalized route
  rows use table/type/destination/device/scope; exact hosted Linux formatting
  is not established by these pure tests.
- VMM: fixed argument vector mirrors the existing numeric proof driver,
  without gateway, plus exact Memos source/run/attempt/generation/token hashes.
  No raw bearer in argv; token generated separately. Before boot verify exact
  kernel/VMM/agent/source/clone pins and absent socket, private work ownership.
  Future observer must hold a pidfd from the owned child, match PID/start
  ticks, actual executable dev/inode, exact argv, same netns and TAP ifindex.
  Match clone path dev/inode to an actual open VMM disk FD, and actual TAP
  fdinfo `iff` to the fixed TAP. Match the private socket pathname stat and
  exact /proc/pid/net/unix pathname-associated socket inode to an actual
  owned socket FD; do not equate VFS inode and socket inode. Establish all
  these facts independently before and after each health/proof request.
  The current source establishes expected identities but not the actual
  Cloud Hypervisor v55 fdinfo/Unix-table readback shape in this experiment;
  hold positive execution until that collector is implemented and reviewed.
- Wire: exact authenticated health and 12-field proof, no-store, closed
  response fields, max4096. Future client must enforce exact HTTP/1.1 wire
  framing/content type/single no-store, no redirect, absolute request deadline
  5s health/380s proof, low-level body bounds, no credential output. OneShot
  consumes the host durable guard before exactly one POST, never retries or
  accepts a late changed observation. It is not a network client and cannot
  independently enforce callback clocks or actual framing. On failure close
  the guard; a deliberate negative replay is a separate reviewed check only
  after confirmed first result. Do not issue an unauthenticated POST as a
  speculative access probe in this one-shot component.
- Teardown: always reap exact owned process (bounded pidfd-safe termination,
  no generic kill or socket adoption). Never remove a running/unproven clone
  or its TAP; after proven exit remove only owned private artifacts, preserve
  spent marker and original bundle, verify source hashes and namespace
  emptiness. No app HTTP/accounts/data/payloads, no production route, no
  public exposure, no installed-host or actual guest egress claim.

The pure receipt shape, fixed argv, projection and sequence tests can be run
with `python3 -B scripts/test-kvm-memos-runtime-contract.py`. No KVM or actual
network operation is required or permitted in those tests.

## Held readback parser subset

`kvm-memos-runtime-observe.py` projects bounded synthetic/raw observations
without collecting them, running commands, or providing a launch path.
Tagged upstream evidence: [Linux v6.8 tun fdinfo](https://github.com/torvalds/linux/blob/v6.8/drivers/net/tun.c#L3319-L3337)
exports the attached interface name, and [Linux v6.8 UNIX table](https://github.com/torvalds/linux/blob/v6.8/net/unix/af_unix.c#L3102-L3139)
reports listen flag, stream type, state and kernel socket inode with path.
[Cloud Hypervisor v55.0 TAP open](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/net_util/src/tap.rs#L141-L180)
uses the actual tun character device and retains/clones its descriptor.
The parser therefore requires matching fixed TUN character device and exact
iff, actual clone regular-file dev/inode, and a namespace-wide listening
socket inode independently matched to an observed owned process FD.
The socket pathname dev/inode is kept separate.

The interface/address/all-table IPv4 route/default-policy/sysctl parsers
reject unexpected or malformed rows and do not infer missing facts. This
is a strict candidate projection, not evidence that the actual hosted
iproute2 output will fit it. IPv6 and nft exact full rule/chain/counter
projection and atomic actual proc collection are still outstanding.
Do not set `nft_exact` from caller assertion or merely matching a baseline
dump. Actual FD observations require an owned pidfd, fixed procdir and
before/after process identity checks; this module accepts internal raw
observations only. No raw proc table, paths, IDs or addresses leave the
fixture. Prior numeric KVM gate provides only bounded marker-level evidence,
not actual FD/nft JSON readback captured for this Memos contract.

Run `python3 -B scripts/test-kvm-memos-runtime-observe.py` offline. No
network or VM commands run.

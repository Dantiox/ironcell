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

## Held bounded adapter collection

`kvm-memos-runtime-collect.py` composes the prior projections with a fixed
read-only argv map (ip link/address/all-table routes/policy; nft list tables
and its one netdev guard table, no global host rule read). Each adapter call
has a 3s operation cap and 64KiB stdout cap within 15s sampling, fixed child
environment, namespace checked before/after, and fixed sysctl read labels.
Real child process deadline, output bounds, reaping and procfs reads must be
enforced by a future private adapter; the present code invokes no subprocess.

The [Ubuntu Noble nftables 1.0.9-1ubuntu0.2 JSON schema](https://manpages.ubuntu.com/manpages/noble/man5/libnftables-json.5.html)
documents named counter string references, match/payload/prefix forms,
netdev chain device/hook/priority/policy and table/chain/counter/rule handles.
The candidate expected policy inspects the complete exact isolated table
inventory, one ingress default-drop chain, four exact ordered expressions,
sole named denied counter zero, no additional object or rule, same observed
table handle. It does not normalize unknown JSON expressions or treat a
previous captured dump as authority. Actual symbolic EtherType/ARP field
and implied protocol-dependency output of these exact rules is not established
by the prior marker-only gates. If it differs, the candidate parser rejects;
do not add guessed representations. Actual iproute2 all-table route and
policy-rule formatting also requires hosted readback acceptance.

The process adapter checks a fixed owned pidfd identity from
[Linux v6.8 pid.c](https://github.com/torvalds/linux/blob/v6.8/kernel/pid.c),
Pid/NSpid in the unchanged PID namespace (unshare net only), live poll,
pinned procdir dev/inode, start ticks and network namespace both before and
after the bounded sample. It uses prior inode/FD/socket/TAP projections and
rejects drift. Actual pidfd creation, fd-relative reads and procfs race
proof still need a separately reviewed driver; the adapter seam has no
runtime caller. No VM, HTTP, nft, ip or proc access in these tests.

Run all three pure test files; this is not a real hosted acceptance.

## Held real read-only adapter (not invoked)

`kvm-memos-runtime-adapter.py` supplies actual private read callbacks
without a runtime entry point. Constructor requires exact hosted identity,
root, known spent guard/workspace/run and an owned unreaped Popen child
with exact fixed argv. It refuses the original/PID1 network namespace
before command reads. It pins /proc and fixed pid directories, namespace,
FD/FDinfo/net directories and private workdir by open descriptors; pins an
owned pidfd, compares process path/current procdir inode and poll state,
and reads exact bounded FD-relative names. Actual disk FD and listener
inode must match the pinned clone and socket observation; fd list and
readlink/stat identities are rechecked and unknown/churning data rejects.
TAP fdinfo and listener assumptions remain as in the source-backed
projection. The original source and clone guard is checked before/after.

Only the fixed read-only absolute ip/nft argv map is admitted, with
root-owned non-writable executable, fixed environment, no shell, closed
stdin, discarded stderr, streamed bounded stdout and monotonic deadline.
On error the owned direct read-command child is killed and reaped (never
the VMM). No arbitrary child, path, command or process ID interface is
exposed. Sysctl reads are FD-relative fixed names; IPv6 disabled is
required. Proc iteration checks time and bounded list/file lengths;
an uninterruptible kernel proc/sysctl read is not an independently proven
hard cancellation guarantee, so a future outer runner also needs its
own bounded supervision. No cleanup or VM signal is implemented here.

The adapter was **not invoked**. Tests use actual private temporary files
only for bounded no-follow/FD-name helpers, fake pipes/selectors/processes
for command success/overflow/timeout and never run a real command.
Unknown hosted iproute2/nftables/proc formatting still fails closed.
Keep this held until signed seed/guest/preboot and independent hosted
runtime integration, actual policy readback, wire and teardown gates are
reviewed. This does not establish a successful boot, a Memos object, an
app setup target or a production access path.

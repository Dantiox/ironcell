# Numeric Echo release guest lifecycle (host activation held)

This branch is a release-buildable guest prerequisite, not host admission,
an installed release, a general remap, or a rootless Podman engine.
The separately accepted no-port CI fixture used verified offline image
content; this release variant does NOT reuse that ingestion model or
claim its local registry association. It invokes the normal exact pinned
registry acquisition and requires the canonical RepoDigest receipt,
immutable local ID, manifest/config digests and no declared VOLUME. The
initial complete image inventory must be empty; the fixed absolute local
Podman pull always acquires the exact pin with no injected credentials,
known auth paths/overrides refused. If
that request fails, no alternate image, storage driver, privilege,
identity, local import or network workaround is permitted.

Feature guest-remap-numeric-echo-v1 is exclusive of all existing
release variants and CI observers. Authenticated health states
guest_variant=disjoint_numeric_echo_release_v1 and numeric_echo_profile=1
only after exact outer maps and security preflight. The health-only
numeric guest remains separately compiled and has no workload routes.

Only fixed HTTP Echo UID/GID1000:1000, exact image/config, stock command,
no ports/volumes/custom environment/caps, one CPU/128MiB and disjoint
child0:65536:65536 mapping may be admitted. Exact selected-init two
samples compare kernel maps, all four UIDs/GIDs, no child-root
supplementary group, zero capability masks, NNP/seccomp, cgroup2 full
object ID membership and pids512. The stable private full-object digest
is independent of volatile PID/start ticks/namespace; no descendant or
application HTTP proof is implied.

Journal /var/lib/ironcell-numeric-echo-v1/owner.json is root-private and
durably writes Posting before image acquisition or workload mutation.
Read-only inventory/health operations can initialize Podman graph-store
metadata; no workload or image is acquired by those queries. Starting, Stopping,
Retiring are durable intent transitions before mutation; Registered and
Retired are committed only after exact result verification. An interrupted
transition, missing record in existing journal directory, stale temporary
file, malformed/unknown phase or mismatched object fails closed. A failed durable write (including rename visible before directory fsync
failure) latches all subsequent positive operations off in this agent
process. Restart cannot prove the previously failed fsync durable; the
host sticky ledger independently fences that uncertainty. There is
no supported online clear or retry of uncertain creation/lifecycle. A
retired owner cannot re-admit even if Podman inventory is empty.
Stop/start applies only the registered exact object; delete leaves
the retirement record. Quiesce only acts on exact known owner or
verified empty guest, never uncertain state. The local guest disk is
not tamper-proof; a malicious guest root, disk rollback or complete
journal-directory deletion cannot be detected by the missing-directory
check alone. A separately implemented host sticky owner/variant/bundle
ledger must independently bind the same immutable object digest and
fence any lost/ambiguous state; no host selection, state schema or
public API has been activated by this change.

All dedicated guest routes are authenticated, bounded, no-store;
nonempty requests are denied except strict admit `{name}`. The guest
returns only typed receipts or fixed, redacted failure, never raw IDs,
PIDs, proc data or subprocess output.

## Source-pinned hosted runtime acceptance

The separate hosted runtime-only gate passed at exact feature commit
6009e40857517b64cceca684dd305ec0e7bed11e:
[run 53088415654, attempt 1](https://github.com/Dantiox/ironcell/actions/runs/53088415654),
job 164394097980. All mandatory stages succeeded; the other seven jobs
were skipped. The exact KVM completion and independent receipt markers
each occurred once with zero failure markers.

The actual disposable Cloud Hypervisor v55.0 VM booted the independently
built schema 4 release guest, acquired the exact canonical pinned HTTP
Echo image through its fixed public IPv4 destination allowlist, and
verified selected-init identity and security facts. The same object
survived explicit stop/start and guest reboot after the uplink was
revoked. Retirement/reboot denied readmission; 36 generic-route denials,
plus the separate synthetic network fixture's five private-network guard
probes and unsolicited inbound denial passed. The forwarded registry
traffic and selected-init VM admission were actual guest observations.
No ports, local seed or image injection were used; the VMM was reaped
and source disk hash remained unchanged. This is destination-IP allowlist
evidence, not a hostname-exclusive firewall claim.

[Bounded evidence artifact 18380109229](https://github.com/Dantiox/ironcell/actions/runs/53088415654/artifacts/18380109229)
contains five files, ZIP 4465 bytes, archive SHA-256
44941316b0fd2a2efeb5a3f32dac0889ca31569f805b7d4a54279adbb0dfd229.
The closed NUMERIC-ECHO-RELEASE-CI.json receipt SHA-256 is
b09a5d59dc59f5625d8c1f554d79012b4f9aff90ab904e45f56793cd0f0c8939;
the complete asset manifest SHA-256 is
f1f5385c4fc0df5f9a7399ea132ecbcc99179e66937c5548816f79ab83017c9d.
Independent review verified the exact source/run/attempt, small file
hashes, closed receipt, fixed VMM pins, init source hash and schema 4
build evidence. Full rootfs/kernel bytes were verified on the hosted
runner; the small artifact does not independently supply those bytes.

This is acceptance of the fixed no-port guest profile and its selected
init, not application HTTP behavior, all descendants, general rootless
Podman, production host/API admission, installed host compatibility or
migration. The host sticky ledger and host integration gates remain
separate. No OCI/ISO package, signing or production publication followed
from this runtime acceptance.

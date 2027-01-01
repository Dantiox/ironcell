# Held numeric Echo release guest lifecycle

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
PIDs, proc data or subprocess output. Real hosted release guest
acquisition and positive lifecycle/boot re-observation on an isolated
disposable VM are required before host integration. No production
package or registry publication follows from these offline tests.

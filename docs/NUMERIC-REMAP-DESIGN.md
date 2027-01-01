# Held design: disjoint remap for explicitly numeric ordinary workloads

Source audit: exact IronCell `66dc46e`; design only, no runtime, admission,
default kernel, existing guest asset, state migration or catalog change.
This is a candidate expansion of workload identity isolation, **not
rootless Podman**. The guestd/Podman outer namespace still runs UID/GID 0.
The VM remains the host security boundary.

## Current proof and the gap

The ordinary guest uses outer UID/GID map 0:0:65536. The separate pinned
production remap bundle (`guest-remap-v1`) uses 0:0:131072, and the closed
HTTP Echo profile uses
`--uidmap=0:65536:65536 --gidmap=0:65536:65536`, so container UID/GID 0
is seen as 65536 by guestd. It accepts exactly one pinned image, user 0:0,
no volumes, env, capabilities or custom command, and never falls back to
the ordinary variant. See [the existing remap contract](REMAP-PROFILE.md)
and [the artifact contract](GUEST-REMAP-PACKAGING.md).

The selected-init ordinary security observer at this revision improves
operational visibility but neither remaps a process nor proves the
original request. It returns guest-visible identity/capability/cgroup
facts only. Its exact full-Podman-ID cgroup and PID-membership binding
should also be moved into the **existing** typed remap proof before
expansion. Rebuilding the existing remap bundle changes its rootfs digest;
do not overwrite or migrate the original pinned artifact on deployed
cells. In `crates/ironcell-guestd/src/remap_variant.rs`, the current
`evidence` repeats inspect, start ticks, UID/GID maps, user namespace
inode, credentials and pids, but `check_pids` accepts a generic
kernel cgroup path; a reused PID before the initial sample is not
independently bound to the selected object's full ID. The ordinary
observer uses a pinned proc directory descriptor, exact cgroupfs
`libpod_parent/libpod-<full 64hex ID>`, cgroup-v2 filesystem and direct
PID membership in both samples. No weakening of existing map/identity
proof is warranted. Retest the existing closed profile on KVM first.

## Smallest useful next slice

A distinct prospective, explicitly selected numeric remap policy (working
name `disjoint_numeric_v1`) is an orthogonal typed namespace choice, not
another caller-selectable profile label and not the existing
`remapped_root_acknowledged` contract. Omission retains exact ordinary
serialization, hashes and behavior. Reject unsupported policy rather
than implicitly allocating a standard VM.

- Only new, fresh, canonical dedicated isolated cells, one workload ever
  admitted per cell in the first slice, no co-location or reuse of an
  ordinary, existing HTTP Echo or formerly volume-bearing cell.
- A **fixed closed allowlist of initially reviewed workload descriptors**,
  each with an exact linux/amd64 child image manifest reference and expected
  config digest, both inspected/verified before run with
  existing image policy and immutable selected local image ID. Do not
  fall back to tags, arbitrary caller-supplied digests, generic registry
  resolution, root or other maps. The namespace contract can generalize
  later, but do not expose arbitrary images in this first accepted slice.
  No image-declared VOLUME (unknown/malformed refuses), no managed
  named volumes, env/secret input, caller command/entrypoint or
  capabilities, host devices/mounts, privileged flag, stack or custom
  Podman option. Use the reviewed image's stock entrypoint/CMD.
- Explicit canonical positive numeric UID and GID each **1..65535**.
  Existing ordinary syntax accepts positive u32 values beyond this range;
  do not change that legacy contract. The new child mapping is a fixed
  65536 ID interval, not a dynamic allocator:
  UID/GID `x -> 65536 + x` (65537..131071); 0, 65536, other overflow,
  missing/named/default USER and compatibility acknowledgements are
  refused by the new policy. Use checked arithmetic and exact maps.
  Supplementary groups must belong to this mapped interval, with no
  child-root group (65536) in this initial numeric slice; no raw group
  additions or host subuid/subgid changes.
- Fixed zero capabilities, no-new-privileges, vendor seccomp, pids512 and
  ordinary cgroup/resource admission. Begin with explicitly bounded
  resource size and only reviewed small stateless images; OCI layer
  ownership outside representable IDs, setgroups, startup checks, pasta
  and conmon compatibility are observed, never assumed. No root
  ownership repair or capability fallback.
- No node-wide publication in the initial slice. If a probe/service must
  be reached from the trusted host, one explicit guest-local TCP listener
  through the already separate guest-only scope is a **separate
  combination gate**: retain its full owner, same-IP DNAT deny and
  snapshot prohibitions and make no setup-tunnel/public reachability
  claim. At 66dc46e, api.rs::check_guest_only_owner explicitly requires
  a standard guest, and validate_guest_only requires exact schema 9,
  the standard variant and no typed profile. Therefore this combination
  is **currently refused**; introduce a narrowly exact-dispatched combined
  policy with its own supported state floor and full packet/lifecycle
  acceptance before allowing it, preserving old schema9 semantics. Default no port; no automatic public catalog install. Typed
  descriptor read-only plan/apply and old request replay behavior remain.

Use a separately release-buildable **new** bundle identity/pin, e.g.
`guest-remap-numeric-v1`, with the same reviewed outer map construction
and independent manifest/kernel/rootfs/init/agent verification. Do not
retag, overwrite or silently broaden the already-pinned HTTP Echo guest.
The current production variant's only profile and ordinary guest routing
remain unchanged. A new variant must expose a distinct authenticated
capability only after exact outer map and security preflight; reject all
ordinary/legacy and other-remap requests, never debug routes, arbitrary
exec or generic guest inspection. Reuse bounded fixed Podman operations,
not a new user-selectable CLI surface.

The upstream [Podman run mapping documentation](https://docs.podman.io/en/latest/markdown/podman-run.1.html)
describes the intermediate namespace interpretation under nested/rootless
detection. The exact already-pinned Podman 6.2.1 Linux cgroupfs implementation
(`libpod/container.go:31`, `libpod/runtime_ctr.go:389–415`,
`libpod/container_internal_linux.go:372–375` in
[upstream v6.2.1](https://github.com/containers/podman/tree/v6.2.1))
provides the default `libpod_parent/libpod-<full ID>` path.
The known HTTP Echo root remap proves one image/runtime mapping, **not**
stock nonroot layer ownership or different application identities. The
new variant must independently prove image ownership and actual UID/GID.

## Held executable descriptor design oracle

The prospective first slice is deliberately constrained in
`crates/ironcell-core/tests/numeric_remap_design.rs`, an integration-test
target only. It adds no release binary code, exported policy type, wire
field, route, guest variant or state schema. The test exercises the
existing strict `DeployContainerRequest` shape and a private, explicitly
selected prospective namespace choice. A future production path must
still independently establish image metadata and real fresh-cell/durable
identity facts; the test does not perform those operations or establish
trusted image authenticity.

The two candidate descriptors are fixed, not a generic allowlist endpoint:

| Candidate | Immutable linux/amd64 child manifest | Config digest | Explicit UID:GID | Guest-visible UID:GID |
| --- | --- | --- | --- | --- |
| HTTP Echo | sha256:2c213d6c05a0f68adfe9c7fe1a78a314e5c4fee783e2ee8592d49f10d0c4513f | sha256:04fa556e62bddac2a783622a3cccc35d6d5c599199eecf75b6b4f2bc76c8c825 | 1000:1000 | 66536:66536 |
| NGINX unprivileged | sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8 | sha256:005e8888e201134b2cc14026d226638eb1ff8e3f011360b3cdd707c4c66cf4f1 | 101:101 | 65637:65637 |

Both model exact stock command, explicit nonroot numeric identity,
sensitive isolated placement, one vCPU, 128 MiB, no publication scope,
no ports, volumes, environment, stack, devices, custom arguments,
privileged/host networking or added capabilities. Explicit projected
metadata must match the canonical reference, manifest, config, selected
local image ID, linux/amd64 and no declared VOLUME. Unknown metadata,
cross-image pins, other USER or resource values, existing/retired/
orphaned/unknown cells, noncanonical placement and absent or legacy
namespace choice are rejected. Numeric mapping tests cover both
mathematical boundaries 1 and 65535, invalid zero/overflow and
supplementary groups; actual app identities remain narrower than the
representable interval. Unknown new wire fields/enum values still fail
current production deserialization, by design. Actual KVM identity,
app/layer compatibility, state and lifecycle proof remain prerequisites.

## Durable mapping and lifecycle boundary

The current state persists `spec_hashes`, not full original request
identity/caps/env, and `remap_container_ids` only for the closed HTTP Echo
profile (`crates/ironcelld/src/api.rs`). A hash is not an identity ledger.
A separate nonsecret typed durable record is needed for the numeric mode,
before creating the first variant VMM or storage and before guest POST:
canonical cell/owner, variant and exact bundle pin, map version and fixed
range, expected numeric UID/GID, manifest/config digests, exact
request-hash binding and reserved scope; a durable ever-admitted/retired
latch set before the first guest mutation (including unknown outcome),
private stable object-ID fingerprint after actual creation. PID, ticks
and namespace inode remain private **volatile** rechecks, not durable
continuity keys across VM restart. No raw Podman ID, credentials, env,
logs or guest filesystem paths in public inventory or receipts.
Use a new explicitly supported sticky schema version (current maximum
here is 9; assign next unused version at integration), old-reader
rejection, atomically persist reservation before each possible side
effect. A crash or uncertain request retains owner and mapping; no
automatic retry, no proof by state edit and no fallback. Do not infer
support from numerically higher unknown schemas. Update every exact
schema predicate, updater downgrade gate, snapshot/backup and recovery
validator, checked plan and placement matrix before activation. In
particular validate_remap_reservations currently assumes **every**
nonstandard variant owns HttpEchoRemapV1; !is_standard() branches in
vmm.rs, api/recovery.rs, api/checked_start.rs and other lifecycle/
publication gates must switch to exact closed variant dispatch, never
interpret the new variant as the old profile or broaden a binary test.

Host must check authenticated guest variant/capability, private proof
exactly binds registered immutable image/config and observed stable
container object, selected PID start ticks and namespace identity, both
exact maps, expected guest-visible real/effective/saved/fs UID/GID
`65536 + x`, disjoint supplementary group range, all five cap sets zero,
NNP1, seccomp mode2 + positive filter count and exact own pids.max512.
No claim that mode2 proves the exact vendor BPF filter or every descendant
has the same identity. Require exact full-ID cgroup leaf and direct PID
membership twice, stable inspect and private raw samples, no arbitrary
paths exposed. On run/start/recovery, make proof mandatory before
registered running/publication, persist stable private identity before
any publication, compare on restart. Unknown or mismatch remains pending
or quarantined, with no publication and only explicitly authorized
safe stop/delete/reconcile; no forced removal or automatic restart
attempt on uncertain identity. Existing interrupted-launch recovery
fence remains active.

Cell stop/start preserves intended workload identity, no pull/run/replace.
Explicit stop clears intent; checked start only same exact existing
object after static and kernel proof, not another same-name object.
First slice does not redeploy into a retained numeric remap cell after
container deletion, even same logical owner. The durable ever-admitted/
retired latch prevents accepting an apparently empty retained cell even
after a failed/unknown creation or cleanup. Preserve its mapping/owner
until confirmed cell deletion; no implicit remap-to-ordinary promotion.
Snapshot/create/restore/export/import and portable recovery of the new
variant remain refused, like existing remap cells. No named-volume
ownership compatibility or data migration. Ordinary snapshots, legacy
workloads and existing HTTP Echo remap semantics remain unaffected.

Volumes are a separate hard milestone. Current managed mounts use local
driver and `:nocopy`; Podman can initialize empty destination ownership,
but retained files, child ID mapping, image layer IDs, Podman
vfs/overlay storage, remap pin and snapshot ownership must be proven
together. Never recursively chown existing data or blindly restore
legacy disk into a different namespace. Env/secret memfd transport
currently uses a guest-agent procfd that Podman reads before workload
launch; review nested namespace FD access and leakage separately before
allowing it. Generic app rootless means the Podman engine itself
unprivileged, with distinct subordinate-ID allocation and storage/network
semantics; that is a different project, not delivered by this mapping.

## Acceptance order (all held until independent real evidence)

1. Repair and rerun **existing** exact HTTP Echo production remap
   identity-binding gate. Wrong full ID/parent/descendant, stale/reused
   PID/missing membership, malformed/hung/oversized evidence and changed
   maps/ns/ID fail closed. No observer/debug route in release package.
2. Unit/real-router tests for the new closed contract: positive numeric
   bounds and mappings including 1/65535, reject 0/65536/overflow,
   image/default USER, raw arguments/env/caps/volumes and unsupported
   metadata; ordinary and existing remap refuse new policy, variant
   refuses all old policy; absent/wrong bundle/pin/version/name and
   wrong actor checked plan fail without effects. Persist new owner
   before spawn/POST, preserve on cancellation/timeouts, old reader
   rejects, all earlier supported schemas continue, reject unknown
   higher state. Test snapshot/start/stop/delete/recovery gates,
   no implicit promotion/reuse or unrelated-cell regression.
3. Dedicated disposable hosted KVM only after normal full KVM: exact
   separate release variant, stock kernel and previously accepted
   ordinary lanes unchanged; at least two fixed independently reviewed
   immutable no-VOLUME stock-entrypoint stateless apps using *different*
   positive UID/GID, one with image-owned nonroot path. Prove image
   manifest/config/local ID, guest outer map, distinct child namespace,
   both maps and actual mapped full identity, group/cap/security/pids
   and exact cgroup/PID binding (not only configured user). Verify real
   app behavior over a separately accepted fixed guest-only path,
   port nonpublication and denial of routed peer+cross-cell ingress;
   existing unrelated public service unaffected. Repeat own same-object
   proof after guest/daemon restart and explicit stop/start; reject
   mismatch without republish/retry, deny ordinary/other profile and
   owner/cell reuse, preserve old HTTP Echo proof. Actual snapshot
   refusal, cleanup and sticky schema. No arbitrary exec, live host,
   root fallback or raw app/kernel values. Publish only bounded fixed
   success/failure categories, no runtime support claim on partial pass.
4. Only after independent exact KVM/packaging acceptance, consider
   exposing explicit reviewed numeric remap opt-in. Repeat broader
   image compatibility and then separately design durable volume,
   secret and multi-workload mapping. Do not make it universal/default
   or advertise rootless, data migration, portable backup, all registry
   compatibility or stronger all-process security.

## Held ledger validation model

The separate [host integration plan](NUMERIC-REMAP-HOST-INTEGRATION.md)
is complemented by the standalone test-only
`crates/ironcelld/tests/numeric_remap_ledger_design.rs`. It validates a
closed prospective record and strict cell-keyed map, bound exact candidate,
canonical owner, mapping and opaque source pin, monotonic phase transitions,
same-object confirmation, retirement and duplicate/collision refusal. Its
synthetic source pins and deletion confirmations are **not** guest evidence.
It neither allows schema 10 nor reads/writes installed state, registers a
workload or starts a process. A future host implementation must additionally
derive verified inputs, provide a crash-safe transaction under the mutation
lock, verify external cell/container/pending/port invariants, bound all
persistent input and prove lifecycle behavior; a successful model test
establishes none of those runtime properties.

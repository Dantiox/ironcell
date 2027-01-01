# Executable slices for a separate positive numeric remap guest (held design)

This complements the proposed durable owner/mapping ledger in
NUMERIC-REMAP-DESIGN.md. It is not a new installed profile or a replacement for
ordinary guests or the existing HTTP Echo root-remap variant. Source audited
at 70b9319; offline pure positive identity fixture 4300e84. No guest build,
image fetch, application run, host change, or new KVM observation was performed
for this design.

## 1. Closed inputs before any new runtime route

Use two reviewed immutable Linux/amd64 candidates, not an arbitrary digest:

| Descriptor | Manifest image | Config SHA-256 | UID:GID | Stock service |
| --- | --- | --- | --- | --- |
| echo_numeric_v1 | docker.io/hashicorp/http-echo@sha256:2c213d6c05a0f68adfe9c7fe1a78a314e5c4fee783e2ee8592d49f10d0c4513f | 04fa556e62bddac2a783622a3cccc35d6d5c599199eecf75b6b4f2bc76c8c825 | 1000:1000 | 5678 |
| nginx_numeric_v1 | docker.io/nginx/nginx-unprivileged@sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8 | 005e8888e201134b2cc14026d226638eb1ff8e3f011360b3cdd707c4c66cf4f1 | 101:101 | 8080 |

Both already have reviewed immutable config evidence of no declared VOLUME;
see PUBLIC-CATALOG.md and NGINX-READONLY-CANDIDATE.md. HTTP Echo's
[upstream v1.0.0 Dockerfile](https://github.com/hashicorp/http-echo/blob/v1.0.0/Dockerfile)
uses a distroless nonroot base and fixed entrypoint/default response; 1000:1000
is IronCell's explicit prior public install choice, not a claim about the
image's configured USER. NGINX uses stock entrypoint/CMD and the pinned
[upstream Dockerfile](https://github.com/nginx/docker-nginx-unprivileged/blob/2c14cd91735f547d4bbf2c353387efaae9b98535/stable/alpine-slim/Dockerfile#L114-L136).
It prepares /var/cache/nginx and /etc/nginx with owner UID101 and group
GID0. That is a source-backed ownership expectation, not layer metadata
or proof under disjoint mapping. Neither image author is authenticated by
a content digest.

The prospective immutable core descriptor fixes the image, expected config,
positive numeric user, isolated placement and resources (initially 1 vCPU,
128 MiB if individually proven), no caller environment, no caller command or
entrypoint, no ports, no volume or device, no added capabilities or custom
mount flags. Require the exact full typed request, reject omitted/contradictory
policy and all generic or legacy requests; no same-name retained-cell reuse.
No Store card, stack admission, promotion, or arbitrary image selector.
These are proposal names, not presently recognized RuntimeProfile values.

## 2. First build-only slice: distinct release identity; deny mutations

* In crates/ironcell-guestd/Cargo.toml add guest-remap-numeric-v1.
  In src/main.rs enforce compile-time exclusion against guest-remap-v1 and
  all five existing kvm-* features (readonly, remap, whoami, cyberchef,
  app-prefetch). Optional future numeric observer is another standalone
  debug-only feature, not combinable with production.
* Mount a separate early-return closed router, unlike ordinary guest_router's
  default fall-through. In this build-only slice only authenticated health
  and an explicitly validated empty/inventory status may exist; no
  run/start/stop/delete/quiesce or generic/log/volume/exec/observer routes.
  Add compile/test gates for mutual exclusion, wrong map and auth, and
  production marker absence in default/root-remap binaries.
* Introduce distinct marker/health guest_variant=disjoint_numeric_v1.
  Check exact self real/effective/saved UID/GID 0 and both outer kernel
  maps 0:0:131072 before listener, recheck before health. Health cannot
  advertise actual admission capability until later runtime slice; a
  correct map alone is not sufficient. Existing ordinary and root-remap
  health schemas/markers remain unchanged.
* scripts/build-guest.sh currently enumerates standard/root-remap and
  substitutes one fixed init map; use exact three-way branch, distinct
  output dist/guest-remap-numeric-v1 only and explicit 131072 init.
  Do not overwrite dist/guest or dist/guest-remap-v1. Keep the existing
  pinned CH kernel, Fedora base, storage_driver=vfs, Podman/crun/pasta,
  seccomp/cgroup configuration. No host Containerfile COPY or automatic
  asset selection initially.
* scripts/verify-guest-assets.py currently uses a boolean remap flag and
  exact schema1/2. For numeric use distinct schema3 with exact existing
  ordinary fields plus variant, outer counts and init SHA-256, strict
  variant-specific marker and exclusion of every other variant/observer
  marker. Read-only ext4 extraction checks exactly one init map line,
  binary SHA, init SHA, kernel pin, complete manifest; no mounting or
  executing artifact. Keep ordinary/root-remap checks exactly compatible.
  Negative tests for marker swaps, schema swaps, widened ordinary init,
  wrong asset directory, unexpected fields and debug marker; separate
  release-mode compile tests and binary inspection.

Hosted build-only proof can provide the exact numeric release artifact and
verification evidence with no VM or mutation. Host support/installation is
not inferred from it. Existing host crates/ironcelld/src/guest_assets.rs
and vmm.rs assume the only nonstandard variant is root-remap; they are
explicitly NOT broadened in this slice.

## 3. Guest proof/lifecycle slice, still isolated from host admission

Refactor remap_variant.rs's pure map/status and pinned-proc/cgroup
binding helpers into private shared modules only after regression tests
preserve existing root-remap semantics. Promote the positive verification
in test-only numeric_identity_fixture.rs from 4300e84 deliberately:
expected positive UID/GID independently 1..65535; map 0:65536:65536 for
both; all four actual IDs equal 65536+x; exclude child root (guest GID65536)
from supplementary groups, as well as all outside the mapped range; five
exact zero masks, NNP and seccomp mode2 positive filter count. Outer kernel
map and caps/seccomp/pids prerequisites still mandatory. Do not copy
root-remap's accepted child-root supplementary-group policy.

A distinct private numeric_variant.rs uses explicit descriptor dispatch,
not a widened root-remap or ordinary request handler. The existing
image_policy::select(image,&[]) verifies actual selected immutable local
ID and manifest and fails on any declared VOLUME; verify_exact checks
expected config digest and manifest. Run with selected.reference() only,
--pull=never, no implicit replacement, no trailing command/entrypoint or
environment-file options. Reuse fixed Podman policy (pasta, k8s-file,
vendor seccomp, NNP, cap-drop ALL, systemd=false, pids512) only through
a closed command builder. It sets fixed --uidmap=0:65536:65536 and
--gidmap=0:65536:65536, explicit --user per descriptor, exact typed label,
and --image-volume=ignore following the verified no-VOLUME gate; no -p,
--volume, --env, --group-add, --privileged, --userns fallback, :U,
manual chown, or root retry. Reject unknown inventory, extra containers
or volumes before mutation; same-owner failed/removed object cannot
be readmitted by this guest route absent durable host owner/retirement
fence. Therefore this slice may compile/test with mock commands but must
remain unavailable in release or connected host until the ledger exists.

The first production-shaped running proof can reuse the new root-remap
private object binding (exact full Podman ID/name/image/config/typed label,
stopped/running state, no unexpected mounts; selected PID pinned procfs FD;
exact libpod_parent/libpod-<full ID> and selected PID membership; cgroup2
inode identity and pids.max=512; distinct NSFS inode; two inspect/samples
and start ticks). Bind selected local image ID and actual post-run image
digest/config to the exact descriptor, not to an image tag or mutable
lookup. Return only versioned typed facts and private hashed stable object
ID, never raw IDs/PIDs/masks/paths/env. In future accepted host schema
positive proof is not durable identity until its exact object digest is
persisted; namespace inode and PID ticks are volatile verification only.
Guest and host must confirm exact descriptor and reproof on every start
and after cell restart, no automatic rerun. Bounded children, null stderr,
fixed errors, mutation try-lock. Stop/delete/quiesce only same inspected
exact ID, prove stopped/empty, no force-remove/fallback. Uncertain outcomes
remain isolated pending/quarantined; no DNAT or publication.

## 4. Image ownership and a no-port positive app gate

Podman 6.2.1
[run documentation](https://docs.podman.io/en/v6.2.1/markdown/podman-run.1.html#uidmap-flags-container-uid-from-uid-amount)
distinguishes privileged direct maps from intermediate rootless maps. Current
guest init runs Podman in an outer rootful namespace, not a true rootless
engine, and uses vfs. An ordinary image pull and proven image config do
not prove a shifted container layer can be mounted with the required inode
ownership, nor that the guest can create the nested mapping or pasta path.
Image layer ownership outside 0..65535 may be unmappable. Runtime must
refuse on Podman storage/shift/start error, permission failure or wrong
observations; never repair by changing user, chowning image/state, adding
group0/caps, switching storage backend or reusing the ordinary cell.
Normal runtime is allowed to perform its own documented mapping work only
on the fresh disposable graph root; do not claim portable ownership or
deduplication from it.

For NGINX, after stable process identity prove *metadata only* for the
fixed /var/cache/nginx directory from the trusted selected process mount
namespace, using a pinned verified proc root FD, relative no-follow path
components that must be directories, and fstat. Expect outer UID65637 and
GID65536 from source; if unfamiliar layout/ownership, fail and record fixed
category, not a repair. No recursive walk or file contents, no caller path.
GID65536 on an inode is distinct from a process supplementary group and
does not authorize membership. Source-based expectation is provisional
until measured. This does not claim all image paths, stock permissions,
DAC write denial, or child descendants.

No ports means podman_run_command adds no -p mapping; node forwarding has
no requested mapping. Current guest_only publication requires exactly one
mapping, standard guest and no typed profile, hence cannot be combined
without separate host acceptance. Do not silently use it. A no-port
HTTP probe is possible only as a distinct *disposable* instrumented guest
hypothesis: an authenticated fixed fixture path with no caller arguments
selects exact sole descriptor and running full-ID/PID/cgroup proof, pins
/proc/PID/ns/net via an owned proc directory and verifies NSFS. Fork a
short trusted test subprocess that joins that exact network namespace
only, does not alter it, and connects to loopback fixed 5678/8080. No user
namespace join, no mount/exec of workload data, no arbitrary command,
network address, URL, path, process selector or caller credentials.
Verify namespace distinct from guest, recheck process identity before
and after, enforce one try-lock/short deadline, kill/reap child, disable
proxy/default redirects and bound response. For HTTP Echo check exact
hello-world newline and fixed health JSON; for NGINX check bounded
successful stock response, no raw body. Actual setns capability/ownership
in the nested guest and pasta semantics are unproven. If unavailable,
fail fixture; never grant workload caps, publish a port, bypass packet
rules or pretend running proof equals HTTP. Socket/path operations must
remain in the disposable harness, not a production route. Prove fixture
route/marker absent from all release artifacts. Instrumented success and
production binary tests are separate evidence; no claim that an
instrumented binary is the production guest.

## 5. Sequential acceptance

1. Build-only variant: exact asset, schema/init/marker and release feature
   matrix; ordinary/root-remap static behavior unchanged. No mutation.
2. Pure/mock proof and descriptor policy tests before guest mutation,
   including wrong map, mismatched image/config/local ID, arbitrary
   overrides, root/overflow, extra containers/volumes, invalid state,
   stale or replaced process/object/cgroup, proof failure and timeout.
3. Separately authorized hosted KVM fixture: two *fresh* isolated cells and
   both fixed images; real immutable pull/select, nested maps and selected
   process bindings, positive IDs 66536 and 65637, zero caps/NNP/seccomp,
   cgroup pids and exact NGINX owner metadata. Fixed no-port HTTP probe
   and no stale publication; same object stop/start and full VM restart
   with proof repeated. Reject wrong variant/map/descriptor/ports and
   ordinary/root-remap cross-use; no fallback. Tear down only exact
   disposable objects. Real existing ordinary and root-remap gates remain
   independently green.
4. Only after host durable owner/mapping/retirement and schema/asset ledger
   are implemented, connect production-shaped guest lifecycle to checked
   admission, make host verify internal receipt and durable stable hash,
   and run separate real production release-bundle KVM with no debug
   markers/routes. No snapshots, cross-cell migration, reused cells,
   publication, guest-only combination, or arbitrary images in this first
   admission. Test persistence/recovery/quarantine after interruption and
   sibling ordinary/remap operations.
5. Admission remains held unless every independent required proof passes.
   No universal rootless, all process descendants, private remote HTTP,
   persistent storage compatibility, or existing workload conversion claim.

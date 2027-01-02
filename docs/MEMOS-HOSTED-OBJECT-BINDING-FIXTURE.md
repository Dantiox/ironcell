# Held design: one real disposable Memos object identity fixture

This is the next acceptance experiment, not a feature or an approved setup
transport. It deliberately tests a fixed private Memos object inside a
standalone, disposable standard microVM. No ordinary deployment, host ledger,
setup target, app account, reverse proxy, public port or production guest
capability is implemented by this design.

## Smallest build and boot

Use a **new mutually exclusive debug feature**
`kvm-memos-object-binding`, not an option of an existing production guest.
The closest real precedent is
`scripts/kvm-numeric-echo-proof.py` and its build steps in `build.yml`:
a separately built agent, staged byte-verified regular file, private copied
ext4, replaced agent via offline debugfs, independent extracted byte/metadata
verification, fsck and one isolated Cloud Hypervisor invocation. The numeric
fixture's 131072 outer map is not appropriate here. Build and verify the
ordinary schema-1 guest bundle and preserve its exact ordinary
`--map-users=0:0:65536 --map-groups=0:0:65536` init; no nested remap or
security relaxation. Inject the debug binary into the private clone only.
The production bundle and its source hashes must remain unchanged.
Use the normal stock kernel, pinned CH/ch-remote hashes and Fedora guest
RPM receipt; build the debug binary only in its own Cargo target, check
exclusive route/marker and absence of every other debug/variant marker;
also check the new marker/route absent in every release artifact.

One new authenticated fixed empty POST route
`/guest/v1/kvm/memos-object-binding`, exact marker
`memos_object_binding_fixture_v1`, plus authenticated health only.
No ordinary inventory, logs, generic run/start/stop/delete, quiesce or
other debug routes. Compile error in release profile or any existing
observer/remap/seed feature. Whole router no-store, bounded request/body and
response; wrong token and forbidden methods/routes fail with no side
effects. No caller-supplied name/image/mount/port or application credentials.

## Fresh generation, one-use permission and durable intent

Host outer preflight must require an exact hosted manual exclusive mode,
source SHA, run-ID and attempt, private workspace and known stock artifact
hashes, no existing fixture files or VM. Reuse the fixed signed/source
asset checks and private clone helpers, but reserve a unique private
run-attempt work directory and a mode-0600 exclusive host spent marker
before boot. Sync marker and parent; any host crash leaves this attempt
spent, not a resume. Reject duplicate invocation within the same run/attempt.
Record the cloned regular singly linked private disk dev/inode, exact
pre-boot hash (after authorized injections), kernel/agent hashes, owned
VMM PID/start ticks, exact private socket and TAP identity. Keep the disk
private until the owned VMM is reaped. Recheck identities before/after
receiving proof; never switch a running disk or fall back.

Inject one fixed-path private 32-byte random launch generation into
the clone's private marker directory, verify original absence, readback and
metadata; keep the expected SHA in the driver only. A fresh bearer is
generated independently and only its hash goes in this one boot's cmdline.
At startup the debug agent consumes the launch file by exact FD-relative
no-replace rename into a fixed consumed filename, syncing the directory
before granting its single process-local permit. Require the exact new
ready file and absence of consumed marker; malformed, missing, failure or
duplicate is not Fresh. No restart/reboot of that clone is allowed. The
host always discards it, and never injects a new launch token into a used
disk. Bind the generation hash to the health and proof replies (not a
secret or authentication substitute). The host consumes its one POST
permission before sending, never retries a timeout/lost response; a second
POST is a deliberate negative after a confirmed first result only.

After auth, under the try-locked exclusive guest mutation lock, verify
launch permit and exact outer root mapping plus ordinary pids controller
and vendor seccomp prerequisites. Consume the permit and persist the
one-shot journal from the test model (**exclusive directory and exact
Posting record, file and directory/parent fsync, no overwrite**).
The journal parent is a fixed preverified private directory in this clone;
no caller path. Bind the exact fixed owner, manifest/config, descriptor
hash and generation hash. Any failure after consuming a permit is Unknown,
with no repair or reissue. Persist intent **before** Podman storage
initialization, acquisition, volume creation or run. Then verify complete
empty inventory and fixed storage/credential environment; no side effects
from a name lookup. A root-controlled disk wipe/rollback remains outside
this proof; it cannot recreate the independently issued one-boot host permit.

## Real selected object proof

Use a fixed guest-only TCP5230 ordinary Memos descriptor derived from
`MemosCatalogRequest::workload()` and the already KVM-tested ordinary
request transformation in daemon `api.rs`. UID:GID10001:10001, 1 CPU/512 MiB,
exact manifest/config pins from `MEMOS-OBJECT-BINDING-MODEL.md`, the five
fixed arguments, empty user env overrides, one owner-scoped claim
`data:/var/opt/memos`, no added capabilities or privilege. The five args
append to the stock entrypoint; no custom shell.

Avoid repeating the unstable registry DNS/lease experiment: for this
object-proof fixture only, prefer no-uplink guest and fixed immutable
offline content seed, using the accepted numeric Echo `dir:` transport,
source-specific descriptor/layer hash verification and signed Fedora
Skopeo provenance. Verify the Memos child media type, exact layer count,
sizes and SHA-256 from the exact raw manifest first; do not assume Echo
layer layout or convert Docker schema2 to OCI. Before importing, require
the fixed local seed raw manifest/config hashes in guest, and complete
empty image/container/volume/mount inventory; import only once in the
private graphroot, verify local raw stored manifest/config using exact
Skopeo containers-storage ID and all layer bytes at staging. Require sole
immutable selected content ID. No registry association invented from an
offline import and no production acceptance change. Require exact image
VOLUME declarations compatible with the sole claim; the existing
`offline_numeric_selected` assumes zero claims and must not be blindly
generalized. If exact Memos media type/layer transfer or supported raw
local verification cannot be established, hold this experiment rather than
allow network fallback. The prior generic Memos KVM already separately
tested actual normal registry acquisition and guest-only application
setup; the offline fixture does not repeat those claims.

Use exact fixed local absolute Podman `--remote=false` and bounded child
helper with stderr discarded and no secret-bearing environmental output.
Complete inventory includes `ps --all --external --no-trunc` with exact
full IDs, no duplicates/stopped/sibling/external objects, plus image,
image-mount and volume inventory. Source `kvm_numeric_echo_proof.rs::empty,
images,storage,verify_raw` demonstrates checked empty lists and graphroot
vfs path; review exact full-ID container and volume inventory formats
against Podman v6.2.1 before gating. Use the existing volume name/labels
(owner, claim, schema) and local-driver/no-options checks in
`volumes.rs::ManagedMount`, not arbitrary mounts. Require exactly one
created expected volume, inspect only its fixed metadata and exact
mount target/driver/local scope/owner/labels/options. Do not expose mount
sources or read application state. Use `podman_run_command` with fixed
validated request and selected content ID, --pull=never, --image-volume=ignore,
NNP, seccomp, caps drop, pasta and fixed resource/pids policy. Captured
stdout has at most 66 bytes, exactly one 65-byte LF ID on zero exit; never
recover by name. Use only `container inspect --format … <full ID>`, exact
projection parser, independently checked complete inventory and volume
facts. No raw inspect JSON or Config.Env. Strictly verify two complete
samples around the existing procfd/cgroup2 selected init proof, including
same full ID, PID/start ticks and exact cgroup leaf/membership, UID/GID
and no root supplementary group, cap masks, NNP, seccomp and pids512.
Existing helpers `init_security_observation.rs::inspect/sample/observe_live`
are name-based; factor a **fixed-ID fixture-only** adapter to existing
private kernel logic, not the public production handler. If exact inspected
runtime metadata or actual UID/mount behavior differs, fail rather than
expand allowances. This is selected init only, not descendants/rootless.

Return one bounded no-store exact JSON receipt: version/fixture marker,
generation hash, fixed descriptor hash, exact manifest/config, hash of the
actual full object ID, and independently checked booleans. Never raw ID,
PID, namespace/path, tokens, error chains, process or app content.
Host compares the receipt to its exact boot and fixed values; no production
target eligibility inferred. A repeated authenticated proof is useful only
from the same current object; initial experiment need not implement a
debug GET proof route or lifecycle mutation. Failure emits only one closed
stage category; no raw stdout/stderr. Host records only fixed markers,
hashes and bounded verified facts. No image content or private disk artifact.

## Privacy and teardown boundary

Use the existing disconnected namespace/TAP guard
`kvm-direct-app-paired-probe.py::verify_guard_probe,tap,no_uplink`.
Require initial private namespace contains only loopback, then only its
owned fixed TAP /30; no default route, uplink, slirp, forwarding or DNAT.
Verify the actual nft guard and separate synthetic denied packet witness;
during guest boot/receipt verify no unexpected routes/interfaces/netfilter
state and no external attempt counters. The prior synthetic witness is
not an actual VM-originating packet or routed-client application denial.
Do not claim production InternetOnly/routed privacy or app signup
closure from this direct proof. No app HTTP request/session/account is
needed. The ordinary Memos dedicated KVM gate independently covers its
private publication boundary.

On any failure do not call generic guest cleanup, retry, or adopt object.
Shut down/reap only the exact owned VMM and remove only its owned TAP and
private clone after proven process exit. Never delete an unreaped VMM's
disk. Recheck original bundle hashes and namespace emptiness. No
filesystem deletion outside disposable work directory. Existing accepted
numeric proof shows this driver pattern; no production host changes.

## Smallest file touch sequence and blockers

1. **Guest fixture-only**: `crates/ironcell-guestd/Cargo.toml, src/main.rs`
   fixed exclusive feature/router; new `src/kvm_memos_object_binding.rs`.
   Move only actually reused pieces from test model into a private
   feature-or-test module, not an exposed API; keep ordinary handlers
   and existing release binaries byte behavior unchanged. Existing
   `podman_run_command` is reusable unchanged except fixture pins
   absolute local executable in its own caller. A small private adapter
   in `image_policy.rs` for fixture-only verified offline claim-aware
   content, `volumes.rs` access to owner metadata and fixed ID inspection,
   and `init_security_observation.rs` reuse of private kernel sampling
   is needed; do not refactor broad ordinary lifecycle. Exact Go
   projection, actual kernel/volume metadata and no duplicate inventory
   fields remain real acceptance prerequisites.
2. **Hosted-only driver/seed**: fixed Memos seed manifest/config/layer
   validator (source metadata and byte limits first), signed Skopeo
   staging reuse; dedicated `scripts/kvm-memos-object-binding.py`, private
   debug staging and exact cloned rootfs injection. Reuse underlying safe
   disk/VMM/no-uplink helpers, not numeric identity/mapping assumptions.
   Add offline guard/receipt/clone/parser tests including original
   unchanged, no marker on production assets, lost receipt and second
   invocation refusal.
3. **CI wiring separately reviewed**: exclusive manual mode in existing
   registered workflow, exact source and hosted-runner guards, build
   normal bundle and independent debug agent, no ordinary ISO packaging
   with debug bytes, fixed marker filter in `kvm-candidate-output.py`,
   bounded evidence proving exact artifact/source, no private disk
   upload. Include default and release marker scans in asset tests.
   No dispatch or activation from this design.

A larger production refactor is not needed to prove the disposable
fixture. The actual host durable binding/authorization, reboot and
snapshot-generation invalidation are separate future projects. Do not
ship or expose a private setup link based on this experiment alone.

### Held adapter contract (still no executable debug feature)

The test-only adapter now constructs, but never executes, the exact absolute
local `/usr/bin/podman --remote=false` command with cleared inherited
environment and only the four fixed keys from the existing numeric release
constructor (PATH/HOME/STORAGE_DRIVER/LC_ALL). It fixes all run arguments,
volume name and immutable local config ID, and accepts only a full captured
ID for inspection; no generic command, online pull or mutable tag. It has
no runtime caller. A separate verified runner must still provide the
launch/journal permit, exact image import and independently computed raw
source/local manifest+config hashes and declarations. The pure evidence
parser models those facts; matching strings are not the hash computation.
It intentionally does not assert RepoDigest association. The earlier
synthetic container projection requires ImageDigest exactly; actual offline
import may omit it. If so, a future reviewed fixture must bind the exact
stored image bytes and local content ID independently without manufacturing
a registry association, and label that proof accordingly.

The generation record is canonical version1, fixed fixture marker, source
commit, decimal run ID/attempt, generation SHA, descriptor SHA and phase
spent. Represent the 32 random launch bytes as exactly 64 lowercase hex
ASCII; the generation digest hashes those ASCII bytes (not a decoded binary
nonce). Never expose nonce. Compare the receipt to that unique generation
and descriptor, with exact manifest/config, canonical nonzero full-ID hash
and closed independent-fact flags. Strict JSON, no extra/duplicate fields,
no raw ID. A parser cannot authenticate the receipt or verify the flags;
the actual guest must collect facts and the host must bind transport/current
VMM. The host spent file must be outside the cleanup-deleted clone work
directory, atomically exclusive and synced for the whole run/attempt, never
reissued by retry or reopened state. This contract does not create that
host file. No executable debug feature is mounted until the external
guard, generation consumption and actual receipt collection are reviewed.
Writing a feature that silently falls through to ordinary lifecycle routes
would be unsafe; no Cargo feature/route/production marker changes in this
slice.

### Dormant executable primitive feature

The new separate dev-only `kvm-memos-object-binding` feature compiles the
actual private process/raw-image/inspect primitives, is mutually exclusive
with all existing variants and observers, and refuses startup before any
listener because the hosted launch guard is not connected. No endpoint is
mounted or fixture invoked. Ordinary builds omit the whole module. A
non-cloneable PostedIntent can only be obtained from the successful
exclusive synced journal claim; there is still no non-test fresh permit
constructor or generation-consumption implementation. The actual run
primitive consumes the intent, but a future entry must additionally
establish complete empty pre-inventory, storage/UID/security readiness,
exact fixed seed import and managed volume creation under that intent.
Do not connect it before those conditions and the actual hosted guard
are implemented.

The fixed exact raw Skopeo source/local commands are absolute, environment
clean, individually deadline/output bounded, stderr discarded; hashes come
from actual bytes if invoked, not caller-proposed receipts. The exact local
content ID is inspected separately, and the now source-reviewed Memos
image must declare exactly one VOLUME `/var/opt/memos` (empty or extra
declarations refuse). No RepoDigest field is read or fabricated. After
bounded successful full-ID capture, the exact selected object is inspected
twice by full ID with raw local/source identity and fixed volume metadata
rechecks; its reported ImageDigest may be empty only in the independently
raw-verified offline mode. Owner verification uses the ordinary fixed
local driver/scope/owner-label/claim/options checker. This is not a
complete fresh/post inventory or selected-init/kernel proof, no actual
image import, volume creation, launch decision, host guard, network,
route/receipt publication or teardown implemented here. No actual
Podman/Skopeo invocation is used by tests.

### Dormant complete container inventory and selected-init sampling

The fixture-private run primitive now checks a complete unfiltered local
`podman ps --all --external --no-trunc --format '{{.ID}}'` projected inventory
before run (exactly empty) and after run (exactly one captured full ID with
LF), including another post-inspection sample. The existing actual seed
and numeric proof use the same `--all --external` enumeration; this
full-ID line projection is synthetic-tested, not yet exercised by actual
Podman in this feature. No name filter, truncated ID, extra line, external
or stopped sibling, or fallback. Independent inspect establishes the
captured object's exact running status. The feature still must separately
prove fresh image, volume and image-mount inventories and the host launch
guard before use.

The pre-existing selected-init observer's actual procfd and cgroup2 check
is reused through a feature-only adapter for the already inspected full
ID and PID: one pinned proc directory descriptor through the second
independent full-ID inspection and complete inventory, stable PID start
ticks, both full process credential/membership samples, exact
`libpod_parent/libpod-<full ID>`, current cgroup device/inode and selected
PID membership, all UID/GID values matching 10001, no supplementary GID
zero, five zero capability masks, NNP, seccomp filter and the selected
leaf pids.max=512. Unknown or changed data refuses. This is one selected
init process, not all descendants or rootless/ancestor guarantees.
The actual proc/cgroup reads are not exercised locally.

All actual subprocess checks, including after capture, share a single
240-second deadline and cancellation receiver, with tighter per-call
bounds. A cancelled or expired operation cannot return a positive result;
its owned child is killed and bounded reap attempted on interrupted
subprocesses. Cleanup may take an additional bounded two seconds; no
conmon/descendant/object cleanup claim. Synchronous kernel reads are
byte-bounded and bracketed by deadline/cancellation checks; they do not
provide a hard kernel I/O timeout. A dropping caller still relies on
kill-on-drop and owned disposable VM teardown. No receipt is returned
after cancellation or ambiguous result.

Volume inspection now uses a feature-only fixed projected Name, Driver,
Scope, Labels and Options rather than reading raw paths or accepting
duplicate label map keys. Exactly generated owner/claim/schema labels
and local driver/scope, missing/extra/duplicate keys or nonempty options
refuse, null/empty options accepted. The fixed Go template is still
unverified by actual Podman in this feature. Existing ordinary volume
inspection and ordinary selected-init handler remain unchanged.

### Dormant one-intent offline import and fresh volume preparation

Independent public metadata review (held 1a48da7,
`MEMOS-OFFLINE-SEED-METADATA.md`) confirmed exact 1240-byte OCI child,
2672-byte config, five ordered OCI gzip layers totaling 30,626,305 compressed
bytes, and sole VOLUME `/var/opt/memos`. No layer was downloaded by that
review. The dormant guest seed verifier now rehashes the exact manifest,
config, dir-transport version and all five pinned compressed blobs before
import. It requires a closed eight-file private directory, nofollow
FD-relative path traversal, regular single-link owner files, exact sizes,
bounded streaming bytes, identity and stable metadata checks. The host
separate validator must verify expanded diff IDs, exact source and signed
Skopeo provenance before injection. The guest also hashes the exact
previously accepted Fedora Skopeo binary (28,201,048 bytes, pinned SHA) at
its fixed absolute path before execution; this is not a new RPM signature
verification. No raw image content or path is emitted.

The same consumed PostedIntent and shared 360-second deadline cover
storage initialization/check, complete preinventory, local import,
image/volume preparation, run and postchecks. The fixed vfs graphroot and
runroot are checked first; complete container, image, volume and explicit
image-mount inventory must be empty. Only `podman --remote=false pull
--quiet --policy=always --retry=0 dir:/var/lib/ironcell-fixture/memos-dir`
is permitted, no registry or network fallback. The prior accepted Echo
fixture used this transport with a different image/media type, and
source-reviewed Podman/Skopeo v6.2.1/v1.25.1 support raw OCI dir-to-storage;
Memos import is still not proven. Podman does not expose a
preserve-digests pull option; exact successful local ID, raw stored
manifest/config and sole declared VOLUME are checked afterward, never
invent a RepoDigest. Recheck only the exact selected image exists and no
container/volume/mount; create the single fixed common owner/claim/schema
local-driver volume with **no --ignore** (no retained reuse or fallback),
check exact stdout, complete expected inventory and strict owner/driver/
scope/options projection. The same intent is consumed once, not separately
for create. No recovery/cleanup by name or retry. Actual Go inventory
projection formatting still requires disposable KVM verification.

The exact pinned config's configured Entrypoint is
`["/usr/local/memos/entrypoint.sh","/usr/local/memos/memos"]`, with no Cmd.
The synthetic Podman inspect contract now expects .Path as the script and
.Args as the binary followed by the five fixed app flags. This is
configured argv, not a claim about the later exec'd process executable.
Actual Podman output remains an acceptance gate; do not silently relax
mismatches. No change to the actual launch command or ordinary runtime.

All these primitives remain without a runnable entry: host spent/generation
guard, startup permit, verified independent host seed staging, outer
mapping/security prerequisites and disposable cleanup/receipt are still
necessary. The standard and debug feature startup/route fences are unchanged.
No Memos layers, Skopeo or Podman commands were executed during local tests.

### Dormant generation consumption and complete post-run inventory

The host spent marker is outside the cloned disk. The distinct launch handoff
on the private clone is `/var/lib/ironcell-fixture/launch/ready` (root-owned
0700 directory, single-link root-owned 0600 regular file; no links). Its
bounded closed JSON fields are `schema_version:1`, `fixture` (the fixed
`memos_object_binding_fixture_v1` marker), `source_commit`, `run_id`,
`run_attempt:"1"`, `generation` (64 lowercase hexadecimal ASCII characters),
`generation_sha256`, `descriptor_sha256`, `manifest_digest`,
`config_digest`, and `token_sha256`. The two hashes and generation are
not interchangeable.

The separate trusted one-boot cmdline supplies each exact field once:
`ironcell.memos_source`, `ironcell.memos_run_id`,
`ironcell.memos_run_attempt=1`, `ironcell.memos_generation_hash`, and
`ironcell.token_hash`. The latter must independently match the token hash
configured for bearer authentication, not merely the record's value.
The generation hash is over the ASCII representation, not decoded bytes.
The fixed path is walked by nofollow directory FDs, the ready file is
read through a pinned regular inode, and no-replace rename to sibling
`used` and directory fsync must succeed before rereading exact bytes and
granting one nonclone permit. The consumed file is never removed or
replaced; the permit owns the pinned parent FD and adds the generation
hash to the exclusive durable Posting journal. Crash/rename/fsync failure
does not authorize retry; a missing file is not a permit. Host prohibition
on booting an old clone is crucial: a root-level disk rollback (including
a crash before directory fsync becomes durable) is not independently
detectable from guest contents alone. No startup or HTTP caller exists.

The post-run inventory now independently rechecks exact vfs storage,
complete external/stopped-inclusive container list containing solely the
captured full ID, sole exact config ID image, sole owner-scoped volume,
and empty explicit image-mount list both before the first full-ID
observation and before the final pinned-kernel sample. This is not a
claim that no ordinary container rootfs is mounted, nor a runtime result
until the hosted acceptance actually executes the fixture. Shared
cancellation/deadline applies to all commands.

### Held debug-only executable entry

This supersedes the earlier dormant-startup restriction only in the
mutually exclusive development-only `kvm-memos-object-binding` binary.
No standard or release guest entry is changed. The host must still
independently prove the current owned isolated clone/TAP/VMM and seed
before launching this binary. Stock init's exact ordinary arguments are
required; the fixture instead binds only 192.0.2.2:9444. Its boot cmdline
requires exactly one `ironcell.ip=192.0.2.2/30`, one
`ironcell.port=9444` and no `ironcell.gw`, in addition to the previously
specified unique source/run/attempt/generation/token fields. Guest
checks actual outer UID/GID root/map65536, pids and vendor seccomp
readiness, and exact single connected eth0 IPv4 route (no default).
That is not independent proof of no host uplink, IPv6 isolation or
pasta compatibility; the actual guarded host lane must demonstrate
these separately, and must not add a default route as a workaround.

Only the independently root-owned, singly linked, pinned mode0600
`/run/ironcell-guest/token.sha256` file (exact lowercase nonzero 64 hex
plus LF) supplies the configured bearer hash. No cmdline/file fallback,
alternate paths or caller-provided override. It must match both the
unique boot cmdline hash and launch record. Only after durable
generation consumption can the server bind. All application responses
are no-store. Only singleton `Authorization: Bearer <nonzero lowercase
64hex>` is accepted; no query or nonempty request body.

Authenticated GET `/guest/v1/health` returns the exact four-field object
version 1, fixture marker, generation_sha256 and descriptor_sha256.
This identifies the accepted generation, not a workload proof or
a new permission. Only one authenticated empty POST to
`/guest/v1/kvm/memos-object-binding` consumes the permit and persists
Posting before storage effects. It returns HTTP200 only after exact
offline image, complete inventory, full object ID, owner volume,
configured guest port and selected init evidence, with the existing
12-field closed receipt. Hash the raw full object ID internally, never
return it. The fixed coarse error body is
`{"error":"memos fixture unavailable"}` for 401/400/409/503;
transport/body-limit errors are not proof. Replay after any consumed
attempt returns409, without inspecting or adopting a name. No ordinary
container/list/exec/stop/delete/quiesce routes exist.

Request body reads are bounded to 1 byte and five seconds; application
handler deadline is 370 seconds. One owned worker carries the existing
360-second operation deadline and cancellation receiver. Handler
drop/timeout closes its cancellation sender; no successful reply on
uncertainty. Kernel/filesystem sync calls are not guaranteed interruptible,
and TCP disconnect detection is not independently proven. The host
must wait for owned VM cleanup and never retry. No actual guest startup,
Podman, Skopeo, import, KVM or app workload has been executed by this
change. The isolated loopback router tests use only spent state, never
a runtime permit.

### Reserved workflow preflight (runtime deliberately disabled)

The new direct `build.yml` manual boolean
`memos_object_binding_only` defaults false. The existing
`expected_numeric_source` input is transported as
`EXPECTED_MEMOS_SOURCE` in this job. On manual invocation this flag
takes routing precedence over all fourteen prior jobs, including both
Vikunja reusable caller jobs and publication. Nonmanual and old-mode
routing/payloads are unchanged. The reserved job checks the fixed hosted
repository, feature ref, workflow ref and SHA, first attempt, canonical
run ID, matching expected source, non-root Linux/amd64, and ten explicit
literal false competitors before pinned checkout. It then verifies the
exact clean checkout and Cargo.lock and **always exits nonzero** with a
fixed disabled marker. No tool provisioning, image acquisition, guest
build, boot, artifact upload or publication is wired. Do not dispatch
this reserved job as acceptance.

The Memos debug marker, exclusive fixture route, and dormant startup
refusal marker are independently rejected by the guest bundle builder
and production asset verifier, including all five production variants.
Future activation must retain these negative release checks while its
separate private-clone injection remains exact and independently reviewed.

Before enabling a runtime, require the complete signed Skopeo provenance
and pristine stock bundle verification, exact bounded offline Memos seed,
private staged dev agent, reviewed preboot and one-use marker/generation,
isolated no-uplink driver with authenticated one-shot receipt, negative
route and replay evidence, owned cleanup, and a distinct closed singleton
output gate with independently verified small receipt. No partial stage
is actual Memos object binding proof or a supported deployment path.

### Held explicit prerequisite-only submode

A separate default-false `memos_seed_prerequisite_only=true` submode
requires `memos_object_binding_only=true` on the same first-attempt
reviewed feature-branch manual dispatch and all ten competing mode
booleans literal false. Submode alone is selected for refusal before
checkout, never routed to an ordinary or publication job. With the
parent flag alone the previous intentional disabled exit remains.
The thirteen dispatch inputs are below the GitHub limit; old job
payloads remain unchanged apart from the reciprocal submode exclusion.

After exact clean checkout and pure guard tests, the fixed anonymous
OCI acquisition runs before stock output exists, preserving its original
fully-clean source check. A separate local digest of the independently
revalidated seed receipt anchors the later handoff. The required same-run
stock schema1 bundle is built only to obtain the exact ordinary builder
and inventory for signed dependency verification. It uses the unchanged
stock builder source and pinned kernel, captures its observed base digest
and actual RPM set (not a reproducibility claim), and permits only its
five private declared outputs. No global runner storage configuration
or repair is performed; an unavailable runner fails. The stock build
is the only privileged build step, fixed to the reviewed standard
builder and isolated disposable GitHub runner. The runner precreates both private 0700 directories and pins their
device, inode, owner, group and mode before the root build. The same
identity is required before and after ownership transfer of only the
five declared files. No directory ownership or permissions are changed.
No stock or image output
is published or uploaded.

The signed Skopeo stage rechecks the independently recorded stock
schema, source, full asset hashes and exact GUEST-RPMS, then requires
the same independently selected builder image ID, exact verified
Fedora45 key, signed RPM and member bytes, dependency and full version.
Every container inspection or package verification is fixed and local,
with no uplink/pull during the signed builder checks; public package
download is restricted to the preexisting exact HTTPS source. No RPM
is installed into runner or guest. A separate producer digest anchors
the canonical signed-tool receipt. The final bounded reader verifies
all three independently recorded receipt hashes, exact stock assets,
signed tool data and the complete OCI directory against the fixed seed
contract, then captures and rechecks the private prerequisite receipt.
The post-build reader alone permits precisely the three expected
untracked stock metadata paths; acquisition's preflight is unchanged.
Staging is isolated with no other writer, including same UID.

This is source-only wiring and synthetic tests; the prerequisites have
not yet run in hosted CI. A changed CDN, unavailable tool package,
missing signed RPM or builder mismatch, gzip layout/bound failure, or
other prerequisite refusal blocks combined acceptance. No VM, boot,
guest clone, POST, application import, user account, or live workload
is part of this submode. No artifact upload is configured, including
the private receipt. No host/runtime selection, production bundle
publication, OCI/ISO output, or deployment claim follows from a
successful prerequisite run; actual disconnected import and selected
object binding require a later independently reviewed KVM gate.

### Held dedicated runtime submode: wired, not dispatched

The distinct optional boolean `memos_runtime_only` defaults false. It
requires the parent Memos flag true and the source-only prerequisite flag
false; a true submode by itself or both submodes together routes only to
the Memos job and refuses before checkout. The fourteen prior jobs,
including both Vikunja caller jobs and publication, all exclude this
manual route. The existing seven source-only effect step bodies remain
unchanged; their explicit selector also admits the reviewed runtime
submode. Parent-only still intentionally refuses before any effects;
dual/missing/malformed submodes refuse before checkout. Valid exact
first-attempt runtime checks the clean checkout and Cargo.lock and
then runs the shared prerequisites followed by only six runtime-specific
steps. The runtime job has a bounded 70-minute ceiling (source-only
retains 45 minutes). This is held wiring for root review, not an actual
run or acceptance. The earlier source-only hosted proof
[53214739576](https://github.com/Dantiox/ironcell/actions/runs/53214739576)
at exact `28344160` verified the separate prerequisites only; no
guest, workflow upload or object-binding runtime was proved there.

The following exact held runtime interface is wired only in this
explicit disposable candidate, never by an ordinary workflow:

1. Repeat the accepted prerequisite algorithm in the **same hosted
   source/ref/run/attempt** as the runtime. Do not reuse files or
   receipts from the earlier successful source-only run, and do not set
   the source-only submode true to bypass a producer gate. The held
   producer/reader mode guard now admits only the exact mutually
   exclusive source-only or runtime prerequisite mode. Runtime requires
   `MEMOS_RUNTIME_ONLY=true`, `MEMOS_OBJECT_BINDING_ONLY=true`,
   `MEMOS_SEED_PREREQUISITE_ONLY=false` and all ten competing false.
   It derives the distinct exact combined receipt scope
   `offline_memos_runtime_prerequisites_only` from that verified
   environment, never a caller-supplied label. Source-only retains
   `offline_memos_seed_prerequisites_only` and an unchanged receipt
   shape and output; even a rehashed old-scope receipt cannot satisfy
   the runtime check. The acquisition's original clean-check is unchanged.
   Preserve the actual three independently selected step digests
   `MEMOS_EXPECTED_STOCK_RECEIPT_SHA`,
   `MEMOS_EXPECTED_SKOPEO_RECEIPT_SHA`, and
   `MEMOS_EXPECTED_SEED_RECEIPT_SHA`; the independently verified
   combined `PREREQUISITES.json` digest
   `MEMOS_EXPECTED_PREREQUISITES_SHA` is printed only as a checked
   step-output value after re-running the exact shared verifier and
   comparing its sole fixed digest line to the receipt bytes; the exact selected
   `MEMOS_EXPECTED_BUILDER_ID` are additional launcher inputs. Check the
   exact source, run and attempt, actual stock asset map, raw pinned
   tool bytes and complete seed again immediately before root transfer
   (no hash merely self-selected from mutable data). No layer, raw
   application response or private artifact is uploaded.
2. Build the ordinary stock release agent separately; its pristine
   standard `dist/guest` bundle must pass the original schema1 and
   release-negative fixture marker checks. Compile only the debug
   fixture in its distinct target using feature
   `kvm-memos-object-binding` and target-dir
   `target/memos-object-binding-fixture`, **not** release. The debug
   feature has a release/incompatible-variant compile refusal. The
   trusted producer path is `target/memos-object-binding-fixture/debug/ironcell-guestd`;
   Cargo may hardlink it. The inert
   `scripts/memos-runtime-ci-contract.py:stage_fixture(ROOT)` seam
   makes a new mode0700, independently hashed, single-link private
   staged copy at
   `target/memos-object-binding-fixture/staged/ironcell-guestd`.
   It rejects wrong markers, ELF, symlinks, unsafe source modes,
   changed identity, oversize and preexisting stage. The inert exact
   `DEBUG_BUILD_ARGV` and `stage_fixture` contract are tested without
   compilation in this held change. The runtime job alone runs the
   fixed dev build with a 600-second ceiling and records the staged
   fixture SHA; the ordinary release build is separate. The expected fixture hash `MEMOS_EXPECTED_FIXTURE_SHA`
   must be separately recorded by the runner. Required positive markers and forbidden ordinary,
   observer and other variant markers are checked by the existing
   preboot helper. Never supply this binary to `build-guest.sh` or the
   ordinary bundle verifier as a normal agent.
3. The runtime-only job installs only the fixed disposable nftables,
   iproute2 and util-linux tooling, with no global settings or storage
   repair. It then stages the exact existing Cloud Hypervisor v55.0 /
   ch-remote pins from Containerfile into fresh fixed `dist/bin`.
   The held `ci-memos-runtime-stage.py` requires the known exact
   version and both source hash pins, verifies both bounded downloads
   and independently rehashes the final owned regular single-link
   executables. The fixed public GitHub releases HTTPS URLs permit
   one exact `release-assets.githubusercontent.com` HTTPS redirect,
   no credentials, proxy, wildcard, retry or fallback; cap 128 MiB
   per binary, 15-second socket and 300-second total. Actual redirect
   and framing remain a hosted gate; mismatch fails closed. Require
   hosted /dev/kvm and /dev/net/tun, never alter host settings.
4. The reviewed launcher interface is
   `scripts/kvm-memos-object-binding.py --inner`, inside
   `/usr/bin/unshare --net -- /usr/bin/python3 -I -B` with
   `MEMOS_OUTER_NETNS` independently read before entry. The
   unprivileged `outer_namespace` seam pins canonical /proc/self/ns/net only,
   because reading /proc/1/ns/net may be denied to a nonroot runner.
   `runtime_command_plan` rechecks that exact self pin and constructs only the
   closed argv, without subprocess execution. The privileged inner driver
   independently requires /proc/1/ns/net to equal the pinned outer identity
   and its own private namespace to differ, before reservation or effects. Use a sanitized
   `env -i` **before** `/usr/bin/sudo -n` and explicitly preserve
   only the reviewed nonsecret names listed in the pure
   `memos-runtime-ci-contract.py:SUDO_PRESERVE` projection: exact
   `kvm-memos-spent.HOSTED` and ten `COMPETITORS` keys,
   `MEMOS_RUNTIME_ONLY`, `MEMOS_SEED_PREREQUISITE_ONLY`,
   `MEMOS_EXPECTED_BUILDER_ID`, `MEMOS_OUTER_NETNS`,
   `GITHUB_WORKSPACE`, `RUNNER_TEMP`, `GITHUB_SHA`,
   `GITHUB_WORKFLOW_SHA`, `GITHUB_RUN_ID`, `EXPECTED_MEMOS_SOURCE`,
   and the five expected receipt/fixture SHA names above. Its pure
   `runtime_handoff` rejects missing or malformed values, zero
   digests and conflicting mode flags and drops every other key. Immediately
   after sudo a fixed inline system Python `-I -S -B -c` shim, importing
   only os/sys, revalidates the required fields and reconstructs a closed
   environment before execve of the fixed timeout/unshare/inner command.
   It preserves only canonical actual sudo-generated `SUDO_UID`, `SUDO_GID`
   and `SUDO_USER`, never caller copies or ambient PAM/loader/proxy/token
   variables. The inner strict environment, namespace, source and ownership
   checks remain mandatory, including the runner temp owner and NSS identity.
   The shim failure emits only `Memos object-binding fixture failed at preflight-env-projection`;
   no values or raw diagnostics. System sudo/PAM/loader are trusted.
   The fixed 1200-second
   timeout with 60-second kill-after runs inside sudo and owns only
   its launcher process group; the independent output gate has a
   1900-second ceiling. A timeout or uncertain teardown never means
   cleanup or success. The unshare boundary itself
   has no workload effect; reserve durable spent state **inside** that
   private namespace before topology, clone, VMM boot or POST. No
   outer-namespace TAP/routing or serialized/reissued spent authority.
5. The root driver must independently bind the same-run pristine stock
   hashes, expected fixture SHA, fixed seed receipt and signed-tool
   receipt at the preboot seam and verify actual root-owned copied
   bytes; no same-UID concurrent writers. Generated token/generation
   never appear in tool or workflow output. The runtime stage wrapper
   independently rechecks runner receipt bytes, staged agent and VMM
   hashes immediately before the root command. The held launcher
   returns only one closed marker,
   `Memos object-binding fixture passed` on exit0 or
   `Memos object-binding fixture failed at <stage>` on nonzero, with
   stage limited to preflight, prerequisites, preboot, namespace,
   network, boot, binding, health, proof, replay, shutdown, cleanup,
   or a fixed preflight substage: invocation, mode, env-keys,
   hosted-identity, env-apply, namespace-read, namespace-pin,
   workspace-devices, host-state, source, pins (each prefixed
   `preflight-`). No exception, environment name or value is emitted.
   A refusal in the runner wrapper emits only the fixed diagnostic
   `Fixed Memos runtime launcher refused at <stage>`, where stage is
   host-source, outer-namespace, handoff, receipts, fixture, vmm, devices,
   command-boundary or gate. Unknown stages and other staging commands use
   the existing generic refusal; no exception text or namespace ID is emitted.
   A failed inner gate retains its existing closed failure output and nonzero
   exit; no success or retry is inferred.
   It deliberately has no root-to-runner file receipt or object
   hash/ID output. The existing bounded candidate-output reader now
   requires the exact sole success marker and producer exit0, rejects
   all other/duplicate/mixed or missing output, and emits only closed
   failure categories. An independent
   post-run file receipt is **not** presently available and would need
   a separately reviewed closed nonsecret scope before being claimed.
   The runner-to-root receipt inputs remain independently digest-bound
   as above. No raw process, netns, IP, path, disk or request data, no
   artifact upload, no reboot/retry, no production admission or app
   HTTP/accessibility claim. No actual runtime has been executed by
   this held activation. Offline OCI import preserving manifest/config
   identity, pasta without a default route, exact selected object/
   volume/init evidence, replay denial and teardown all remain actual
   hosted KVM gates; fail closed rather than relax any condition.

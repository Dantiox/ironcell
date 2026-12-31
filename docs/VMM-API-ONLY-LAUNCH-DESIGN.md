# Durable launch ownership using the Cloud Hypervisor API-only barrier

Status: held design only; source audit of IronCell
23a60477b2b459c93456f6be288be872f0af4c08 and Cloud Hypervisor v55.0.
No running VMM tested for this design, no production or kernel change, and
no reconciliation endpoint enabled. The existing interrupted-launch
[`recovery_required` fence](INTERRUPTED-VM-LAUNCH.md) remains in force.

## Why the current PID is insufficient

IronCell `crates/ironcelld/src/api.rs` (`ensure_cell_exists_and_start`,
`boot_existing`) durably reserves `Starting` before the actual launch.
In `crates/ironcelld/src/vmm.rs:start_microvm`, the daemon verifies assets,
clones/grows an initial guest disk, creates a TAP, and spawns Cloud
Hypervisor with kernel, command line, disk, network and console already
configured. The child can boot itself before the daemon obtains its
PID/start ticks. The process record is then held in a local CellInfo;
the caller saves it only after the readiness attempt. A crash or
cancellation in that interval leaves a durable reservation without a PID.

The existing [Tokio 1.55.1 process contract](https://github.com/tokio-rs/tokio/blob/tokio-1.55.1/tokio/src/process/mod.rs)
explicitly lets a process continue when the default Child handle is
dropped. Current IronCell relies on this for a successful VMM spawn.
Simply setting kill_on_drop=true would kill ordinary VMMs when the
function returns; it also cannot guarantee the destructor runs after
daemon SIGKILL. A future supervisor may own bounded child handles until
exit, but cannot make task cancellation equivalent to clean guest shutdown.

The current `open_owned_process` compares host boot ID and /proc stat
start ticks and signals a pidfd rather than a reusable numeric PID.
A pidfd is an in-memory reference to one process instance, not a durable
identity or proof of its executable/guest. A vanished PID alone says
nothing about disk changes before exit. A sampled /proc disk-handle scan
can miss a newly spawned VMM before the disk has been opened. Do not
adopt or signal an unrecorded child based solely on a socket, a process
name, a TAP, a PID or the current guest IP.

`systemd/ironcelld.service` uses Restart=on-failure, KillMode=mixed and
TimeoutStopSec=90. Per the [systemd kill contract](https://github.com/systemd/systemd/blob/main/man/systemd.kill.xml),
mixed sends TERM to the main process, then KILL to remaining processes
in its service control group after the main exits or the timeout.
IronCell has a shared service cgroup, not a dedicated validated per-cell
cgroup or delegated subtree. This is not a per-cell ownership ledger,
a guarantee of clean guest shutdown, or proof that no disk was accessed;
direct daemon/CI invocations also bypass service behavior. A later
per-cell cgroup proposal would need exact cgroup identity, population,
membership, migration and explicit reviewed systemd delegation. This
design does not require adding privileges or modifying KillMode.

## Use the existing VMM API as a launch barrier

The pinned [v55.0 main.rs:start_vmm](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/cloud-hypervisor/src/main.rs)
constructs no VmConfig when kernel/firmware/IGVM are absent. With no
restore argument, the code starts the API listener/VMM thread but does
not call VmCreate, VmBoot or VmRestore. Therefore an API-only child
launched with exactly `cloud-hypervisor --api-socket <private-path>` has
no configured guest disk, kernel, TAP or workload, and cannot boot the
intended guest unless a separate API mutation supplies configuration.
It may open host hypervisor resources and emit logs; this is not a
claim of no host side effects.

This is a narrower candidate than a custom multithreaded Rust pre_exec
hook or child-stop-before-exec protocol. It uses the existing reviewed
VMM rather than running arbitrary launcher scripts before identity
publication. The barrier is only meaningful with trusted pinned VMM
bytes, exclusive private API access and no other device/restore inputs.
It does not protect from malicious host root or a compromised VMM.

[The v55.0 HTTP API routes](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/vmm/src/api/http/mod.rs)
include PUT /api/v1/vm.create, PUT /api/v1/vm.boot, GET /api/v1/vmm.ping,
GET /api/v1/vm.info and PUT /api/v1/vmm.shutdown, as well as many
hotplug/restore/migration operations that must never be exposed as an
IronCell user-controlled proxy. Use only a fixed typed local subset.
[RequestHandler::vm_create](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/vmm/src/lib.rs)
stores the configuration and precreates console devices; vm_boot creates
the VM later. Nevertheless persist the create-send intent as a potentially
side-effecting transition before issuing it, never infer safety from a
failed response or incomplete observation. vm.info returns VmNotCreated
if no config exists and Created for an unbooted stored config. An
untyped 4xx/5xx, closed connection or timeout is not equivalent to
VmNotCreated. A bounded typed response is supplementary evidence, not
substitute for the durable ledger.

### Local socket security

Use a one-generation root-owned mode-0700 directory under the approved
runtime root, with an unpredictable unique generation identity, short
canonical sockaddr_un path, no symlinks, no caller-supplied path, no
network API proxy, no child guest access. Never reuse a generation
path, including after a crash. Open/check directory identity through
owned descriptors; verify socket type, device/inode and ownership,
then use SO_PEERCRED on the connected stream to check exact VMM process
PID/UID, executable identity and start ticks, with pidfd liveness before
and after inspection. If considering a parent-prebound listener FD, its
reported peer credentials can reflect the listener creator, so do not
assume they prove the child PID. Prefer verifying the child-created
listener and record its inode. Use close-on-exec on unrelated descriptors
and strict inherited FD allowlist. Do not use shared filesystem paths
visible to workloads.

The pinned
[LockedUnixListener](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/vmm/src/locked_unix_listener.rs)
uses a sidecar <socket>.lock and, under its own lock, unlinks a stale
socket; this is **not** permission for IronCell to clean an unknown
socket. It is an additional reason to use unique non-reused paths
and preserve their directory identity. Any unexpected path/symlink,
owner, socket, lock or process identity fails closed. Never equate
successful ping or an unlocked file with ownership. Keep existing
host systemd restrictions, VMM seccomp and host network policy.

## Equivalent guest configuration is a test requirement

The current CLI passes --kernel, --cmdline, --disk path=...,image_type=raw,
--cpus boot=N, --memory size=NM, --net tap=...,mac=..., --serial file=...,
--console off. The candidate must generate the corresponding closed
typed VmConfig, not accept externally supplied JSON, CLI options or
devices. Relevant fields from
[v55.0 vm_config.rs](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/vmm/src/vm_config.rs)
and [CLI parser config.rs](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/vmm/src/config.rs):

| Current argument | Candidate JSON/semantics to verify |
|---|---|
| kernel and cmdline | payload.kernel and payload.cmdline; no firmware, initramfs, IGVM or fw_cfg |
| cpus boot=N | cpus.boot_vcpus=N, max_vcpus=N (CLI defaults max=boot), default Host profile, no affinity/topology/CPUID overrides, no nested/hyperv/realtime |
| memory size=NM | memory.size checked N*2^20 bytes, mergeable/shared/hugepages/prefault false, thp true, default Acpi hotplug method but no hotplug size, zones, reserve override or backing file |
| raw disk | exactly one path, image_type **Raw** (serde enum, unlike CLI 'raw'), readonly/direct/backing_files/vhost_user false, sparse true, queue count 1/size128, no vhost socket/rate override or extra disk, same default lock granularity and PCI fields |
| tap and MAC | exactly one explicit TAP and MAC, queue count2/size256, offload_tso/ufo/csum false in pinned CLI, no vhost user/socket/FD, host MAC, IP/mask, MTU or rate override; same default PCI config, IP configuration stays guest init and IronCell network policy |
| serial file | serial.mode **File**, serial.file existing log destination; no socket/TTY/network console |
| console off | console.mode **Off**, existing PCI defaults |
| implicit | default RNG /dev/urandom, no balloon, hotplugged memory, fs, pmem, pass-through, vsock, migration, restore or other optional device/control features |

The actual enum and optional field encoding must be validated against
the exact installed binary build features; the table is a source-backed
mapping, **not an accepted launch JSON contract**. Use the pinned CLI
parser's normalized serialized VmConfig as the independent oracle in
test and compare the candidate's full normalized config, including
defaults, lock granularity, platform and omitted feature fields.
For example, the CLI parser explicitly validates before VmCreate,
whereas the HTTP
[VmCreate endpoint](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/vmm/src/api/http/http_endpoint.rs)
deserializes and updates FDs, then calls common VmCreate; validation also
occurs later in
[Vm::new_from_memory_manager](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/vmm/src/vm.rs).
The daemon therefore must validate its closed configuration independently
before sending, not accept arbitrary JSON or interpret a successful create
as validated boot. Compare bounded vm.info reply against expected known
fields and require exact Create state before boot. Preserve current
guest artifact verification and recheck path identities immediately
before create/boot; hold on mismatch. Preserve guest command-line
token hash handling, never print vm.info/command-line/raw error bodies.

The v55.0 CLI seccomp default is true; main and worker setup obtain their
filters regardless of initial payload. Preserve that default and verify
the actual effective filters, not merely flags. Current IronCell launch
does not enable CH Landlock; preserve the same disabled CLI/VM-config
setting in this equivalence experiment. Enabling it in the API-only
path is a distinct security/compatibility problem (see separate
[Landlock assessment](VMM-LANDLOCK-DESIGN.md)). No silent fallback,
weakening seccomp, extra host capabilities, or promise of equivalence
until hosted acceptance.

## Durable phases and explicit reconciliation

Use a sticky new private state schema/ledger, with old readers refusing
unknown ownership phases. Bind generation, originating host boot ID,
cell identity and expected asset/config descriptor while holding the
existing node mutation lock. State writes use existing private atomic
file+fsync machinery, fail closed on uncertainty; the state description
cannot be reconstructed from process names. Suggested phase progression:

1. Persist `reserved_no_resources` before creating anything. Record
   exact one-generation directory intent and identity before use. Do not
   initialize disk or TAP before recording launch/resource intents.
2. Launch API-only VMM with **no** guest config. Capture pidfd, process
   start identity, executable pin, expected cgroup observation and
   verified private socket inode/peer, then persist `empty_owned`.
   No application config sent prior to that durable success. If crash
   occurs before stable identity, an API-only process may exist without
   disk access, but cleanup ownership is not established; keep fenced.
3. Persist specific resource intents and then exact receipts. If an
   initial disk is cloned/grown, the **daemon** may modify its temporary
   clone even before sending VMM config; keep it private, publish only
   complete fsynced identity, no-overwrite, preserve retained disks.
   Verify exact disk dev/inode and owner, TAP ifindex/netns/MAC/bridge
   identity and guest allocation. Crash before receipt stays uncertain;
   resource name alone is not ownership.
4. Persist `config_may_be_sent` with expected typed config identity,
   then send exactly one bounded vm.create. Timeout/EOF/nonmatching
   response cannot be retried automatically or rolled back by guesses.
   Confirm exact observed configuration and unbooted Created state,
   while allowing only known source-backed server-populated fields.
5. Persist `boot_may_be_sent` before the single vm.boot request.
   Uncertain response is quarantined: no repeat create/boot, automatic
   cleanup, guest mutation, or DNAT. Confirm current VMM process,
   actual guest ready/identity and exact boot generation before
   durable Running and publication. Do not widen current TCP-ready
   reply into an attestation; authenticated guest transport is a separate
   [IC-05 design](GUEST-CONTROL-VSOCK-DESIGN.md).

The new ledger only protects launches that were created under its
contract. Existing interrupted cells have neither a durable generation
nor original host boot/child identity: do not infer them from today's
boot ID or clear the current fence on upgrade. Existing healthy running
and stopped cells keep their normal lifecycle. Any new transport or
ledger schema must cross the named-volume/remap/profile validators,
snapshot identity guards and bootc compatibility admission, with explicit
downgrade refusal instead of defaulting unknown phase to stopped.

An explicitly authorized future admin reconciliation operation may
consider a recorded `empty_owned` generation with no create intent,
valid exact process/socket and verified absence of uncertain resource
effects; then verify bounded typed vmm.ping and missing-config evidence,
issue owned vmm.shutdown (not vm.shutdown), wait/reap exact pidfd,
verify process exit and exact resource identities/absence. Preserve
disk/workload records. It must not be a generic port, PID or path cleanup
interface: unrecorded process identity, unknown socket ownership,
partial resource intent, post-create state or uncertain proof remain
fenced. A different persisted host boot ID proves that the old host
process cannot survive a reboot, not that no disk/resource side effects
occurred; do not auto-clear even with that evidence. No blind killing,
manual state edits, force unlink or deletion. There is no supported
online clear in the current release.

Per-boot bearer rotation will become tractable only after proven safe
fresh boot ownership. Rotate before configuring new guest command line
with the token hash and atomically store the new token/boot generation;
never rotate on live recovery or uncertain reservation. The hash is
no longer required in VMM argv on the API-only path, but remains in
guest cmdline and vm.info, so treat all raw responses as private.
`recovery::reapply` presently captures the guest token before
`boot_existing` and may call resume with that stale token; fix it to
read the exact current token after a successful fresh boot. No rotation
is implemented by this design.

## Tests and release gates

- Offline source-pinned CLI-to-JSON configuration equality, strict field
  whitelist, bounds, no unknown options, no default offload/hotplug or
  memory-backing drift; typed socket request/response parsing.
- Synthetic process/Unix endpoint that cannot open a guest disk until
  receiving create, supervised deterministic crash/persistence faults
  before and after each durable phase, lost/reused PID, wrong executable,
  wrong peer credentials, socket/lock/path symlinks, pin mismatch,
  partial clone/TAP ownership, invalid/missing/oversized replies,
  timeout no duplicate create/boot; verify no port publication and
  no unsafe cleanup. Legacy schema read and new ledger old-reader
  failure, maintenance and pending-state compatibility.
- Disposable hosted KVM only: old CLI vs exact API-only configuration,
  actual guest kernel/variant/seccomp, memory backing and workload
  network behavior, ordinary and remap lifecycle, data persistence,
  snapshot/restore, stop/start and daemon restart, maintenance,
  neighbor isolation, signed-update compatibility. Interrupt the
  daemon at exact pre-identity/pre-config/post-create/post-boot
  barriers and assert unknown process/resource fence persists without
  touching unrelated cells. Fixture cleanup only with independently
  captured exact ownership. No live host test or auto-clear.
- Release only after exact candidate passes all relevant full regression,
  hosted KVM, ISO, packaging and updater schema gates. The current
  API-only architecture remains a design, not an accepted replacement
  for direct CLI launch.

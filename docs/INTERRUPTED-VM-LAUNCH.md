# Interrupted VM launch: a fail-closed recovery fence

Held IC-01 safety change. No automatic clear, live host change, token rotation,
vsock activation or remote attestation.

The daemon persists a cell reservation in `starting` before it spawns a
Cloud Hypervisor child. The captured process identity is currently published
to durable state only after the readiness attempt. A process could have
started if the daemon died in that interval. Lack of a persisted PID is
therefore not proof of absence. Previous recovery could rewrite this
ambiguous reservation to `stopped` through `recover_process_identity`
returning false when PID is absent. A later stop/delete also treated absent
socket and TAP paths as sufficient for a no-PID record.

On daemon recovery, a persisted `starting` record with no PID becomes the
typed `recovery_required` state, including in maintenance mode. The fence is
durably written before serving requests or automatic recovery; older state
readers reject the unknown enum rather than reinterpret it as stopped.
The stable state schema number and other cell serialization remain unchanged.
The fence survives subsequent restarts, does not remove any disk, credential,
owner pin or pending workload, and removes cell autostart intent. Existing
registered workloads in that cell report unknown rather than stopped; their
records are retained. The usual startup path withdraws registered publication
rules before resuming healthy cells. An unsuccessful withdrawal remains a
node-wide fail-closed persistence/network error as before.

Start/boot, stop/delete, workload stop/delete/restart, guest mutation, port
publication and snapshot create/restore/delete targeting the reserved cell
are rejected. Read-only inventory and cached diagnostics remain available;
the cell does not qualify as a stopped cell for OS staging/rollback. Capacity
remains reserved. Aggregate JSON/Prometheus `degraded` includes the typed
`recovery_required` state without a new metric label or field; exact
cell inventory and the UI identify the distinct fence. The node-wide
preflight remains a readiness/capacity report, not proof that any specific
cell is eligible. Unrelated ordinary stopped/live cells follow existing
paths. Ordinary completed preflight failures that return degraded (no
interrupted launch observed) retain their previous behavior. A recorded
verified live process still follows existing process-identity recovery.

## Operator boundary

There is **no supported online clear** for this legacy ambiguity. Do not edit
state, guess a PID, unlink a socket, delete a TAP/disk, or blindly reboot or
kill a process to bypass it. A maintenance operator can inspect the status,
retain backup copies of existing published backups and preserve data; the
fenced cell is unavailable until a reviewed reconciliation mechanism exists.
This does not retroactively recognize ambiguous records an older daemon has
already mislabeled stopped, and a forced downgrade before the first durable
fence write remains outside the managed update boundary.

A source-audited held [API-only launch barrier design](VMM-API-ONLY-LAUNCH-DESIGN.md) explores the pinned VMM's existing control API as a simpler barrier. No implementation or KVM result yet.

A complete follow-up needs a durable pre-spawn launch ledger (generation,
host boot ID, fixed cell and asset identity) and a launch barrier: a bounded,
trusted launcher whose child cannot exec/open guest backing until the owned
PID/start-time identity is persisted, and aborts safely on EOF/daemon death.
Persist before TAP/device side effects as well, then pin exact resource
identities; distinguish returned preflight failure, verified live child,
conclusive exit and uncertain launch. On recovery verify full identities and
resource absence without broad process scanning assumptions. A sampled
/proc disk-handle inventory alone cannot exclude a VMM before it opens the
disk. Unknown PID or no persisted original boot ID cannot be invented from
today's boot ID. Only a separate explicitly authorized admin reconciliation
with bounded exact evidence and durable transition may clear the marker;
no blind signal, resource deletion, force cleanup or arbitrary PID/path input.
A later per-boot bearer rotation also requires rereading the token in
`recovery::reapply` after a fresh boot; it currently captures the old token
before boot and may use it for an explicit saved-workload resume. Existing
live recovery must retain its token.

## Evidence required before release

The local real-router regression constructs a persisted pre-spawn record,
repeats normal/frozen recovery, verifies old enum decoder rejection,
checks target mutation denials and absence of guest connections, confirms
read-only inspection and unrelated stopped-cell deletion still work. It
does not simulate a real interrupted VMM. A separate disposable hosted KVM
crash fixture must interrupt the daemon specifically between reservation
and identity publication, prove a potential orphan is never touched or
published, exercise repeated maintenance recovery and a healthy sibling,
and safely reap only the fixture-owned VMM externally. No test on a live
host or unrelated production VM.

### Dedicated hosted acceptance design

Select only `interrupted_launch_candidate=true` on a disposable GitHub runner.
The ordinary standard-guest KVM workload and timing report must pass first.
The test refuses existing registered workloads, attached bridge ports, VMM files
or an active daemon listener. Its temporary configuration disables TCP API
listening; publication is only through the existing isolated peer. Both
workloads use one fixed immutable unprivileged NGINX image. It deploys and
checks the target and a sibling, stops and snapshots the target, then arms
a fixture-only launch wrapper for the next exact target socket and disk.

Every wrapper connection is checked by Unix peer PID/UID, the fixture-owned
daemon's direct-child relationship, exact invocation and process start identity.
The harness acquires pidfds before release or signaling. It freezes only its
own daemon, waits for all its threads to stop and verifies the durable
`starting` record with null PID/process identity. The private socket barrier
then releases the same wrapper process to exec the verified real Cloud
Hypervisor binary. The harness independently confirms the VMM executable,
peer PID, `vmm.ping`, `vm.info` Running, actual guest health, and the open
owned disk before killing only its daemon pidfd. The [v55.0 upstream API
schema](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/vmm/src/api/openapi/cloud-hypervisor.yaml)
defines these read-only observations. No production binary or release
instrumentation is modified.

During normal and frozen daemon restarts the wrapper stays installed only in the temporary configuration, in a deny-all-new-launch mode. Any attempted new wrapper execution is recorded as a fixed failure without releasing it; a passing run proves no additional launch reached the wrapper. The first successful authenticated inventory response must already contain the durable fence. The fixture checks sticky recovery
state, the same VMM PID/identity and open disk, target registration and denied
mutations, no target DNAT, retained disk/socket/TAP inode/address, unchanged
snapshot bytes and unchanged state during denied operations. It does not hash
the actively written guest disk or claim all guest writes stopped. The healthy
sibling must retain its live VMM and recover HTTP in normal mode. The captured
processes are terminated only through their retained pidfds; the fixture is
a child subreaper, bounds waits, handles termination and does no process-name
scan, broad/group signal, state edit or online fence removal. Fenced data is
left for disposable runner destruction, even on failure. Only fixed stage
labels are printed, no raw candidate log, bearer, VM config or file data.
A process forcibly killed beyond the bounded cleanup deadline can leave
fixture-owned processes until runner destruction; never run it on a live host.

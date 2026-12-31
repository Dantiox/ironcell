# Held design: per-cell Cloud Hypervisor Landlock mode (IC-02)

**Scope:** design only, reviewed against IronCell `8bd6948` and the pinned
Cloud Hypervisor v55.0 static release. No runtime option, state schema change,
new mode, CLI switch, host change, or acceptance claim is activated here.

## Current boundary and concrete gap

`systemd/ironcelld.service` is a root service with NoNewPrivileges, a limited
set of seven Linux capabilities, a strict filesystem sandbox and explicit
writable application directories. `vmm.rs:start_microvm` directly spawns the
VMM as a child: it does not allocate a separate UID, cgroup, SELinux domain or
per-cell filesystem policy. Existing pidfd/boot ID/start-time checks, verified
guest assets, dedicated TAP, exact socket pathname and scoped port publication
are useful lifecycle and network controls, but are not privilege separation
inside the host. A compromised VMM could still exercise its inherited host
authority. Do not equate guest containment, inherited SELinux or host-service
hardening with independent VMM confinement.

The smallest additional boundary worth evaluating is the pinned VMM's built-in
Landlock filesystem allowlist. It requires no added daemon capability, new
SELinux policy, permissive host setting, host kernel replacement or broad
privileged fallback. Per-cell UID/device/cgroup/SELinux separation remains a
separate milestone.

## Exact upstream behavior

The v55.0 [CLI source](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/cloud-hypervisor/src/main.rs)
defines a boolean `--landlock` and a typed `--seccomp true`
(default `true`, translated to the trap action which terminates the VMM on a
violation). `false`, `log` and `errno` are debug/alternative actions, not
candidate fallbacks. The [Landlock implementation](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/vmm/src/landlock.rs)
requests filesystem ABI V3 and HardRequirement compatibility instead of
ignoring unsupported rights. The [Landlock VM configuration](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/vmm/src/vm_config.rs)
selects access from the exact declared resources: kernel read, raw-disk
read/write as configured, RNG, serial file and `/dev/net/tun` for the
configured network. There is no need to grant the complete state directory or
arbitrary extra hotplug paths. Source also limits individual main/API/event
and signal threads separately; this is not a blanket proof for every thread,
an inherited file descriptor, metadata syscall, device ioctl or network
operation. Refer to the [upstream Landlock guide](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/docs/landlock.md),
[seccomp guide](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/docs/seccomp.md)
and [threat model](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/docs/threat-model.md).

One practical prerequisite: the current VMM command supplies
`--serial file=<cell-dir>/serial.log`, but only `console.log` is opened by
IronCell itself. The serial path must be safely resolvable when Landlock adds
its exact file rule. Pre-create only that cell's file inside the verified
private cell directory, mode 0600, with no-follow exclusive creation; a retry
may reuse only an already owned regular single-link file with verified
directory identity and matching inode/owner/mode. Refuse missing ownership,
symlink, hardlink, FIFO, directory and foreign file; no truncation or arbitrary
replacement. Verify the cell disk and kernel exact owned paths as well; do not
grant a directory as a workaround for a missing leaf.

The VMM's private API socket is a separate authority, not a workload endpoint:
preserve its existing locked socket lifecycle and verify private directory and
socket access. Do not expose `ch-remote`, hotplug or arbitrary host paths through
a public management route. Stdout/stderr use private daemon-opened file
descriptors; no extra broad log-directory grant. Landlock does not revoke
already-open FDs or remove all root authority.

## Why an active flag is not safe yet

The first production implementation must record an immutable mode per reserved
cell (for example a future closed `landlock_v1` value) before boot/disk/TAP
effects. A local opt-in may select that mode for new cells only. Existing
cells remain explicitly legacy; disabling the opt-in must not change previously
reserved cells. The first use needs a sticky schema downgrade fence (current
state supports only versions 1–8), exact old-reader rejection, and audited
snapshot/restore and updater compatibility. No silent mode migration or
retry without the sandbox if the host, binary, resource or ABI fails.

However, making that field and adding two flags is insufficient:

* `PersistedState::prepare_recovery` in `api/recovery.rs` infers desired
  intent and checks VMM pid identity on daemon restart. Normal
  `restore_on_startup` and maintenance `defer_workload_recovery` independently
  rebind TAP identity; ordinary recovery can republish desired workloads. A
  stored mode, copied argv or CH `vm.info` flag is only configuration evidence,
  not proof that the surviving process enforced its original sandbox.
* Globally refusing Landlock in `recover_process_identity` is wrong: the same
  function is used for normal checked starts, guest observation and stop
  authorization of an already valid current VMM.
* Simply rejecting adoption is also insufficient: `api.rs:quiesce` requires
  a guest request over the bridge, and `stop_cell` rejects a standard cell's
  failed quiesce rather than stopping its VMM. Startup has installed a closed
  baseline; without TAP authorization, the surviving guest cannot necessarily
  reach the host to confirm sync. The result can be an unmanageable live
  standard cell. Do not turn that failure into a generic force-stop, restore
  unrestricted egress/DNAT, erase process identity, or silently clear workload
  data to make the new mode appear functional.

## Smallest safe staged follow-up

1. **Disposable experiment only.** A separate explicitly opted-in hosted KVM
   harness launches the exact pinned binary with `--landlock --seccomp true`
   against verified private scratch resources. No production config or durable
   state changes. Confirm Landlock ABI >=3; an unavailable ABI is a failed
   candidate, not a skip or alternate argument. Reproduce ordinary guest
   readiness/HTTP, own-disk I/O and safe shutdown; separately examine standard
   and remap variants without changing guest policy.
2. **Confinement evidence.** Inspect exact process identity/executable and
   bounded /proc thread status (seccomp mode and nonzero filters); treat
   configured Landlock from VM info as advisory. The actual enforcement proof
   is a controlled local test-only request on the disposable CH socket to
   attach a valid unrelated scratch RAW disk (both read/write and read-only
   attempts): require a specific permission-denied/EACCES outcome, not a
   generic syntax or device error. Compare untouched file hash and metadata,
   verify unaffected sibling cell and successful own-disk I/O. Use a valid
   same-format positive control in a separate disposable scope to distinguish
   policy from malformed hotplug; never touch actual user disks or export
   the raw control endpoint. No user/daemon/SELinux capability relaxation,
   no local/global KVM.
3. **Durable closed admission.** Only after experimental enforcement, build
   the immutable stored mode with an explicit schema upgrade and preserve all
   older supported schemas/profiles (including volume, remap and read-only
   policies). Add negative write/read, mixed old/new state, failed reservation,
   missing asset, old-version startup fence, snapshot/admission and rollback
   compatibility tests. Before any workload publication require a successfully
   created sandboxed runtime and exact process/guest identity. If the VMM fails
   or exits, preserve explicit degraded state and permit safe reconcile;
   never spawn a weaker process.
4. **Control-only quarantine for surviving VMMs.** Distinguish process identity
   (may be used for inspection and targeted stop) from verified runtime
   confinement (required for normal operation/publication). On restart with
   unproven confinement, retain exact durable identity and original mode,
   represent quarantine separately from ordinary stopped/ready, suppress
   automatic desired-intent starts and **all workload port publication**,
   and never auto-kill. A narrow, authenticated host-to-guest control-only
   recovery path must permit quiesce and confirmed stop without restoring
   ordinary workload forwarding or accepting arbitrary guest commands.
   Only bind that path after independent boot/PID/starttime/socket/token and
   control-path checks; new traffic policy and isolated acceptance are
   required. If control identity or quiesce is uncertain, report explicit
   operator reconciliation rather than silently bypassing sync. Prove normal
   restarts and unrelated live cells remain unaffected, including maintenance
   and crash cases. Start again only in the stored sandbox mode after verified
   shutdown, no automatic retry.
5. **Installed-host gate.** Test the exact Secureblue SELinux-enforcing host,
   booted image and service restrictions on supported hardware. Hosted
   Ubuntu KVM success cannot establish that installed SELinux policy or
   hardware is compatible. Do not enable by default until both real
   acceptance and failure-recovery behavior are established.

No stronger filesystem authority, rootless VMM, project isolation, cgroup
budget, independent SELinux domain, kernel escape resistance or automatic
rollback is claimed. This held design intentionally creates no new externally
selectable behavior.

# Held paired hardened guest-kernel performance experiment

This is a **separate opt-in test, not a result or a release gate yet**.
The ordinary four-lane [KVM acceptance matrix](GUEST-KERNEL-KVM-ACCEPTANCE.md)
is still the prerequisite for real Podman, checked deployment, permissions,
named-volume, snapshot, readonly and remap compatibility. Its two ordinary
timing observations per kernel use independent runners with uncontrolled
registry/cache/CPU conditions. Those results alone cannot establish
a meaningful performance percentage.

## Compile-only portability preflight

If the hosted benchmark's static fixture fails to compile, first dispatch
`guest_kernel_compile_check=true` alone (all other twelve inputs false).
This runs the exact Ubuntu 24.04 hosted compiler/static libc prerequisite,
explicit `_FORTIFY_SOURCE=3` strict object compilation, the static ELF
and tiny checksum selftest, and synthetic report/teardown fixtures.
It does not build a kernel, access KVM, or measure performance. Compiler
failures retain only a bounded allowlisted category, never raw compiler
stderr. The real benchmark still refuses dynamic linkage and has no
hosted fallback.

## Reproduce

Manually dispatch the existing **IronCell KVM integration** workflow with
`guest_kernel_performance=true` (all nine application/profile inputs
must be false). The separate `guest_kernel_candidate` acceptance matrix
may also be intentionally selected; otherwise it is not launched. Default
pushes and earlier dispatches do not run this experiment. Both kernel
jobs share the exact single verified hardened kernel build for that
workflow run/attempt. Missing current-attempt evidence fails closed.

The experiment runs on one fresh Ubuntu amd64 GitHub-hosted KVM runner,
with Cloud Hypervisor pinned to the shipping digest. It builds one verified
ordinary Fedora guest rootfs and makes a separate private ext4 copy with
a fixed, statically linked C benchmark PID1 inserted using read/write
`debugfs` (no filesystem mount). It does not replace the ordinary init,
guest agent, production image or source checkout. The C executable is
compiled once with fixed flags; source, binary and compiler hashes/version,
Ubuntu libc development package and binutils versions are recorded. Its ELF
program headers must have no dynamic interpreter, and a tiny deterministic
checksum selftest must pass. The complete identical instrumented image is
cloned and SHA-256 verified before each VM. The benchmark file is the only
inserted executable; actual Fedora userland is retained but its ordinary
guestd/Podman path is **not the execution path of this microbenchmark**.

For both stock and hardened, the VMM has 1 vCPU and 512 MiB RAM, pinned
to the same first two available host logical CPUs. No virtual NIC, external
network, host sysctl/governor/cache flush, installed service or production
workload is used. Each VM uses its own temporary disk, serial log and API
socket, and only the directly owned VMM child is stopped via its own
socket using CH v55.0's exact VMM shutdown operation and reaped. The
ordinary VM-only shutdown keeps the VMM event loop alive; the fixture
uses shutdown-vmm (vmm.shutdown) and still requires a successful owned
child exit. See the [pinned CLI implementation](https://raw.githubusercontent.com/cloud-hypervisor/cloud-hypervisor/v55.0/cloud-hypervisor/src/bin/ch-remote.rs)
and [VMM API event dispatch](https://raw.githubusercontent.com/cloud-hypervisor/cloud-hypervisor/v55.0/vmm/src/api/mod.rs).
No global process lookup, TAP, bridge, rules, or
`/var/lib/ironcell` state is used. The next boot is permitted only after
the previous child exited cleanly and its private files/directory were
removed. A failed trial/teardown aborts; no replacement samples or fallback
kernel. Source/checksum/input failures abort before measuring.

Run one warm-up per kernel, excluded from comparison. Then run six paired
repetitions with alternating order (stock→hardened, hardened→stock);
one-second fixed rest between launches. No simultaneous VMs. The guest
emits bounded, fixed-schema serial markers only; raw logs and benchmark
disk contents are not exported. A failed trial emits only a fixed
phase/cause category with validated mode/block (and a bounded guest
subphase for CPU, memory, disk, HTTP or startup); raw serial and
exceptions remain private. It cannot run as an ordinary host process
(non-PID1 invocation fails except the tiny checksum selftest). The workflow
independently validates all 12 measured samples, both warmups, exact source,
run/attempt, VMM and kernel hashes, guest source and computed statistics,
then uploads the small report. No claim is made by offline synthetic tests.

## Measurement semantics

| Metric | Measurement |
|---|---|
| Boot latency | Host monotonic timestamp from VMM spawn to first observed serial READY after the actual guest kernel starts benchmark PID1; includes VMM startup and polling (~10 ms), not management API or Podman readiness. |
| CPU | Guest monotonic time for 100,000,000 dependent deterministic xorshift64 iterations, independently checked result; no entropy/read/load mix. |
| Anonymous memory | Guest monotonic duration for mmap 64 MiB, first-touch one byte per cache line, four read passes with checked checksum, then munmap. Fixed working set, not actual guest RSS. |
| Disk write | Guest monotonic time to write 32 MiB fixed synthetic bytes to a newly created file on the trial ext4 disk and fdatasync. |
| Disk read | Guest monotonic time to reread and byte-verify 32 MiB after advisory DONTNEED; host/VMM cache can still be warm. It is not a guaranteed cold-storage test. |
| HTTP | Guest monotonic duration of 128 sequential fresh TCP loopback HTTP connections with exact 4096-byte responses, including connect, transfer and verification. No host-to-guest networking or web app protocol. |
| Memory resource | Largest sampled host `/proc/<owned VMM child>/status` VmHWM before teardown. This is host VMM high-water RSS (including guest mappings), not guest physical/working-set usage or exact final peak. |

The stock kernel is the exact current Cloud Hypervisor 7.2.8 build; the
candidate is the verified Fedora 7.3.11-derived hardened/pruned build.
The **comparison is not an isolated attribution of hardening alone**:
kernel release and config differ. The exact candidate config and kernel
bytes and stock kernel bytes are pinned and recorded. Both sides use
byte-identical instrumented rootfs before every trial, but the block/page
cache and physical host thermal/scheduler/hypervisor noise remain
uncontrolled. Pre-boot clone hashing warms the host read path and is
excluded from boot timing; both modes take the same path.

## Decision rule

Raw monotonic durations and host RSS are retained per pair. Report medians,
individual paired percentage effects, median absolute deviation (MAD)
and direction count. A positive duration/RSS effect is worse; throughput
(MiB/s or requests/s) is reported separately, where positive is better.
No percentile or SLO from six pairs.

A *material regression observed* means median paired worsening >10%,
at least five of six pairs worsening and median minus MAD >10 percentage
points. The symmetric criterion identifies material improvement.
A >10% effect without consistency, or large MAD, is **noise-dependent or
inconclusive**. Other outcomes mean no clear material regression in this
sample, not statistical equivalence or proof of zero cost. Report effects
rounded to one decimal place; do not turn synthetic fixtures into speed
claims.

If a meaningful actual regression is seen, first isolate the version and
config difference with a same-source, otherwise comparable Fedora kernel
variant. Only then consider separately pinned Secureblue patch/reference
or Kicksecure-inspired hardening configurations verified against the same
source, toolchain and exact guest contract. Do not copy desktop policy
blindly (IronCell needs user namespaces, virtio and the OCI runtime).
Do not conflate upstream patch applicability with runtime acceptance,
different distributions or host kernel changes. Each alternative must
pass the full actual KVM acceptance matrix before performance comparison.
Until measured evidence exists, no alternative flavor is selected and the
shipping kernel remains unchanged.

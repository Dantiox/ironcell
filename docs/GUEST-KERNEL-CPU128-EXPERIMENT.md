# Held Secureblue guest CPU128 scalability experiment

This is a separate held build-only and measurement candidate, not an installed
or KVM-accepted kernel. Do not install or activate this kernel, change the host,
or change cell quotas.

## One controlled difference

First measure the full, five-patch Secureblue build with the already reviewed
minimized Fedora 7.3.11 config. Then compare a separate candidate built from
the same exact signed source, patches, builder/toolchain and normalized Fedora
baseline, merging `ironcell.fragment`, `secureblue-full.fragment`, and finally
`secureblue-cpu128.fragment`. Give the latter a distinct immutable artifact,
source/config digest and release identity before dispatch. Run `olddefconfig`
then `verify-secureblue-cpu128-config.py`: it preserves all reviewed base and
Secureblue gates and additionally requires MAXSMP disabled and NR_CPUS exactly
128. Compare resolved configs for changes solely caused by these two requests;
if other dependencies change unexpectedly, stop and inspect before a build.
No module, namespace, mitigation, security or storage feature is relaxed.

The exact signed Fedora 7.3.11 source plus all five pinned Secureblue patches
resolved the following eight-symbol diff on the authorized native build host.
Its regenerated full configuration byte-matched the previous full native
artifact before the CPU128 overlay.

| Symbol | Full | CPU128 |
|---|---|---|
| MAXSMP | y | n |
| NR_CPUS | 8192 | 128 |
| CPUMASK_OFFSTACK | y | absent |
| NR_CPUS_DEFAULT | 8192 | 64 |
| NR_CPUS_RANGE_BEGIN | 8192 | 2 |
| NR_CPUS_RANGE_END | 8192 | 512 |
| ARCH_SUPPORTS_KMAP_LOCAL_FORCE_MAP | absent | y |
| DEBUG_KMAP_LOCAL_FORCE_MAP | absent | n |

MAXSMP selects CPUMASK_OFFSTACK and forces the three numeric limits in
arch/x86/Kconfig. That file also selects
ARCH_SUPPORTS_KMAP_LOCAL_FORCE_MAP only when NR_CPUS <= 4096; the dependent
optional debugging switch in lib/Kconfig.debug becomes visible but stays
disabled. The exact diff verifier checks both complete resolved policies and
rejects any additional, missing, or differently resolved symbol; no arbitrary
config values are printed on failure.

The separate hosted builder
scripts/build-secureblue-cpu128-guest-kernel.sh uses the same signed-source,
five-patch order and pinned builder as the full candidate. It resolves and
preserves the full baseline first, merges the CPU128 fragment, verifies the
exact diff before compilation, and repeats it against the embedded config.
The hosted artifact directory is dist/guest-kernel-secureblue-cpu128, with
distinct release 7.3.11-ironcell-secureblue-cpu128-v1, bounded manifest,
full baseline config and canonical eight-line diff evidence. Its verifier
also reads the actual x86 boot-header release. Native build-only results
use distinct KERNEL-LOCAL-BUILD.txt, not hosted CI provenance. A paired
hosted comparison must compare the regenerated full baseline and builder
RPM inventory byte-for-byte against the independently verified historical
full hosted artifact; a mismatch is a failed comparison, not permission
to mix toolchains or configurations.

The prior Fedora-derived minimized config has MAXSMP=y, NR_CPUS=8192, whereas
the Cloud Hypervisor v7.2.8 *reference source config* has NR_CPUS=128. Linux
7.3.11 `arch/x86/Kconfig` explicitly forces the architecture maximum when
MAXSMP is enabled and estimates about 8 KiB kernel-image memory per supported
CPU. At 8192 versus 128 the source-based theoretical difference is ~63 MiB,
not an observed image-size or resident-memory saving; dynamic masks and
runtime possible-CPU sizing may alter actual effects. The closed draft
preserves the stock reference ceiling of 128, which exceeds the existing
individual workload validation limit of 64 vCPUs. Explicit cell/node caps
can be operator configured: before production adoption, prove applicable
cell limits never admit an unbootable allocation; do not silently change them.

## Comparative measurement

Use identical direct-PID1 ext4 bytes and pin the same VMM, compiler, static
benchmark init binary and 512 MiB/1 vCPU virtual machine. Six balanced
paired repetitions plus excluded warmups on one disposable runner, fixed
affinity and no host cache/sysctl changes. Do not mix the later candidate
guest-init policy activation with this kernel-only measurement.

Keep existing timing and process VmHWM observations. Optionally add strictly
projected scalar observations, not raw serial or arbitrary logs:

* One exact boot `mem auto-init: stack:<off|all(pattern)|all(zero)>, heap
  alloc:<on|off>, heap free:<on|off>` record, parsed to closed enum/booleans.
* One exact x86_64 `Memory: <n>K/<n>K available (<n>K kernel code, <n>K
  rwdata, <n>K rodata, <n>K init, <n>K bss, <n>K reserved, <n>K
  cma-reserved)` record, parsed into fixed integers (KiB). This format is
  from exact Fedora 7.3.11 `mm/mm_init.c`. Require unique records, bounded
  ASCII input and values in the virtual-memory range (e.g. at most 1 GiB);
  fail/mark that diagnostic unavailable if missing, duplicate or malformed.
  Do not print raw matched strings, surrounding boot output or command lines.
* Sample VMM VmHWM at READY and at completion with the same polling approach
  as existing benchmark. These are host process high-water counters including
  kernel image, guest page backing and mappings, not guest working-set size.

Existing min comparison changes kernel source, configurations and compiler
versus the Cloud Hypervisor reference. It cannot isolate causal performance.
Leave INIT_ON_ALLOC_DEFAULT_ON, INIT_ON_FREE_DEFAULT_ON, OpenPaX, mitigations
and all security defaults unchanged. In exact Fedora 7.3.11
`mm/page_alloc.c`, the allocation path skips general page-init on alloc if
init-on-free is enabled; the free path clears pages and boot init releases
free memory to the buddy allocator. `mm/mm_init.c` explicitly warns that
clearing system memory may take time. These mechanisms plausibly
touch more backing pages and raise host RSS even at unchanged guest capacity.
The Kconfig help describes typical alloc overhead under 1% (synthetics up
to 7%) and free overhead 3–5% (synthetics up to 8%), not universal estimates.
No measured percentage is attributed to these flags. Runtime activation,
including PAGE_POISONING precedence, must be observed; compilation alone
does not show the actual state.

Only after the CPU128 result consider a separate scheduler/tick experiment
(HZ=250 vs 1000, NO_HZ_IDLE vs FULL) and a separately reviewed trace/debug
infrastructure experiment. Do not mix them with the CPU ceiling or disable
UBSAN, BPF/security hooks, or memory wiping in this candidate. Any future
measurement-only hardening toggle would require a separately agreed
disposable synthetic diagnostic; it must never become a shipping default
or operate on real workload data.

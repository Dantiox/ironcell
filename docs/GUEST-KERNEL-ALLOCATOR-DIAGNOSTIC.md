# Held same-stock allocator initialization A/B diagnostic

The controlled full Secureblue/CPU128 comparison used the exact same
signed Fedora 7.3.11 source, five patches, builder package inventory,
byte-identical regenerated baseline and exactly eight resolved CPU
topology symbols. Its actual
[report](https://github.com/Dantiox/ironcell/actions/runs/52997778884/artifacts/18344472234)
was independently verified (ZIP SHA-256
9705efbf001b94b40b3f00110da7683b035814da9f87560670eccee1171986e2;
report SHA-256
2e45f1b16837b008579f7cc3e412d1ea013c78276f942304d04a4c6acac33137).
None of the six-pair metrics met the material-regression/improvement
threshold. Host VMM high-water RSS was already about 518 MiB at
readiness in both 512 MiB/1-vCPU guests, before the synthetic memory
working set. The auto-init projection was unavailable in that report.
Reducing the guest CPU ceiling therefore did not solve the observed
memory overhead.

## Source-backed next question (no config weakening)

The actual pinned stock kernel binary SHA-256 is
e9ddc7a90e57e9b193b8b00c9ab2d4df979f161277db9a912104f2e4c6330cdf,
8,929,792 bytes, Cloud Hypervisor guest release 7.2.8+.
Its [exact upstream release source](https://github.com/cloud-hypervisor/linux/tree/ch-release-v7.2.8-20261223)
allows the early boot parameter init_on_free even when it is off by
default. In
[mm/mm_init.c](https://raw.githubusercontent.com/cloud-hypervisor/linux/ch-release-v7.2.8-20261223/mm/mm_init.c),
early_init_on_free parses a boolean, mem_debugging_and_hardening_init
sets the corresponding static key (page poisoning can take precedence),
and report_meminit runs before memblock_free_all. The source reports
stack initialization and actual heap alloc/free state and, when free
initialization is enabled, emits a separate informational notice about
clearing system memory. Therefore a parser counting all lines with
the common prefix as duplicate status rows would lose the observation;
this is a possible explanation for the prior unavailable projection,
not a reconstruction of its unretained serial output.

A plausible mechanism is eager touching/backing of pages during boot
when the guest initially releases free memory. Source alone does not
show the amount of additional host RSS or timing. This isolated
experiment tests the mechanism by adding hardening to the exact stock
binary for disposable synthetic boot, rather than disabling memory
wiping in a hardened candidate. It changes no host setting, source
kernel config, production guest command line, trust policy, or release
path. Do not equate the diagnostic with deployment or a claim that
wiping was the only cause of any earlier cross-kernel differences.

## Procedure

Select exactly **guest_kernel_stock_init_free_diagnostic=true** on the
existing manual hosted KVM workflow; all other eighteen inputs false.
There is no kernel source compile, alternate artifact download,
production installation, or independent ordinary candidate run.

Use one current verified stock Fedora rootfs, identical instrumented
ext4 clones and static direct-PID1 benchmark, exact same stock kernel
binary, CH v55.0 VMM, affinity, 512 MiB/1-vCPU and disk settings for both
modes. A uses its existing command line unchanged; B appends exactly
init_on_free=1. No init_on_alloc parameter, loglevel, or unrelated
argument is changed. The single internal treatment boolean is accepted
only for the fixed verified stock binary in this exact disposable
hosted manual fixture; no arbitrary kernel command-line option, kernel
path, artifact ID, or production control exists.

One excluded warmup per mode and six alternating AB/BA measured pairs
use the usual 60-second readiness bound, deterministic workload
checksums, one-second rest, exact owned graceful VMM shutdown and
private file cleanup. Every sample requires a unique exact observed
kernel status row with heap alloc off in both, heap free off A/on B,
and an identical stack enum across all samples. The known source
clearing notice is a distinct optional observation in B, not another
status row. A contradictory notice, unrecognized allocator warning,
PAGE_POISONING override, missing/duplicate/malformed status, or wrong
mode is a failed trial, not a result or fallback. No raw serial text is
stored in the report or emitted; only closed failure categories and
bounded projected scalars survive. If the console cannot establish
the required row, the gate remains failed; a later independently
reviewed test-only bounded fixed guest kernel-ring-buffer projection
could resolve lack of observation, not a raw log upload or generic
guest command route.

The report includes the validated status, optional unique exact
memory-layout KiB integers and VMM host-process high-water RSS at
readiness and through result, plus the same timing and paired
variability/throughput metrics. HWM is a host VMM process memory
counter including guest RAM mappings, not guest working set. There is
no claim of a real application SLO, host networking, installed
appliance performance, or free-page-reporting/VMM compatibility.
The later exact hosted A/B completed successfully; see the
[verified allocator evidence and held poison-aware reclaim design](GUEST-KERNEL-POISON-AWARE-RECLAIM.md).

# Held Secureblue CPU128-only paired experiment

Both previous independently verified direct-boot comparisons against
the Cloud Hypervisor custom 7.2.8+ stock kernel (Fedora 45 guest userland)
show four consistent material regressions. The full five-patch
Secureblue candidate used its own pinned signed Fedora 7.3.11 source
and was measured on a separate runner from the first minimized
Fedora/Kconfig candidate.

| Kernel-specific six-pair effect vs stock | Fedora/min | Secureblue full |
| --- | ---: | ---: |
| Spawn to serial readiness | +43.3% | +40.6% |
| 64 MiB mmap/first-touch/four scans duration | +23.9% | +24.4% |
| 128 loopback HTTP transfers duration | +40.3% | +41.3% |
| Host VMM observed high-water RSS | +208.3% | +204.6% |
| CPU fixed compute duration | +1.3% | +1.2% |
| 32 MiB disk write + fdatasync | +1.7% | -1.7% |
| 32 MiB disk advisory eviction/read/verify | +3.0% | +3.4% |

See independently verified
[min report](https://github.com/Dantiox/ironcell/actions/runs/52985673303/artifacts/18337643062)
and [full Secureblue report](https://github.com/Dantiox/ironcell/actions/runs/52989458481/artifacts/18341056413).
The latter complete pair report is ZIP SHA-256
703c25f6b08b47a64ab61c7f35a0350fc3f41438dcd908ee71ae715651064ae7,
report JSON SHA-256
4fe74016434eb22e587aff6942845ed3904ec6def41b203dde3a1a29ea07e921.
It recorded full Secureblue median 1.494 s boot, 52.19 ms memory,
11.73 ms loopback HTTP, and 518.06 MiB VMM observed high-water RSS.
These are not a direct min/full causal comparison and do not identify
the particular config or kernel implementation responsible.

## Exact isolated change

The follow-up [CPU128 sizing experiment](GUEST-KERNEL-CPU128-EXPERIMENT.md)
uses the same pinned signed Fedora source, full five-patch Secureblue
series, normalized baseline and toolchain, with only MAXSMP disabled
and NR_CPUS set to 128. The resolved Kconfig comparison also includes
the reviewed six dependency changes, for an exact eight-symbol
transition:

| Resolved symbol | Full | CPU128 |
| --- | --- | --- |
| CONFIG_MAXSMP | y | n |
| CONFIG_NR_CPUS | 8192 | 128 |
| CONFIG_CPUMASK_OFFSTACK | y | absent |
| CONFIG_NR_CPUS_DEFAULT | 8192 | 64 |
| CONFIG_NR_CPUS_RANGE_BEGIN | 8192 | 2 |
| CONFIG_NR_CPUS_RANGE_END | 8192 | 512 |
| CONFIG_ARCH_SUPPORTS_KMAP_LOCAL_FORCE_MAP | absent | y |
| CONFIG_DEBUG_KMAP_LOCAL_FORCE_MAP | absent | n |

The optional debug setting remains disabled. No security config, init
memory wipe, policy, host limits, or app capabilities are relaxed.
Before potential future promotion, operator-configurable cell limits
must be separately checked against a 128-CPU kernel build ceiling.

The **exact historical** full reference is hosted run 52989458481
attempt 1, [artifact 18340249678](https://github.com/Dantiox/ironcell/actions/runs/52989458481/artifacts/18340249678),
source 1443ca3c612bda49cd2140969463b178948b60ea.
ZIP SHA-256 685d9db32411d74e56ef09fc3364031f20e208fd37fd6e77a5711c80ee516c7f,
18,341,999 bytes; bzImage SHA-256
ebeac7b638d72ec634ba7d42e44cb2520761c57f986620485332a257325ca90b,
18,661,888 bytes; actual embedded config SHA-256
fe7a40843aa6ea2a5381d61c693b5d1f6dccb102f4743d5a7239914c3e4d5689.
A successful historical build job, exact repository metadata and
archive hash, independent source-specific verifier, exact source
ancestry and all patch/build/config/manifest hashes are required.
No local/native artifact, current-source rebuilt reference, arbitrary
URL, artifact ID, or caller-selected kernel path can substitute.

The current exact CPU128 build runs once in its separate hosted job.
The dependent paired job downloads the matching same-run-attempt
artifact and requires the regenerated **full-baseline config bytes**
to match the historical embedded config exactly, every full source,
builder, patch and toolchain evidence field to agree except explicit
per-build identity and CPU128 policy suffix, and the exact canonical
eight-symbol semantic diff independently recomputed from both actual
config files. Any discrepancy fails closed before measurement. Native
build evidence is separately labeled; native and hosted toolchains
and configuration hashes are not conflated.

## Procedure

Select only **guest_kernel_secureblue_cpu128_performance=true**
and all other sixteen dispatch flags false. This runs the isolated
CPU128 builder and its dependent paired job, not the normal suite,
stock comparison, or any production update. The historical full
artifact is downloaded once with a scoped actions:read token removed
from the environment before subprocesses; it is reverified before
measurement and report verification.

Use the same direct PID1 fixture and one identical verified Fedora
rootfs ext4 clone for both kernels on the same hosted runner, pinned
Cloud Hypervisor v55.0, 1 vCPU, 512 MiB RAM, same CPU affinity and
one-second rest. Warm up each kernel once, exclude those measurements,
then record six alternating full/CPU128 pairs. Every trial must pass
the exact version/READY/result/checksum, 60s READY bound, strict
graceful VMM shutdown and private teardown; no failed trial discarded
or retried. The bounded report recomputes the original medians, paired
effects, MAD and decision rule.

Also project, if the kernel emits unique exact records, closed
boot-memory scalars (stack initialization enum, heap allocation/free
booleans, fixed memory-layout KiB integers) plus sampled VMM
host-process high-water RSS at READY and through RESULT. Missing,
duplicate, malformed, or out-of-range scalars are explicitly
unavailable, not inferred; diagnostic availability does not turn a
failed benchmark into a success. No surrounding serial text, arbitrary
kernel log, credentials, or command line is retained or uploaded.
Even a reported auto-init state is an observation in this synthetic
direct boot, not proof of full guest policy or userns enforcement.

The paired test is deliberately between the historical full and
CPU128 binaries only. Stock comparisons are independent evidence,
and a same-runner third reference would require a separately declared
complete design. CPU128 results do not prove application startup,
filesystem/namespace acceptance, installed host compatibility or
SLO. Leave both candidates held pending independent correctness and
real-app acceptance.

# Held Secureblue full-patch kernel performance experiment

## Why another contender

The exact minimized Fedora/Kconfig candidate did finish a complete
same-runner stock/min comparison, unlike the broad kernel (readiness
timed out in its excluded warmup at the 60-second bound, run
[52984661042](https://github.com/Dantiox/ironcell/actions/runs/52984661042)).
The measured min report is
[run 52985673303, artifact 18337643062](https://github.com/Dantiox/ironcell/actions/runs/52985673303/artifacts/18337643062),
current harness commit b766406202ad8fa95fa5938c1e9f6855d56539a3,
historical candidate 3fcbea98b5cb5c94f53e7832c081f2b8223795e8.
ZIP SHA-256 11d8e400a7d4a46216bf4b54acb93d4583aad0891a3c8b59eae7ec6cdc7f8ee5;
report SHA-256 6df57ca3d19d2a0dd1678b768bc2e45f8c909fa413e162ebcda7e924d3ecba90.
The bounded report was downloaded, independently verified and its
six-pair statistics recomputed.

| Fixed case | Stock median | Min median | Median paired effect | MAD (percentage points) |
| --- | ---: | ---: | ---: | ---: |
| Spawn to serial readiness | 1.033 s | 1.457 s | +43.3% | 1.9 |
| 100M deterministic CPU iterations | 188.94 ms | 191.26 ms | +1.3% | 1.6 |
| 64 MiB mmap/first-touch/four scans | 42.55 ms | 53.05 ms | +23.9% | 5.4 |
| 32 MiB write + fdatasync | 26.92 ms | 27.15 ms | +1.7% | 1.3 |
| 32 MiB advisory eviction/read/verify | 19.34 ms | 19.75 ms | +3.0% | 2.0 |
| 128 sequential TCP loopback HTTP transfers | 8.55 ms | 11.93 ms | +40.3% | 1.2 |
| Host VMM observed VmHWM | 168.06 MiB | 518.06 MiB | +208.3% | 5.3 |

Positive means slower or greater host RSS. Boot, memory, HTTP and
VmHWM were worse in all six pairs and pass the defined noise-aware
material-regression threshold. CPU and disk did not demonstrate a
clear material regression under these conditions. Loopback HTTP
median throughput was 14,974 versus 10,727 requests/s; this is a local
fixed 4 KiB exchange, not NGINX/Podman/host-network throughput.

The stock kernel is Cloud Hypervisor's custom 7.2.8+ image and the
candidate is Fedora-derived 7.3.11. The tests do not identify which
version/config/mitigation choices caused those effects. Peak host RSS
includes VMM and guest RAM mappings, not guest application working set.
The 7.3.11 full Secureblue five-patch candidate is therefore a distinct
experiment, not an installed recommendation or an assumption of
better performance. See [source audit](GUEST-KERNEL-ALTERNATE-PATCH-AUDIT.md).

## Controlled direct-boot alternate comparison

One opt-in hosted manual job builds the distinctly released
7.3.11-ironcell-secureblue-full-v1 binary from fixed verified source and
the full five upstream patch series. A separate dependent measurement
job downloads only that same-run-attempt artifact, and independently
checks the exact build source, manifest, config embedded in the binary
and candidate release/patch evidence. No user-supplied artifact ID,
path, URL, source ref, or runtime kernel selection. Native experimental
builds are not substituted for hosted evidence.

Both stock and alternate use one verified current Fedora rootfs, same
static direct benchmark PID1 and clone bytes, VMM and CPU affinity,
guest RAM, drive conditions, and command line. One warmup per kernel
is excluded; six AB/BA pairs alternate, one VM at a time with the same
one-second rest, 60s readiness and 120s per-trial outer deadline.
Strict graceful VMM shutdown and cleanup must succeed. No candidate
failure is retried or replaced. The fixed report includes raw pairs,
medians, MAD, direction count, exact build/patch/config/manifest hashes,
and independent report recomputation.

Direct PID1 does not run the full IronCell guest startup, Secureblue's
distribution sysctl profile or executable xattr marking. This is
performance of the tested binary under the explicitly recorded fixture
conditions, not proof of Secureblue OS policy, namespace restrictions,
full W^X compatibility or ordinary workload performance. Keep the
candidate held pending independent normal, remap, read-only and
application runtime acceptance; booting the benchmark alone is not
promotion. Compare with the prior min result descriptively only across
runs, or add a controlled same-runner third reference before making
relative performance claims.

## Follow-up controlled real-app benchmark design (not implemented)

A separate disposable hosted KVM job is necessary to distinguish
kernel microbenchmark effects from userland/container startup. Do not
loop the existing system-global normal KVM acceptance script on the
user's laptop or install any candidate as the host kernel.

1. Make one exact verified Fedora guest rootfs with identical Podman,
   crun, app image layers and policy. Resolve immutable reviewed NGINX
   and PostgreSQL manifest/config/image IDs, populate their layers
   in a controlled preparation VM once, verify the local OCI image
   metadata and volume declarations, shut that VM down and record the
   resulting disk SHA. For each trial byte-clone this preparation disk.
   Do not include image registry pulls or mutable tags in measurement.
   If a portable prepared disk cannot preserve verified local ownership
   and Podman state without importing unknown storage, fail closed and
   report why instead of using an unverified pre-pulled snapshot.
2. Use ephemeral per-trial cells, isolated private TAP/netns and
   same VMM/version/cpus/RAM/settings. No host/global policy changes
   outside the disposable job. Launch a single trial at a time, wait
   for authenticated guest readiness, and time separately: VMM→guest
   ready, actual Podman/OCI container create→running, local NGINX
   verified response over the intended guest/TAP path, PostgreSQL
   fresh isolated volume initialization→verified SQL result, then
   clean restart with persisted volume bytes verified. Maintain
   typed identity, no-new-privileges, seccomp, exact image digests,
   fixed pids, owner claims, no raw guest logs or app credentials.
3. Verify NGINX response and exact container/owner identity; use one
   deterministic synthetic query/transaction dataset for PostgreSQL.
   Observe application duration, request throughput, host VMM
   VmHWM and, if safe, guest cgroup memory.current/peak using a
   bounded fixed authenticated projection. No generic guest exec
   route, uncontrolled privileges, user workload data, stress test
   or host cache drop. Keep read-only/nested remap tests as independent
   correctness gates, not inferred from latency.
4. Require verified stop/delete and private network teardown, no
   outstanding VMM process or device, no residual published ports, and
   base disk SHA unchanged after each trial. Preserve private trial
   data only on unreaped process, abort then. Reject any trial whose
   expected identity or correctness probe failed; do not silently
   discard the failed pair.
5. Predeclare warmups, six balanced paired repetitions (or six
   complete three-kernel blocks on one host if stock/min/alternate
   identity and teardown are all proved), timing window boundaries,
   exact resource limits, one-second rest and noise-aware statistics.
   Compare raw per-pair results, medians and MAD. Record host CPU,
   memory, runner and guest artifact hashes. Keep installed system
   rollout, external DNS/storage and sustained concurrent real-world
   throughput outside the claim.

The existing full KVM production workload fixtures remain functional
acceptance, and their single-run timings are observational rather than
controlled app performance comparisons.

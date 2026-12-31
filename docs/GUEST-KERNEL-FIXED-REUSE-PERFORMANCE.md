# Held fixed historical broad/min performance comparison

The first broad and minimized Fedora-derived hardened kernels have exact
verified build artifacts. Their original full KVM workflow runs did **not**
establish every readonly acceptance gate, and their paired microbenchmark
failed at the compiler prerequisite before any measurement. The fortified
static fixture has since passed the dedicated Ubuntu 24.04 compile-only
preflight. This experiment reuses only those immutable existing binaries,
rather than spending another full kernel compile.

| Candidate | Exact source / GitHub run / artifact | bzImage bytes |
|---|---|---:|
| broad v1 | `138d935e8788c36d5009c33e8dea85849d667711` / [52970594058](https://github.com/Dantiox/ironcell/actions/runs/52970594058) / 18335831660 | 64,471,552 |
| minimized v1 | `3fcbea98b5cb5c94f53e7832c081f2b8223795e8` / [52977484571](https://github.com/Dantiox/ironcell/actions/runs/52977484571) / 18335965769 | 18,657,792 |

Both exact run-attempt-1 artifact IDs, ZIP byte lengths, ZIP SHA-256,
kernel release, binary SHA-256/size and final embedded config SHA-256
are compiled into the closed test script. These are historical source
commits, distinct from the current benchmark harness commit. A successful
historical kernel-build job is required; overall historical runtime
success is **not** implied. The current stock Cloud Hypervisor guest
kernel and production verifier remain unchanged.

## Run

Select `guest_kernel_pinned_reuse=true` alone (all other twelve flags
false) on the existing KVM workflow. No ordinary application suite,
kernel build, deployment, package publication or production kernel
selection occurs. The job has scoped repository `actions: read` and
`contents: read`; the artifact token is used only in the fixed download
step, removed from its process environment before historical verifier
subprocesses, and never forwarded to artifact storage. The script does
not accept an artifact ID, repository, URL, kernel path, release, or
historical ref as a caller input.

The fixed archives must be nonexpired and match exact GitHub repository
run, attempt, successful kernel-build metadata, artifact ID, size and
archive hash. The archive members have fixed names/bounds and no
symlinks. Each is independently reverified using the verifier and
Kconfig fragment from its **own exact historical ancestor commit**.
No broad artifact is interpreted with the minimized policy or vice
versa. Both ZIPs are rechecked before measurement and during independent
report verification. A missing, expired, wrong or changed artifact
fails closed; no automatic rebuild or fallback. Only the bounded
performance report is uploaded again.

## Procedure and interpretation

Use the same [paired benchmark](GUEST-KERNEL-PAIRED-PERFORMANCE.md)
fixed static direct-PID1 fixture, one verified current stock Fedora
rootfs, identical instrumented image byte clones, same pinned VMM and
same hosted runner/CPU affinity. Warm up stock, broad and min once
each, excluded from comparison. Then use all six permutations of
stock/broad/min, each once, for six balanced blocks (18 measured + 3
warm-up VMs). Each kernel occupies every order position twice. No
concurrent VMs, external guest networking, raw logs or workload data.
The first fixed reuse run failed before a complete report. Source review
confirmed that the original fixture used CH's VM-only shutdown, which
cannot satisfy strict VMM-child exit. The corrected fixture uses the
exact private-socket shutdown-vmm operation, retains strict child
exit/reap/cleanup, and reports only fixed diagnostic phases if another
failure occurs. The original generic failure output cannot prove which
phase actually failed.

The report contains separate six-block comparisons broad versus stock,
min versus stock and min versus broad. For each it labels the reference
and trial mode explicitly, reports medians, individual paired effects,
MAD, direction count, and throughput separately for disk/HTTP.
The existing >10% noise-aware material-regression decision rule is
unchanged. This is a direct-boot microbenchmark, not a Podman/TAP/app
latency or installed-host claim. Release/config differences still
confound hardening-only attribution, and hosted scheduling, thermal,
cache and storage conditions are uncontrolled. Actual results, if
complete, determine whether further separately pinned alternate
hardening comparison is justified; offline fixtures are not
performance measurements.

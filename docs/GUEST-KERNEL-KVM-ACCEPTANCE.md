# Held guest kernel: independent KVM acceptance

**Status: planned candidate, not an installed or accepted kernel.** The
ordinary IronCell guest currently boots the upstream Cloud Hypervisor
`ch-release-v7.2.8-20261223/bzImage-x86_64` with SHA-256
`e9ddc7a90e57e9b193b8b00c9ab2d4df979f161277db9a912104f2e4c6330cdf`.
Fedora 45 is the root filesystem/userland, not the current guest kernel.
The candidate is a separately built Fedora kernel with hardware pruning and
reviewed hardening, not a Secureblue release or a host-kernel replacement.
The host's KVM kernel, Cloud Hypervisor binary and booted host OS are not
changed.

Cloud Hypervisor directly boots the kernel with a raw virtio block device
(`root=/dev/vda`), a virtio NIC/TAP, serial console, CPU/memory allocation
and no physical-device passthrough. See its [direct boot and custom kernel
documentation](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/main/README.md)
and [device model](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/main/docs/device_model.md).
Secureblue's [maintainer discussion](https://github.com/secureblue/secureblue/issues/840)
and [hardening configuration](https://github.com/secureblue/secureblue/blob/live/files/system/usr/lib/sysctl.d/55-hardening.conf)
are design references, not proof that its desktop settings or a generic
hardened kernel are compatible with IronCell. Kernel self-protection
mechanisms and their limitations are documented by
[upstream Linux](https://docs.kernel.org/security/self-protection.html).

## Independent dispatch and exact pins

Manually dispatch the existing `IronCell KVM integration` workflow with
`guest_kernel_candidate=true` and **all nine application/profile candidate inputs
false**. The ordinary integration job is skipped. The paired performance
input may also be intentionally selected; both kernel lanes share one
verified hardened-kernel build. A separate hosted job builds and verifies
the candidate **once**, then a distinct matrix of four
fresh GitHub-hosted Ubuntu amd64 KVM jobs is selected:

| Kernel | Dedicated gate after normal acceptance |
|---|---|
| stock Cloud Hypervisor pin | read-only NGINX |
| stock Cloud Hypervisor pin | production workload-root remap |
| hardened candidate | read-only NGINX |
| hardened candidate | production workload-root remap |

No normal push/dispatch, packaging or signed-release workflow selects the
candidate. Each lane first builds the ordinary guest and the exact dedicated
fixture. Both hardened lanes download the same exact current run-attempt build artifact and independently verify the separate candidate kernel provenance, post-Kconfig checks and exact image bytes. Its packager
preserves the original guest rootfs/RPM evidence and substitutes only the
kernel and bound checksum/build metadata in separate candidate bundles.
Rootfs byte identity is checked before KVM execution.

The runtime and offline verifier normally hard-pin the stock release and
kernel SHA-256. A coherent but unsupported kernel manifest must not bypass
those pins. The candidate lane therefore creates a fresh detached trial
checkout at the exact CI source SHA and replaces *only* the four known
stock literal anchors in the host Rust and Python verifier sources, using
the verified candidate release/hash. It compiles a separate test daemon
there; the stock checkout, bundle and normal production build are
unchanged. The trial verifier must reject the untouched stock bundle,
and the existing wrong-identity/manifest regression must pass. No runtime
environment variable, host setting, API or config file can loosen the
production kernel policy. The candidate trial alias paths are private to
that detached hosted-runner checkout. A missing or invalid candidate
fails; there is no fallback to stock.

## What must actually pass

- Exact candidate source/RPM signature, config, kernel build and checksum
  verification. Boot-critical virtio PCI/block/net, ext4, proc/sys/devtmpfs,
  cgroup v2 controllers, namespaces, seccomp, entropy and other required
  settings must survive final Kconfig resolution. Physical driver pruning
  is only accepted after the build's final config verifier. A compile/build
  check alone is not KVM acceptance.
- The **existing full normal KVM suite**, without weakening assertions:
  real Podman frontend, Redis, PostgreSQL, isolated DNAT and anti-bypass,
  checked admission/replay, named-volume exact bytes and retained owner
  across recreate/restart, offline stopped database snapshot/restore
  and restored value, zero-cap/nonroot and explicit low-port capability,
  NNP, actual seccomp filters, pids.max 512, readonly proc/cgroup and
  masked-proc identity, image-volume denial/quarantine and teardown.
- Version-only direct-boot evidence from the running ordinary and
  dedicated guests, tied to the exact selected kernel byte digest/size.
  The recorder accepts only a bounded serial prefix and emits the
  Linux release string, never raw logs, boot arguments, addresses or
  tokens. the existing disposable BusyBox capability workload checks
  `uname -r` and reads exactly 32 bytes from `/dev/random` with a
  five-second deadline, discarding the bytes. On the candidate it also
  compares a bounded hash of the running `/proc/config.gz` contents
  with the verified final candidate config. No raw configuration or
  random bytes leave the workload. These extra probes execute outside
  the normal benchmark timing windows.
- The readonly lane proves the already-defined exact NGINX image,
  actual readonly root and constrained 16 MiB tmpfs, no unapproved
  writable mounts, real HTTP before/after same-cell restart, sticky
  existing schema/volume compatibility and cleanup; no EROFS write probe.
- The remap lane uses the real production remap-v1 guest agent with no
  debug observer, exact 131072 outer/65536 nested UID/GID proof, mapped
  workload root, nonroot-equivalent zero-capability and NNP/seccomp/pids
  proof, actual HTTP and stable proof on same-cell restart, missing/wrong
  bundle refusals, stopped remap snapshot/restore refusal, ordinary guest
  coexistence and cleanup. It does not claim general rootless Podman.
- Each lane independently validates the normal 13-observation timing artifact, version/hash/size agreement between ordinary and dedicated fixture, and only then uploads the bounded evidence. The final aggregate job downloads the exact same candidate build and all four exact run-attempt lane artifacts, verifies every timing/build/variant identity and requires the same candidate bytes/config/provenance across both hardened results. It fails on missing/mismatched evidence. If a partial rerun cannot find the current-attempt build, rerun all jobs; no older-attempt fallback. No raw diagnostic
  log collection or upload is permitted for the kernel matrix.

## Interpretation and follow-up

Four hosted jobs give two independent normal observations per kernel
(one preceding readonly and one preceding remap). Their physical CPUs,
nested-virtualization depth, package/registry/cache conditions and guest
RPM resolution may differ; each report records what is available. The
rootfs in each hardened lane is byte-identical to that lane's stock
source bundle, but separate runners do not guarantee identical rootfs
hash across all lanes. Compare image size and per-window observations
only when actual artifact/run/attempt/commit identities match. Do not
derive a latency percentile, SLO, throughput or speedup from two samples
or a smaller kernel image. Controlled repetitions on one dedicated
disposable host with pinned workload manifests/cache protocol would be
required for performance claims.

Current guest uses Podman `STORAGE_DRIVER=vfs`: even a successful
matrix proves VFS behavior, **not overlay/FUSE runtime operation**.
Retaining/config-verifying overlay/FUSE is required, but a separate
disposable guest-only mount and copy-up/cgroup test is needed before
claiming those storage modes. Likewise built-in SELinux/LSM and hardening
config are not proof of an enforcing policy, runtime sysctl or mitigation
efficacy. No installed appliance, Secure Boot, signed release, mixed live
upgrade or rollback is established by this matrix. Successful matrix
results are a prerequisite to any separate decision to change default
production kernel trust and packaging.

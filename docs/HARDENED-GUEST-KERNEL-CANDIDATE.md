# Held Fedora/Kconfig hardened guest kernel, v1

The current production guest is still the pinned Cloud Hypervisor
ch-release-v7.2.8-20261223 bzImage. This candidate deliberately does not
replace it in the runtime, Containerfile, ISO or signed-update channel.
It builds a different **guest** kernel, not an installed host kernel.

## Exact provenance and target

Fedora 45 stable kernel-7.3.11-300.fc45 (Koji build 3173285, source RPM
50019561, Fedora dist-git commit 63d1933c595231d27c65aca8a39e8afd740a2917):
https://koji.fedoraproject.org/koji/buildinfo?buildID=3173285.
The direct signed Koji SRPM is 169527302 bytes; SHA256
0372a0b3ff937c5a788fefb0f3290a51964597c54ceb5da99c39daa45ef32201.
The Fedora 45 key's official fingerprint is
4F50A6114CD5C6976A7F1179655A4B02F577861E
(https://fedoraproject.org/security/), and its exact public key SHA256,
the verified source tar SHA512, Fedora spec, patch and amd64 config digests,
and exact OCI builder manifest pins are in scripts/guest-kernel/source-pins.json.
A bounded source download was independently verified with rpmkeys:
full key fingerprint on the header OpenPGP RSA/SHA256 signature, header
SHA256 and payload SHA256 all OK. The key was imported into a private
temporary RPM database only; no host packages or trust changed.

The hosted build uses an immutable Fedora 45 amd64 image child digest,
with Fedora's signed live build tools (their exact NEVRAs recorded; this is
not a byte-for-byte reproducibility claim). It verifies the pinned SRPM
and Fedora key again, extracts the source, independently verifies tar,
spec and Fedora base config and applies the exact RedHat patch per the
Fedora spec. The optional Fedora test patch must be a placeholder.
No packages are installed on the actual user's computer. The compile
runs in a bounded, isolated, no-network container with only private build
work and a read-only policy mounted. Kbuild timestamp/user/host and local
release are explicit; the only supported output release is
7.3.11-ironcell-hardened-min-v1. This is a distinct minimized follow-up,
not the earlier broad 7.3.11-ironcell-hardened-v1 configuration; never
substitute artifacts based only on the source NVR. Source revision, config
hash, kernel hash and exact observed release must all correlate.

## Secureblue comparison and deliberate differences

The old 2025 issue describing a vanilla Fedora kernel is no longer
current. Secureblue now builds Fedora 45 kernels from explicit upstream
dist-git commits. Checked current source:
https://github.com/secureblue/kernel/tree/b58f957aae3bf8e70ddd8c7e1204b242914c1e11
(GitHub marks that commit verified). Its SRPM script enables memory
initialization, zero-call-used registers, notifier checks, optional page
table checking and OpenPaX, with a large configurable pruning list. Its
spec introduces five extra source patches. The held IronCell candidate
is Fedora-patched Kconfig hardening, **not the Secureblue kernel, not
OpenPaX and not the full Secureblue hardening policy**.

The pinned reference files and SHA256 hashes are in
scripts/guest-kernel/secureblue-reference-patches.json. Each is fetched
from that immutable commit and checked individually with git apply
--check against the exact Fedora-patched source; the result is evidence
only. No reference patch is applied.

- OpenPaX: adjusts memory protection, mprotect/executable mappings and
  related policies. It needs complete workload interpreter/JIT
  compatibility and security review, not merely a successful patch check.
- Restricted user namespaces: the introduced sysctl defaults to stock
  behavior; enabling the restriction could conflict with IronCell's
  essential outer and nested Podman UID/GID mappings, including the
  131072 variant. Requires a separate explicit namespace/LSM policy and
  KVM gate; never silently disable user namespaces.
- Perf event restrictions: adds further restrictions to perf_event_open.
  Not part of this candidate; no claim of the same access-control rule.
- Sysctl mode patch: changes selected kernel sysctl exposure semantics.
  Not part of this candidate; no claim of the same sysctl permissions.
- Spectre flag correction: changes x86 mitigation flag handling. Not
  inferred from Fedora/Kconfig mitigations; patch and actual runtime
  behavior require separate review.

A successful textual check does not establish compile or runtime
compatibility; a failed check is recorded without silently rebasing the
patch. Kernel fragment and final .config policy require guest boot,
virtio/storage/network, namespace/cgroup, security hooks, memory and
compiler hardening, and no modules or selected unused physical device
families. OpenPaX, custom Secureblue sysctl behavior and runtime
SELinux-enforcement are not implied. PAGE_TABLE_CHECK is enabled in the
build but not forced at runtime; physical driver pruning is limited to
the enumerated families, not a proof of total absence of attack surface.

## Exact separate evidence

The manual hosted-only builder is scripts/build-hardened-guest-kernel.sh.
It refuses arguments, non-hosted events, wrong source commit and stale
output directory. Output dist/guest-kernel-hardened is separate from all
production guest assets and contains bzImage, KERNEL-CONFIG.txt,
KERNEL-BUILD.txt, KERNEL-BUILDER-RPMS.txt, SECUREBLUE-PATCH-CHECK.txt
and SHA256SUMS.txt.

The builder runs olddefconfig, the strict resolved-policy verifier,
builds the real x86 bzImage, verifies kernelrelease and independently
extracts/identically compares embedded Kconfig. A separate Python
verifier checks every manifest, source pin, source commit, exact file
digest, x86 boot header, bounded gzip ELF payload and actual embedded
gzip Kconfig, then reruns strict policy. It does not merely trust the
reported configuration. The artifact has no production signing or
installed acceptance claim.

The candidate packager validates the stock bundle and verified kernel;
it preserves exact guest rootfs/RPM evidence and changes only the
kernel and kernel fields in a separately named candidate bundle, then
rebuilds the existing manifest. No overwrite of stock or installed
bundles. A separate hosted disposable compile-time trial host must have
the exact verified kernel release/digest, with no mutable runtime
override or fallback. Real KVM normal CPU/network/storage, typed
read-only and remap workloads, actual runtime kernel identity and
benchmark are separate acceptance gates. A synthetic verifier test
or a successful source build alone is not evidence that Cloud
Hypervisor can boot this kernel.

Status: signed source and reference hashes verified; local synthetic
tests only. Actual candidate compilation/olddefconfig, embedded image
verification and KVM acceptance must pass on hosted CI before any
production selection.

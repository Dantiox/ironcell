# Held alternate guest-kernel patch-set audit

2026-12-31. This is a read-only source/provenance and patch-applicability
investigation, not a kernel build, benchmark, boot test or decision to
change production. The user requested an alternative kernel only if a
material performance regression is demonstrated by the first
Fedora/Kconfig-hardened candidate. No alternate is built or selected here.
The installed host kernel and signed update policy remain untouched.

## Same verified Fedora baseline

The first candidate is based on Fedora 45 stable
kernel-7.3.11-300.fc45, Koji build 3173285, source RPM ID 50019561,
Fedora dist-git commit 63d1933c595231d27c65aca8a39e8afd740a2917.
The exact signed Koji SRPM was verified again during this audit, not merely
looked up:

- SRPM: https://kojipkgs.fedoraproject.org/packages/kernel/7.3.11/300.fc45/data/signed/f577861e/src/kernel-7.3.11-300.fc45.src.rpm
  (169527302 bytes; SHA256
  0372a0b3ff937c5a788fefb0f3290a51964597c54ceb5da99c39daa45ef32201).
- Official Fedora 45 public key fingerprint
  4F50A6114CD5C6976A7F1179655A4B02F577861E
  (https://fedoraproject.org/security/), key SHA256
  846912c73a910dab32da8ef0c0d68cb89d11ff514f598d2d1dd96d04d58b2425.
  Isolated rpmkeys reported valid OpenPGP RSA/SHA256 header signature
  with that fingerprint and valid header/payload SHA256.
- Extracted source tar SHA512
  91f3efc154e8874076f770768f2f2767349e8f2d31bee5db6593fd92683e443f7b0d2b06d58428d415e35b4b3d8db0a7b15da8a6b391f3b7e39635116c50c37c.
- Extracted official patch-7.3-redhat.patch SHA256
  09dc8e5d74bbbfc860d2874b3827281ac74818acc01406d0fe7356dbe83327cc.
  Reconstructing stock Fedora's patch state is distinct from applying any
  hardening patch. Only selected touched source files were extracted in
  temporary scratch; the official Fedora patch was applied there after
  its own check. All alternative hardening patches below were subjected
  only to git apply --check; none was applied, compiled or booted.
  The scratch keyring and source files were removed after the audit.

Public Fedora build record:
https://koji.fedoraproject.org/koji/buildinfo?buildID=3173285.

## Secureblue full patch-series candidate

Secureblue does currently build its own modified Fedora kernel;
the older 2025 issue describing a vanilla Fedora kernel is historical.
The exact verified GitHub source commit is
b58f957aae3bf8e70ddd8c7e1204b242914c1e11:
https://github.com/secureblue/kernel/tree/b58f957aae3bf8e70ddd8c7e1204b242914c1e11.
Its upstream build script consumes a Fedora 45 dist-git commit, adds five
patches and applies them in filename glob order in the Fedora spec.
The project actually published 7.3.11-300.secureblue.2 on 2026-12-26
from that Secureblue commit:
https://github.com/secureblue/kernel/releases/tag/7.3.11-300.secureblue.2.
The small public provenance.intoto.json has SHA256
d2414cb2dec703739be788e0ce7c1332b256ca3bdde7d0b57d7ce3ce7308dc90;
its decoded DSSE claims workflow_dispatch, exact Secureblue commit,
64 RPM subjects and
https://github.com/secureblue/kernel/actions/runs/51867279760/attempts/1.
The bytes and claim identity were checked, not the Sigstore trust chain
or any RPM subjects. This upstream release is not IronCell acceptance.

Exact order from the project's spec glob, and SHA256 for each downloaded
reference patch (fixed paths below the above commit's kernel-patches/):

| Order | Patch | SHA256 |
| --- | --- | --- |
| 1 | correct-spectre-flag-behavior.patch | 6bc50bb108d3053a0bad259ab081d5b7551032bfdcfbaa418f24b73a3183fe6f |
| 2 | openpax.patch | b3fe0e71cc50eb9cd66a30c8df2e2c9a0f473ec09ca1a987f98f6b7a2158084a |
| 3 | perf-events-restrict.patch | b9baf7b245a1dae39d3bf358967da2c70f7ef1b9ef50b5dff7a2d63ec8e825dd |
| 4 | sysctl-modes.patch | 72be72f4fd7e54c5ec3ed466c1bd29fb98dde7c2d2f91fdc194ab99498583a87 |
| 5 | userns-restricted.patch | 65c4166ae46c8afec464344ee8bc5afeafb250be154f2ade27010be0197f84c1 |

**Result:** each independently passed git apply --check on the exact
Fedora-patched source. The full five-patch check in this order also
passed, including a separate single-stream concatenated git apply
--check. No textual conflict was detected. This does not prove that the
patched source compiles with IronCell's Kconfig or boots through Cloud
Hypervisor, or that its security policy has equivalent runtime effects.

Specific kernel/runtime boundaries:

- The Spectre patch changes x86 mitigation flag handling; retain the
  mitigation config and observe actual runtime flags independently.
- OpenPaX introduces ELF and extended-attribute policy, memory mapping and
  W^X enforcement and optional trampoline emulation. The Secureblue
  build enables OPENPAX, OPENPAX_SOFTMODE, OPENPAX_XATTR_PAX_FLAGS,
  OPENPAX_MPROTECT, OPENPAX_EMUTRAMP, OPENPAX_EMUTRAMP_DEFAULT. Compile
  support for softmode alone is not activation: actual Secureblue OS
  configuration at verified commit
  c76999a72fd2361bb4fa3a3979bb7361a7d1d874 sets kernel.pax.softmode=1,
  making W^X opt-in. Its openpax_flags.py marks selected RPM-provided
  ELF binaries with user.pax.flags=PEMRS and reviewed exceptions with m.
  Sources:
  https://github.com/secureblue/secureblue/tree/c76999a72fd2361bb4fa3a3979bb7361a7d1d874/files/system/usr/lib/sysctl.d
  and
  https://github.com/secureblue/secureblue/blob/c76999a72fd2361bb4fa3a3979bb7361a7d1d874/files/scripts/openpax_flags.py.
  IronCell's guest init does not run that systemd sysctl profile or RPM
  marking script. A full-patch IronCell flavor must state the actual
  selected runtime policy; no blanket softmode, automatic JIT opt-out,
  uncontrolled user.pax.flags changes or misleading claim of Secureblue
  policy equivalence. Exercise V8/Node workloads such as the held Uptime
  Kuma candidate, not merely the already-static HTTP fixtures. If a
  strict W^X policy breaks a supported workload, keep the variant held;
  any specific reviewed executable-policy exception needs a separate
  decision and tests. Do not silently relax the read-only, cap-drop,
  no-new-privileges or seccomp policies.
- The perf patch adds SECURITY_PERF_EVENTS_RESTRICT/default paranoia 3
  and an explicit performance-event access check. Current Secureblue
  sysctl configuration also sets kernel.perf_event_paranoid=3. If perf
  is used for benchmarking, collect measurements outside the constrained
  workload or use the existing bounded acceptance timing; do not grant
  CAP_PERFMON or CAP_SYS_ADMIN to containers for measurement.
- The sysctl-modes patch adjusts selected permissions/handlers; this
  does not stand for the full OS sysctl policy or prove runtime LSM
  enforcement.
- The Secureblue restricted-userns patch's sysctl defaults to 0; actual
  Secureblue configuration sets kernel.secureblue.userns_restricted=1.
  When 1, the patch inspects namespace ownership up the parent chain:
  a non-GLOBAL_ROOT_UID owner anywhere makes the namespace restricted.
  It denies CAP_NET_ADMIN/RAW subject to narrow loopback exemptions,
  rejects filesystem mounts outside its allowlist and prevents filesystem
  module loading. A chain of root-owned user namespaces is explicitly
  exempt. IronCell's outer namespace is created by guest PID 1 with
  global guest UID 0, and a remap OCI child is expected to be created
  by crun's trusted runtime while still root in that outer mapping.
  This suggests the upstream patch is compatible in principle, not
  that the child owner or mount/pasta behavior has been proved.
  A hosted KVM variant with restriction actually enabled must establish
  correct ordinary and nested namespace ownership/maps, non-root
  restrictions and all normal network/storage/restart/identity gates.
  Do not disable the sysctl or add container capabilities to make a
  failing test pass.

The exact kernel patch set is GPL-2.0-only where the OpenPaX and
userns headers designate it; Spectre and sysctl-modes headers designate
MIT. The perf patch carries Linux-derived code and upstream author
notices; preserve its provenance rather than treating every patch as
the repository's MIT tooling license. Keep Linux kernel license and
corresponding source/patch/config/build scripts available with any
eventual binary distribution.

## Kicksecure's actual recipe versus modern upstream Linux-hardened

Kicksecure's maintained hardened-kernel repository head was checked at
verified commit f80c55d1e21eb1af80d4339d874edb377fa1daac, 2026-09-08:
https://github.com/Kicksecure/hardened-kernel/tree/f80c55d1e21eb1af80d4339d874edb377fa1daac.
The package changelog reports 3:5.8-1, **not the kernel version**. Both
usr/share/hardened-kernel/download and build still hardcode Linux
4.19.122 and anthraxx/linux-hardened 4.19.122.a; the VM config identifies
Linux/x86 4.19.122 and GCC 8.3. The download script fetches signatures
but its verification steps are TODO/commented; the README says the
custom kernel is not automatically built/installed. Do not use this
outdated kernel/config, copy its package install workflow, or call
the package version a modern kernel version. The recipe/config's
Debian copyright metadata declares AGPL-3+, not a replacement for the
Linux kernel GPL-2.0 license. Its separate security-misc repository
(https://github.com/Kicksecure/security-misc/tree/3e4f1daed7ed948a8f8736bf43e70fae9c16368c)
is OS hardening configuration, not the kernel patch set.

The actual current upstream Linux-hardened project (maintained by
anthraxx) provides a signed matching version:
https://github.com/anthraxx/linux-hardened/releases/tag/v7.3.11-hardened1,
published 2026-12-27; tag object d74571aa79a62280ff37e4ba58cfc8566e7d27f5,
commit 1cc6815eafcf2ff06cc741b571bc767def047c28. The upstream project
states the scope is x86_64/arm64 and a supplement to KSPP, not a
replacement for SELinux or Yama.

- Patch file linux-hardened-v7.3.11-hardened1.patch: 102497 bytes;
  SHA256 42822f7795d381ab7e43a361ba10c2a068acbfd44cf4e4eca12e64a4b45bc719.
- Detached signature .patch.sig: 566 bytes;
  SHA256 0ed0cc304ee8095e72e9370f97d728756340b7135ce96d266565e1a9e7a36df8.
- Actual detached signature verification: the older vendored
  Kicksecure key yielded EXPKEYSIG (expired). The matching renewed
  public certificate was independently retrieved from official Arch WKD:
  https://openpgpkey.archlinux.org/.well-known/openpgpkey/archlinux.org/hu/in9mwr4s84x7gm51851h343n3at1x61g?l=anthraxx
  (raw SHA256
  75737e594fe58ac5213c4a1872518c142118d3855bc4ff32c1b6211166c8d2e2).
  Arch's official directory lists Levente Polyak (anthraxx)'s fingerprint:
  https://archlinux.org/people/package-maintainers/#anthraxx.
  The temporary keyring verified GOODSIG and VALIDSIG with full
  E240B57E2C4630BA768E2F26FC1B547C8D8172C8 on 2026-12-27; the renewed
  key expires 2027-12-31. No expired-signature acceptance, trust bypass
  or host keyring modification.

**Result:** the complete modern upstream Linux-hardened patch independently
passed git apply --check on the same exact Fedora-patched source. It
overlaps Fedora's touched files Makefile, arch/arm64/Kconfig and
drivers/usb/core/hub.c but the context check passed. It overlaps Secureblue
in all six perf patch files, ten OpenPaX files, mm/mmap.c and
kernel/user_namespace.c/include/linux/user_namespace.h. No mixed stack
was applied or checked for release; do not concatenate these two patch
sets. Upstream Linux-hardened is a possible distinct **Kicksecure-inspired**
variant, not Kicksecure's actual legacy custom kernel and not a
combined Secureblue/Kicksecure distribution kernel.

Compatibility blocker: modern upstream adds USER_NS_UNPRIVILEGED,
default n, and denies clone/unshare CLONE_NEWUSER without
capable(CAP_SYS_ADMIN) when the switch is off. Upstream capable()
specifically tests init_user_ns, not a namespace-local CAP_SYS_ADMIN:
https://github.com/gregkh/linux/blob/v7.3.11/kernel/capability.c.
The IronCell guest's rootful Podman is inside an outer user namespace;
its essential remapped workload creates a nested user namespace, so
granting only namespace-local capabilities cannot satisfy this check.
This makes the upstream default intrinsically incompatible with
modern remap without redesign, and even non-remap behavior requires
proof. Do not silently switch USER_NS_UNPRIVILEGED=y, set the runtime
sysctl globally, grant init namespace capabilities, collapse the
UID/GID layers, or claim the restriction remains enabled. The modern
upstream also defaults OVERLAY_FS_UNPRIVILEGED=n, restricting unprivileged
overlay mounts. Current vfs storage avoids relying on overlay, but do
not assume future rootless/overlay compatibility; compare the exact
runtime storage behavior. If the namespace policy cannot be preserved,
this modern upstream alternative remains unavailable.

The modern patch further modifies perf, memory/slab hardening, ASLR
and debug defaults. Its text also sets SELinux Kconfig support default y;
that is not a loaded/enforcing SELinux policy. Preserve the existing
guest security configuration and source/license notices rather than
assuming patch defaults overwrite a preexisting explicit Fedora config.

## Conditional next steps, no fallback

Only after a meaningful repeated measured performance regression and
successful first candidate boot/security gates should a distinct
Secureblue full-series flavor be built on the identical verified Fedora
source, compiler and guest Kconfig floor. Preserve every reviewed
patch in the verified order, require all expected features/config and
actual runtime flags, and record exact patch/config/guestd/rootfs
hashes, source provenance and kernel release. Separate build-time pins,
artifact name and CI trial; no mutable runtime override, replacement
of the existing kernel or production update. Compare ordinary and
remap workloads, typed read-only profiles, actual HTTP/node/JIT behavior,
cgroups, seccomp, namespace evidence, storage/recovery and bounded timing
under matched conditions. If a Secureblue patch or required runtime
constraint fails, report the exact failure rather than removing that
patch or weakening the guest. The modern Linux-hardened alternative
needs a separate namespace-policy design and proof before comparable
acceptance, even though its textual patch check passed. Measure
performance only after equivalent functionality and security checks
pass; a lower timing number on a weaker/nonfunctional profile is not
a valid win. No installed ISO, signed release or deployment is
authorized by this audit.

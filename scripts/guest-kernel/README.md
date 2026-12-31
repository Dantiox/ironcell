# Held guest-only kernel configuration contract

This is an experimental custom **guest** kernel profile, not a host kernel
configuration, installer activation or an accepted replacement for the existing
guest bundle. The target is the separately verified Fedora 45 source at
7.3.11-300.fc45 (Koji build 3173285), using the exact x86_64 Fedora base config.
No change to the downloadable Cloud Hypervisor guest binary is made here.

## Basis and exclusions

The existing builder downloads a pinned Cloud Hypervisor `bzImage-x86_64`
from release `ch-release-v7.2.8-20261223`, verifies its fixed SHA-256, loads
it directly with Cloud Hypervisor, and uses an ext4 root disk (`/dev/vda`),
`console=ttyS0`, no initramfs argument and no guest kernel-module package.
Guest PID1 mounts proc/sysfs/devtmpfs/devpts/tmpfs and cgroup v2; it delegates
available cgroup controllers, uses IPv4 on the virtio NIC, and enters a private
mount/user namespace. The standard outer UID/GID range is 65536; the separate
remap guest range is 131072, with a disjoint 65536-ID child. Both use crun and
Podman with pasta, fixed seccomp, minimal capabilities and a vfs storage
driver. Overlay and FUSE are retained as built-in compatibility facilities;
this does not claim that they are used or supported by IronCell admission.

The public Cloud Hypervisor x86 `ch-7.2.8` defconfig was independently
checked (raw file SHA-256
`114f14d5fe1615efc201d1599fc16daf78276c420855b52b2ad49ccff73d1da1`).
It already disables modules, IPv6 and guest netfilter, and enables the
relevant namespaces, seccomp, virtio, overlay, FUSE, TUN and cgroups.
It also has `CONFIG_SECURITY=n` and several allocator defenses disabled.
That source configuration is context, not a substituted attestation of the
currently downloaded binary. The official Fedora distgit base config at
`63d1933c595231d27c65aca8a39e8afd740a2917` was independently fetched and
checksummed
`c45daab40c7bc0db4ea9b3a90d28ed98b0460e3362e951bf1f7b52e554570419`.
Fedora modular virtio-net/overlay/FUSE/TUN/veth must be promoted to built-ins
before disabling modules. Fedora already has SELinux/Yama/lockdown/Landlock
support and its LSM selection is preserved and checked.

References (official upstream):
- [Cloud Hypervisor direct kernel boot and build](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/main/README.md#building-a-custom-kernel)
- [Cloud Hypervisor device model](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/main/docs/device_model.md)
- [Cloud Hypervisor x86 reference config](https://github.com/cloud-hypervisor/linux/blob/ch-7.2.8/arch/x86/configs/ch_defconfig)
- [Fedora pinned x86_64 kernel config](https://src.fedoraproject.org/rpms/kernel/raw/63d1933c595231d27c65aca8a39e8afd740a2917/f/kernel-x86_64-fedora.config)
- [Linux security Kconfig and SELinux dependencies](https://github.com/cloud-hypervisor/linux/blob/ch-7.2.8/security/selinux/Kconfig)
- [Linux allocator hardening Kconfig](https://github.com/cloud-hypervisor/linux/blob/ch-7.2.8/security/Kconfig.hardening)

## Merge and verification

Use a verified source tree and exact base config; the separate candidate
builder is responsible for cryptographic source verification, deterministic
build metadata, toolchain inputs, kernel output checksum, embedding and
extracting the final config, and source/asset provenance. Conceptually:

```sh
# In the verified Fedora kernel source tree (never host /boot).
python3 /path/to/verify-config.py /path/to/verified-fedora-config --normalize-signed-base .config
scripts/kconfig/merge_config.sh -m .config /path/to/ironcell.fragment
make ARCH=x86_64 olddefconfig
python3 /path/to/verify-config.py .config
```

The Fedora base configuration still lists historical `CONFIG_PROC_SYSCTL`,
but Linux 7.3.11 removed that separate switch. In the exact upstream
[fs/proc/Kconfig](https://github.com/gregkh/linux/blob/v7.3.11/fs/proc/Kconfig)
`CONFIG_SYSCTL` depends on `PROC_FS`, and
[fs/proc/Makefile](https://github.com/gregkh/linux/blob/v7.3.11/fs/proc/Makefile)
builds `proc_sysctl.o` under that switch. Thus require both `PROC_FS=y` and
`SYSCTL=y`, not the obsolete symbol; hosted KVM must still prove a bounded
read of the actual fixed, non-sensitive `/proc/sys` interface.

### Minimized Fedora input

With MODULES disabled, feeding the signed Fedora modular config directly to
Kconfig had the unintended consequence of promoting 2,386 previously modular
symbols to built-ins. The actual resolved configuration had 5,016 `=y`
symbols, including many physical NICs, sensors, input, platform, I2C/SPI,
and other unused drivers. This defeats the point of a small microVM.

The normalizer verifies the exact signed Fedora base digest from policy,
rewrites only its 4,610 explicit `=m` records to explicit off, preserves all
other source config bytes/settings, and refuses pre-existing outputs. The
reviewed fragment then explicitly enables required built-ins and olddefconfig
may still select their dependencies. The resolved local check against the
same verified signed source reduced enabled symbols from 5,016 to 1,904,
with zero modules; only seven original modular settings became built-ins:
virtio-net, FUSE, overlay, TUN, veth and networking failover dependencies.
These are **symbol counts, not binary size, RAM, boot-time or throughput**.

The physical Ethernet driver menu is independent of net core/virtio-net
(`drivers/net/Kconfig` and `drivers/net/Makefile`); turn it off. Physical
keyboard/mouse/joystick/tablet/touchscreen and PS/2 controller submenus are
unused with the serial console, but preserve generic INPUT, ACPI_BUTTON,
PCI, virtio, KVM paravirtual clock and CMOS RTC. General ACPI, thermal,
I2C/SPI infrastructure and other uncertain built-ins are not broadly
removed. The current VMM does not configure optional virtio balloon/memory
hotplug, virtio-fs, vsock, MMIO transport or arbitrary physical pass-through;
their support is not promised by this candidate. New OCI workloads needing
additional kernel facilities require explicit built-in review and KVM
compatibility, not a module-loading fallback. The distinct candidate
release is `7.3.11-ironcell-hardened-min-v1`; exact source/config/kernel
hashes also prevent conflating it with the earlier broad trial.

All required features must explicitly resolve to built-in `y`, not `m`.
The parser recognizes authoritative generated Linux configuration syntax,
rejects duplicate/malformed records, any loadable module, missing enabled
dependency and mismatched exact strings. A disabled symbol omitted by
Kconfig because its parent dependency is off is considered off. This is
appropriate for OFF switches only; silently dropped ON switches always fail. The verifier reports all resolved
policy mismatches together, rather than only the first one. Fedora 7.3.11's resolved config also
exposed selectors that would force two forbidden features back on:
`kernel/liveupdate/Kconfig` KEXEC_HANDOVER selects KEXEC_FILE and its
debugfs interface selects DEBUG_FS; PAGE_OWNER, SUNRPC_DEBUG,
BLK_DEV_IO_TRACE, GPIO_VIRTUSER, and VCAP_KUNIT_TEST select DEBUG_FS.
VCAP_KUNIT_TEST is hidden/default-on under KUNIT_ALL_TESTS. Disable these
specific unused guest liveupdate/debug/test selectors; do not remove their
parent storage/network runtime facilities merely to force a desired bit.

The verification checks Fedora's default LSM order still contains the four
compiled security hooks; it does not set a new LSM order. The build must
also compare the embedded configuration extracted from the resulting kernel
against the verified resolved config. A fragment-only match is not proof of
the binary or actual runtime state. No in-tree certificate is added or
replaced; Fedora's additional trusted-key string remains empty. No claim is
made about module signing, host Secure Boot or guest policy trust.

The candidate enables the existing Linux mitigations, allocator zeroing on allocation
and free, slab freelist randomization/hardening, hardened usercopy, stack
and memory randomization, strict kernel W^X, restricted dmesg and default
unprivileged BPF restriction. Kernel BPF syscall/cgroup integration remains
available; classic seccomp filters are not disabled. Secureblue-style register clearing and notifier checks are also enabled.
The page-table checker is compiled but not forced active; no page-table
runtime-hardening claim is warranted without explicit opt-in and testing.
No sanitizers are enabled. Memory zero-on-free and these other defaults can
carry a cost, so the candidate must
be measured; source trimming does not guarantee faster boot or lower RAM.
No required guest driver needs the kernel Rust toolchain, so Rust kernel
support is off for this first candidate. Fedora already disables GCC plugins;
BTF remains at the Fedora setting, not removed merely to shorten a build.

Only explicit unused guest device families are pruned: physical USB/HID,
wireless/Bluetooth, graphics/audio/media, ATA/SCSI/NVMe and nested KVM.
The host's KVM, hardware drivers, security policy and trust roots remain
untouched. IPv4-only/no guest netfilter matches the existing CH reference;
this is not a host firewall policy change. Keep Fedora's remaining
uncertain features unless actual guest evidence justifies removing them.

SELinux compiled support and hooks are a foundation, **not an enforcing
guest policy**. This pass does not install a policy, load policy or select
permissive/enforcing boot flags. Guest policy and user-namespace
compatibility require independent acceptance. No kernel module loader,
arbitrary kernel command line or host kernel changes are authorized.

## Required actual acceptance before activation

Run the existing hosted disposable Cloud Hypervisor KVM acceptance, not
QEMU or a live laptop host harness. Verify both standard and remap variants
with the same exact custom kernel bytes, both UID/GID mapping sizes and
nested child maps. The final gate must verify live container HTTP, named
volumes plus byte persistence and restore, PostgreSQL, actual seccomp/NNP/
capability/cgroup pids observations, actual readonly profiles and bounded
tmpfs, guest networking/anti-spoof rules including pasta, restart/recovery,
and no unsupported variant fallback. New tests should also check the
embedded/runtime config as appropriate and measure artifact size and boot/
workload timing against the pinned CH baseline in the same CI conditions.
Until these pass, the fragment/verifier are a held experimental foundation,
not production compatibility or hardened-policy evidence.

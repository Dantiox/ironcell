# Held guest memory-reclaim design: preserve zero-on-free

This is source research and measured diagnostic evidence, not an implemented
VMM feature, a supported deployment profile, or an instruction to change a
host. Keep all existing hardened guest defaults, especially init-on-free.

## Measured cause, not a capacity claim

The [controlled same-stock diagnostic run 53004180477](https://github.com/Dantiox/ironcell/actions/runs/53004180477)
at exact source `4ba25dce8d90e78edb3bc9af4020bbdf46904948`, attempt 1,
completed successfully. Its [fixed report artifact](https://github.com/Dantiox/ironcell/actions/runs/53004180477/artifacts/18344804736)
is `guest-stock-init-free-diagnostic-attempt-1`, ZIP SHA-256
`a1bbc5d8ee7aff36730af498f58a3af724506c40a88ec9a8a0c1e88e84a1d0cd`.
The same pinned stock Linux binary, same VMM, ext4 image, static direct-PID1
workload, two-CPU runner affinity and 512 MiB/1-vCPU guest were used in
six alternating pairs plus excluded warmups. Only treatment B added the
fixed boot parameter `init_on_free=1` (an increase in protection, not
a change to the stock default or the hardened candidate).

Every valid pair established the actual allocator mode (free off vs on),
same allocation mode and stack enum. The host VMM process memory
high-water mark (VmHWM, rounded medians):

| Observation | Existing stock default | Stock with init_on_free=1 |
|---|---:|---:|
| At READY | 104 MiB | 518 MiB |
| Through result | 171 MiB | 518 MiB |

All six pairs had the larger HWM with free wiping enabled. Reported paired
HWM effects were +397.88% at READY and +202.9% through result. None of the
other measured latency/timing metrics met the report's material-change
threshold. The configured guest RAM size was unchanged; at READY the synthetic workload had not
yet touched its 64 MiB region. VmHWM includes guest RAM backing and VMM
mappings/overhead and is not guest app RSS, guest memory utilization,
host-wide resident memory, a real workload latency/throughput/SLO, or
an oversubscription capacity result. HWM is a peak: reclaim later will
not reduce a past high-water mark. The single-factor result supports
the eager backing mechanism on this exact binary and environment; it
does not attribute all earlier stock/Fedora/Secureblue cross-version
performance differences to wiping; those tests changed source/configuration
and other factors. Nor does it justify weakening hardened defaults.

The exact [stock release source](https://github.com/cloud-hypervisor/linux/tree/ch-release-v7.2.8-20261223)
has the early `init_on_free` parameter in [mm/mm_init.c](https://raw.githubusercontent.com/cloud-hypervisor/linux/ch-release-v7.2.8-20261223/mm/mm_init.c).
In signed Fedora Linux 7.3.11, the same allocator mechanism enables
hardening before `memblock_free_all()` in `mm/mm_init.c`. Free initial
memory ranges in `mm/memblock.c` pass through `__free_pages_core()`,
`__free_pages_ok()` and `__free_pages_prepare()` in `mm/page_alloc.c`,
which clears the range when `want_init_on_free()` is true. This explains
why guest boot can touch almost all backed RAM. Allocation-path general
zeroing is skipped when free zeroing already applies; the two flags do
not independently add the same page-zeroing cost. The prior same-source
CPU128-only [report](https://github.com/Dantiox/ironcell/actions/runs/52997778884/artifacts/18344472234)
also found about 518 MiB HWM at READY for both Secureblue topology settings.
See [allocator diagnostic](GUEST-KERNEL-ALLOCATOR-DIAGNOSTIC.md) for the
closed methodology.

## Why ordinary balloon reporting cannot solve this yet

Fedora 7.3.11 `drivers/virtio/Kconfig` makes VIRTIO_BALLOON select
BALLOON and PAGE_REPORTING. The minimized kernel currently disables
VIRTIO_BALLOON, although PAGE_REPORTING is already compiled. In the exact
[upstream Linux 7.3.11 balloon driver](https://raw.githubusercontent.com/gregkh/linux/v7.3.11/drivers/virtio/virtio_balloon.c),
`virtballoon_validate()` clears free-page reporting when free wiping or
page poisoning is active but the device omits PAGE_POISON. The driver
writes zero poison value for free zeroing, otherwise the relevant
poison pattern. `mm/page_reporting.c` schedules free-page reports with
a default two-second delay; actual reclaim depends on available
reportable pages, fragmentation and runtime workload.

As checked on 2026-12-31, the latest official Cloud Hypervisor release
is [v55.0](https://github.com/cloud-hypervisor/cloud-hypervisor/releases/tag/v55.0)
(published 2026-11-19), the current pinned VMM. Both [v55.0 balloon
implementation](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/virtio-devices/src/balloon.rs)
and [upstream main at immutable commit
46406314a9985572811ab6d6e24222b5f8d42d48](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/46406314a9985572811ab6d6e24222b5f8d42d48/virtio-devices/src/balloon.rs)
offer reporting bit 5 but no PAGE_POISON bit 4. Their device configuration
contains only num_pages and actual and accepts only actual writes.
The current optional `--balloon size=0,free_page_reporting=on` therefore
cannot negotiate reporting with this hardened guest. No official newer
release with the needed support was available. No VMM feature trial
has been performed.

The [OASIS Virtio v1.4 committee specification, immutable source
917e900e0246b7fe21cdde795b0e566dd4f57d8d](https://github.com/oasis-tcs/virtio-spec/blob/917e900e0246b7fe21cdde795b0e566dd4f57d8d/device-types/balloon/description.tex),
Memory Balloon Device / Feature bits, Page Poison and Free Page Reporting,
requires preservation of initialized reported-page contents. A driver
expecting initialized memory must negotiate PAGE_POISON with reporting;
it supplies the little-endian 32-bit poison_val configuration field at
offset 12 before DRIVER_OK and must not modify it while active. The
device may acknowledge without reclaiming a page, but cannot change a
reported page to a different value when PAGE_POISON is negotiated.
These rules matter: merely advertising bit 4 or accepting every report
into the existing generic discard function is not correct.

## Maintainable candidate design (not implemented)

Prefer working with upstream Cloud Hypervisor for a conforming optional
PAGE_POISON implementation, rather than a guest-side bypass or an
unreviewed permanent fork. In an initial explicitly held disposable
candidate, retain zero-on-free and every other reviewed hardening
requirement, build VIRTIO_BALLOON and retain PAGE_REPORTING, and use
a balloon size of **zero** with free-page reporting only. No balloon
inflation, changed guest capacity, automatic overcommit, device
passthrough, or host memory policy changes.

1. Negotiate the two feature bits correctly and expose the specification's
   full little-endian configuration layout, including reserved
   free_page_hint_cmd_id and poison_val; latch an explicitly written
   complete poison value before activation, per device instance. Do not
   infer valid zero from a default-initialized variable. Reject invalid
   configuration/feature combinations or disable reclaim safely. Late,
   partial, out-of-range or failed configuration must never enable zero
   discard; reset invalidates the latch. A valid nonzero poison pattern
   is supported by acknowledging an otherwise valid report without
   changing bytes or reclaiming its backing, not by replacing it with
   zero. The same conservative no-reclaim rule applies if provenance
   cannot be proved. Preserve existing behavior of ordinary unnegotiated
   guests and fail closed for incompatible migration state.
2. First restrict reclaim to a freshly booted, known private anonymous
   RAM mapping. The [v55.0 default memory configuration](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/vmm/src/vm_config.rs)
   is nonshared, non-hugetlb and not prefaulted, and
   [create_ram_region_raw](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/vmm/src/memory_manager.rs)
   selects MAP_PRIVATE | MAP_ANONYMOUS for that backing. For a known
   zero-poison report, MADV_DONTNEED on that proven mapping is compatible
   with zero-fill on a subsequent fault. Only accept page-aligned,
   nonempty, fully in-region writable buffers with checked address and
   length arithmetic. Validate the entire report chain before reclaim;
   no clamping or rounding into neighboring pages. Reclaim only pages
   explicitly reported free, acknowledge after the operation as required,
   and preserve all outside bytes. No generic guest-provided host address.
3. Do not reuse the existing generic release path unchanged. Its behavior
   differs materially by memory backing. Track the *actual* backing
   provenance, not simply the original flags; restored or COW-remapped
   memory may not be the same anonymous mapping. Exclude restore,
   snapshot-memory migration, userfaultfd/lazy restore, custom backing,
   shared memory, locked/pinned DMA, external device/host mappings,
   hugepages and hotplug from the first experiment. Never hole-punch an
   operator-selected/shared backing file. A later support expansion
   requires separate ownership, mapping-lifetime and value-retention
   proof and an independent acceptance gate.

Backing semantics (Linux [madvise(2)](https://man7.org/linux/man-pages/man2/madvise.2.html)
and [fallocate(2)](https://man7.org/linux/man-pages/man2/fallocate.2.html)):

| Mapping | Zero-poison reporting decision |
|---|---|
| Fresh private anonymous, ordinary pages | MADV_DONTNEED can discard and refault as zeros; initial held experiment only. |
| MAP_PRIVATE file-backed, including restored COW | Discard can return the original file's nonzero bytes. No reclaim. |
| Shared file-backed | Successful hole punch reads zeros, but mutates backing and may affect other mappings; no reclaim without exclusive ownership/lifetime proof. |
| Shared anonymous/shmem | Refault behavior and actual physical reclaim differ; no initial support. |
| HugeTLB, locked/pinned, externally supplied or unknown backing | Alignment, rounding and failure semantics differ; no reclaim. |

This preserves the guest's architectural zero-initialization contract:
the driver has wiped free pages before reporting, and subsequent guest
access must see zeros. It does not claim host physical DRAM erasure or
an untrusted VMM confidentiality boundary.

## Required negative and positive tests before any activation

* Feature/config ABI: old guest and absent negotiation; incomplete/late
  poison writes; nonzero poison; reset/reconfigure; invalid acknowledged
  feature combinations and incompatible saved state. Assert no reclaim for
  anything except a verified zero latch and supported fresh backing.
* Synthetic VMM memory tests: exact private anonymous report returns
  zeros after reclamation, neighboring sentinels unchanged. Nonzero
  pattern report remains unchanged; a private file with nonzero
  base and zeroed COW page must not be discarded. Shared backing must
  remain byte-identical; unknown/pinned/huge backing and failed syscall
  deny or preserve without claiming reclamation.
* Malformed report tests: read-only/wrong-direction descriptors, zero or
  unaligned length/address, integer overflow, missing GPA, crossing
  regions, invalid chain after a good descriptor. No modification
  outside the bounded validated buffer, no partial reclaim on malformed
  chain, no stale mapping/poison reuse after reset or restore.
* Disposable direct-KVM gate: compare the same exact hardened kernel
  and reviewed new VMM binary with reporting disabled vs enabled, both
  fixed 512 MiB/1-vCPU and same immutable rootfs. Require actual Linux
  free initialization ON and negotiated bits 4+5 in the enabled lane,
  poison zero and definite report completion, no dynamic balloon
  size. Keep HWM for peak cost and add bounded host VmRSS/PSS at READY
  and fixed idle windows (after the existing Linux reporting delay),
  with deterministic memory/CPU/HTTP/disk work and re-observation
  after fragmentation/reallocation. Six balanced paired repetitions
  plus warmups, owned VMM shutdown, unchanged inputs. A smaller
  steady RSS is distinct from unchanged startup HWM; verify actual
  reclaim and guest memory correctness, not a feature bit or timing
  improvement alone.
* Before production consideration: full normal microVM/workload, named
  volume and readonly/remap acceptance, recovery and existing
  isolation tests, explicit provenance/snapshot/migration eligibility,
  negative backing tests, capacity/accounting and signed-release review.
  No capacity increase or changed default without independent evidence.

The next implementable milestone is upstream-compatible VMM poison
support and its isolated tests, not enabling free-page reporting today.
Keep the current guest hardening and production VMM pin until such a
distinct candidate is proven and reviewed.

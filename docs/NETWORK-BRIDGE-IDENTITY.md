# Stable managed bridge MAC identity

The Linux bridge may automatically select the lowest attached port's MAC and
change that value when ports are added or removed. That changes the cell gateway
MAC and can interrupt traffic using existing guest neighbor-cache entries.
IronCell now pins the current valid bridge address before attaching TAPs. It
does not invent a replacement address or change a valid already-commissioned
address. Setting the same bytes via rtnetlink marks the address user-assigned
under the Linux bridge implementation; subsequent automatic bridge-ID
recalculation preserves it.

At daemon startup, a fresh bridge uses its kernel-assigned valid unicast MAC.
An existing bridge must match the configured name, bridge type, independent
Ethernet identity, exact IPv4 gateway/prefix and registered host TAP names/types.
The address must be nonzero/unicast and outside the reserved guest prefix
`02:49:43:*`; unrelated network-link collisions are refused. An inherited MAC
matching exactly one registered attached host TAP is allowed to preserve legacy
automatic bridge identity. New TAPs with a colliding MAC are not attached.
The bridge identity is re-read and matched after pinning, before the existing
firewall baseline and workload recovery. TAP-name registration here does not
replace the independent VMM process and guest authentication checks.

A previously unpinned empty bridge with a zero address, an unexpected address,
unregistered attached port, conflicting managed gateway or duplicate external
MAC fails startup instead of being silently reconfigured. Review the existing
bridge and reconcile via the local administrator during maintenance; no
automatic disposal of unknown network interfaces or recreation of a running
bridge is performed. Administrative topology changes concurrent with the
daemon are outside this trust boundary; do not attach other devices to the
managed bridge or replace it while cells run.

This setting is stable for the lifetime of the existing bridge, including
daemon restart; it is not a cross-reboot or cross-node pinned identity.
A newly created bridge after host reboot may have a different MAC, as do
rebooted guest neighbor caches. No public API exposes host link addresses.

## Acceptance

Pure tests cover explicit command bytes, existing gateway identity, collision,
legacy inherited MAC, invalid/multicast/zero/reserved prefix, and unknown or
wrong-kind attached port. A dedicated disposable hosted namespace test should
pin a fresh bridge and add/remove deliberately lower and higher MAC ports,
verify the same MAC across restart and established TCP/UDP traffic over an
existing port, and show unrelated links untouched. An actual normal KVM
lifecycle gate is still required; no host-global bridge changes are part of
offline tests.

Kernel references: [bridge recalculation](https://github.com/torvalds/linux/blob/v6.14/net/bridge/br_stp_if.c#L242-L263),
[add/delete port](https://github.com/torvalds/linux/blob/v6.14/net/bridge/br_if.c#L629-L655),
[user-assigned address](https://github.com/torvalds/linux/blob/v6.14/net/core/dev.c#L8919-L8941).

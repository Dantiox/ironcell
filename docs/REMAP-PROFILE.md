# Dedicated remapped-root HTTP Echo profile (Phase B candidate)

This profile is a closed runtime contract, not generic rootless Podman.
It uses an independently pinned variant guest bundle at
`/usr/share/ironcell/guest-remap-v1`. Its exact HTTP Echo workload UID/GID
0 inside a child user namespace maps to 65536 in the guest parent namespace.
The guest observes exact UID/GID maps, distinct namespace identity, zero
capabilities, no-new-privileges, seccomp and the fixed PID limit. The host
requires an authenticated bounded receipt and persists the private stable
container identity before publishing any requested port. The receipt is
checked again on recovery; missing or changed proof quarantines the
workload, withdraws managed publication, and does not auto-retry.

The only workload profile admitted in the remap guest variant is `http_echo_remap_v1` with
`remapped_root_acknowledged`, exact pinned image, user `0:0`, one vCPU,
128 MiB, isolated placement and at most one explicit high TCP host port
to 5678. No volumes, environment, custom command, extra capabilities or
co-residents. Ordinary guest assets are never a fallback.

State schema 7 is sticky; older daemons cannot safely read a node after
first active remap reservation. The dedicated cell and exact bundle pin
persist even after workload deletion. No fresh disk initialization for
an established cell and no snapshot, restore, export or migration for a
remap cell. Delete the dedicated cell to release its retained disk and
owner pin. Do not manually boot an older image on that state format.

Lifecycle scope: a **cell stop/start** preserves its desired workload
intent and rechecks evidence on recovery. An explicit **container stop**
clears intent. The held explicit checked-start endpoint can start this
registered stopped workload only in its existing verified running cell
and only after matching the private stable remap proof. Re-POST of an
existing typed workload remains refused. A quarantined workload requires
a verified explicit stop or deletion/reconciliation before another start;
never retry deployment or fall back to the standard guest.
## Held proof strengthening and exact bundle compatibility

The separate reviewed implementation binds each sample to an open proc
directory, the exact full Podman object ID in the cgroupfs leaf and
selected PID membership in that cgroup. Both samples compare cgroup and
namespace inode identity, process start ticks, maps and existing status
proof. This strengthens the **same closed profile**, with no new workload
or wire/schema semantics. Fresh hosted production-remap and typed-start
acceptance must be repeated for the rebuilt variant.

Rebuilding the guest agent changes the exact remap rootfs and bundle pin.
Previously deployed remap cells retain their original bundle pin and
existing disk; an already running old guest does not acquire the new
observer just because the host is updated. Its earlier evidence is not
retroactively strengthened. Lifecycle verification of a missing or
changed installed bundle must fail closed (including start and network
recovery after a daemon restart), not clone the new rootfs over its disk,
rewrite its pin, use ordinary assets or silently reinitialize it.
There is no approved in-place migration of an existing remap cell to the
new pin; keep the exact historical verified artifact available for the
old cell or follow an explicit operator recovery plan. Do not delete the
retained disk as an automatic repair. Removing a dedicated remap cell is
an explicit destructive lifecycle operation, not a proof upgrade.

See [checked start](TYPED-START.md). The current held candidate requires full isolated KVM
acceptance before claiming production runtime support.

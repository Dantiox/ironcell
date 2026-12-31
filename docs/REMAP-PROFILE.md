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
See [checked start](TYPED-START.md). The current held candidate requires full isolated KVM
acceptance before claiming production runtime support.

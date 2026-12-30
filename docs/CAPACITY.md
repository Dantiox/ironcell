# Node allocation budgets (IC-04)

IronCell enforces logical allocation limits **before** recording or starting a
new cell. These apply to direct cell creation and automatic/explicit workload
placement, including each item in a batch.

Set the following in `/etc/ironcell/config.toml` (defaults are finite even in
older configuration files that omit this section):

```toml
[capacity]
max_cells = 32
max_vcpus = 64
max_memory_mib = 32768
max_disk_gib = 256
```

All four limits are independent, inclusive upper bounds. Zero means no
allocation in that dimension, not unlimited. Choose smaller limits for a
smaller host and leave room for the host OS, VMM overhead, management API,
storage metadata, and other services. These defaults are a logical policy
starting point rather than a measurement of the hardware.

## Accounting and failure behavior

- Every recorded cell reserves its entire configured vCPU, memory and disk
  allocation, regardless of whether it is running, starting, stopped or
  degraded. A workload's memory reservation is part of that cell's memory
  allocation, not an additional node-wide reservation.
- Operations are admitted under the mutation lock and a new allocation is
  recorded and durably persisted before invoking the VMM. Concurrent
  requests cannot separately pass a stale allocation check.
- A failed boot does not silently free the reservation: the cell may still
  own a disk, IP or process. Confirmed cell deletion removes the reservation.
  Deleting a cell can destroy its workload data; do not delete it merely to
  clear accounting without preserving any required data.
- Reusing or starting an existing cell does not add another allocation.
  Reuse at the exact cap is permitted, subject to the existing per-cell
  workload admission limits. If an operator lowers a limit below current
  recorded usage, new deployment and cell boot requests are denied until the
  inventory is within policy. Existing running processes are not terminated
  by changing a limit, and stop/delete remain available for reconciliation.
- Invalid cell sizes (fewer than one vCPU, 256 MiB memory or 2 GiB disk, or
  values not representable in bytes) are rejected instead of silently rounded.
  Arithmetic overflow or invalid persisted allocation inventory fails closed.
- An over-limit API request returns HTTP 409 with the limiting resource and
  projected allocation; invalid allocation requests return HTTP 400. Invalid
  persisted inventory returns HTTP 503. Batch deployment reports rejected
  items in its existing per-item error response.

## Scope

These are configured allocation caps, **not** dynamic host-pressure checks,
physical free-space reservations, per-project quotas, cgroup-wide host
headroom enforcement, guaranteed physical disk preallocation, independent
volume quotas, or automatic reclamation of orphan resources not represented in
state. Workloads retain the existing guest-side CPU/memory enforcement. The
remaining physical capacity and project-isolation gates in IC-04 are still open.

## Per-cell workload admission and uncertain guest creation

Each new workload reserves its effective requested vCPU (default 1) and memory
(default 128 MiB) against its cell allocation. The sum of **recorded workload
CPU requests must not exceed the allocated VM vCPUs**; there is no automatic
CPU overcommit. CPU requests remain individual guest Podman `--cpus` limits,
not dedicated cores or measured utilization. The corresponding `--memory`
limit is already enforced in the guest. The VM allocation remains the
hard host-side boundary.

Workload admission also checks the configured shared/stack container count cap
(including zero) and that an isolated cell has at most one workload. Stopped
workloads retain their reservations until confirmed deletion. Recorded
workload memory/count is checked against the cell's cached counters, and
inconsistency or arithmetic overflow prevents new admission rather than
silently freeing capacity. A shared candidate with insufficient, unknown or
inconsistent reservations is skipped by online placement; its name still
remains reserved. Explicitly pinned/stack targets reject incompatible
admission with HTTP 409. Offline stack planning remains an estimate.

New inventory records include the effective requested `vcpus`. Older
records lacking it are **unknown**, not assumed to be one or zero. Such a
cell cannot receive a new co-located workload until the legacy inventory is
retired; existing identical-spec reapply/restore and stop/delete behavior
continues without forcibly stopping or removing old workloads. A workload
can only regain capacity by deleting a recorded instance. Increasing
`placement.shared_vcpus` or `placement.isolated_vcpus` affects newly created
cells rather than silently resizing existing cells.

Before creating a new workload the daemon requires the guest agent's
admission-inventory capability and a successful authenticated inventory
read with bounded time and response size. Malformed inventory, duplicate identities, a conflicting untracked
name, or any unrecorded active/uncertain workload prevents admission. An
untracked stopped/exited legacy container is not automatically removed; its
name cannot be overwritten. Older guest agents without the capability
require a supported guest update/recreation before new deployment.
This check is not a security guarantee against an administrator or a
compromised guest root that directly launches unmanaged processes.

The daemon persists a private pending-deployment reservation **before**
sending the guest creation request and clears it only when the successful
guest identity is confirmed and the reservation is converted to the durable
workload inventory. The guest creation request has a 180-second deadline;
expiration returns HTTP 504, but does not imply Podman stopped. If the
guest call fails (including an immediate entrypoint exit), the marker remains, even if the workload appears absent:
a previous request may still complete. New admission into that cell, and
reuse of the pending workload name anywhere on the node, are blocked.
Existing workload reservations and their normal reapply/stop behavior are
unchanged. No port forward is published for an unconfirmed creation.

The pending marker also holds the exact inactive DNAT intent identities
(maximum 128 new automatic publication rules per workload) **before** any
guest creation or firewall publication. Other workloads cannot reserve a
pending host port. A request disconnected during publication may have
installed a rule: the actual nft operation completes under a cancellation-safe
port mutation lock before withdrawal can run. Pending deletion or cell
stop/deletion withdraws every intended rule identity, even if its publication
was not recorded as successful. Failed withdrawal never releases the pending
reservation. On daemon restart, the managed firewall baseline also closes
unpublished rules before API admission.

The cell list exposes pending workload names as optional
`pending_deployments` fields, alongside the normal recorded workload count;
pending markers are not reported as successfully deployed containers.
An Admin may **explicitly** reconcile a named pending workload from a
running cell:

```bash
ironcellctl container delete <pending-workload-name>
```

This attempts to remove that named guest workload only after inspecting
the verified guest inventory; it never automatically deletes an existing
unmanaged workload. If the named workload is absent from the original guest,
absence is not sufficient proof that the original request cannot complete.
Stop and start the cell normally to establish a verified fresh VMM identity,
then retry the explicit cleanup. An unavailable or inconclusive guest
inventory/removal keeps the reservation. A confirmed cell deletion clears
its pending markers along with its disk; do not delete a cell to clear a
marker without preserving required data. Pending deployment markers also
block snapshot/restore because the complete workload identity is uncertain.

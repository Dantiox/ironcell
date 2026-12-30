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

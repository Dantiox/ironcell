# Authenticated node metrics

The management API exposes a read-only aggregate snapshot. Both endpoints
require normal authentication and at least the viewer role; neither is an
unauthenticated health route. The configured HTTPS/TLS and optional
[mTLS](MTLS.md) requirements continue to apply. Use the existing Unix socket
for local access or the configured management HTTPS origin.

## JSON: `GET /v1/metrics`

The response includes the following public fields:

```json
{
  "allocation": {
    "cells": {"used": 4, "limit": 32},
    "vcpus": {"used": 8, "limit": 64},
    "memory_mib": {"used": 4096, "limit": 32768},
    "disk_gib": {"used": 32, "limit": 256}
  },
  "cells": {"total": 4, "running": 1, "stopped": 1, "degraded": 1, "starting": 1, "other": 0},
  "containers": {"total": 3, "running": 1, "stopped": 1, "other": 1},
  "ports": {"total": 2, "active": 1},
  "uptime_secs": 81,
  "persistence_healthy": true,
  "maintenance_enabled": false
}
```

All counts and allocation values are non-negative integers. Allocated resources
come from the same checked accounting as [node capacity admission](CAPACITY.md):
every durable cell reservation counts, regardless of observed state; workload
memory is not counted twice. Configured limits are reported as configured,
including zero or a limit below current inventory. The read-only endpoint
does not reject over-capacity inventory. Invalid or overflowing allocation
inventory yields HTTP 503 rather than wrapping counters or emitting partial counts.

Inventory counts and allocation are calculated under one state read lock.
They describe **recorded** observed cell/container/port state, not independent
runtime process or firewall probes. `persistence_healthy` reflects the
daemon's fail-closed persistence flag, not a physical disk health check.
Maintenance and persistence flags are sampled separately from the inventory
to avoid blocking long-running operations or reversing lock order.
No resource names, IPs, logs, credentials or per-workload labels are returned.

## Prometheus: `GET /v1/metrics/prometheus`

The same aggregate snapshot is rendered in Prometheus text exposition format
(`text/plain; version=0.0.4`). Configure a scrape client to send its own scoped
viewer bearer credential and use trusted TLS (including a client identity if
configured). Protect the credential and do not expose this path separately
from your management interface.

All exported metrics are gauges, with a fixed set of non-sensitive labels:

- `ironcell_allocation_cells`, `ironcell_allocation_vcpus`,
  `ironcell_allocation_memory_bytes`, `ironcell_allocation_disk_bytes`:
  labels `kind="used"` and `kind="limit"`. Memory and disk use base units
  (bytes).
- `ironcell_cells` and `ironcell_cells_by_state`: the latter has fixed state
  labels `running`, `stopped`, `degraded`, `starting`, `other`.
- `ironcell_containers` and `ironcell_containers_by_state`: the latter has
  fixed state labels `running`, `stopped`, `other`.
- `ironcell_port_forwards`, `ironcell_port_forwards_active`.
- `ironcell_uptime_seconds`.
- `ironcell_persistence_healthy` and `ironcell_maintenance_enabled`: 0 or 1.

The metrics do not measure physical CPU/RAM utilization, actual disk blocks,
latency histograms, network throughput or workload health. Over-limit
allocation may be a useful signal to investigate, but is not physical
resource exhaustion by itself. A zero configured limit is a hard limit; any
ratio/dashboard query must handle zero explicitly. Both endpoints avoid
response caching via `Cache-Control: no-store`.

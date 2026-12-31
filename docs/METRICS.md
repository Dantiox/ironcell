# Authenticated node metrics

The management API exposes a read-only aggregate snapshot. All metrics endpoints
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
  "maintenance_enabled": false,
  "host": {
    "load_1m": 0.42,
    "load_5m": 0.65,
    "load_15m": 0.53,
    "memory_total_bytes": 34359738368,
    "memory_available_bytes": 17179869184,
    "state_filesystem_total_bytes": 536870912000,
    "state_filesystem_available_bytes": 268435456000
  }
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

The optional `host` measurements are a **separate daemon-visible Linux sample**
from fixed-size reads of `/proc/loadavg` and `/proc/meminfo`, and `fstatvfs` on
the configured state directory (the path itself is never returned). A load
average is a task count over 1, 5 or 15 minutes, not CPU utilization percent.
Memory uses the kernel's `MemTotal` and `MemAvailable` in bytes; it does not
substitute `MemFree` or claim cgroup/container limits. Filesystem capacity and
available bytes use filesystem fragment size and available unreserved blocks
(`f_bavail`), not sparse image sizes, physical media consumption, or per-cell
available storage. The daemon may itself be containerized; these procfs and
filesystem values describe the resources visible to the daemon.

Absent, malformed, overflowing, or inconsistent measurements are JSON
`null`; memory and filesystem total/available publish together only as valid
pairs. A measured zero is distinct from unknown. The sampler uses one
dedicated blocking worker (at most one in-flight request) with a 250 ms
response timeout, so slow or unavailable host probes do not stall or fail
inventory metrics; concurrent/busy or timed-out samples return unknown host
values. Clients reading an older server without the `host` object should
treat every measured value as unknown.

## Protected API request observation

The additive `api_requests` object is an in-memory process-lifetime snapshot of
the management middleware. An older daemon may omit it; clients should treat
missing/null as unknown, not as measured zero. A new daemon always supplies it,
including zero-valued counters and empty histogram buckets.

Example (the bucket array is cumulative, with all 16 finite bounds):

```json
{
  "started": 12, "completed": 10, "aborted": 1, "in_flight": 1,
  "responses": {
    "informational": 0, "success": 7, "redirection": 0,
    "client_error": 2, "server_error": 1, "other": 0
  },
  "selected_status": {"unauthorized": 1, "forbidden": 1, "rate_limited": 0},
  "latency": {
    "count": 10, "sum_seconds": 2.4,
    "buckets": [
      {"le_seconds": 0.001, "count": 0}, {"le_seconds": 0.005, "count": 2},
      {"le_seconds": 0.01, "count": 4}, {"le_seconds": 0.025, "count": 5},
      {"le_seconds": 0.05, "count": 5}, {"le_seconds": 0.1, "count": 6},
      {"le_seconds": 0.25, "count": 8}, {"le_seconds": 0.5, "count": 9},
      {"le_seconds": 1.0, "count": 9}, {"le_seconds": 2.5, "count": 10},
      {"le_seconds": 5.0, "count": 10}, {"le_seconds": 10.0, "count": 10},
      {"le_seconds": 30.0, "count": 10}, {"le_seconds": 60.0, "count": 10},
      {"le_seconds": 120.0, "count": 10}, {"le_seconds": 300.0, "count": 10}
    ]
  }
}
```

- Scope: matched protected `/v1/` management routes across both Unix and HTTPS
  listeners, including attempted requests rejected by authentication, role,
  rate limit, body-size limit, and handler/policy errors. The public `/v1/health`,
  static admin shell, unmatched-route 404 fallback, rejected TLS handshakes and
  malformed connections which never reach the router are excluded.
- `started` increments once at middleware entry; `completed` once when a
  response is produced. `in_flight` is the current middleware concurrency.
  `aborted` counts middleware futures dropped before response creation (e.g.
  cancellation), not all remote disconnects; it is not included in the
  completed status classes or latency histogram. A response created but not
  successfully transmitted is still completed. No in-flight gauge is
  attributed to a resource, endpoint or client.
- `responses` classifies every completed response exactly once by HTTP class
  (1xx–5xx or other); `selected_status` counts literal 401, 403, 429 responses
  and is a subset of 4xx, not additional responses or proof of a security
  incident. Other 4xx and 5xx are observable through their classes.
- Latency uses elapsed monotonic time from middleware entry through response
  creation, including authentication, policy checks, queueing, handler work
  and body parsing performed inside the handler; it excludes TCP/TLS
  setup and response body transmission. `latency.count` equals completed
  responses; `latency.sum_seconds` sums them, not just successes. `buckets`
  are cumulative counts of completed latency `<= le_seconds`; `count`
  represents the implicit `+Inf` bucket. Requests longer than 300 seconds
  are in count/sum but not in finite buckets.
- The current metrics scrape itself is already started and in flight when
  it samples these counters; its completion appears on subsequent scrapes.
  Scrape traffic contributes to the same aggregate. These counters are sampled
  coherently under one short lock, separately from inventory/host measurements.

Only fixed counters and 16 latency buckets are stored. No URI, route template,
method, status text, source, resource name, identity or credential is retained
or used as a metric label. Counters saturate instead of wrapping at integer
limits (not expected in normal operation), and all request statistics reset
to zero on daemon restart, with no disk persistence. Use rates/deltas across
scrapes; do not treat a decrease across restart as negative traffic.

These are aggregate **server middleware** latency and errors, not a per-cell
performance profile or end-to-end client experience. For fresh-connection
client-side measurements see [API benchmark](PERFORMANCE.md).

The TUI's **API** tab shows started/completed/aborted/in-flight totals,
HTTP response classes, selected 401/403/429 counts, and mean/p95 bucket
upper bound. An empty histogram shows no sample; older nodes explicitly
report telemetry unavailable. The TUI polls the active view only and
does not repeatedly request the admin-only audit list from other views.


## Prometheus: `GET /v1/metrics/prometheus`

The same aggregate snapshot is rendered in Prometheus text exposition format
(`text/plain; version=0.0.4`). Configure a scrape client to send its own scoped
viewer bearer credential and use trusted TLS (including a client identity if
configured). Protect the credential and do not expose this path separately
from your management interface.

Inventory and measured host metrics are gauges, with a fixed set of non-sensitive labels:

- `ironcell_allocation_cells`, `ironcell_allocation_vcpus`,
  `ironcell_allocation_memory_bytes`, `ironcell_allocation_disk_bytes`:
  labels `kind="used"` and `kind="limit"`. Memory and disk use base units
  (bytes).
- `ironcell_cells` and `ironcell_cells_by_state`: the latter has fixed state
  labels `running`, `stopped`, `degraded`, `starting`, `other`.
  The existing `degraded` bucket aggregates exact cell states `degraded` and
  `recovery_required` (interrupted VM launch), so no failed reservation is
  hidden in `other` and older aggregate clients retain the same schema.
  Inspect `GET /v1/cells` for the precise lifecycle state; aggregate failure
  counts are not permission to stop, delete or retry a fenced cell.
- `ironcell_containers` and `ironcell_containers_by_state`: the latter has
  fixed state labels `running`, `stopped`, `other`.
- `ironcell_port_forwards`, `ironcell_port_forwards_active`.
- `ironcell_uptime_seconds`.
- `ironcell_persistence_healthy` and `ironcell_maintenance_enabled`: 0 or 1.
- `ironcell_host_load_1m`, `ironcell_host_load_5m`, `ironcell_host_load_15m`:
  daemon-visible Linux load averages (not percentages).
- `ironcell_host_memory_total_bytes`, `ironcell_host_memory_available_bytes`:
  daemon-visible kernel memory values.
- `ironcell_host_state_filesystem_total_bytes`,
  `ironcell_host_state_filesystem_available_bytes`: capacity/available
  unreserved bytes on the state filesystem.

Measured host gauges have no labels and are absent when unknown; paired
memory/filesystem gauges are emitted only together. They are never fabricated
from logical cell allocations.

Request-specific metrics are counters and one classic histogram with a fixed
set of labels (always emitted on a new daemon, including zero):

- `ironcell_api_requests_started_total`, `ironcell_api_requests_completed_total`,
  `ironcell_api_requests_aborted_total`: unlabeled counters; `ironcell_api_requests_in_flight`
  is an unlabeled gauge.
- `ironcell_api_responses_total{class="1xx"|"2xx"|"3xx"|"4xx"|"5xx"|"other"}`:
  completed response class counters.
- `ironcell_api_selected_status_total{code="401"|"403"|"429"}`: selected
  completed status counters, a subset of the 4xx class.
- `ironcell_api_request_duration_seconds`: histogram with 16 fixed finite
  cumulative `le` bounds corresponding to JSON plus `+Inf`, `_sum` and `_count`.
  There is no operation, path, source, client or credential dimension.

For example, the fraction of completed 5xx responses is
`sum(rate(ironcell_api_responses_total{class="5xx"}[5m])) / sum(rate(ironcell_api_responses_total[5m]))`
(undefined without completed traffic). Estimate aggregate p95 middleware
latency with
`histogram_quantile(0.95, sum by (le) (rate(ironcell_api_request_duration_seconds_bucket[5m])))`.
Quantiles are bucket estimates over all statuses, not exact request times;
choose a window with enough traffic and interpret alongside the error rate.

The metrics do not measure CPU utilization percentage, per-cell/cgroup
resource consumption, physical disk blocks occupied by snapshots or guest
images, per-cell/VMM lifecycle latency, network throughput or workload health. Over-limit
allocation may be a useful signal to investigate, but is not physical
resource exhaustion by itself. A zero configured limit is a hard limit; any
ratio/dashboard query must handle zero explicitly. Both endpoints avoid
response caching via `Cache-Control: no-store`.

See [optional Prometheus alerts](PROMETHEUS-ALERTS.md) for a TLS-authenticated
scrape configuration and tested example conditions.

## Per-cell host VMM observations: `GET /v1/cell-metrics`

This separate authenticated Viewer endpoint and the command
ironcellctl cell metrics (global --json for machine-readable output)
report a bounded on-demand observation of the host Cloud Hypervisor
process recorded for each durable cell. The aggregate JSON, Prometheus
labels and support bundle remain unchanged. For example:

```json
[
  {"name":"demo-running","vmm":{"rss_bytes":167772160,"cpu_time_ms":2350}},
  {"name":"demo-stopped","vmm":null}
]
```

The optional pair means process RSS (approximate resident host pages
converted to bytes, not unique/private memory) and cumulative process
user+system CPU time since that VMM process started, converted to
milliseconds from kernel clock ticks; not a CPU utilization percentage,
guest allocated/used memory, or individual container measurements.
A new process starts its own CPU-time counter. There is no background
sampling, history, performance/SLO claim, memory controller access,
or aggregate across the process's descendants.

The server snapshots at most 256 registered names; a larger or invalid
inventory returns HTTP 503 rather than partial output. Only a recorded
Running cell with a valid persisted process identity can be observed.
A single detached sampler takes bounded numeric procfs stat reads twice
through the same opened PID directory, checking persisted start ticks
and the host boot ID before/after, rejecting exited/zombie, malformed,
recycled or uncertain process identities. Durable cell name, creation time,
state, PID and identity are checked again after the sample. No command line, raw
process ID, boot ID or filesystem path is returned. Busy sampler, a
250ms caller deadline, missing/unavailable procfs, nonrunning or changed
cells yield null, not zero. The singleton remains occupied until an
actual probe exits even when the caller times out; no probe queue builds
up. The endpoint does not change daemon state, guest state, network,
process or host configuration.

The Russian web admin MikroVM view displays a separate VMM process
resource table, with explicit Неизвестно for unavailable values or an
unavailable observation message. Synthetic procfs and authenticated
API/CLI/browser fixtures test shape and refusal. The ordinary hosted KVM
fixture additionally requires authenticated positive RSS and nonnegative
cumulative CPU for its three real running cells, and null after stopping
one while its siblings remain observable; anonymous requests must fail.
These checks live outside timing windows and do not publish measured
values. Physical runtime acceptance is pending an actual hosted run.

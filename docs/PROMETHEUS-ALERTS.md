# Optional Prometheus alerts

IronCell provides authenticated metrics, not a bundled monitoring stack.
Use a separately operated Prometheus and Alertmanager to monitor production
nodes. The [example alert rules](../config/prometheus/ironcell-alerts.yml)
cover:

- scrape failures and missing required metrics;
- a failed persistence flag or recorded degraded cells;
- logical allocation approaching 90% or exceeding the configured limit,
  including positive usage under a zero limit (zero usage and zero limit
  intentionally does not alert);
- state-filesystem availability below 10 GiB or 10% and Linux memory
  availability below 10%;
- unavailable measured memory or filesystem telemetry;
- sustained management API server errors and slow responses, gated by traffic
  volume and available samples.

These thresholds are examples, not resource reservations or guaranteed safe
limits. Tune them for hardware, maintenance schedules and workload requirements.
An absent scrape target removed from Prometheus configuration cannot alert;
monitor configuration drift separately. Manual maintenance alone is not an
availability failure. Backup age, per-cell physical usage, CPU saturation,
I/O latency and off-node backup health are not measured by this rule pack.

## Management API warning conditions

The optional request alerts use [protected API middleware metrics](METRICS.md)
from newer IronCell daemons. They are per scrape target; they do not combine
nodes even if the `instance` strings coincide and custom target labels differ.
Neither rule treats a single failure or a low-traffic spike as a sustained
management API incident.

| Alert | Condition over preceding 5 minutes | Hold time |
| --- | --- | --- |
| `IronCellApiServerErrorsHigh` | More than 5% of completed responses are HTTP 5xx, at least 30 completed and at least 5 server errors | 5 minutes |
| `IronCellApiSlowResponsesHigh` | More than 10% of completed responses take over 5 seconds in middleware, at least 30 completed and at least 5 slow | 5 minutes |

Both are example `warning` thresholds. The volume gates use Prometheus
`increase()` estimates, and the ratios use `rate()`, so counter resets after
a daemon restart are handled rather than interpreted as a negative rate or
a large cumulative error count. Rates are calculated per counter before
removing only the fixed `class` or `le` metric label. The rule must remain
true at each evaluation for its entire hold time; a new sustained issue can
therefore take several minutes to fire. With a 30-second scrape interval,
scrapes alone ordinarily contribute about 10 completed requests per 5-minute
window, below the 30-request gate. High ratios on lower traffic remain visible
in the metrics but deliberately do not alert through these examples.

The slow-response rule calculates the fraction above the exact cumulative
5-second bucket, not an interpolated p95/p99. It accepts bucket labels
`le="5"` and `le="5.0"` for [Prometheus 2/3 compatibility](https://prometheus.io/docs/prometheus/latest/migration/); a mixed-format
range is suppressed until it contains only one bucket representation.
Latency includes authentication, policy checks, queueing and handler
execution through response creation, across all protected API responses.
It excludes network/TLS setup and response-body transmission. Normal VM
start/deploy operations can take longer than five seconds; tune the threshold
and hold time for your management traffic mix before treating this example
as an SLO. Planned maintenance alone does not fire either rule, but clients
continuing to make rejected 503 mutations during maintenance can cause a
real server-error alert.

Both conditions require `up == 1`, the relevant metric inputs to have the
same current scrape timestamp as `up` (the IronCell endpoint does not supply
its own timestamps), at least three samples of each counter in the range and
equal sample counts for numerator and denominator. Missing, stale, incompatible
or partially scraped inputs do **not** substitute a zero or an inferred
failure: the management API warning is suppressed rather than fabricated.
Earlier daemons without these optional metrics intentionally do not fire
these two rules. The existing scrape-unavailable and required-metric alerts
still apply, and a collector operator should separately verify that each
upgraded node exports the request counter and histogram families.

## Scrape example

Create a scoped viewer credential for the collector, store the bearer token
in a file readable only by the collector, and install the server CA or
explicitly trusted certificate. Do not copy the bootstrap/admin credential
to Prometheus, disable TLS verification or expose the management port publicly.

```yaml
rule_files:
  - /etc/prometheus/ironcell-alerts.yml

scrape_configs:
  - job_name: ironcell
    scheme: https
    metrics_path: /v1/metrics/prometheus
    scrape_interval: 30s
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/secrets/ironcell-viewer
    tls_config:
      ca_file: /etc/prometheus/secrets/ironcell-ca.pem
      # For an mTLS-enabled node, supply a trusted client certificate and key:
      # cert_file: /etc/prometheus/secrets/ironcell-client.pem
      # key_file: /etc/prometheus/secrets/ironcell-client-key.pem
    static_configs:
      - targets: ["ironcell.example.internal:9443"]
```

Replace the example host with the node's verified TLS identity and restrict
collector connectivity to the private management network. For multiple nodes
use independent viewer credentials where possible and configure each scrape
authentication separately. Prometheus requires unique job names; use a
relabel rule to normalize the target `job` label to `ironcell`, or adapt
the alert rules to match the job labels you assign.

Validate rules before deploying or reloading a collector:

```sh
cd config/prometheus
promtool check rules ironcell-alerts.yml
promtool test rules ironcell-alerts.test.yml
```

The included simulated time-series tests cover healthy/missing samples,
unreachable scrapes, degraded cells, low physical headroom and the zero-quota
edge case. Management API fixtures cover healthy and degraded ratios,
low traffic, short bursts, counter reset, missing/stale/partial inputs,
failed scrape, distinct target labels, and both/ambiguous histogram label
formats. Alert condition tests do not prove that notification delivery is
configured; test the actual Alertmanager receiver independently.

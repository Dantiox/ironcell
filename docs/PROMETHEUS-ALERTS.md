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
- unavailable measured memory or filesystem telemetry.

These thresholds are examples, not resource reservations or guaranteed safe
limits. Tune them for hardware, maintenance schedules and workload requirements.
An absent scrape target removed from Prometheus configuration cannot alert;
monitor configuration drift separately. Manual maintenance alone is not an
availability failure. Backup age, per-cell physical usage, CPU saturation,
I/O latency and off-node backup health are not measured by this rule pack.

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
edge case. Alert condition tests do not prove that notification delivery is
configured; test the actual Alertmanager receiver independently.

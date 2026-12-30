# Reproducible management API latency sampling

`scripts/benchmark-api.py` is a deliberately bounded, sequential read-only
sampler for the authenticated `GET /v1/status` and `GET /v1/metrics`
management API. It uses Python 3 (standard library) on Linux, and reports
machine-readable JSON instead of printing private node responses. It does
not issue credentials, modify node configuration, operate workloads, change
network settings, or act as a saturation/load generator.

## Running it

Use a short-lived scoped **viewer** bearer credential (see [API](API.md));
the script reads it only from `IRONCELL_TOKEN`. Do not put bearer tokens in
command arguments, URLs, shell history, reports or CI logs. For example,
in a trusted Bash session, read it without echoing:

```bash
read -rs IRONCELL_TOKEN
export IRONCELL_TOKEN
python3 scripts/benchmark-api.py --route status --samples 100 --warmup 5 > status-unix.json
python3 scripts/benchmark-api.py --route metrics --samples 100 --warmup 5 > metrics-unix.json
unset IRONCELL_TOKEN
```

The default socket is `/run/ironcell/api.sock`; use `--unix-socket` to
select another trusted local socket. Unix transport relies on the operator's
trusted local path and filesystem permissions. No unauthenticated route is
available to the sampler.

To measure a commissioned HTTPS management origin, use an independently
trusted server certificate/CA and a DNS name or IP address matching its
certificate:

```bash
python3 scripts/benchmark-api.py --https-url https://node.example:9443 \
  --ca-file /secure/path/management-ca.pem --route metrics \
  --samples 100 --warmup 5 > metrics-https.json
```

Set `IRONCELL_TOKEN` again before this command if you have unset it. For
HTTPS, omitting `--ca-file` uses the operating system's configured trust
store. Certificate chain and hostname/IP verification are mandatory; TLS
1.2 or newer is required. There is no insecure mode, implicit certificate
trust, HTTP downgrade, URL credential support, proxy routing or redirect
following. If the deployed IronCell node uses mTLS, supply both
`--client-cert /secure/path/client.pem` and
`--client-key /secure/path/client-key.pem` (matching unencrypted private key
accessible only to the operator; no interactive passphrase prompt).
Choose trusted regular local PEM files (each at most 4 MiB). The sampler
does not create keys, trust material or credentials and disables ambient TLS
session-key logging.

## Bounds and interpretation

| Option | Default | Permitted range |
| --- | ---: | ---: |
| `--samples` | 100 | 1–500 |
| `--warmup` | 5 | 0–20 |
| `--delay-ms` | 500 | 500–10000 |
| `--timeout-ms` | 3000 | 100–5000 |
| `--budget-seconds` | 180 | 1–600 |

All requests are serial, with a cooldown after each request including
warm-up, no retry and no alternate target. At the minimum delay this is
less than two request starts per second, but clients sharing the same
server/source may still consume its rate limit. Use a longer delay during
other management activity; do not lower server protections to run a
benchmark. The harness stops immediately on authentication/authorization
failure, HTTP 429, redirects or TLS errors, stops after any failed warm-up
or three consecutive measured failures, and stops when the wall budget is
exhausted. A per-request socket timeout and a Linux process alarm bound
the HTTP response (including a slow byte stream), capped by the remaining
run budget. OS-level blocking DNS resolution may delay alarm delivery;
prefer a trusted certificate with a numeric address SAN for experiments
requiring a tightly controlled network path. The budget starts after CLI
and TLS context setup. Responses must be HTTP 200, UTF-8 JSON with the
expected route structure, at most 128 KiB, and uncompressed.

Each successful measured sample times a **fresh connection through parsed
and validated JSON** using a monotonic clock. For HTTPS this includes DNS
lookup, TCP connect, TLS handshake, HTTP request, server processing and
the bounded response read/parse. For Unix sockets it includes Unix connect
instead of TCP/TLS. It excludes configured cooldowns, trust-context setup
and connection teardown. It is not server-side processing latency or
persistent-connection latency; Unix and HTTPS are different experiments.

The JSON report includes schema version, fixed route and transport, sample
configuration, elapsed seconds, attempted/successful/failed counts, fixed
error categories (including numeric HTTP statuses), completion state, stop
reason, and measured-success latency in milliseconds to three decimal
places (min, p50, p95, p99, max). Warm-up is counted separately and excluded
from percentiles. Percentiles use nearest rank: sorted successful
measurements at index `ceil(N × p / 100) - 1`. Failed measurements are
not in the latency distribution; inspect error counts alongside percentiles
and never compare a failed run as though all requests succeeded. Latency
is `null` if there are no successful measured samples. With a small
sample count, upper percentiles are often the maximum; use at least 100
successful samples for a minimally useful p99 and repeated runs for any
performance claim. Exit 0 means every requested warm-up and sample succeeded;
exit 1 produces a JSON report for errors or an incomplete budget-limited
run; exit 2 means invalid configuration, and exit 130 means interrupted.

The report intentionally excludes node address/socket path, identities,
resource details, bearer credentials, response bodies, TLS keys and raw
exception messages. Keep machine/run metadata separately, and share only
the information needed for comparisons. Treat reports as operational data
despite their minimization.

## Reproducible comparisons and remaining gates

For before/after runs, record the IronCell commit/image digest, exact
guest/node configuration and inventory state, bare metal vs nested KVM,
CPU/RAM/storage model, OS/kernel, network location and relevant resource
policy separately. Use the same route, TLS mode, client machine,
configuration, sample budget and idle/background-load conditions. Perform
multiple runs, retain complete reports, and state whether p99 relies on
few samples. Do not compare a local empty smoke-test daemon against a
deployed node as a product performance claim.

Fixture verification: `python3 -B scripts/test-api-benchmark.py`. This
tests the command as a subprocess against temporary Unix/HTTPS fixtures
(including verification failures and mTLS, with disposable keys when
OpenSSL is installed). It does not measure product hardware performance.

This is a first measurement tool for IC-12/14, not an accepted capacity
envelope. Server-side [management API telemetry](METRICS.md) is a separate
source with cumulative histogram buckets and process-lifetime counters.
Repeated fixed-hardware latency regressions, VMM-only boot timing, idle
memory/CPU per cell, sustained throughput and pressure/isolation under load
remain open. No RTO/RPO or installed-node performance claim follows from
running this sampler alone.

## KVM CI acceptance timings

The dedicated KVM workflow now records the existing real microVM workload
acceptance, not a synthetic workload substitute. On successful execution
and teardown, GitHub Actions uploads
`kvm-benchmark-attempt-<run_attempt>/report.json` (30-day retention).
The report is independently checked against the exact run ID, attempt,
source commit, pinned Cloud Hypervisor evidence and actual guest build
manifest before upload. Maximum report size is 32 KiB. It records
bounded runner OS/kernel, CPU and memory metadata, fixed workload conditions
and thirteen monotonic duration windows, without credentials, node addresses,
raw output or absolute clock values.

| Case | What the measured interval includes |
| --- | --- |
| Fresh stack | Four Podman workload requests/three cells from empty inventory, CLI/API return; paired verification through guest inventory, deliberate pause, HTTP/Redis/PostgreSQL and denied unpublished ingress. |
| Existing stopped disk | PostgreSQL cell start through API return; paired verification through readiness and retained query value. |
| Offline snapshot restore | Confirmed restore/checksum and disk I/O. |
| Restored stopped disk | PostgreSQL cell start through API return; paired verification through readiness and restored query value. |
| Running stack replay | Same manifest CLI/API result; paired verification through existing inventory, publications and retained DB value. |
| Store plan | Read-only authenticated empty-inventory preview and no-mutation checks. |
| Fresh store | Isolated NGINX preset deployment through API return; paired verification through actual HTTP over peer DNAT. |
| Store cleanup | Deletion through empty inventory and removal of the publication rule. |

All windows measure elapsed monotonic time at shell command/probe
boundaries, including client/sampling overhead, retries, assertions and
any deliberate waits within the selected window. API return is not external
readiness; paired windows share a start, so must not be added together.
Fresh inventory does not imply a cold registry or host page cache; an
existing disk does not imply a warm cache. Workload image tags are recorded
as requested, not their resolved digests, and registry/network/cache
conditions are uncontrolled. The Ubuntu runner is not an IronCell
installed-ISO appliance.

To validate a downloaded report, independently obtain the run metadata,
guest evidence, complete guest assets and matching source checkout, then
use the validator exactly as the workflow does:

~~~sh
python3 -B scripts/kvm-benchmark.py verify \
  --source-commit "$REVIEWED_SOURCE_COMMIT" \
  --run-id "$REVIEWED_RUN_ID" --run-attempt "$REVIEWED_RUN_ATTEMPT" \
  --guest-dir dist/guest --containerfile Containerfile \
  --report report.json
~~~

`python3 -B scripts/test-kvm-benchmark.py` covers the report contract and
failure paths with bounded synthetic fixtures. A passing fixture is not a
real KVM run. Each actual case contributes one observation, not an empirical
distribution, p95/p99, SLO or capacity claim. Retain complete reports
together with run outcomes, use multiple controlled repeated samples on
fixed hardware and measure idle and loaded resource consumption separately
before publishing comparative results.

### Recorded real KVM run (IC-14)

[GitHub Actions run 52816722550](https://github.com/Dantiox/ironcell/actions/runs/52816722550)
passed the real workload and cleanup gates for exact source commit
`89179dfa17dc9ab323ca10f25665e67aa0b3d19f`. Its independently validated
[timing artifact 18268284361](https://github.com/Dantiox/ironcell/actions/runs/52816722550/artifacts/18268284361)
contains the expected source SHA and all thirteen duration windows.
Elapsed seconds below are rounded to three decimal places; paired
intervals share the same starting event.

| Actual case | Command/API interval (s) | Through verification (s) |
| --- | ---: | ---: |
| Fresh four-workload stack / three cells | 36.844 | 43.407 |
| PostgreSQL existing stopped disk start | 1.941 | 2.057 |
| Offline snapshot restore/checksum | — | 28.240 |
| PostgreSQL restored disk start | 1.801 | 1.894 |
| Same running stack replay | 0.029 | 0.100 |
| Authenticated store plan / no mutation | — | 0.032 |
| Fresh isolated NGINX preset / peer DNAT HTTP | 7.058 | 7.091 |
| Store deletion and clean inventory/rules | — | 5.357 |

These are single real observations on the amd64 Ubuntu KVM CI runner,
not an installed IronCell ISO appliance or a measured capacity envelope.
Registry/network/pull and host page-cache conditions were uncontrolled.
The fresh-stack verified window includes the deliberate pause and
application probes; neither it nor the cell start windows isolate VMM
boot time. No percentile, throughput, saturation, production latency
SLO or cross-hardware performance claim follows from this report.

### Subsequent real KVM runs on the same source commit

Two successful runs used exact commit
`44a330202ce71b5bd29288e3176fbb002c9a2f39`, with attempt 1 in both
cases. The ordinary push run
[52821288626](https://github.com/Dantiox/ironcell/actions/runs/52821288626)
uploaded [artifact 18269652599](https://github.com/Dantiox/ironcell/actions/runs/52821288626/artifacts/18269652599).
The manual opt-in run
[52822454889](https://github.com/Dantiox/ironcell/actions/runs/52822454889)
uploaded [artifact 18270537703](https://github.com/Dantiox/ironcell/actions/runs/52822454889/artifacts/18270537703).
Both ZIP downloads matched their GitHub archive SHA-256 metadata, and the
reports match the exact run, attempt and source commit and contain all
thirteen ordinary timing windows:

| Archive | ZIP bytes | ZIP SHA-256 |
| --- | ---: | --- |
| 18269652599 | 2649 | `8b26de7ef1dc078e3297560c9b970487204f7d19c0505362752cada105f923c9` |
| 18270537703 | 2657 | `1434f913dfbf95ca1d4dc60a9860a76e7bfefee1e4a211810700fee4ae0b5717` |

| Ordinary case (elapsed seconds) | Push 52821288626 | Opt-in 52822454889 |
| --- | ---: | ---: |
| Fresh stack apply / verified | 23.409 / 29.864 | 21.003 / 27.524 |
| Existing stopped DB start / verified | 3.233 / 3.319 | 1.774 / 1.915 |
| Offline snapshot restore/checksum | 12.590 | 15.783 |
| Restored stopped DB start / verified | 3.202 / 3.275 | 1.811 / 1.922 |
| Running stack replay / verified | 0.019 / 0.067 | 0.031 / 0.103 |
| Store read-only plan verified | 0.027 | 0.040 |
| Isolated NGINX deploy / verified HTTP | 3.262 / 3.289 | 4.424 / 4.462 |
| Store teardown verified | 5.299 | 5.360 |

In the manual run the separate **Summarize opted-in candidate acceptance**
step also succeeded, establishing the dedicated held Uptime Kuma fixture
result for that exact SHA. It ran outside the ordinary timing windows
and the report was already written before that fixture. Neither ZIP
contains Uptime Kuma-specific timings, and the acceptance is not evidence
that the subsequently added shipping catalog endpoint/UI itself passed KVM.
See [candidate acceptance](STATEFUL-CATALOG-CANDIDATES.md).

Every number here and in the preceding 89179df run is a single observation
of its corresponding case. Runs share the workload contract but not
controlled registry pulls, network, caches or hardware conditions. Do not
interpret differences as an optimization speedup/regression, infer
percentiles from these three runs, or claim installed-node performance,
app-specific latency, throughput or capacity from them.

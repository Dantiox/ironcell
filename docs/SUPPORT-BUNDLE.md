# Redacted operator support artifact

The authenticated CLI exports a small point-in-time JSON report without
collecting raw files, starting commands on the node, or uploading anything.

```sh
# Use a Viewer credential or higher (local bootstrap is also supported).
# The CLI writes to stdout only; choose a protected destination yourself.
umask 077
ironcellctl support-bundle > ironcell-support.json
```

For remote nodes use the existing HTTPS/TLS pin and optional mTLS options.
The command always outputs JSON (including without `--json`). It calls only
`GET /v1/metrics` and `GET /v1/diagnostics`, with existing role enforcement.
The schema is versioned as `schema: 1` and contains:

- Client capture time in UTC, aggregate logical quotas and workload/forwarding
  counts, aggregate Linux host measurements, maintenance and persistence flags.
- The daemon's reported workload-readiness boolean and a fixed set of known
  diagnostic IDs with status values only. Missing known checks are reported
  as unknown. Unknown IDs and all summary text are omitted.
- Explicit omissions: identifiers, addresses, raw port assignments and paths;
  credentials and TLS material; raw diagnostic summaries and error bodies;
  configuration, environment, commands, logs and audit history; image,
  volume, filesystem and snapshot contents.

Unselected additions to the metrics API (including request instrumentation) are
ignored regardless of shape; fields included in support schema v1 still require
their declared types. The output includes no node or workload names, raw configuration fields,
token values, endpoint addresses, or arbitrary server text. Each API read is
bounded to 32 KiB including HTTP framing; the final JSON including newline is
bounded to 16 KiB. Metrics collection is limited to 10 seconds, and diagnostics
to 100 seconds because a first guest integrity check may hash the base image.
Authentication, malformed/oversized response, duplicate known diagnostic IDs,
or network failures produce a failed exit and no report. A failed readiness
check is still useful support data and does **not** make a successful
collection fail. The two observations are sequential, not an atomic snapshot.

This is minimized support data, not anonymous telemetry or a forensic archive.
Capacity, utilization, timestamps and status may still reveal operationally
sensitive facts. Review the report before sharing. The command creates no files
itself and never transmits the artifact to a third party. Shell redirection can
create an empty file on failed collection; check exit status before sharing.

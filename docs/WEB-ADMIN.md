# Optional web administration

IronCell provides an opt-in administrative interface served by the daemon
on its HTTPS management origin. The web interface uses the same REST API
and authorization rules as ironcellctl and the TUI; it does not create a
separate management endpoint or grant privileges that the supplied bearer
credential does not already have.

In the existing `[api]` section of `/etc/ironcell/config.toml`, enable the
remote listener and web UI:

```toml
[api]
listen_tcp = true
tcp_addr = "127.0.0.1:9443"
web_ui_enabled = true
```

Choose the appropriate management address for your deployment. After applying
the configuration using your established service-management workflow, open
`https://<management-address>:9443/admin/` in a browser on the same HTTPS
origin. Do not expose the interface to an untrusted network without your
deployment's independent management-network protections.

## Browser trust and authentication

- The browser must trust the TLS server certificate for the management
  hostname/IP address. Use a properly provisioned and trusted certificate;
  do not bypass certificate validation or browser security warnings.
- If the listener requires client certificates via the optional
  [mutual TLS configuration](MTLS.md), the browser must already be configured
  with a valid authorized client identity. mTLS authenticates the transport,
  not the bearer credential or its role.
- Supply an existing bearer credential through the web UI. The UI keeps
  authentication in the current page's memory, uses explicit Authorization
  headers, and makes same-origin requests. It does not use authentication
  cookies, browser credential storage or cross-origin (CORS) access.
- An issued scoped credential's token is returned only once. The UI displays
  it in the current ephemeral view with an explicit copy action; dismissal,
  refresh or leaving the view removes the reveal. Save it to an approved
  secure location before dismissing. Remember that your operating system
  clipboard is separate from application memory.
- Use the least privileged role required. Viewing maintenance status is a
  viewer operation; changing maintenance mode, viewing/revoking/issuing
  credentials, and reading and exporting audit pages require an admin credential.
  The API, not the web controls, enforces permissions.

The Maintenance view controls the existing durable admission freeze. Entering
maintenance does not stop healthy workloads; exiting can start deferred
recovery. Credentials have finite lifetimes (1 second to 30 days), and
revocation invalidates their bearer use. Audit filters apply only to the
current fetched page (10–200 events), not to unbounded server history. Newest
starts a fresh traversal; Older follows the node's opaque cursor. Expired
pages require restarting from Newest. Download page JSON explicitly saves
the entire current page including its continuation cursor, even when local
filters hide some records. Treat these exports as private operational data.
The node's bounded local audit log is not independently tamper-proof.


## Management views

- **Metrics:** logical allocation reservations and limits, aggregate workload/port state, persistence and maintenance, plus measured Linux load, memory availability and state-filesystem headroom. Host measurements are not per-cell utilization; missing samples are shown as Unknown. Aggregate API counters and histogram percentile bounds reset on daemon restart and do not measure VMM boot latency.
- **Diagnostics:** read-only workload preflight with pass/warn/fail/unknown results; not upgrade safety proof. Prepare and explicitly download a redacted support report with viewer access; it contains only fixed preflight statuses and allowlisted aggregate metrics, no logs, secrets or names. Review before sharing.
- **Overview:** node status, cell and workload counts, host checks, and management endpoint information.
- **Cells:** list resources; create, start, stop and delete cells. The daemon enforces allocation limits and safe lifecycle state. Pending deployment recovery is shown separately, with explicit administrative deletion only.
- **Containers:** deploy using the existing placement policy, inspect workload state, view logs, stop and delete workloads; only supported request fields are shown. Recorded vCPU demand is displayed; legacy unknown demand is never treated as zero.
- **Ports:** inspect published mappings and their active state. Port publication is associated with workload deployment.
- **Snapshots:** list and create offline snapshots of stopped cells, and restore an existing snapshot to the same cell after explicit confirmation, or explicitly delete a named snapshot without touching the live disk/recovery copy. See [snapshot limitations](SNAPSHOTS.md).
- **Maintenance, Credentials, Audit:** the management operations described above.

The console is an additional client, not a new orchestration service. It does
not implement interactive shells, live migrations, off-node backup, cluster
management, or per-project authorization. Use the same operational limits as
the API and keep valuable data backed up off-node.


## Verification

The CI smoke checks the bundled HTTPS assets with strict TLS validation,
CSP and cache headers, role enforcement, disabled-by-default behavior, and
mTLS denial without a valid certificate. It also starts a disposable Chromium
instance in an isolated network namespace and exercises browser sign-in,
viewer denial, maintenance changes, navigation, cell deletion/cancellation,
one-time credentials, audit role denial, page traversal, actual JSON download, mobile layout and reload logout. The
existing KVM workflow separately verifies actual VMM and workload operations.

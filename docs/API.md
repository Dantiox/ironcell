# IronCell REST API (`v1`)

All management interfaces (`ironcellctl`, `ironcell-tui`, and remote host clients) communicate exclusively through this API.

- **Local socket:** `unix:///run/ironcell/api.sock` (mode `0660`)
- **Remote HTTPS (explicitly enabled during commissioning):** `https://<host>:9443` (TLS 1.2/1.3 via `rustls`, non-standard port `9443`)

## Authentication & Transport Security

1. **TLS:** When HTTPS is enabled, `ironcelld` generates a self-signed ECDSA P-256 certificate (`/etc/ironcell/tls/cert.pem`, key `0600`) and writes its SHA-256 fingerprint to `/run/ironcell/api.info`.
   - Remote clients verify either a trusted CA (`--ca-cert`) or the pinned SHA-256 fingerprint (`--tls-pin`).
2. **Bearer Token:** Every endpoint except `GET /v1/health` requires:
   ```http
   Authorization: Bearer ic_<64-hex-chars>
   ```
   - The bootstrap/rotated administrator token is stored only as a **SHA-256 hash** in `/etc/ironcell/auth/token.sha256` (`0600`). Scoped credentials use the same bearer format and only digests plus metadata are stored in `state_dir/credentials.json` (`0600`, default `/var/lib/ironcell`).
   - Verification uses constant-time comparison (`subtle::ConstantTimeEq`).
   - On initial boot only, the plaintext administrator token is written once to `/etc/ironcell/auth/bootstrap-token` (`0600`). Rotate it with `POST /v1/auth/rotate` (`ironcellctl token rotate`) to remove the bootstrap file and invalidate the previous administrator token. This does **not** revoke separately issued scoped credentials.
   - Scoped bearer credentials each have a UUID, label, node-wide role and explicit expiry (1 second to 30 days). Administrator-only API endpoints issue, list and revoke them. A supplied bearer retains its scope over either HTTPS or Unix socket. With the optional `auth.trust_unix_socket` setting, a request without an Authorization header uses the local administrator bypass instead.
3. **Abuse Controls:** Per-source-IP rate limit on TCP (`api.rate_limit_per_min`, default `180/min`) and body size cap (`api.max_body_bytes`, default `1 MiB`). The source table is bounded and remote connections are limited (default 128), with a 10-second TLS handshake deadline.

## Endpoints

| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/v1/health` | Public | Liveness check (`{"status":"ok","version":"..."}`). |
| `GET` | `/v1/status` | Viewer | Node summary, uptime, TLS fingerprint, KVM & QEMU-free checks. |
| `GET` | `/v1/metrics` | Viewer | Aggregate logical node allocations, capacity limits, workload totals, measured Linux host load/memory/filesystem availability, maintenance/persistence status; see [metrics](METRICS.md). |
| `GET` | `/v1/metrics/prometheus` | Viewer | Prometheus text-format aggregate gauges, no public scrape endpoint. |
| `GET` | `/v1/diagnostics` | Viewer | Read-only workload preflight checks with pass/warn/fail/unknown results; see [diagnostics](DIAGNOSTICS.md). |
| `GET` | `/v1/maintenance` | Viewer | Inspect the durable admission freeze and deferred recovery status. |
| `POST` | `/v1/maintenance` | Admin | Enable or disable maintenance with `{"enabled":true/false}`. See [maintenance workflow](MAINTENANCE.md). |
| `GET` | `/v1/cells` | Viewer | List all Cloud Hypervisor microVM cells. |
| `POST` | `/v1/cells` | Operator | Create and boot a new microVM cell. |
| `POST` | `/v1/cells/{name}/start` | Operator | Start an existing stopped/degraded cell. |
| `POST` | `/v1/cells/{name}/stop` | Operator | Gracefully stop a running cell. |
| `DELETE` | `/v1/cells/{name}` | Admin | Stop cell, remove nftables rules, delete VM disk and containers. |
| `GET` | `/v1/cells/{name}/snapshots` | Admin | List local named snapshots (including by known deleted cell name). |
| `POST` | `/v1/cells/{name}/snapshots/{snapshot}` | Admin | Create a same-cell offline snapshot, honoring configured retention caps (`201`). |
| `POST` | `/v1/cells/{name}/snapshots/{snapshot}/restore` | Admin | Verify and restore the stopped cell's disk; retain previous disk. |
| `DELETE` | `/v1/cells/{name}/snapshots/{snapshot}` | Admin | Explicitly remove only the named snapshot (`204`), not the active disk or recovery copy. See [snapshots](SNAPSHOTS.md). |
| `GET` | `/v1/containers` | Viewer | List deployed containers and their placement explanation. |
| `POST` | `/v1/containers` | Operator | Deploy a single container (triggers auto-placement + VM boot + DNAT). |
| `POST` | `/v1/containers/plan` | Operator | Read-only registered stack preview, no reservation or guest contact; see [stack preflight](STACK-PREFLIGHT.md). |
| `POST` | `/v1/containers/apply` | Operator | Apply the exact reviewed `plan_digest` and typed manifest under the mutation lock; no unguarded fallback; see [checked stack apply](STACK-CHECKED-APPLY.md). |
| `POST` | `/v1/containers/batch` | Operator | Legacy unguarded batch of containers (`{"containers": [...]}`). |
| `POST` | `/v1/containers/{name}/stop` | Operator | Stop container inside its microVM. |
| `DELETE` | `/v1/containers/{name}` | Admin | Remove container and tear down its nftables rules. |
| `GET` | `/v1/containers/{name}/logs` | Operator | Tail last 200 log lines from the guest container. |
| `GET` | `/v1/ports` | Viewer | List active/pending automatic `nftables` DNAT port-forwarding rules. |
| `GET` | `/v1/audit?limit=50` | Admin | Return recent structured audit events across retained rotations (newest appended first, 1–500); see [audit retention/privacy](AUDIT.md). |
| `GET` | `/v1/audit/page?limit=100&before=<cursor>` | Admin | Bounded newest-first operation history/export page (`events`, nullable `next_cursor`; omit `before` for first page; 1–200 events). Cursor expiry returns 410, unsafe storage/scan limit 503. |
| `POST` | `/v1/auth/rotate` | Admin | Generate new 256-bit token, invalidate previous token, delete bootstrap file. |
| `POST` | `/v1/auth/credentials` | Admin | Issue one finite-lived bearer credential. Returns the plaintext token once (`201`). |
| `GET` | `/v1/auth/credentials` | Admin | List credential metadata and expiry, never tokens or hashes. |
| `DELETE` | `/v1/auth/credentials/{id}` | Admin | Revoke a scoped credential permanently (`204`). |

Roles include lower-role permissions: Viewer may inspect node/cell/container/port inventory; Operator may also deploy and start/stop workloads and read container logs; Admin may additionally delete workloads, inspect audit events and manage credentials. Health remains public. Authenticated requests without the required role return `403`. Missing, revoked or expired bearer credentials return `401`. These roles are **node-wide**, not per-project or personal user accounts.

## Issue and revoke scoped credentials

In a trusted local administrator shell, set `IRONCELL_TOKEN` to an administrator token without putting the secret in shell history. Keep returned bearer tokens in a secret store; do not capture them in logs. The following examples keep the Authorization header out of curl's argument list:

```bash
# Create a viewer valid for one day; store the returned token securely.
printf 'Authorization: Bearer %s\n' "$IRONCELL_TOKEN" |
  curl --unix-socket /run/ironcell/api.sock --header @- \
    -H 'Content-Type: application/json' \
    --data '{"label":"inventory-service","role":"viewer","ttl_seconds":86400}' \
    http://localhost/v1/auth/credentials

# List metadata: use the returned credential.id to revoke precisely one token.
printf 'Authorization: Bearer %s\n' "$IRONCELL_TOKEN" |
  curl --unix-socket /run/ironcell/api.sock --header @- \
    http://localhost/v1/auth/credentials

printf 'Authorization: Bearer %s\n' "$IRONCELL_TOKEN" |
  curl --unix-socket /run/ironcell/api.sock --header @- -X DELETE \
    "http://localhost/v1/auth/credentials/${CREDENTIAL_ID}"
```

Allowed roles are `viewer`, `operator`, and `admin`; labels accept 1-64 ASCII letters, digits or `._-`. A maximum of 256 active credentials is enforced; issuing a credential prunes expired records. Keep the supervised local administrator token for recovery. A scoped admin has full node authority, including issuing other admin credentials; grant it sparingly. Revocation is durable, and queued mutations recheck auth after acquiring the mutation lock. Requests already executing may finish. Expiry depends on the host's trusted UTC clock. If credential persistence fails, scoped authentication and further mutations are disabled until operator recovery; a malformed store prevents startup.

## Examples (`curl`)

```bash
# Health (no token)
curl -sk https://127.0.0.1:9443/v1/health

# Status (with certificate pinning)
curl --pinnedpubkey sha256//<BASE64_SPKI> \
  -H "Authorization: Bearer $IRONCELL_TOKEN" \
  https://127.0.0.1:9443/v1/status

# Deploy a container with auto-placement and automatic port forward
curl -sk \
  -H "Authorization: Bearer $IRONCELL_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "hello-web",
    "image": "docker.io/library/nginx:alpine",
    "stack": "frontend",
    "cap_add": ["CHOWN", "SETUID", "SETGID", "FOWNER"],
    "placement": "auto",
    "memory_mib": 128,
    "ports": [{"host_port": 8080, "container_port": 80, "protocol": "tcp"}]
  }' \
  https://127.0.0.1:9443/v1/containers
```

> Prefer `--cacert /path/to/cert.pem` or `ironcellctl --tls-pin <SHA256>` over `-k` outside quick local smoke tests.

## Deployment results and retries

A failed VM boot returns HTTP 503. The cell remains visible for diagnosis and can be stopped and started again. A guest runtime failure returns HTTP 502. Neither failure registers a new container or installs port forwards. Batch requests report failures per item in `errors`. Check `deployed[].last_error` for partial networking failures. The CLI exits with a nonzero status in either case.

Container names must be unique. Delete an existing container before reusing its name. TCP port 9444 (or the configured guest agent port) is reserved. The guest publishes the host port and maps it to the container port, so two containers in one VM can both serve port 80 on distinct host ports. The API rejects `host_network`, `devices` and `volumes` until the guest supports them.

## Local verification

Run `cargo build --workspace --locked` and `python3 scripts/smoke-api.py`. The test uses temporary state, loopback HTTPS and a Unix socket. It substitutes recording scripts for systemctl and Podman and hides the VMM and host networking tools. Boot and packet forwarding require a separate KVM test.


## Container startup

Use `user` (CLI `--user`) to select an account inside the image. The PostgreSQL example runs as `postgres`. For entrypoints that initialize directories and then switch accounts, `cap_add` accepts a list drawn from `CHOWN`, `SETUID`, `SETGID`, and `FOWNER`. Omit this list unless your image needs it. The CLI accepts `--cap-add CHOWN,SETUID,SETGID,FOWNER`.

After a detached launch the guest checks Podman state once, after 500 ms. This catches immediate exits. A successful response does not guarantee application readiness or monitor later exits. Use the application's own health check before sending traffic.

## KVM integration

The `IronCell KVM integration` workflow uses a disposable Ubuntu amd64 host, the project guest builder, and the same pinned Cloud Hypervisor binary as the image. It uses a network namespace as an external client. The test publishes the second nginx and Redis ports and explicitly keeps Redis in the shared pool, since publishing its port would raise its isolation score. It checks SQL, Redis, HTTP, an immediate startup failure, and teardown. It does not exercise Anaconda, the installed secureblue host policy, or reboot recovery. Do not run the runner provisioning script on an existing host.

The `ironcellctl support-bundle` command projects existing authenticated metrics and diagnostics into a bounded, minimized [operator support artifact](SUPPORT-BUNDLE.md). It adds no API route or workload mutation.

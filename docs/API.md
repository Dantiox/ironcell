# IronCell REST API (`v1`)

All management interfaces (`ironcellctl`, `ironcell-tui`, and remote host clients) communicate exclusively through this API.

- **Local socket:** `unix:///run/ironcell/api.sock` (mode `0660`)
- **Remote HTTPS:** `https://<host>:9443` (TLS 1.2/1.3 via `rustls`, non-standard port `9443`)

## Authentication & Transport Security

1. **TLS:** On first boot, `ironcelld` generates a self-signed ECDSA P-256 certificate (`/etc/ironcell/tls/cert.pem`, key `0600`) and writes its SHA-256 fingerprint to `/run/ironcell/api.info`.
   - Remote clients verify either a trusted CA (`--ca-cert`) or the pinned SHA-256 fingerprint (`--tls-pin`).
2. **Bearer Token:** Every endpoint except `GET /v1/health` requires:
   ```http
   Authorization: Bearer ic_<64-hex-chars>
   ```
   - Only the **SHA-256 hash** is stored in `/etc/ironcell/auth/token.sha256` (`0600`).
   - Verification uses constant-time comparison (`subtle::ConstantTimeEq`).
   - On initial boot only, the plaintext token is written once to `/etc/ironcell/auth/bootstrap-token` (`0600`). Rotate it with `POST /v1/auth/rotate` (`ironcellctl token rotate`) to remove the bootstrap file and invalidate the initial token.
3. **Abuse Controls:** Per-source-IP rate limit on TCP (`api.rate_limit_per_min`, default `180/min`) and body size cap (`api.max_body_bytes`, default `1 MiB`).

## Endpoints

| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/v1/health` | Public | Liveness check (`{"status":"ok","version":"..."}`). |
| `GET` | `/v1/status` | Bearer | Node summary, uptime, TLS fingerprint, KVM & QEMU-free checks. |
| `GET` | `/v1/cells` | Bearer | List all Cloud Hypervisor microVM cells. |
| `POST` | `/v1/cells` | Bearer | Create and boot a new microVM cell. |
| `POST` | `/v1/cells/{name}/start` | Bearer | Start an existing stopped/degraded cell. |
| `POST` | `/v1/cells/{name}/stop` | Bearer | Gracefully stop a running cell. |
| `DELETE` | `/v1/cells/{name}` | Bearer | Stop cell, remove nftables rules, delete VM disk and containers. |
| `GET` | `/v1/containers` | Bearer | List deployed containers and their placement explanation. |
| `POST` | `/v1/containers` | Bearer | Deploy a single container (triggers auto-placement + VM boot + DNAT). |
| `POST` | `/v1/containers/batch` | Bearer | Deploy a batch of containers (`{"containers": [...]}`). |
| `POST` | `/v1/containers/{name}/stop` | Bearer | Stop container inside its microVM. |
| `DELETE` | `/v1/containers/{name}` | Bearer | Remove container and tear down its nftables rules. |
| `GET` | `/v1/containers/{name}/logs` | Bearer | Tail last 200 log lines from the guest container. |
| `GET` | `/v1/ports` | Bearer | List active/pending automatic `nftables` DNAT port-forwarding rules. |
| `GET` | `/v1/audit?limit=50` | Bearer | Return recent NIST-style JSONL audit events (newest first). |
| `POST` | `/v1/auth/rotate` | Bearer | Generate new 256-bit token, invalidate previous token, delete bootstrap file. |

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

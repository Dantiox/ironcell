# IronCell Architecture

```text
Remote Host (ironcell-tui / ironcellctl / curl)
          │
          │ HTTPS :9443 (TLS + Bearer SHA-256 + Rate Limit)
          ▼
┌──────────────────────────────────────────────────────────┐
│  IronCell Host OS (secureblue IoT — NO QEMU installed)   │
│                                                          │
│  ironcelld (Rust) ────► /var/log/ironcell/audit.jsonl    │
│     │        │                                           │
│     │        ├──► Auto-Placement Engine (ironcell-core)  │
│     │        └──► nftables (`table inet ironcell` DNAT)  │
│     │                                                    │
│     ├──► bridge irbr0 (10.77.0.1/24) + per-VM TAP        │
│     │                                                    │
│     ├──► Cloud Hypervisor microVM: shared-1 (10.77.0.10) │
│     │       └── ironcell-guestd (:9444) ──► podman       │
│     │                                                    │
│     ├──► Cloud Hypervisor microVM: stack-frontend        │
│     │       └── ironcell-guestd (:9444) ──► podman       │
│     │                                                    │
│     └──► Cloud Hypervisor microVM: iso-db                │
│             └── ironcell-guestd (:9444) ──► podman       │
└──────────────────────────────────────────────────────────┘
```

## Components

1. **`ironcell-core`** — shared configuration schema, input validation (anti-traversal & anti-injection), token hashing/constant-time verification, NIST audit schema, and deterministic auto-placement engine.
2. **`ironcell-client`** — minimal async HTTP/1.1 client supporting Unix sockets and `rustls` TLS with explicit CA or SHA-256 certificate pinning.
3. **`ironcelld`** — host orchestrator managing TLS, auth, rate limiting, audit logging, bridge/TAP/`nftables` networking, and Cloud Hypervisor microVM lifecycles.
4. **`ironcell-guestd`** — tiny Rust daemon inside every microVM that receives per-VM bearer-authenticated requests on the private bridge (`10.77.0.x:9444`) and runs `podman` strictly via argv (`--cap-drop=ALL`, `--security-opt=no-new-privileges`, no implicit capability grants; image USER may still be UID 0).
5. **`ironcellctl`** & **`ironcell-tui`** — API-only administration tools (local or remote over `:9443`).
6. **`ironcell-setup`** — guided first-boot setup wizard (`archinstall`-style) supporting both interactive prompts and `--import <config.toml>`.

## Automatic MicroVM Placement (`placement = "auto"`)

Each container receives a transparent `risk_score` and decision explanation:

- `privileged`: `+60`
- `sensitive`: `+50`
- `host_network`: `+45`
- `devices`: `+45`
- sensitive volume mounts (`:/etc`, `:/var`, `:/run`): `+40`
- stateful/database/secret image heuristic (`postgres`, `mariadb`, `mysql`, `redis`, `vault`, `db`): `+30`
- low port (`< 1024`): `+15`
- published port: `+10`

Decision order:
1. Admission policy precedes placement: unsupported requests fail, and required isolation cannot be overridden by shared or named placement. Named targets must be compatible isolated cells. A sensitive workload is always isolated.
2. Within admitted requests, explicit placement is honored.
3. If `risk_score >= placement.isolate_risk_threshold` (default `40`) → dedicated `iso-<name>` microVM.
4. If `memory_mib >= placement.isolate_memory_threshold_mib` (default `512`) → dedicated `iso-<name>` microVM.
5. If `stack` is set → grouped into `stack-<stack>` microVM.
6. Otherwise → packed into an existing `shared-N` microVM with free RAM and container slots (or creates `shared-(N+1)`).

## QEMU-Free Enforcement

- The `Containerfile` checks both `rpm -qa` and `PATH` and **aborts the build** if `qemu*` or `libvirt-daemon-driver-qemu` appears.
- `ironcelld` reports `checks.qemu_absent` live via `/v1/status` and `ironcell-tui`.
- Only `cloud-hypervisor-static` (`v55.0`), `ch-remote-static`, `hypervisor-fw`, and `CLOUDHV.fd` are shipped — all SHA-256 verified during build.

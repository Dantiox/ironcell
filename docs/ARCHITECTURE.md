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
- managed persistent volume claims: `+40`
- stateful/database/secret image heuristic (`postgres`, `mariadb`, `mysql`, `redis`, `vault`, `db`): `+30`
- low port (`< 1024`): `+15`
- published port: `+10`

Decision order:
1. Admission policy precedes placement: unsupported requests fail. Required isolation cannot be overridden by shared or named placement. A sensitive workload is always isolated.
2. Direct Auto always selects a dedicated `iso-<name>`, including requests that supply stack metadata.
3. Only a checked stack plan/apply can use Auto with explicit stack affinity to group into `stack-<stack>`. A request must have an explicit nonzero numeric UID:GID, no added capabilities, environment values, volume claims or sensitivity, and remain below the configured risk and memory limits.
4. Explicit Shared or a named shared/stack target must satisfy the same eligibility and existing-cell checks. Explicitly isolated requests remain dedicated. Named placement cannot be used to bypass required isolation or capability exceptions.
5. The remaining admitted workloads stay isolated; lowering the risk or memory heuristic does not turn a direct Auto request into a shared workload.

New guest runs also verify the locally selected immutable image configuration. An image-declared VOLUME must match an explicit owner-scoped claim exactly; implicit anonymous image mounts are disabled. This is new-run admission and runtime corroboration, not retroactive attestation of existing containers or proof that application code is trustworthy.

## QEMU-Free Enforcement

- The `Containerfile` checks both `rpm -qa` and `PATH` and **aborts the build** if `qemu*` or `libvirt-daemon-driver-qemu` appears.
- `ironcelld` reports `checks.qemu_absent` live via `/v1/status` and `ironcell-tui`.
- Only `cloud-hypervisor-static` (`v55.0`), `ch-remote-static`, `hypervisor-fw`, and `CLOUDHV.fd` are shipped — all SHA-256 verified during build.

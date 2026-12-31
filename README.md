# IronCell OS (`beta`)

**Hardened, QEMU-free hypervisor operating system** built on top of [`secureblue` IoT](https://secureblue.dev/), using **Cloud Hypervisor** (`rust-vmm`) for KVM microVMs, **Podman** for containers, an **auto-placement scheduler** that provisions microVMs automatically for container workloads, a **NIST-aligned TLS REST API**, and a **TUI admin panel** (`ratatui`) that operates strictly over that API.

> **Status:** `0.1.0-beta.1` — Home lab preview for fresh amd64 installs. Read [the beta notes](docs/BETA.md) and [Secure Boot enrollment](docs/SECUREBOOT.md) first. Use disposable workloads and keep separate backups.

## Key Properties

- **Base OS:** `ghcr.io/secureblue/iot-main-hardened:latest` (Fedora IoT + `secureblue` hardening preserved: SELinux enforcing, `hardened_malloc`, hardened sysctls).
- **Cloud Hypervisor only:** CI rejects QEMU system emulators, qemu-kvm, qemu-img and the libvirt QEMU driver. The base may include ancillary qemu-tools.
- **VMM:** Static `cloud-hypervisor` `v55.0` (SHA-256 verified) + `ch-remote` + `rust-hypervisor-firmware` `0.5.0` + `CLOUDHV.fd` (`ch-97eeb7b09`).
- **Isolated-by-default Podman microVMs:** Direct deployments with `placement = "auto"` receive a dedicated `iso-<name>` microVM, even when stack metadata is supplied.
  - A reviewed TOML stack (`ironcellctl stack <file> --plan`, then `--apply-plan DIGEST`) can intentionally group eligible workloads into `stack-<name>`: explicit nonzero numeric UID:GID, no added capabilities, environment values, volume claims or sensitivity, and within risk/resource limits.
  - Explicit shared placement or a named shared/stack cell is also constrained by those eligibility and existing-cell rules; capability exceptions require dedicated isolation.
  - Privileged mode, host networking and devices remain rejected. Dedicated isolated workloads can request bounded guest-local named volumes; no host mounts or cross-cell storage. Every image-declared volume must match an explicit managed claim for new deployments. See [named volume scope](docs/VOLUMES.md). The first named volume persists a schema v2-or-later downgrade fence; managed OS staging/rollback is blocked until signed target schema compatibility can be established.
  - Every successfully published port is automatically mapped via `nftables` DNAT (`table inet ironcell`).
- **API-first management:**
  - Local Unix socket: `unix:///run/ironcell/api.sock` (`0660`).
  - Remote HTTPS API (opt-in): non-standard port **`:9443`** with auto-generated TLS cert (SHA-256 fingerprint pinning supported), 256-bit CSPRNG Bearer token (stored as SHA-256 hash, verified in constant time), per-IP rate limiting, request body limits, and JSONL audit logs. The development branch adds individually scoped viewer/operator/admin credentials.
  - `ironcell-tui` and `ironcellctl` talk **strictly** to the REST API — the same TUI works inside the VM and remotely from your host.
  - The development branch also includes a bundled, optional HTTPS web administration console at `/admin/`: cell and container lifecycle, published ports, snapshots, maintenance, scoped credentials, and audit. Disabled by default; see [web administration](docs/WEB-ADMIN.md).
- **License:** [AGPL-3.0-only](LICENSE).

## Documentation

- [docs/INSTALL.md](docs/INSTALL.md) — **start here:** downloading the ISO, running it in a VM (with nested KVM & port `9443` forwarding), interactive vs. declarative installation, `ironcell-setup` wizard, and complete `config.toml` reference.
- [docs/API.md](docs/API.md) — REST JSON API endpoints, authentication, certificate pinning, `curl` examples, and remote `ironcell-tui` connection.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — component architecture, auto-placement scoring rules, networking/DNAT, guest agent, and QEMU-free gate.
- [docs/SECURITY.md](docs/SECURITY.md) — threat model, NIST SP 800-53 / 800-190 / 800-207 mapping, token rotation, and beta limitations.
- [docs/ROADMAP.md](docs/ROADMAP.md) — prioritized engineering milestones, upstream design references, and acceptance gates.
- [docs/MANAGEMENT-CLI.md](docs/MANAGEMENT-CLI.md) — scoped credentials, maintenance, and offline snapshot commands.
- [docs/CAPACITY.md](docs/CAPACITY.md) — node allocation budgets.
- [docs/MAINTENANCE.md](docs/MAINTENANCE.md) — admission freeze and deferred recovery.
- [docs/SNAPSHOTS.md](docs/SNAPSHOTS.md) — offline same-cell disk snapshots.
- [docs/AUDIT.md](docs/AUDIT.md) — bounded local audit retention and privacy.
- [docs/MTLS.md](docs/MTLS.md) — optional management client-certificate authentication.
- [docs/WEB-ADMIN.md](docs/WEB-ADMIN.md) — optional HTTPS management console.
- [docs/METRICS.md](docs/METRICS.md) — authenticated logical allocations, measured Linux host metrics and Prometheus gauges.
- [docs/PROMETHEUS-ALERTS.md](docs/PROMETHEUS-ALERTS.md) — optional collector configuration and example alert rules.
- [docs/DIAGNOSTICS.md](docs/DIAGNOSTICS.md) — read-only node preflight checks.
- [docs/RELEASE-INTEGRITY.md](docs/RELEASE-INTEGRITY.md) — strict ISO bundle verification with optional independently trusted digest.
- [docs/INSTALL-ACCEPTANCE.md](docs/INSTALL-ACCEPTANCE.md) — guarded evidence runner for a freshly installed disposable node.

## Quick Start (after installing the ISO)

```bash
# 1. Guided first-boot setup wizard (archinstall-style)
run0 ironcell-setup

# 2. Check node health, KVM, and QEMU-free verification
run0 ironcellctl status

# 3. Inspect TLS SHA-256 fingerprint and bootstrap API token
run0 ironcellctl token info

# 4. Open TUI admin panel (uses the REST API)
run0 ironcell-tui

# 5. Preview a stack and review the returned plan_digest
run0 ironcellctl stack /usr/share/doc/ironcell/stack.example.toml --plan
# Apply only after review, replacing DIGEST with the exact returned value
run0 ironcellctl stack /usr/share/doc/ironcell/stack.example.toml --apply-plan DIGEST
```

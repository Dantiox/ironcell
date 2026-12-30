# IronCell OS (`alpha`)

**Hardened, QEMU-free hypervisor operating system** built on top of [`secureblue` IoT](https://secureblue.dev/), using **Cloud Hypervisor** (`rust-vmm`) for KVM microVMs, **Podman** for containers, an **auto-placement scheduler** that provisions microVMs automatically for container workloads, a **NIST-aligned TLS REST API**, and a **TUI admin panel** (`ratatui`) that operates strictly over that API.

> **Status:** `0.1.0-alpha.1` — experimental proof of concept aimed at booting a real `amd64` installer ISO, validating QEMU-free microVM orchestration, and testing remote API/TUI control.

## Key Properties

- **Base OS:** `ghcr.io/secureblue/iot-main-hardened:latest` (Fedora IoT + `secureblue` hardening preserved: SELinux enforcing, `hardened_malloc`, hardened sysctls).
- **Strictly NO QEMU:** CI fails the build if any `qemu*` / `libvirt-daemon-driver-qemu` RPM or `qemu-system-*` binary exists in the image.
- **VMM:** Static `cloud-hypervisor` `v55.0` (SHA-256 verified) + `ch-remote` + `rust-hypervisor-firmware` `0.5.0` + `CLOUDHV.fd` (`ch-97eeb7b09`).
- **Auto-placed Podman microVMs:** Deploy one container or a batch TOML stack (`ironcellctl stack <file>`) with `placement = "auto"`:
  - Low-risk containers are packed into a shared microVM (`shared-1`, rolling over to `shared-2` when capacity is reached).
  - Containers declaring the same `stack` are grouped into a dedicated `stack-<name>` microVM.
  - Sensitive/high-memory/high-risk database workloads are automatically isolated into their own `iso-<name>` microVM.
  - Privileged mode, host networking, devices and volume claims are rejected until explicit policy/enforcement is available.
  - Every successfully published port is automatically mapped via `nftables` DNAT (`table inet ironcell`).
- **API-first management (no web UI in alpha):**
  - Local Unix socket: `unix:///run/ironcell/api.sock` (`0660`).
  - Remote HTTPS API (opt-in): non-standard port **`:9443`** with auto-generated TLS cert (SHA-256 fingerprint pinning supported), 256-bit CSPRNG Bearer token (stored as SHA-256 hash, verified in constant time), per-IP rate limiting, request body limits, and append-only JSONL audit logs.
  - `ironcell-tui` and `ironcellctl` talk **strictly** to the REST API — the same TUI works inside the VM and remotely from your host.
- **License:** [AGPL-3.0-only](LICENSE).

## Documentation

- [docs/INSTALL.md](docs/INSTALL.md) — **start here:** downloading the ISO, running it in a VM (with nested KVM & port `9443` forwarding), interactive vs. declarative installation, `ironcell-setup` wizard, and complete `config.toml` reference.
- [docs/API.md](docs/API.md) — REST JSON API endpoints, authentication, certificate pinning, `curl` examples, and remote `ironcell-tui` connection.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — component architecture, auto-placement scoring rules, networking/DNAT, guest agent, and QEMU-free gate.
- [docs/SECURITY.md](docs/SECURITY.md) — threat model, NIST SP 800-53 / 800-190 / 800-207 mapping, token rotation, and alpha limitations.
- [docs/ROADMAP.md](docs/ROADMAP.md) — prioritized engineering milestones, upstream design references, and acceptance gates.

## Quick Start (after installing the ISO)

```bash
# 1. Guided first-boot setup wizard (archinstall-style)
sudo ironcell-setup

# 2. Check node health, KVM, and QEMU-free verification
sudo ironcellctl status

# 3. Inspect TLS SHA-256 fingerprint and bootstrap API token
sudo ironcellctl token info

# 4. Open TUI admin panel (uses the REST API)
sudo ironcell-tui

# 5. Deploy a batch of Podman containers (auto-creates microVMs & port forwards)
sudo ironcellctl stack /usr/share/doc/ironcell/stack.example.toml
```

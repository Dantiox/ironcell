# IronCell Security Model & NIST Alignment (Beta)

IronCell inherits **`secureblue` IoT** hardening (SELinux enforcing, `hardened_malloc`, reduced attack surface, hardened sysctls) and layers basic controls mapped to NIST SP 800-53, SP 800-190 (Container Security), and SP 800-207 (Zero Trust) as an architectural foundation for future hardening.

## Control Mapping (Beta Baseline)

| Area | Control Reference | Current Implementation |
|---|---|---|
| Hardware isolation | NIST SP 800-190 (4.3, 4.5) | Container workloads run inside KVM microVMs via `cloud-hypervisor` instead of directly sharing the host kernel. |
| Least privilege (containers) | NIST SP 800-53 AC-6 | `ironcell-guestd` runs non-privileged Podman containers with `--security-opt=no-new-privileges`, `--cap-drop=ALL`, `--cap-add=NET_BIND_SERVICE` by default. The example nginx and Redis entrypoints also request CHOWN, SETUID, SETGID and FOWNER inside the container. |
| Least privilege (daemon) | NIST SP 800-53 AC-6 | `ironcelld.service` applies `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, restricted address families, and minimal capabilities. |
| Transport protection | NIST SP 800-53 SC-8 / SC-13 | Remote API listens strictly over TLS 1.2/1.3 (`rustls` + `aws-lc-rs`) on non-standard port `9443` with SHA-256 cert pinning support. |
| Authentication / authorization | NIST SP 800-53 IA-2 / IA-5 / AC-3 | 256-bit CSPRNG bearer credentials (`ic_...`), stored as SHA-256 hashes (`0600`) and verified with constant-time comparison. Explicit node-wide Viewer, Operator and Admin permissions and finite-lived, individually revocable credentials. |
| Per-VM trust boundary | NIST SP 800-207 | Each microVM receives its own unique CSPRNG token (`ironcell.token_hash=...` passed on kernel cmdline) for `ironcell-guestd`. |
| Audit logging | NIST SP 800-53 AU-2 / AU-3 / AU-9 | Bounded, fsynced local JSONL audit log (`/var/log/ironcell/audit.jsonl`, owner-only) with structured events and minimized details; see [retention and limitations](AUDIT.md). |
| Basic DoS guard | NIST SP 800-53 SC-5 / AC-7 | Request body size cap (`1 MiB`) and per-source-IP TCP rate limiting (`180 req/min`). |
| Input validation | NIST SP 800-53 SI-10 | Strict slug/image/env-key/port validation; no shell invocation anywhere in `ironcelld` or `ironcell-guestd`. |
| Artifact integrity | NIST SP 800-53 SI-7 | `cloud-hypervisor`, `ch-remote`, `hypervisor-fw`, and `CLOUDHV.fd` are pinned by SHA-256 checksum during image build. |

## Workload admission (roadmap development branch)

The default policy rejects privileged workloads, host networking, devices and
volume declarations until their explicit, auditable implementations exist.
Sensitive/high-risk/high-memory workloads cannot override required isolation
with shared/named placement. Both the host and guest validate workload
identity, CPU/RAM limits, duplicate port mappings and the guest control port.
The guest requests Podman CPU and memory limits even when omitted by the caller;
hardware-backed cgroup enforcement remains an acceptance test, not a claim.
The guest readiness endpoint also requires its bearer credential.

Remote HTTPS is disabled in fresh defaults; explicitly enable it on a trusted
management address. Existing configured listeners are not silently changed.
A VMM created on the development branch records Linux boot ID and process
start time; stop uses a pidfd rather than a numeric PID. A legacy running cell
without process identity or stale runtime resources requires operator
reconciliation before stop/start. Beta workload recovery now uses this process identity; unresolved legacy or stale identities require operator reconciliation.

Malformed persisted token hashes or partial certificate identities stop startup
rather than replacing operator trust. Remote connection and per-IP rate-state
limits provide bounded admission, not full DoS protection.

The development branch initializes a single owned nft table, isolates TAP
bridge ports, rejects new guest-to-host inbound traffic, and restricts new
ingress to explicitly published ports. The initial policy closes previous
publications at daemon restart rather than trusting persisted status; beta recovery republishes only after confirming the workload is running. It does not erase unrelated
firewall tables. The explicitly commissioned management firewall rule remains managed by the beta setup workflow.
The disposable Linux network-namespace fixture exercises actual nftables, isolated bridge ports and six allowed/denied TCP paths. Real Cloud Hypervisor guest packet tests remain required before release. Run `bash scripts/test-network-namespace.sh` on a Linux development host with unprivileged user namespaces.

## Known Beta Limitations (Do Not Expose Directly to the Internet)

- **Node-wide credential roles only:** Viewer, Operator and Admin scopes are enforced, but no project isolation or user/account directory exists yet. The bootstrap/rotated administrator token remains for compatibility and recovery. No scoped credential grants per-project authority. See [scoped credential API](API.md#issue-and-revoke-scoped-credentials).
- **No mTLS yet:** remote API uses server TLS + Bearer token (mTLS client certificates planned for a later release).
- **Private guest bridge uses HTTP + per-VM token:** `10.77.0.0/24` is internal to the host bridge; upgrading host↔guest to `vsock` + TLS is planned.
- **Bootstrap token plaintext file:** created once at `/etc/ironcell/auth/bootstrap-token` (`0600`) for first login; delete or rotate via `ironcellctl token rotate` immediately after onboarding.
- **Guest rootfs/kernel updates:** built as a single bootc OS artifact; separate signed guest image channel planned.

# IronCell engineering roadmap

**Baseline:** `0.1.0-alpha.1`, commit [`5165ea0`](https://github.com/Dantiox/ironcell/commit/5165ea09bad87e4f16f79c3b709fa01941259c0b). Reviewed 2026-12-30. This is a proposed engineering plan, not a feature announcement or a security certification. Checkboxes close only when code, documentation and reproducible acceptance evidence are merged.

## Product direction

IronCell should become a **hardened, API-managed, QEMU-free microVM appliance** rather than a general-purpose Proxmox replacement. Its differentiator is automatic, explainable placement of Podman workloads into Cloud Hypervisor cells on secureblue IoT, with low operational complexity. Retain the Rust control plane, KVM/Cloud Hypervisor, SELinux enforcing, bootc image delivery and API-only CLI/TUI.

Borrow the security and lifecycle ideas of IncusOS and Talos, the microVM boundary discipline of Firecracker and Kata Containers, and the practical VM operations of Proxmox VE, XCP-ng and Harvester. Use upstream libraries and standards where appropriate; do not import their hypervisor stacks, orchestration engines or licenses by default.

## What to borrow (and what not to)

| Reference | Mechanism worth adapting | IronCell implementation | Milestones |
|---|---|---|---|
| [IncusOS: system security](https://linuxcontainers.org/incus-os/docs/main/reference/security/), [partitioning](https://linuxcontainers.org/incus-os/docs/main/reference/partitioning-scheme/), [recovery](https://linuxcontainers.org/incus-os/docs/main/reference/recovery/) | Measured boot, TPM-backed disk encryption, independently recoverable appliance, narrowly scoped management API | Keep bootc, prove verified boot and recovery on supported hardware; add physical-console break-glass and encrypted state/volume lifecycle | IC-07, IC-08, IC-11 |
| [Talos Linux: provisioning](https://docs.siderolabs.com/talos/v1.14/getting-started/getting-started), [upgrade and rollback](https://docs.siderolabs.com/talos/v1.14/configure-your-talos-cluster/lifecycle-management/upgrading-talos) | Declarative machine configuration, API-controlled lifecycle, rollback | Versioned TOML schema, validate/plan/apply, authenticated bootstrap and recovery, bootc-driven updates without exposing shell commands over API | IC-03, IC-07, IC-09 |
| [Bottlerocket](https://bottlerocket.dev/), [shell-less host](https://bottlerocket.dev/en/os/1.49.x/concepts/shell-less-host/) | Minimal host package set, integrity-checked root, tightly constrained diagnostics | Minimize host tools/services, keep debug opt-in and time-limited, distinguish read-only deployments from cryptographically verified root | IC-02, IC-08, IC-11 |
| [Fedora CoreOS/Zincati](https://coreos.github.io/zincati/usage/auto-updates/), [bootc filesystem](https://github.com/bootc-dev/bootc/blob/main/docs/src/bootc-filesystem.7.md) | Staged updates, release channels, reboot windows, fleet lock | Signed digest-pinned bootc releases, safe single-node maintenance and later coordinated reboot; do not add a competing OS update engine | IC-07, IC-16 |
| [Proxmox VE administration guide](https://pve.proxmox.com/pve-docs/pve-admin-guide.pdf) | Resource pools, permissions, backup/restore, per-guest policy, task history | IronCell projects, roles, volume backups, job API and explicit per-cell firewall; implement in Rust/nftables, not via QEMU or libvirt | IC-03, IC-05, IC-10, IC-12 |
| [XCP-ng/Xen Orchestra: backup](https://docs.xcp-ng.org/management/backup/) | Recoverable VM data plus management metadata, retention and disaster recovery | Portable encrypted backups containing declarative metadata and persistent volumes; restore on a clean independent IronCell node | IC-10, IC-15 |
| [Harvester: scheduling](https://docs.harvesterhci.io/v1.8/vm/index/), [maintenance](https://docs.harvesterhci.io/v1.8/host/), [backup/restore](https://docs.harvesterhci.io/v1.7/vm/backup-restore/) | Affinity, reserved host capacity, maintenance/drain, off-host backups | Capacity-aware placement, project policies, graceful drain, later cold relocation and eventually measured live migration; no Kubernetes/Longhorn dependency | IC-04, IC-10, IC-15, IC-16 |
| [Firecracker: production host setup](https://github.com/firecracker-microvm/firecracker/blob/main/docs/prod-host-setup.md), [isolation and rate limiting](https://github.com/firecracker-microvm/firecracker/blob/main/docs/design.md) | Per-VMM jail, cgroups, seccomp, controlled device access and resource limits | Adapt the containment pattern to Cloud Hypervisor; test its own seccomp/capability compatibility, not Firecracker's binary or filter | IC-02, IC-04, IC-05 |
| [Kata Containers: virtualization](https://github.com/kata-containers/kata-containers/blob/main/docs/design/virtualization.md), [guest assets](https://github.com/kata-containers/kata-containers/blob/main/docs/design/architecture/guest-assets.md) | Host/guest control via virtio-vsock, policy enforcement in minimal guest | Authenticated per-cell vsock transport, guest-side policy and versioned guest images; retain Podman and existing REST API rather than adding CRI/Kubernetes as a requirement | IC-05, IC-06, IC-07 |
| [Podman Quadlet](https://docs.podman.io/en/latest/markdown/podman-quadlet.1.html), [auto-update](https://docs.podman.io/en/stable/markdown/podman-auto-update.1.html) | Declarative container units, health and restart management | Translate IronCell desired workload state to supported guest runtime primitives; evaluate Quadlet only with a deliberate systemd-based guest design | IC-01, IC-06, IC-09 |
| [Cloud Hypervisor: snapshot/restore](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/main/docs/snapshot_restore.md) | Native snapshot and restore interfaces | Feature-probe the pinned VMM release; initially use offline backups, later support explicitly compatible snapshots and migration | IC-10, IC-15, IC-17 |

External projects are design references, not claims that IronCell already has equivalent controls. The upstream Cloud Hypervisor `main` documentation is a capability reference; confirm each option against IronCell's pinned v55.0 before implementation. Review licenses and document provenance before copying code or configuration (IronCell is AGPL-3.0-only).

## Phase 0 — establish a trustworthy alpha (P0)

These are release blockers. Prioritize a correct single node over multi-node or GUI functionality.

### IC-00 — Reproducible installation and hardware-backed integration tests

- [ ] Record and automate a clean installer/ISO acceptance path: amd64 real or nested KVM, install, reboot, setup, API/TUI authentication, start a Cloud Hypervisor cell, run a digest-pinned Podman workload, publish a harmless test service, stop and delete. Verify reassembled ISO checksums and verify QEMU-free host **and** guest.
- [ ] Separate unprivileged Rust tests/lint from privileged image builds and a dedicated KVM test runner. Pin CI actions and toolchain; classify build-only vs shipped dependencies. Capture sanitized journal, boot logs and machine-readable test results.
- **Starting point:** `.github/workflows/build.yml`, `Containerfile`, `scripts/build-guest.sh`, `docs/INSTALL.md`. The current pipeline builds binaries, OCI and ISO; building media alone does not demonstrate runtime correctness.
- **Exit gate:** Three consecutive clean installs and end-to-end KVM runs on supported configuration(s); negative test for forbidden QEMU artifacts; repeat after upgrade or rollback when IC-07 lands. Document nested-KVM and bare-metal coverage separately.

### IC-01 — Durable desired state and reliable supervisor (Talos / Podman)

- [ ] Replace best-effort JSON persistence with a transactional, schema-versioned store (evaluate SQLite), explicit desired vs observed states and operation IDs, propagated write errors, safe migration and dependency-aware recovery.
- [ ] Introduce one reconciler with reservations/locks for cell names, IPs, ports and capacity; idempotent create, start, stop, deploy and batch operations; boot/restart re-discovery of real VMMs, guest workloads and network rules. Use owned systemd unit or pidfd identity rather than relying solely on recorded numeric PID.
- **Starting point:** `crates/ironcelld/src/api.rs` (`save_state`, `load_state`, `deploy_one`), `vmm.rs` and `main.rs`. Add state phases and recoverable operations rather than silent queued success. Install/start flows must clean up resources on error.
- **Exit gate:** Fault-inject daemon death, failed Podman pull, failed disk write and reboot during each operation. Repeat the same request and race concurrent deploys; after reconciliation there is one intended workload, no stale port/IP reservations or orphaned processes, and errors are reported without recreating a blank state.

### IC-02 — Per-cell VMM privilege separation (Firecracker / Bottlerocket)

- [ ] Separate the authenticated API process from narrowly scoped host networking and VMM launch operations. Run each VMM in its own systemd service/scope, UID or appropriately isolated identity, SELinux domain/label, cgroup and private runtime directory. Define access to only its KVM device, TAP, disk and socket; drop unneeded capabilities. Test built-in Cloud Hypervisor seccomp and complement with proven service controls.
- [ ] Minimize host packages and device exposure; deny arbitrary host device passthrough/host path mounts by default. Preserve enforcing SELinux; provide audited narrowly scoped compatibility profiles, not blanket permissive exceptions.
- **Starting point:** `systemd/ironcelld.service` currently confines a privileged daemon and `vmm.rs` directly spawns VMMs; no distinct per-cell service boundary is defined in that path.
- **Exit gate:** Two cells in distinct service/security contexts, resource ownership checks, a stopped cell cannot affect another's process or files; policy tests under enforcing SELinux; representative workloads still launch without broad privileged fallback.

### IC-03 — Identity, authz and safe management defaults (Proxmox / Talos / IncusOS)

- [ ] Bind management locally by default until explicit commissioning; separate local Unix credentials/peer identity from HTTP access. Add one-time authenticated enrollment, certificate trust and rotation, per-user/service identities, TLS client certificates, revocable scoped tokens and roles (viewer, operator, project admin, system admin). Keep old admin token migration limited and time-bound.
- [ ] Centralize resource/action authorization for every route, including logs, audit, destructive operations, port rules, credentials and future jobs. Bound connection/request concurrency, request lifetime and auth state; redact tokens and environment secrets. Version API schema and publish machine-readable contract.
- **Starting point:** `docs/SECURITY.md`, `config/config.toml`, `ironcelld/src/api.rs`, `main.rs`, `ironcell-client/src/lib.rs`. Alpha has global admin token, server TLS with pinning and no RBAC/mTLS.
- **Exit gate:** Role/endpoint matrix integration tests; read-only account cannot mutate; project member cannot read another project's workloads; revoked/expired credentials rejected; no unauthenticated remote admin in a fresh install; rotation retains a safe authenticated recovery path. No internet-facing deployment claim until passed.

### IC-04 — Policy-first scheduling and hard resource budgets (Harvester / Firecracker)

- [ ] Introduce project/trust-domain and cell profiles with explicit tenancy boundaries. Treat hard isolation requirements as admission policy rather than score alone. Deny unsafe or unsupported requests; allow deliberate administrative overrides only where compatible with policy and record the reason. Keep the existing explainable risk score for optimization within allowed placements.
- [ ] Reserve vCPU, memory, disk/volume, IP/port and I/O capacity before launching; include host headroom, per-project quotas and per-cell cgroup v2 limits. Implement inspectable placement plans, required affinity/anti-affinity, deterministic decisions and conservative CPU overcommit only after measurements.
- **Starting point:** `ironcell-core/src/placement.rs` and `types.rs`, `ironcelld/src/api.rs`. The current scheduler supports shared/stack/isolated choices; explicit modes precede automatic scoring. Defaults and image-name heuristics are not policy proofs.
- **Exit gate:** Property and parallel admission tests prove incompatible trust domains never share, privileged workloads cannot bypass required isolation, capacity does not go negative and failed launches release reservations. A load test shows one saturated cell cannot exhaust management CPU, memory or storage under configured limits.

### IC-05 — Network isolation and authenticated guest control (Kata / Firecracker / Proxmox)

- Held optional node-wide [routed IPv4 egress policy](NETWORK-EGRESS.md): conservative special-use/private destination deny, with exact current DNAT reply exception; backward-compatible default. Offline rule tests are not hosted packet/KVM acceptance. Project-specific egress and vsock remain open.

- [ ] Move agent control from HTTP on the workload bridge to per-cell virtio-vsock with authenticated sessions, explicit protocol version, bounded request/message limits, credential rotation and host/guest identity binding. Keep transport behind an abstraction and verify Cloud Hypervisor v55.0 capabilities; remove the legacy bridge listener in hardened mode.
  Held, source-audited proposal: [isolated guest control transport](GUEST-CONTROL-VSOCK-DESIGN.md). No runtime activation or KVM proof yet.
- [ ] Separate management and workload planes. Default-deny cross-cell traffic and host management access; implement project/zone policies, egress/DNS rules, explicit published-port exposure (address and protocol), anti-spoofing and an atomic nftables reconciler. Design IPv6 explicitly or disable it within managed zones until covered.
- **Starting point:** `ironcelld/src/network.rs`, `vmm.rs`, `api.rs`, `ironcell-guestd/src/main.rs`, `scripts/build-guest.sh`. A shared bridge with an accepting forwarding chain and plain HTTP guest API is the current starting point, not the target isolation model.
- **Exit gate:** Real two-cell tests for prohibited cross-cell/host access and authorized service traffic; reject mismatched agent identity; stop/failed deploy/reboot leave no unintended port forwards; rule application is all-or-nothing and doesn't overwrite unrelated administrator firewall policy.

### IC-06 — Enforce the workload contract inside the guest (Kata / Podman)

- [ ] Make requested security-sensitive fields real or explicitly reject unsupported combinations: volume claims, device permissions, host networking, CPU/memory, capabilities, user, seccomp profile, read-only root, restart and health policy. Use typed fields and approved mount sources rather than passing untrusted runtime switches.
- [ ] Guest-side validation and strict Podman argument generation; rootless containers where supported and measured, explicit exception profile otherwise. Require digest-pinned images or enforce configured trust policy, verify OCI signatures where supported, avoid secrets in command line, logs or persisted manifests. Assess minimal init vs systemd/Quadlet; do not promise Quadlet with the current shell-init guest.
- **Starting point:** `DeployContainerRequest` has volumes, devices, host networking and vCPU fields; `GuestRunRequest`/current run path carries a smaller subset. `ironcell-guestd` currently invokes Podman with ad hoc args and supports explicitly privileged requests.
- **Exit gate:** Every exposed API field has positive and negative end-to-end tests showing its enforcement (including no-op rejection); a denied privilege is never silently accepted; restart policies and health checks survive guest reboot; secrets are absent from retained command/output metadata.

### Implementation evidence (development branch)

- IC-06 partial, numeric remap: the distinct production-shaped schema 4
  guest passed its exact no-port HTTP Echo selected-init and durable
  lifecycle hosted KVM gate ([6009e408 / run 53088415654](https://github.com/Dantiox/ironcell/actions/runs/53088415654)).
  Read-only receipt and same-object stop/start/reboot after egress revoke,
  retirement denial and teardown are documented in
  [numeric Echo guest evidence](NUMERIC-ECHO-RELEASE-GUEST.md#source-pinned-hosted-runtime-acceptance).
  This does not close IC-06: host variant selection and sticky owner
  ledger, production host admission and packaging acceptance, general
  non-root/rootless coverage and installed/signed-release gates remain
  separate. No application HTTP or hostname-exclusive egress claim.

- IC-01 partial: versioned legacy-compatible JSON, private atomic fsync/rename, malformed/unknown schema refusal, mutation serialization, fail-closed persistence error and duplicate VMM start guard. VMM shutdown uses persisted boot ID/start time and Linux pidfd; stale identity refusal tested against a disposable child. Durable operation journal, per-cell service ownership and reconciliation still open.
- IC-03 partial: fresh remote management disabled, bounded TCP connection and rate-source admission, durable private credential writes and explicit malformed identity recovery. Role-scoped identities and mTLS still open.
- IC-05 partial: isolated Linux bridge ports, closed host ingress, scoped nft forwarding and atomic publish/remove rule batches; startup denies mutation if network policy cannot initialize. Restart closes previous publications pending reconciliation. Real nftables/veth test in a disposable user+network namespace passed six allowed/denied packet paths and atomic rule installation/removal; vsock, per-cell anti-spoofing and real microVM packet tests remain open.
- IC-04/06 partial: host/guest admission validation, explicit rejection of unimplemented privilege/device/network/volume fields, policy-before-colocation, existing-cell resource checks, default CPU/RAM arguments and authenticated guest readiness. Real cgroup, network and lifecycle acceptance still open.

- Beta integration: incorporates the existing beta guest recovery, identical-spec stack replay, restricted capability/user support, explicit Secure Boot enrollment, signed home-beta update policy and KVM pipeline. Legacy running processes without identity are not adopted. Network publication targets the guest's published host-side port (Podman pasta maps it to the container port).
- Combined branch acceptance: 29 Rust tests passed, three API/setup/guest smoke scenarios passed, and the real isolated nftables packet test passed with distinct published and container ports. Secure Boot/installed ISO and full KVM acceptance for this combined branch remain pending. The KVM workflow runs on the feature branch without release publication.

### Parallel implementation wave (after the first KVM gate)

- IC-00: GitHub's [KVM run 52762801477](https://github.com/Dantiox/ironcell/actions/runs/52762801477) for commit `8d3bd12` passed actual Cloud Hypervisor guests, nginx/Redis/PostgreSQL traffic, restart and stack replay, failed startup, and teardown. This is not an installed-ISO or bare-metal Secure Boot test. The next wave pins Rust and Actions and separates release permissions; see [build evidence](BUILD_EVIDENCE.md).
- IC-03: Node-wide viewer/operator/admin authorization, individually issued/revocable tokens with finite TTL, hashed private atomic persistence and route-matrix/expiry/revocation tests. Credential CRUD is through the existing authenticated API. Project isolation, mutual TLS and Unix peer identity remain open.
- IC-05: Per-cell TAP/interface index + MAC + IPv4/ARP sender validation in a scoped bridge table; unknown ingress denied. Publication revalidated per packet on the configured ingress interface; real disposable namespace fixture now exercises eight positive/negative scenarios including spoof attempts. Full combined-branch KVM acceptance, vsock and explicit project/egress policy remain open.
- IC-06: Guest Podman environment is supplied through a sealed private anonymous Linux memory file, not argv, with host/guest validation and sanitized routine subprocess errors. Real guest process smoke checks prove exact values and denial of malformed records; Podman inspection, workload logs and secrets at rest are outside this guarantee. See [guest environment handling](GUEST-ENV.md). Real Podman acceptance on this new commit remains pending.
- IC-07: Fedora guest build resolves and records actual base digest, package inventory, kernel/agent checksums and a strict four-file asset/evidence manifest. CI and OCI build verify integrity before use; tamper tests pass. Mutable upstream inputs, independently signed provenance and runtime verification remain open.
- IC-09: `ironcellctl stack FILE --check` validates offline and gives a redacted policy/risk/resource preview; normal apply rejects malformed/unknown structure and duplicate resource declarations before API contact. Live reservation/diff/drift/transactional rollout remain open; see [stack preflight](STACK-PREFLIGHT.md).

- Combined local acceptance: 40 Rust tests, 7 guest artifact verification tests, 8 real isolated packet paths, and actual API/CLI smoke tests (including viewer scope on Unix and HTTPS, credential revocation and secret redaction) passed from an independent integrated build target.

### Single-node operations wave

- Prior integrated branch gate: [KVM run 52767372463](https://github.com/Dantiox/ironcell/actions/runs/52767372463) passed actual Cloud Hypervisor guests, Podman, nginx/Redis/PostgreSQL traffic, restart/replay, isolation of unpublished ingress, failed startup, and teardown on commit `7106503`. Installed-ISO, hardware Secure Boot and project-level tenancy remain unproven.
- IC-03: Typed credential issue/list/revoke commands over Unix or pinned HTTPS, plus role/expiry/revocation smoke tests; see [management CLI](MANAGEMENT-CLI.md). Optional client-certificate CA verification on HTTPS (mTLS) still requires the separate bearer role; client cert/key and server pin supported by CLI/TUI. Actual listeners deny missing/untrusted/wrong-purpose certs, invalid tokens and wrong pins. Enrollment, project isolation, revocation lists and key rotation remain open; see [mTLS](MTLS.md).
- IC-04: Finite node-wide hard logical allocations for cell count, vCPU, memory and disk; reservations include stopped and failed cells, and existing cells are not double counted. Concurrent admission and lowered-cap denial tested. Host headroom, physical storage quotas, cgroups and per-project limits remain open; see [capacity](CAPACITY.md).
- IC-11: Persistent admission freeze, read-only viewer status, admin-only enable/disable, manual stop while frozen, retained desired state and explicit deferred recovery. Linux file persistence, restart simulation, racing admission and real API/CLI role checks passed. Coordinated drain, break-glass and installed-node recovery remain open; see [maintenance](MAINTENANCE.md).

- IC-10: Admin-only offline same-cell snapshots with sparse copy, SHA-256, atomic restore and retained previous disk; guards reject active workloads, changed identities, symlinks, interrupted recovery and corrupt copies. Full KVM PostgreSQL restore acceptance subsequently passed; off-node encrypted backups remain open. See [snapshots](SNAPSHOTS.md).
- IC-12: Bounded durable local JSONL audit rotation (default 40 MiB), nofollow/ownership validation, fsync, minimized details and URL templates. Remote protected log collection, detailed measured host metrics and job history remain open; see [audit](AUDIT.md).

- IC-10/11/12: [KVM run 52770078155](https://github.com/Dantiox/ironcell/actions/runs/52770078155) for commit `2c411b7` passed actual PostgreSQL snapshot/restore, networking, lifecycle, mTLS and API smoke tests. Installed-ISO and off-node recovery gates remain open.
- IC-12 web administration: optional native HTTPS dashboard over the existing management API with actual lifecycle operations, published-port view, offline snapshots, maintenance, scoped credentials and filtered audit. The static bundle is embedded in the daemon, uses a strict same-origin CSP, stores no bearer credentials persistently and preserves server-side RBAC/mTLS. Disabled by default; see [web administration](WEB-ADMIN.md). No job API, charts or multi-node claims yet.

### Operations observability and retention wave

- Prior panel gate: [KVM run 52773966715](https://github.com/Dantiox/ironcell/actions/runs/52773966715) for commit `60cebbc` passed actual Chromium management workflows and all Cloud Hypervisor guest/lifecycle scenarios.
- IC-04/12: Authenticated node-wide JSON metrics and Prometheus gauges expose logical allocation reservations/limits (including stopped/failed cells), aggregate lifecycle state and maintenance/persistence status. CLI, TUI and web render these aggregates. No per-project or measured physical CPU, disk, I/O, latency, or saturation claims; see [metrics](METRICS.md).
- IC-10: Finite per-cell snapshot count and logical-byte caps; exceeding the limits rejects new creation rather than silently deleting old data. Admin explicit deletion of a validated named snapshot leaves the current disk/recovery copy intact, including while the cell runs. No automatic expiry or off-node backup; see [snapshots](SNAPSHOTS.md).
- IC-11/07: Authenticated read-only preflight exposes bounded host readiness checks, persistence, maintenance, filesystem headroom and SELinux status. CLI, TUI and web display results, including unknown checks; this is not cryptographic update verification or installed-host acceptance. See [diagnostics](DIAGNOSTICS.md).
- [KVM run 52777457013](https://github.com/Dantiox/ironcell/actions/runs/52777457013) for commit `6652d64`: actual snapshot quota rejection, PostgreSQL restoration followed by safe snapshot deletion while running, aggregate API metrics and browser workflows passed.

### Release integrity and measured operations wave

- IC-07: Strict offline verification of a whole or split installer ISO verifies each part and combined SHA-256, rejects unexpected artifacts and optionally checks a separately trusted manifest digest. CI verifies before artifact upload and existing publication gates. This is digest integrity, not a signed release, verified boot or upgrade/rollback acceptance; see [release integrity](RELEASE-INTEGRITY.md).
- IC-12: Authenticated measured Linux load averages, host-visible memory and state filesystem availability complement logical allocation metrics; unknown samples remain null/absent. CLI/TUI/web expose both scopes distinctly. Eleven optional Prometheus alert rules have time-series tests for degradation, persistence, scraping, quotas and physical headroom; see [alert rules](PROMETHEUS-ALERTS.md). Per-workload consumption, latency, throughput and remote audit sinks remain open.
- IC-10: Local root-only confirmed snapshot export stages a sparse, integrity-checked independent copy without changing the daemon or live disk; an owner can verify offline with an independently retained expected SHA-256. Strict bounds, atomic no-overwrite publication and local-filesystem/privacy guards are tested. This is preparation for off-node backup, not automatic encrypted transfer or independent-node restore; see [snapshot export](SNAPSHOTS.md).

- IC-00: A guarded installed-host acceptance runner records explicit booted-image identity, SELinux, KVM, guest asset integrity and QEMU-absence evidence; opt-in disposable workload checks isolated DNAT and verifies teardown. Fixture tests pass, but actual clean ISO installations, reboots, hardware matrix and upgrade/rollback acceptance remain open. See [installed-host acceptance](INSTALL-ACCEPTANCE.md).

### Guest integrity, workload admission and portable backup preparation

- Prior integrated gate: [KVM run 52782857381](https://github.com/Dantiox/ironcell/actions/runs/52782857381) and [Prometheus run 52782857700](https://github.com/Dantiox/ironcell/actions/runs/52782857700) passed at commit `f958469`, including actual PostgreSQL snapshot export/verify and restoration. Installed ISO and independent-node recovery remain unproven.
- IC-07: Actual VMM spawn verifies the exact bounded guest asset manifest, build evidence, supported version, kernel pin and base rootfs digest before allocating runtime resources. Matching immutable asset stamps cache verification; diagnostics shares the bounded verifier and reports false readiness for invalid/unresolved assets. This assumes trusted administrator-controlled asset paths and is not independent release signature verification; see [guest asset policy](GUEST-ASSET-POLICY.md).
- IC-04/01: Hard recorded per-cell workload vCPU, memory and count reservations reject overcommit and unknown legacy co-location; durable pending deployment markers quarantine ambiguous guest results and hold exact DNAT intents until explicit verified administrator recovery; a bounded guest-POST deadline avoids holding admission forever. Guest inventory is strict, bounded and versioned; management API and web expose pending names. This is logical admission and recovery, not host cgroup limits, project tenancy or general transactional job scheduling; see [capacity](CAPACITY.md).
- IC-10: Confirmed offline encryption of verified snapshot bundles streams sparse tar directly to an isolated local GnuPG AES-256 OCB AEAD recipient, with no plaintext tar staging, bounded ciphertext output/idle watchdog and atomic publication. Operator-provided public key, local GnuPG 2.4.9 and GNU tar validated; recipient decryption, key recovery, actual transfer, retention and clean-node restore remain open; see [snapshots](SNAPSHOTS.md).
- IC-12: Admin-only bounded audit pagination and private JSON export preserve retained append order across normal rotation and restart; expired/unsafe reads fail explicitly. CLI and web page traversal, viewer denial and actual browser-download acceptance are tested. This is local operation history, not tamper-proof remote collection, job scheduling or cancellation; see [audit](AUDIT.md).
- IC-12/14: Read-only reproducible API latency benchmark covers fixed status/metrics calls over authenticated Unix and verified HTTPS/mTLS, with pacing, bounded response/time and machine-readable p50/p95/p99/error reporting. Real disposable daemon checks and fixtures pass; VM boot/deploy throughput, hardware baseline and saturation envelope remain open; see [performance](PERFORMANCE.md).

### Integrated beta groundwork (next wave; acceptance gates remain open)

- IC-07: Host OCI build evidence records observed base digest/image ID, source commit, installed RPM NEVRAs and checksums of the four executable and four pinned virtualization/firmware assets. Evidence is verified before CI artifact upload; actual OCI/ISO CI validation remains necessary, and this is not a signed attestation or complete SBOM. See [build evidence](BUILD_EVIDENCE.md).
- IC-09: Authenticated stack live plan previews registered request digests, pending admissions, logical allocation and port intent conflicts without contacting guests or mutating state. Offline validation remains available; actual guest drift, secret references and transactional apply/rollback remain open. See [stack preflight](STACK-PREFLIGHT.md).
- IC-10: Portable snapshot import plan verifies the source disk against an independent digest and compares manifest identity to operator-declared target attributes. It neither observes a live target nor authorizes import; independent manifest verification, real clean-node replay and decryption/recovery still require separate acceptance. See [snapshots](SNAPSHOTS.md).
- IC-11: Viewer-authorized CLI and web support exports explicitly project only bounded aggregate metrics and known preflight statuses; no raw diagnostic messages, workload identity, audit logs, credentials or uploads. See [support bundles](SUPPORT-BUNDLE.md).
- IC-12: Aggregate protected management API request counters, cumulative completed-response latency buckets and status counts are available via JSON, Prometheus and web admin, with no dynamic resource labels. Counters reset on daemon restart, and panel percentile displays a bucket bound, not an exact observed percentile. VM startup/deployment latency and hardware saturation baselines remain open.

### Operational hardening follow-up (acceptance gates remain open)

- IC-07: A separate CI inventory records the exact Cargo.lock hash, source commit, registry checksums and local packages, with deterministic canonical verification. This complements RPM/payload evidence; it is not an authenticated SBOM, source scan, vulnerability report or signed provenance.
- IC-09: `ironcellctl config check FILE` validates known fields, syntax, capacity, network and management policy offline, reporting only redacted typed fields; it neither accesses referenced files nor proves startup compatibility or applies changes. See [config check](CONFIG-CHECK.md). The web Containers view now performs the same read-only authenticated live stack preview as the CLI, including explicit disclosure that the typed manifest is sent to the node, and invalidates results on edits.
- IC-10: `snapshot verify-encrypted` checks the entire ciphertext digest against an independently supplied value and validates complete supported OpenPGP packet framing without private-key access or plaintext staging. This is a transport integrity preflight, not AEAD authentication, recipient recovery, decryption or verified restoration.
- IC-12: TUI now exposes API request metrics and explicit permission errors without polling admin-only audit from unrelated views. The demo deployment shortcut requires a separate confirmation; port targets show the actual container port. Optional Prometheus alerts account for traffic volume, sustained errors/slow completed responses, counter resets and missing samples, and are not an end-to-end availability SLO.

### Additional operator console improvements

- IC-09/12: The read-only [Projects inventory](PROJECTS.md) groups registered loads by exact stored stack, with an explicit ungrouped bucket, workload reservation sums, cell membership, declared volume/port intent and independent pending/retained owners. No tenant, runtime reachability, new placement or group operation claim.

- IC-09/IC-12: The Russian management console uses a responsive graphite/slate interface based on [Omarchy Solitude](https://github.com/HANCORE-linux/omarchy-solitude-theme/blob/main/colors.toml), with contrast-aware semantic colors, a local six-template homelab catalog (NGINX, IT-Tools, draw.io, Traefik whoami, OpenSpeedTest and CyberChef) using existing operator API validation and explicit confirmed deployment, and a checked stack view that submits the exact reviewed plan to the serialized server-side apply endpoint. At this stage the catalog introduced only stateless templates, without custom host mounts or automatic rollback; the later pinned stateful route has a separate acceptance boundary below. Catalog images are not IronCell-verified. A required KVM fixture exercises the exact NGINX preset through real guest HTTP; acceptance is recorded only on passing CI.
- IC-10/IC-12: Exact-name offline orphan snapshot lookup, explicit maintenance-time stop of desired workload intent, and conservative mutation/credential reconciliation expose actual API state without implying unsupported operations.
- IC-11: Ordinary stock interactive non-root Bash login prompts receive a Fedora-style fallback without overwriting user prompt preferences; built-OCI login verification and local shell tests are included.
- IC-07/IC-11/IC-12: Config-controlled administrator-only host OS status/check, confirmed stage and queued rollback use the existing bootc deployment mechanism through a separate root-only local helper and currently tracked signed IronCell repository channel. Stage/rollback require explicit maintenance, healthy durable state and stopped managed workloads with no active runtime, pending deployment or desired restart intent; no API reboot, arbitrary channel switch, trust-policy bypass or remote reconciliation is provided. CLI and Russian web clients share these controls. See [operator updates](OS-UPDATE.md), [host updater boundary](HOST-OS-UPDATE.md) and [signed release/channel promotion](SIGNED-UPDATES.md). Tests establish bounded helper/API behavior, not an actual signed release, a successful installed-node A→B→A reboot/rollback sequence, state-schema compatibility or verified boot.

### Latest bounded groundwork (acceptance gates remain open)

- IC-07: Offline [candidate/build correlation](BUILD-CANDIDATE-CORRELATION.md) checks the selected immutable registry manifest and signed-verification report against independently selected source-run host evidence, including the config digest/local image ID relationship. Adversarial fixture tests pass; the consistency record is unsigned and does not authenticate provenance or prove a published signed release or an installed A→B→A boot/rollback sequence.
- IC-07/IC-10: The first durable named-volume owner reservation atomically fences persisted state at schema v2 before guest storage mutation; volume-unaware v1 daemons refuse it rather than silently dropping ownership. Schema v2 remains sticky after deletion. Until exact signed target schema compatibility is established, managed OS stage/rollback is denied while read-only status/check remains available; externally queued/manual boot of an old deployment can still leave the API unavailable. See the [proposed signed schema compatibility bridge](UPDATE-SCHEMA-COMPATIBILITY.md). The compatible upgrade/rollback bridge and installed-node recovery gates remain open.
- IC-08: [Installed boot observation](BOOT-OBSERVATION.md) records bounded read-only local EFI Secure Boot flags, TPM2 kernel metadata and event-log entry availability without opening the log or reading keys/PCRs. Fixture tests pass; no actual hardware observation, signed-kernel verification, measured boot, attestation or encrypted-state verification is claimed.
- IC-09: [Checked stack apply](STACK-CHECKED-APPLY.md) now requires a reviewed actor-bound, per-daemon plan digest in CLI and web; stale plans are rejected before side effects, matched registered specifications are no-ops, and errors/drift stop remaining entries. Local model/API/client checks cover these guarantees. Actual [KVM run 52816722550](https://github.com/Dantiox/ironcell/actions/runs/52816722550) at `89179df` verified checked creation, consumed digest rejection without persistent changes, matched stopped workload remaining stopped and explicit failed-start cleanup. Registry matching is not live guest drift detection, transactional rollout or automatic rollback.
- IC-10: [Named volumes](VOLUMES.md) now support bounded workload-owned Podman data mounts in a dedicated isolated cell on its existing persistent guest disk. A local disposable real Podman fixture checks data retention across container replacement. [KVM run 52816722550](https://github.com/Dantiox/ironcell/actions/runs/52816722550) at `89179df` also verified exact retained guest volume bytes across workload replacement and cell reboot, owner denial and teardown. This does not establish cross-cell portability, application backup or recovery after cell deletion. The separate manually opted-in [Uptime Kuma candidate](STATEFUL-CATALOG-CANDIDATES.md) KVM gate then passed in [run 52822454889](https://github.com/Dantiox/ironcell/actions/runs/52822454889) at exact `44a3302` (pinned amd64 image, first-admin setup, non-root DB ownership, stop/start, snapshot restore, owner-pinned recreation and teardown). That proved the held candidate fixture, not the subsequently added active catalog API/UI path at `5c9360e`, whose dedicated KVM acceptance remains pending. The [encrypted backup recovery fixture](SNAPSHOTS.md#disposable-recipient-recovery-regression) also passes local real GnuPG authentication/decryption of a synthetic archive with a disposable key and independent byte checks, including negative cases. Actual recipient keys, off-node backup, application recovery and clean-node restore remain unverified.
- IC-14: The KVM CI workflow now instruments existing real workload and readiness checks with a bounded independently validated JSON timing artifact, including fresh stack/store deployments, existing/restored disk restart, snapshot restore, registered replay, read-only plan and cleanup. The first [verified timing artifact](https://github.com/Dantiox/ironcell/actions/runs/52816722550/artifacts/18268284361) from run 52816722550 (`89179df`) and later exact-`44a3302` ordinary [run 52821288626](https://github.com/Dantiox/ironcell/actions/runs/52821288626) ([artifact](https://github.com/Dantiox/ironcell/actions/runs/52821288626/artifacts/18269652599)) and manual [run 52822454889](https://github.com/Dantiox/ironcell/actions/runs/52822454889) ([artifact](https://github.com/Dantiox/ironcell/actions/runs/52822454889/artifacts/18270537703)) each contain the same 13 ordinary windows, linked to exact commit and guest build. The separate opted-in candidate result is not app-specific timing. Single observations with uncontrolled registry/network/cache conditions are not optimization evidence, percentiles, SLOs or capacity results; see [performance](PERFORMANCE.md#kvm-ci-acceptance-timings).

**Alpha exit:** IC-00–06 accepted on a clean host. Document exact supported hardware, risk model and remaining limitations. The existing alpha may remain available as experimental; do not describe it as production-safe.

## Phase 1 — hardened single-node beta (P1; depends on Phase 0)

### IC-07 — Verified supply chain and safe OS/guest updates (Fedora CoreOS / IncusOS / Talos)

- [ ] Pin secureblue base, guest container base and third-party assets by immutable digest; keep a controlled update automation. Create SBOM, build provenance, vulnerability policy, signing and verification for OCI host, guest kernel/rootfs and ISO (including combined ISO digest). Separate guest release channel and supported host/guest API version matrix.
- [ ] Provide testing/stable channels, staged updates, maintenance windows and known-good rollback using bootc. Supersede unsupported guest distro streams in a recorded migration; split guest immutable root from writable data, version and verify assets on spawn. Set health checks before promotion and protect state-schema rollback compatibility.
- **Starting point:** `Containerfile` uses secureblue `:latest`, `scripts/build-guest.sh` uses a Fedora 42 tag and bundled guest assets; checksums already cover selected upstream binaries. CI currently produces image and ISO.
- **Exit gate:** Unsigned/tampered release or guest image denied under hardened policy; good release upgrades without losing workloads/config; deliberately bad release rolls back to known good on a disposable installed node. Record actual installed-node A→B→A stage/boot/rollback evidence under the trusted release policy. Test per-deployment `/etc` merge and rollback, shared persistent `/var` (which is not rolled back with the OS), independently verified backups, state-schema compatibility and local recovery explicitly. Establish security patch intake, e.g. critical triage within 24h and target validated fix within 72h when available, with exceptions documented.

### IC-08 — Verified/measured boot and encrypted state (IncusOS / Bottlerocket)

- [ ] Measure current secureblue/bootc boot chain on UEFI + TPM2; design signed UKIs/appropriate verified boot chain, composefs/dm-verity integrity where compatible, measured boot and LUKS2 for state/guest volumes with recovery keys. A read-only filesystem is not automatically cryptographically verified.
- [ ] Make TPM enrollment and key rotation explicit, document physical recovery and firmware-update behavior; keep a clearly labeled lab profile for systems without hardware TPM. Do not silently downgrade verification, or claim remote attestation before implementing and testing it.
- **Starting point:** `disk_config/iso.toml`, `Containerfile`, installer/bootc and guest volume paths. Preserve secureblue hardening rather than replacing it with an unreviewed boot design.
- **Exit gate:** Supported machine boots a signed release; modified protected artifacts fail verification under enforced mode; known-good update, key rotation and rollback remain recoverable with an offline recovery key; encrypted workload data is unreadable from an offline disk without authorized key material.

### IC-09 — Declarative stacks and node configuration (Talos / CoreOS / Podman)

- [x] Add an actor-bound, per-daemon keyed fingerprint for registered-state stack plans and a guarded apply path under the mutation lock. Matching registered specifications are no-ops; stale plans are rejected and partial failures or placement drift stop subsequent entries. CLI and web require explicit reviewed plan apply. No live guest drift detection, automatic rollback or transactional rollout claim. See [checked stack apply](STACK-CHECKED-APPLY.md).

- [ ] Extend existing TOML setup and stack import into versioned node and workload declarations; add validate, diff/plan, apply, export redacted, drift status and dry-run, dependencies and stable resource identity. Keep secrets in separate references and apply only through the authenticated API.
- [ ] Add rollout health gates and rollback for image/config replacement; preserve existing CLI/TUI API parity. Evaluate GitOps pull mode with signed source and explicit approval policy; do not require external orchestrator.
- **Starting point:** `config/ironcell.example.toml`, `config/stack.example.toml`, setup wizard, `deploy_batch`, `ironcell-ctl` and `ironcell-tui`.
- **Exit gate:** Applying the same manifest twice changes nothing; invalid configuration has no side effects; interrupted/failed rollout leaves prior healthy workloads or an explicit recoverable state; exported config restores on a clean appliance without leaking secrets.

### IC-10 — Persistent volumes, snapshots and tested backup/restore (Proxmox / XCP-ng / Harvester)

- [ ] Separate cell OS disk from named workload volumes; begin with supported copy-on-write storage backend (evaluate current Btrfs/reflink and raw files), quotas, explicit allocation/growth and safe deletion. Add offline/guest-quiesced snapshot semantics; distinguish crash-consistent vs application-consistent.
- [ ] Add scheduled, encrypted, integrity-checked backup of workload volumes **and** desired-state metadata to off-node storage (start with local dedicated target, then S3/NFS or external backup tooling). Support retention, backup status, dry-run restore, export/import and tested recovery of encryption keys. Restore clone identity safely; avoid copying live credentials blindly.
- **Starting point:** `vmm.rs` clones ext4 rootfs; configured disk size needs real provisioning/limits; API has no dedicated volume/snapshot/backup routes.
- **Exit gate:** Back up real stateful sample workload, destroy disposable node, restore on clean node, verify exact data checksums/application queries and metadata. Test corrupted/missing backup, quota exhaustion and interrupted write. Record measured RPO/RTO; initial target daily backups (RPO ≤24h), restore of a defined 5 GiB reference workload within 30 min on documented hardware. A snapshot on the source disk alone is not disaster recovery.

### IC-11 — Supportable appliance, maintenance and break-glass (IncusOS / Bottlerocket)

- [ ] Introduce maintenance mode with admission freeze, graceful workload stop/drain, controlled reboot and recovery status. Make ordinary shell/SSH access unnecessary in hardened profile; keep local physical recovery and optionally time-bound diagnostic access, with revocation, audit and explicit operator warning. No unauthenticated maintenance API.
- [ ] Add preflight diagnostics, storage/network/KVM/SELinux health and tightly scoped redacted support bundles. Document install, lost credentials, failed update, firewall lockout, disk replacement and recovery procedures.
- **Exit gate:** Normal deployment, inspection, upgrades and recovery can be performed through API/TUI or documented physical-console path. Demonstrate expiring break-glass access and verify that diagnostic exports omit credentials/sensitive environment.

### IC-12 — Operational API, task history, metrics and TUI (Proxmox / XCP-ng)

- [ ] Long-running operation API with progress, cancel where safe, reasoned failure and job history. Add project-scoped views for cells, workloads, volumes, firewall and backup; keep TUI/CLI on the same contract; JSON output for automation. No web frontend until contract stable.
- [ ] Export authenticated metrics or local collector endpoint: workload/host state, VMM boot/stop latency, API error rates, CPU/memory/disk/I/O, quota use, reconcile backlog, backup age. Bounded durable audit log, export to remote protected sink and retention/rotation; avoid calling a local writable JSONL file tamper-proof.
- **Exit gate:** TUI can identify failed job and next action without shell; test authorization of logs and metrics; documented alert examples for degraded node, stale backup and capacity exhaustion; produce baseline p50/p95/p99 boot/deploy latency and idle overhead for reproducible hardware.

**Beta exit:** IC-07–12 accepted in addition to Phase 0; a signed release, clean upgrade/rollback, encrypted state and clean-node restore are demonstrated. Establish a maintenance policy and document single-node downtime boundaries.

## Phase 2 — advanced single-node / fleet pilot (P2)

### IC-13 — Native VM and workload extensions, tightly bounded

- [ ] Add versioned cell templates for explicitly supported guest OS/kernel combinations, per-cell firmware/direct boot choices, independent data disks, safe cloud-init-like provisioning where needed, and supported OCI registry credentials. Prefer existing Cloud Hypervisor mechanisms; do not add QEMU guest agent or general host-mounted devices.
- **Exit gate:** Two different supported templates and workloads can be created, updated and restored without changing underlying host policy; invalid template/device configurations are denied. Publish supported matrix and limitations.

### IC-14 — Performance and capacity profiles

- Held [zero-on-free allocator evidence and poison-aware reclaim design](GUEST-KERNEL-POISON-AWARE-RECLAIM.md): controlled stock A/B explains eager VMM memory backing; the pinned VMM lacks required PAGE_POISON negotiation. No change to hardening/defaults or capacity claim.

- [ ] Benchmark realistic shared/isolated/stack workloads: cold/warm boot, memory idle per cell, pod startup, network/disk throughput, p95/p99 API latency and power/CPU overhead. Introduce optional CPU pinning, I/O limits, resource class profiles, trusted-image warm cache; evaluate memory ballooning/hugepages only with isolation and rollback tests.
- **Exit gate:** Machine-readable before/after runs on fixed hardware, published capacity envelope and hard limits; no policy bypass, host starvation or unacceptable p99 regressions; tune defaults from results, not vendor benchmarks.

### IC-15 — Multi-node inventory and cold relocation (XCP-ng / Harvester)

- [ ] Start with central TUI/CLI managing independent nodes over authenticated API: inventory, labels, capabilities and health; add portable encrypted backup-based cold move and explicit ownership transfer. Enroll node identity via separate PKI, with scoped authority.
- **Exit gate:** Two or more independent nodes; relocate stopped stateful workload and verify data; source remains fenced/stopped after destination claims ownership; loss of controller does not stop local workloads; recovery works without shared storage.

### IC-16 — Coordinated maintenance, scheduling and safe HA foundations (Harvester / CoreOS)

- [ ] Only after IC-01, IC-04, IC-07, IC-10 and IC-15: define cluster control-plane threat model, durable consensus/quorum, ownership lifetime and fencing. Add placement across nodes, maintenance/drain, coordinated rolling updates; evaluate established consensus/storage systems instead of writing new distributed protocols.
- **Exit gate:** Three-node test cluster with network partition, node loss, insufficient capacity and failed upgrade; no double-start of single-writer workload. Publish behavior with lost quorum, RPO/RTO and whether downtime is expected. No HA marketing without repeatable failure tests.

### IC-17 — Native snapshot/live migration and optional advanced hardware

- [ ] Capability-probe pinned Cloud Hypervisor and CPU/firmware/storage compatibility; implement encrypted authenticated snapshot transfer and identity-safe restore first. Evaluate live migration only after storage consistency, fencing and compatibility are proven. Evaluate IOMMU/VFIO or confidential-computing features separately, behind explicit profiles and hardware gates.
- **Exit gate:** Snapshot compatibility manifest checked before restore; cross-host readiness validated; migration interruption safely retains one running owner and verified data; disclose downtime and unsupported hardware. If a capability is unavailable in pinned VMM, defer rather than substitute QEMU or weaken isolation.

## Release order and dependencies

| Target | Required work | Why |
|---|---|---|
| 0.1.x alpha | IC-00 → IC-01/02 → IC-03/04/05 → IC-06 | Prove basic reliability and actual workload boundary. |
| 0.2.x beta | IC-07, IC-08, IC-09, IC-10, IC-11, IC-12 | Verify update/recovery and make a single node operationally safe. |
| 0.3.x fleet pilot | IC-13, IC-14, IC-15, then IC-16 | Extend value without prematurely committing to a cluster-first architecture. |
| Later stable candidate | All applicable earlier gates; IC-17 only where commercially/operationally justified | Production support follows demonstrated failure recovery, not number of features. |

Milestone numbers are planning labels, not promised release dates. IC-00 and IC-01 can be developed concurrently with IC-02 design; IC-03/05 should not wait for beta. Backup/restore must precede automatic unattended upgrades on valuable data. Each milestone should be split into code, unit/integration tests and documentation issues before implementation.

## Deliberate exclusions

- No QEMU/libvirt-QEMU, Xen, Proxmox LXC or generic host container execution as core workload backend; the QEMU-free build/installed-host invariant stays mandatory. External test infrastructure is not part of the shipped image.
- No Kubernetes, Ceph, Longhorn or heavy web stack as mandatory base dependencies; consider optional integrations only after the standalone API is stable.
- No multi-tenant production or compliance claim based solely on SELinux, signed images, a NIST control mapping or a risk score. Security controls need threat-specific enforcement and tests.
- No unbounded automatic privileged placement, arbitrary host command endpoints, or silent security downgrade for convenience.
- No live migration, GPU passthrough, confidential computing, HA or broad OS support until fundamental lifecycle, recovery and policy gates pass.

## Definition of done for every milestone

1. A small architecture decision record describes scope, trust boundary, rollback and upstream provenance.
2. Implementation uses the existing Rust API model and preserves compatibility or documents an explicit versioned migration.
3. Unit and integration tests include failure/denial paths; KVM-dependent tests are run on appropriate infrastructure and their real results are retained. Mocked tests do not count as hardware evidence.
4. Security assumptions, resource impact and installation/upgrade consequences are documented. New privileges are reviewed and enforcing SELinux is retained.
5. CLI/TUI/API docs match behavior; a user can reproduce the acceptance test. Leave checkboxes open if physical hardware, firmware, compatible backend or other evidence is missing.

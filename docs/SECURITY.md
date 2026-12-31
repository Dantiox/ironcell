# IronCell Security Model & NIST Alignment (Beta)

IronCell inherits **`secureblue` IoT** hardening (SELinux enforcing, `hardened_malloc`, reduced attack surface, hardened sysctls) and layers basic controls mapped to NIST SP 800-53, SP 800-190 (Container Security), and SP 800-207 (Zero Trust) as an architectural foundation for future hardening.

## Control Mapping (Beta Baseline)

| Area | Control Reference | Current Implementation |
|---|---|---|
| Hardware isolation | NIST SP 800-190 (4.3, 4.5) | Container workloads run inside KVM microVMs via `cloud-hypervisor` instead of directly sharing the host kernel. |
| Least privilege (containers) | NIST SP 800-53 AC-6 | `ironcell-guestd` runs non-privileged Podman containers with `--security-opt=no-new-privileges` and `--cap-drop=ALL`; no implicit capability is added. Only explicit CHOWN, SETUID, SETGID, FOWNER or NET_BIND_SERVICE requests are accepted. Legacy low-port nginx examples explicitly request NET_BIND_SERVICE; unprivileged-image nginx and pinned Uptime Kuma request none. |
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
The [managed bridge MAC](NETWORK-BRIDGE-IDENTITY.md) is pinned without replacing valid current addresses, to preserve gateway identity through TAP changes.
The optional node-wide [IPv4 egress restriction](NETWORK-EGRESS.md) blocks guest-origin private/special destinations and preserves exact managed publication replies; the legacy/default routed egress remains unrestricted. This is not a per-workload, DNS or physical Internet-only policy.
The disposable Linux network-namespace fixture exercises actual nftables, isolated bridge ports and six allowed/denied TCP paths. Real Cloud Hypervisor guest packet tests remain required before release. Run `bash scripts/test-network-namespace.sh` on a Linux development host with unprivileged user namespaces.

## Known Beta Limitations (Do Not Expose Directly to the Internet)

- **Node-wide credential roles only:** Viewer, Operator and Admin scopes are enforced, but no project isolation or user/account directory exists yet. The bootstrap/rotated administrator token remains for compatibility and recovery. No scoped credential grants per-project authority. See [scoped credential API](API.md#issue-and-revoke-scoped-credentials).
- **No mTLS yet:** remote API uses server TLS + Bearer token (mTLS client certificates planned for a later release).
- **Private guest bridge uses HTTP + per-VM token:** `10.77.0.0/24` is internal to the host bridge; upgrading host↔guest to `vsock` + TLS is planned.
- **Bootstrap token plaintext file:** created once at `/etc/ironcell/auth/bootstrap-token` (`0600`) for first login; delete or rotate via `ironcellctl token rotate` immediately after onboarding.
- **Guest rootfs/kernel updates:** built as a single bootc OS artifact; separate signed guest image channel planned.


### New workload least-privilege defaults

Every new guest container has no added Linux capabilities unless the
operator explicitly requests a supported one. The guest advertises
`minimal_capabilities: 1` on its authenticated health RPC; the node refuses
new guest admissions when that exact capability is missing or unknown.
Older existing containers are not recreated or silently migrated: stopping
and restarting an existing container preserves its prior Podman
configuration, which may have inherited the older NET_BIND_SERVICE default.
Check or deliberately recreate legacy workloads before claiming the new
default applies to them.

An omitted `user` respects the OCI image USER, which may mean UID 0.
Choosing a known unprivileged identity explicitly is recommended when the
image supports it. An explicit `USER[:GROUP]` accepts bounded names or
numeric IDs; no host paths, options or control characters are accepted.
This is not true rootless Podman: the agent runs in its guest's user
namespace with guest root mapped to UID 0. Container root filesystems
remain writable by default. Newly created workloads explicitly select the
packaged Fedora vendor seccomp profile, disable Podman's automatic systemd
mode, and retain the runtime's default mask/label behavior rather than
accept a caller-provided custom policy. The outer Cloud Hypervisor guest boundary and host security
policy remain distinct. Arbitrary workload images are not automatically
signature-verified by IronCell; the host OS signing policy is not proof
of workload image authenticity.

Older images whose entrypoints require low ports or privilege transitions
may need explicit NET_BIND_SERVICE, CHOWN, SETUID, SETGID or FOWNER.
Use only capabilities actually required, or prefer a maintained non-root
image listening above port 1023. No automatic retry with broader
privileges occurs. Unsupported privileged mode, host networking, device
passthrough, arbitrary host/socket mounts and unrecognized workload
fields are rejected; named volumes remain distinct owner-scoped guest
storage. Real KVM capability observation and application compatibility are
separate acceptance gates from argv and admission tests.

Newly created workloads additionally receive an explicit fixed
`--pids-limit=512` on the guest Podman run argv. The API does not expose a
PID limit field or an unlimited override. The guest advertises
`fixed_pids_limit: 512` through authenticated health only after observing
the cgroup-v2 pids controller in the guest root controllers and delegated
subtree. The node requires this exact capability before new durable admission
or guest POST and the guest rechecks controller availability before creating
anything. The field describes support for the new-run policy, not observation
of the actual kernel cgroup of every container. A dedicated KVM workload
probe must validate `pids.max` on a real guest. Existing containers are never
recreated or retroactively claimed as limited; start/stop, inventory,
reconciliation and explicit deletion retain their existing paths even on
older guests. PID cgroup limits bound tasks (including threads), not memory,
CPU, disk usage or the guest agent itself.

Newly created workloads use fixed
`--security-opt=seccomp=/usr/share/containers/seccomp.json` and
`--systemd=false`. The latter prevents an image init command from
automatically enabling Podman's systemd mode, which can create additional
mounts and leave the cgroup-v2 hierarchy writable. Systemd-dependent images
are not silently retried with that exception enabled. No caller-defined
seccomp profile, unconfined setting, mask/unmask, or systemd flag is accepted.
Legacy containers are not recreated or changed.

The guest observes the packaged vendor profile at its fixed path (regular
root-owned, not group/world writable, bounded read, nonempty duplicate-free
JSON deny-default profile with syscall rules) and the kernel's available
seccomp filter actions. It advertises authenticated
`vendor_seccomp_policy: 1` for the newly created workload policy only after
those preflights. The node requires the exact capability before new durable
admission/guest POST, and the guest rechecks the vendor profile/kernel
metadata before any volume or new container creation. Existing inventory,
lifecycle and explicit recovery remain available. Neither the file sanity
check nor health is a cryptographic provenance proof, a custom syscall
allowlist, or evidence that a specific old/new container's kernel filter
is active. The trusted guest OS owns the profile; Podman/libseccomp parse
and apply its complete semantics. A real KVM fixture must observe seccomp
filter mode and filters, read-only proc/sys/cgroup mounts, and a known
masked object without reading sensitive proc contents. Missing kernel paths
are unknown, not proof of masking; default mask paths are not replaced.
No SELinux-in-guest or full syscall policy claim follows from these checks.

The observed Fedora 45 guest in green KVM run 52821288626 contained
Podman 6.2.1, containers-common 0.70.0 and libseccomp 2.6.1 (guest build
evidence artifact 18270562139). See upstream
[Podman 6.2.1 run](https://docs.podman.io/en/v6.2.1/markdown/podman-run.1.html)
and [Fedora containers-common file list](https://packages.fedoraproject.org/pkgs/containers-common/containers-common/fedora-45-updates.html)
for the vendor path and systemd/default mask semantics. The matching
[upstream common v0.70.0 profile](https://github.com/podman-container-tools/container-libs/blob/common/v0.70.0/common/pkg/seccomp/seccomp.json)
uses a deny-by-default ERRNO action; its exact distro-packaged bytes are not
in this inventory. This is a package inventory observation, not a measured
runtime filter from that earlier run.


The ordinary CI API smoke runs the guest binary against a fake Podman
child on the runner, not inside the Fedora guest. When the fixed profile
or delegated PID controller is absent it checks the exact 503 denial,
no Podman invocation, and malformed-input refusal. With both real
preflight capabilities available it additionally checks the full argv,
secret transport and redacted failure through that fake child. A Rust
test always verifies isolated private profile/action fixtures with the
production argv builder and a fake child, including the sealed environment
file and redaction. These tests never substitute a host security policy
or claim actual container filter enforcement; the mandatory KVM
in-workload observations remain the separate runtime gate.

### Reserved workload-root remap foundation (not active)

The schema-4 host foundation recognizes a closed, internally reserved
`workload_root_remap_v1` cell variant and exact manifest/kernel/rootfs
SHA-256 pin. Standard cells omit these fields and use the unchanged schema-1
guest build evidence. A remap bundle has its own fixed packaged directory
`/usr/share/ironcell/guest-remap-v1`, separate verification cache and strict
schema-2 build evidence (variant, exact outer UID/GID counts 131072, init
digest). The checksum and build evidence are local artifact integrity, not
an independent publisher signature. No remap profile is currently admitted
or selectable through an API; even a complete inert reservation cannot
launch. A standard cell cannot silently interpret remap fields.

The sticky state schema 4 refuses an old schema-3 daemon even after deleting
the last reservation. Existing schema-1/2/3 states remain readable, and
standard volume/readonly reservations cannot lower schema 4. Inert remap
reservations require an isolated cell, exact bundle pin and dedicated owner,
no active/resident/pending workloads, port forwards or boot intent. Ordinary
admission and restart are refused; no guest image fallback or disk clone
is attempted. Snapshot creation/restore are refused, so no legitimate
remap snapshot is exportable; historical offline standard exports remain
unchanged. A future admitted variant must separately enforce exact
profile-bound backup/snapshot identity and observed workload lifecycle
before enabling these operations.

The disposable KVM remap experiment is not production admission. The future
workload-root remap mode must independently prove kernel UID/GID mapping and
identity on creation/restart before service publication. This does not make
the Podman engine rootless.

### Default dedicated placement and explicit co-location

New ad-hoc workloads using omitted/Auto placement now default to a dedicated
isolated cell, including a direct request that supplies stack metadata.
Only an explicitly reviewed checked stack with a named composition may
auto-group eligible workloads into a stack cell. Explicit Shared or a
Named request resolving to a shared/stack cell is narrowly admitted only
with explicit nonzero numeric UID:GID, no added capabilities, environment
overrides, managed volume claims or sensitive flag, and the existing
risk/memory/capacity policy. These are request-level safeguards, not proof
that an arbitrary image's process or persistent state is safe. Added
capabilities require literal isolated placement or Auto resolving to an
isolated cell; Named/Shared cannot select such an exception. No implicit
fallback changes identity, adds privileges or broadens resource admission.

Existing registered workloads retain exact reapply/start/stop/delete
semantics; this is a prospective admission rule, not migration. A
new co-located workload records a durable `colocation_verified` admission
marker (not a kernel attestation) only after guest confirmation.
The node fences state at schema 5 before the guest POST, even if the
outcome is ambiguous or the workload is subsequently deleted. Older
daemons that cannot understand schema 5 refuse startup; ordinary
volume/runtime-profile state updates cannot lower the fence. New isolated admissions also require empty guest container inventory. Unmarked
legacy co-residents or untracked guest inventory, including inactive
leftovers, prevent adding new co-residents. Explicit Shared can choose a
new suitable pool instead; direct Named refuses the unsafe target. Checked
plan/apply use the same policy and projected marker, and re-check actual
registered state before each effect. There is no claim of automatic
migration or isolated storage for previously co-located workloads.

New guest workload admission also requires the authenticated exact
`managed_image_volume_policy: 1` capability. Missing/unknown/incorrect
capability rejects before durable workload reservation and guest run
(a newly allocated VM may already exist for the readiness check). Older
registered lifecycle/reconciliation is not blocked by this new-only gate.
### Explicit identity for new workloads

New ordinary creation requests must select an explicit nonzero numeric
`user: "UID:GID"` (both canonical decimal 1 through 4294967294), optionally
with `identity_policy: "non_root_numeric"`, or declare one of two compatibility
exceptions. `image_user_acknowledged` leaves USER to the image and requires the
`user` override to be absent; `explicit_user_acknowledged` uses the caller's
validated USER override, including a name or UID 0. Both compatibility modes
require explicit isolated placement and empty authenticated guest workload
inventory, not merely a cell name. Existing durable same-owner volume claims
are not workloads and may remain for explicit recovery. A stopped untracked
container still denies creation; no implicit removal or data migration occurs.
An explicit SETUID or SETGID capability also requires the acknowledged
compatibility policy. No automatic privilege fallback.

The CLI supports `--user UID:GID` for strict numeric intent,
`--allow-image-user --placement isolated` and
`--user USER --acknowledge-user-override --placement isolated` for compatibility.
The same typed fields apply to checked stack plan/apply and direct API requests.
The curated fixed NGINX readonly policy remains a closed image-specific
exception; pinned Uptime Kuma specifies its existing 1000:1000 identity.
Public registry installation maps its pre-existing explicit user mode.
Mutable local catalog templates require explicit compatibility acknowledgement
before review. No numeric UID is silently imposed on arbitrary images.

Numeric identity is a requested launch identity, not measured ongoing
process identity, user-namespace remapping, rootless Podman, or assurance of
publisher trust. It does not certify supplementary groups, entrypoint behavior
or filesystem access. New admission requires authenticated guest support
`explicit_identity_policy:1`; old guest lifecycle/recovery is not retroactively
blocked. Absence of the new JSON field preserves the exact historical
serialized request digest so exact existing reapply/match still works; an
omitted user policy on a new ordinary request is rejected. No existing
containers, images, volume ownership or data are rewritten.

### Held fixed Whoami read-only profile

The separate typed `whoami_readonly_v1` profile describes only
`ghcr.io/traefik/whoami@sha256:4f90b33ddca9c4d4f06527070d6e503b16d71016edea036842be2a84e60c91cb`
and exact OCI config digest
`sha256:6fee7566e4273ee6078f08e167e36434b35f72152232a5e6f1446288817dabe5`.
It fixes numeric UID:GID 65534:65534 with explicit non-root policy and
the single reviewed entrypoint argument `--port=8080`, one vCPU, 128 MiB,
fresh isolated placement and optional single TCP 8080 publication.
No arbitrary argument, image, env, capability, managed volume, writable
tmpfs or device override is accepted. The typed profile is distinct from
ordinary deployments and from the existing fixed NGINX profile.

The node requires the authenticated exact Whoami guest capability version
before durable workload reservation; the new profile sets sticky schema
6 before guest POST. Schemas 1 through 5 remain valid for their earlier
contracts; ordinary co-location, remap reservations, NGINX and named-volume
state cannot lower schema 6. The profile's snapshot identity additionally
binds its exact closed descriptor; older ordinary/NGINX snapshot identity
remains unchanged. No treated-as-match or implicit retained-data reuse is
allowed. Existing workload lifecycle does not recreate or silently
change the profile.

Do not infer compatibility or measured read-only mounts from this host
descriptor alone. The fixed guest runtime flags, exact selected local
image config, and real dedicated KVM observer must prove the policy on
the actual running workload before catalog promotion.

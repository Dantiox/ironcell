# Held design: private-first stateful catalog bootstrap

Historical baseline: this design began as source/metadata review on
base `46e6f5d`, without a new route, runtime policy, catalog card,
deployment or production acceptance. The initial proposed boundaries
below are preserved for that context. Later dedicated disposable KVM
runs accepted the fixed advanced Memos catalog route and private app
lifecycle (see the evidence sections below). This is not a general
private setup transport, production installation or signed release.
Do not infer universal ingress/egress isolation, an Operator setup
session or access from a management credential alone.

## Historical baseline boundary

- `PortMapping` in `ironcell-core/src/types.rs` contains host_port,
  container_port and protocol only; `PortForwardRule` is the durable DNAT
  tuple plus cell/container identity and active flag. No per-workload bind
  address, source CIDR or private/public exposure enum exists.
- `network.rs:port_rules` matches the single node-wide configured
  external_interface, or any non-bridge incoming interface if unset, and
  any local destination IP of that host port. No source-address test. A
  selected LAN interface is not authenticated access and cannot prevent a
  first-account race from an untrusted device on that segment.
- `InternetOnly` is an opt-in guest-origin IPv4 destination policy.
  It is not ingress restriction, no-exfiltration or application login.
  The exact currently published DNAT reply exception intentionally permits
  legitimate private source clients; it does not make an advertised port
  Internet-only or private. See [NETWORK-EGRESS.md](NETWORK-EGRESS.md).
- `auto_port_forward=false` is node-wide: `api.rs:deploy_checked` still
  passes all requested port mappings to the guest (and guestd binds the
  guest-local port), but builds no host DNAT rules. An omitted mapping
  instead creates neither publication nor a usable guest listener. The
  management API and nftables host/cross-cell protections remain separate.

Existing manual break-glass hypothesis: on an already dedicated node
intentionally configured and verified with auto_port_forward=false before
deployment, the trusted host operator could use an existing authorized
SSH connection with local forwarding bound to the operator's loopback,
targeting the exact guest IP and mapped port. That is a local-admin
operation, not a feature of IronCell or proof that SSH is available. It
assumes a trusted workstation and node, requires actual reachability and
external-denial tests, and must not require changing SSH settings. No
automatic node-wide setting change or enabling SSH: disabling DNAT can
interrupt all other published workloads. A plain LAN port is not a
substitute for private bootstrap. Do not configure this on a user host
for experimentation.

## Original prospective closed scope

1. Add an optional closed host publication scope to stored/request port
   mappings. Absent means the historical node-DNAT behavior and omits the
   field from serialization to preserve historical request hashes. The
   only new value in the first accepted slice is `guest_only`: still
   bind one fixed guest-local TCP port, never emit host DNAT. Start with
   one fresh dedicated isolated stateful preset, not generic port
   forwarding or arbitrary addresses/protocols. A request to publish its
   first-admin port must be rejected before reservation or guest effects,
   not silently converted or secretly exposed. The default card would
   remain without external publication.
2. Persist a sticky next state schema fence (base currently supports v1
   through v8; prospective v9 if still the next unused version) and the
   exact new scope and pending intent durably before any guest workload
   request. A prior binary that ignores the new field or reconstructs
   public mappings must refuse the newer state rather than migrate/reset
   or start it. The OS-update stage/rollback gate must remain fail closed
   on unknown state compatibility. Include volume/snapshot/backup
   compatibility and old hash replay; do not silently alter existing
   desired state, stop legacy workloads or weaken existing profiles.
3. Checked plan/apply binds scope, candidate image/config, cell and owner,
   exact fixed port, authenticated actor, policy, live state/epoch and
   no-publication invariant. Plan creates no VM/reservation; stale or
   altered scope is refused before effects. The mutation transaction
   must derive DNAT rules exclusively from explicitly public legacy
   mappings; never from an arbitrary guest port list. Guest-only is a
   host-enforced property, not a container's advertised ExposedPorts.
4. Keep guest listener and host publication separate in state and UI.
   Guest-only requires **zero** permanent/pending DNAT tuples for that
   mapping, including collision with stale records and former owner
   rules; do not mark it active/public merely because application health
   is good. Guest-local bind ownership remains cell-specific; public node
   port reservation logic must not accidentally convert it. Initially
   prohibit co-location, concurrent setup owner, arbitrary host bind,
   and any mixed public/guest-only mapping on that closed preset.
5. Every lifecycle path must preserve the absence: cancellation after
   durable reservation, checked apply, exact matching reapply, cell and
   daemon restart, failure/recovery, delete, same-owner retained volume
   recreation and snapshot restore. No automatically added `published`
   or `published_reply` rules on restart, configuration toggle, profile
   upgrade or app registration. Inspect `api.rs`,
   `api/stack_plan.rs`, `api/workload_admission.rs`,
   `api/recovery.rs`, `api/checked_start.rs`, state validation and
   diagnostics/UI/CLI together before implementation. A reserved but
   failed/uncertain effect must fail closed under the existing recovery
   semantics; no blind automatic retries or rollback.
6. No publication promotion in this slice. Even successful app setup
   doesn't change network scope. A future transition would need a separate
   operator-reviewed authenticated transaction, actual admin and
   registration proof, durable intended scope, stale-binding protection,
   bounded rollback/withdrawal, and independent tests. Memos still needs
   authenticated app-level access and HTTP transport safety if ever made
   reachable externally.

## Prospective setup access, not an unrestricted proxy

For the already accepted guest-only packet-path boundary, see the
[supervised trusted host-admin setup guide](PRIVATE-SETUP-TRUSTED-ADMIN.md).
It documents an existing authorized SSH session only; it is not an
IronCell setup tunnel or an installed-node app setup guarantee. The later
Memos hosted fixture uses a separate direct trusted-host HTTP path.

Do not serve untrusted app JavaScript on the management/admin HTTPS origin
or put management tokens in its cookies, query parameters, browser storage
or forwarded headers. It could otherwise access same-origin APIs or steal
operator credentials. Do not introduce user-supplied IP/URL/host/port
destinations or generic TCP forwarding.

Prefer a bounded, typed setup session (Operator/Admin only) tied to one
exact eligible catalog owner/cell, registered guest-only TCP5230,
verified live isolated VMM and maintenance/persistence policy, current
actor and state generation. If such a session cannot safely provide the
actual supported Memos HTTP protocol, leave that built-in session held.
The advanced Memos catalog is separately limited to administrators who
already have authorized trusted-host access; the acknowledgement grants
no session. No additional guest privilege or management-plane access is
required by the fixed descriptor.
An initial candidate design is a local CLI-owned loopback-only browser
front end with a short-lived high-entropy local login challenge and
HttpOnly SameSite cookie (trusted local workstation remains a prerequisite).
The CLI uses the existing verified authenticated management transport;
the server's dedicated HTTP setup handler resolves only the registered
preset's exact guest application destination, never a caller-selected
target. App pages live on the separate loopback origin, not /admin.
Operator credentials stay exclusively with the CLI/management transport,
and the app receives its own credentials only. This is a design proposal,
not an implemented reverse proxy or transport security guarantee.

Require explicit begin/terminate, one session per owner, fixed finite
deadline and request/response/body/redirect limits, no wildcard origin,
no forwarding management auth, no raw URLs/query/body/cookie/password
logs, no app account generated/stored by IronCell, no automatic retry
or external egress enlargement. Check session actor/role, cell, guest
identity and publication invariant each request, revoke immediately on
stop/delete/maintenance/credential revocation/unknown policy. No
unrestricted CONNECT, arbitrary upgrades or destination redirects.
Review actual browser request/streaming, CSRF, local-origin/host binding,
and app authentication behavior before choosing a supported subset.
The first app-admin account is created explicitly by the operator in
the app UI. A setup session timing out or failing leaves the app
guest-only; no public fallback or silent second attempt.

## Historical Memos exact candidate and initial hypotheses

Source and prior anonymously verified OCI metadata:
[26.11.3 release](https://github.com/usememos/memos/releases/tag/26.11.3),
[tagged Dockerfile](https://raw.githubusercontent.com/usememos/memos/26.11.3/scripts/Dockerfile),
[tagged entrypoint](https://raw.githubusercontent.com/usememos/memos/26.11.3/scripts/entrypoint.sh),
[tagged registration test](https://raw.githubusercontent.com/usememos/memos/26.11.3/server/api/test/user_service_registration_test.go),
[instance storage source](https://raw.githubusercontent.com/usememos/memos/26.11.3/store/instance_setting.go).
At this initial metadata-only review there was no new image pull or app
execution. Later hosted acceptance is recorded below.

- `docker.io/neosmemo/memos@sha256:5466b9cc0b652b7f93bba3a3e5f4d77fd8552420c6e98ea07508a04d4bcef86a`,
  Linux/amd64, config
  sha256:a950c1e80f4f9df9baf7f65a21590b076bab594045b588e2b92aea8e155a3eb3.
  Stock USER root; fixed explicit UID:GID 10001:10001 bypasses the root
  ownership-repair branch, but successful nonroot managed-volume
  initialization and subsequent ownership are NOT proven.
- One local SQLite/attachments data target `/var/opt/memos`, TCP5230;
  initial 1 vCPU / 512 MiB resource hypothesis, isolated sensitive
  workload, fixed managed claim `data:/var/opt/memos`, zero added
  capabilities, no arbitrary env/args/host mounts. Fixed app argument
  hypothesis: --data=/var/opt/memos --driver=sqlite --port=5230
  --trusted-proxies=none --config-apply=off. No S3/AI/SMTP/SSO credentials.
  Keep reference pinned; no root or capability fallback.
- First account becomes admin, ordinary signup enabled by default even
  with private memo visibility. Require actual private-first setup
  boundary and explicit self-signup disable with anonymous subsequent
  creation refused, including after app/cell restart and recovery.
  Do not auto-create account/password or assume merely private visibility
  prevents takeover.

Original acceptance goals before a general card or built-in setup transport.
The later advanced catalog route has a deliberately narrower scope; the
unmeasured kernel identity and transport goals below remain open:

- Offline typed plan/apply, actor/scope replay, stale/pending, exact old
  JSON/TOML/hash compatibility, sticky schema/new state old binary
  refusal, OS-update fence, lifecycle/cancellation/recovery and UI
  distinguish guest listener from public port; no publication side
  effects on invalid or unconfirmed requests.
- Actual dedicated disposable KVM: denied new LAN/WAN packets to host
  listener and direct routed guest destination (before setup, during,
  after, and after restart/recovery); no managed DNAT or reply rule;
  deny wrong source/cross-cell, existing unrelated public mappings
  unaffected, optional InternetOnly reply policy remains correct.
  Verify authorized operator-only exact setup transport and denial of
  Viewer/wrong actor/expired session/maintenance, destination/path
  bypass, host/control-plane access, management token leakage, same
  admin origin, and repeated setup attempts. Use a disposable network,
  not installed/live host.
- Actual pinned image inspect and runtime kernel UID:GID10001:10001,
  zero added caps, NNP and vendor seccomp, local managed volume owner and
  bytes (no chown/root fallback, no anonymous mounts), /healthz, app admin
  creation over the private setup path, explicit self-signup disable and
  anonymous second-account denial. Create synthetic private memo and
  attachment, verify exact contents through authenticated app after
  cell restart and same-owner explicit recovery; reject cross-owner
  access. Snapshot/restore and disk-retention capacity remain separate
  gates. No real user credentials or external app services in tests.
  Test bounded egress under actual node policy; do not claim no app
  outbound or exfiltration.

## Excalidraw official client: low state complexity, not a nonroot preset

Anonymous exact OCI manifest/config metadata on 2026-12-31, no image
layers fetched or code executed:

- Official [self-hosting documentation](https://github.com/excalidraw/excalidraw/blob/master/dev-docs/docs/introduction/development.mdx)
  identifies `docker.io/excalidraw/excalidraw:latest`. Index
  sha256:f7ee194addd607bf831d2af0f0a34463dd4225e426cf35199ef0b12a803398e9
  (2385 bytes); unique linux/amd64 child
  sha256:4542f30bea392b833822d0e7db4fa2220e6706ca962c082add2665159fa91758
  (2002 bytes); config
  sha256:5c520cb1dfcc982b16c490c0c0f2a666f1baafce8ea3b5de6085e03ec26744dc
  (11362 bytes). Raw SHA and child/config descriptor sizes verified.
  Config: Linux/amd64, unset USER (root default), exposed TCP80,
  no declared Volume; stock /docker-entrypoint.sh,
  nginx -g daemon off;. No source/revision pin label.
- Upstream [Dockerfile](https://github.com/excalidraw/excalidraw/blob/master/Dockerfile)
  uses standard nginx stable alpine slim, not nginx-unprivileged;
  no final USER override. This corroborates the OCI config but is not
  independent provenance of the exact latest child build. Do not force
  UID101 into stock entrypoint/port80/pid/cache paths and pretend it
  succeeds, or broaden capabilities. The exact current official image
  therefore fails the requested minimum-privilege nonroot criterion.
- The upstream documented image is only the static browser client;
  sharing/collaboration is not supported by this self-hosted image.
  Drawing export/local files or browser storage, not server-side
  persistent collaboration. Browser-origin outbound behavior is not
  constrained by guest InternetOnly. Do not promise offline-only,
  private cloud integrations, or server backup of drawings.
- No new curated card for this exact stock image yet. A separately
  reviewed exact-source build using an unprivileged static server and
  8080 could be useful, but would need authenticated source/build
  provenance, immutable signed artifact, actual least-privilege
  NGINX/HTTP/browser and no writable application state proof. It is not
  currently an upstream official nonroot image. No third-party image
  substitution or arbitrary cap override.

Both Excalidraw paths remain held. Existing validated templates and
ordinary catalog provider behavior are unchanged.

### Phase-one hosted feasibility fixture (accepted on exact source)

The exclusive manual `memos_phase1_candidate=true` mode (all other
23 inputs false) is deliberately **not an app setup or catalog
acceptance**. It follows successful ordinary KVM and independently
verified timing, using the same standard guest bundle. The disposable
daemon listens only on the protected Unix socket; no management HTTP,
proxy, tunnel, external app publication or real user account is added.

The single fixed deployment is the exact Linux/amd64 image child and
previously hash-verified config above, with explicit numeric
`10001:10001`, `non_root_numeric`, one owner-scoped
`data:/var/opt/memos` volume, one guest-only TCP5230 mapping, no added
caps and no privileged mode. The [tagged Dockerfile](https://raw.githubusercontent.com/usememos/memos/26.11.3/scripts/Dockerfile)
already provides the Memos binary in ENTRYPOINT, so the fixed command
array contains only flags. The [entrypoint](https://raw.githubusercontent.com/usememos/memos/26.11.3/scripts/entrypoint.sh)
skips its root-only ownership-repair path when given the explicit
nonroot user. There is no root/chown/privilege fallback or second
attempt. A real failure remains an unaccepted candidate. The actual
strict hosted run [53041809470](https://github.com/Dantiox/ironcell/actions/runs/53041809470)
on exact [d625cdd](https://github.com/Dantiox/ironcell/commit/d625cddff2614ac3a5e9113d2e785ec6386bf56b)
completed with exactly one success marker and no failure marker.

The exact [server startup](https://raw.githubusercontent.com/usememos/memos/26.11.3/cmd/memos/main.go)
migrates the SQLite store before serving;
[healthz](https://raw.githubusercontent.com/usememos/memos/26.11.3/server/server.go)
requires a live database ping and returns `Service ready.` as a
[plain-text body](https://raw.githubusercontent.com/usememos/memos/26.11.3/internal/httphandler/httphandler.go).
The fixture must observe real HTTP200 and these exact body bytes on
the host's direct guest listener, and an anonymous instance profile
with exact version, private access mode, non-demo and setup still
required. It never creates an account, changes signup settings or
posts app data. The authenticated IronCell volume metadata endpoint
and durable registry must agree on the managed claim and both owner
pins, with no pending or host DNAT/reply intent.

The existing isolated peer has a fixed RFC1918 source and route.
Counter-only SYN witnesses before DNAT and before/after managed
forward filtering show the initial node tuple denial, then denial of
node and direct private guest TCP while host health is positive.
HTTP error responses are not counted as transport denial. The
fixture stops the exact cell through its lifecycle before creating
an 8 GiB snapshot and independently verifies its recorded digest.
Read-only `debugfs stat` checks only the fixed owner-derived volume
path to `memos_prod.db`: regular inode, positive size and UID/GID
10001:10001. The [tagged profile source](https://raw.githubusercontent.com/usememos/memos/26.11.3/internal/profile/profile.go)
defines that SQLite production path. No live disk inspection, database
content reads, app shell or fixture writes to the app data are used.
The named snapshot is deleted; the same cell restarts with the
existing volume and repeats health/profile and ingress denial. Final
cell removal drops the owner pins, disk and socket, clears all
publications and retains schema v9. The witness table and exact peer
alias/routes are removed.

This gate is meant to establish fresh database initialization,
on-disk database file ownership and basic private lifecycle feasibility
only. It does **not** independently measure kernel process UID/GID or
capability masks, verify real app account/signup/role control, memo or
attachment bytes across restarts/recreation, or establish an
authenticated setup transport. The later phase-two app fixture addresses
account and persistence requirements, not kernel process identity or setup
transport. Only fixed stage diagnostics
and the exact singleton success marker can appear in the hosted logs;
a nonzero command exit is always failure.

### Phase-two application-specific acceptance fixture (accepted on exact source)

This is a distinct, default-false hosted `memos_phase2_candidate`
mode, contingent on actual phase-one acceptance. The phase-one fixture
itself remains unchanged. It repeats the same pinned image, explicit
numeric nonroot request, private guest-only one-TCP placement, managed
local volume, bounded peer SYN denial and no publication receipt.
The host-only application fixture is not a new IronCell route or proxy.

The [26.11.3 user and auth protobufs](https://raw.githubusercontent.com/usememos/memos/26.11.3/proto/api/user_service.proto)
and [auth protobuf](https://raw.githubusercontent.com/usememos/memos/26.11.3/proto/api/auth_service.proto)
define direct first-user creation and password signin. The fixed client
generates disposable synthetic credentials, verifies the first returned
role `ADMIN` and canonical `users/<username>`, signs in and independently
checks the current user. The
[instance service](https://raw.githubusercontent.com/usememos/memos/26.11.3/server/api/instance_service.go)
currently ignores update masks: GET the complete GENERAL setting,
change only `generalSetting.disallowUserRegistration`, PATCH that complete
object, and compare the read-back. Fresh anonymous valid account creation
must return 403; the admin user list must still contain exactly one account.
The STORAGE setting must already identify the local default, without any
S3 or storage modification.

The client uses the tagged
[memo](https://raw.githubusercontent.com/usememos/memos/26.11.3/proto/api/memo_service.proto)
and [attachment](https://raw.githubusercontent.com/usememos/memos/26.11.3/proto/api/attachment_service.proto)
REST resource bodies to create a synthetic PRIVATE memo and 48-byte
binary attachment with a fixed benign name. The exact memo link may be
omitted in the immediate SQLite insert response (the create object lacks
the joined memo UID); both subsequent authenticated GETs and the nested
memo attachment receipt must prove that link and creator. The fixed
[attachment file route](https://raw.githubusercontent.com/usememos/memos/26.11.3/server/fileserver/fileserver.go)
must return the exact bytes with bearer auth; both anonymous memo and file
requests must return 401. No cross-admin isolation is claimed.

The fixture repeats all readback and registration denial after a cell
stop/start, and again after checked same-owner workload recreation on
the existing retained dedicated cell. Both repetitions use fresh
password signin, never a retained access token. The app helper uses
only the exact numeric guest address and port, bounded HTTP bodies,
no proxy, redirect, cookies or arbitrary target. The test-only credentials,
resource identities and synthetic content live only in a private mode-0600
file inside the fixture's mode-0700 disposable temp directory; tokens are
in memory only. Neither request nor response content is printed; the
fixed gate requires clean exit and one exact success marker. Cleanup
deletes the fixture workload, owner-pinned cell/disk, snapshot, temporary
files, routes and witness rules. These tests are not run against installed
nodes or local developer machines.

The actual strict generic checked-stack phase-two run
[53044311317](https://github.com/Dantiox/ironcell/actions/runs/53044311317)
on exact [b7c9e121](https://github.com/Dantiox/ironcell/commit/b7c9e121567e3ada0a5a13e75e9c2bb636825d35)
completed with exactly one success marker and no failure marker. It
establishes the fixed synthetic app account/signup, authenticated bytes
and private lifecycle behavior described above, not the later dedicated
catalog routes. It does not establish a production setup-access transport,
scoped IronCell Operator/Viewer setup authorization, kernel process
UID/GID/capability evidence, rootless Podman, arbitrary app support,
or tested restoration from a backup.

### Dedicated advanced catalog-route acceptance (accepted on exact source)

The earlier phase-two hosted evidence on exact `b7c9e121` (run
[53044311317](https://github.com/Dantiox/ironcell/actions/runs/53044311317))
used the generic checked stack lifecycle. It established actual app
persistence and private scope, not the subsequently added dedicated
catalog endpoints or card. This extension retains the same exclusive
phase-two flag (25 workflow inputs total), fixed app and network gates,
stopped DB-inode proof and retained same-owner recovery.

The dedicated catalog extension uses
the actual Admin-only `POST /v1/catalog/memos/plan` and
`POST /v1/catalog/memos/apply` routes, submitting only the fixed workload
name, explicit trusted-host-access acknowledgement, and the reviewed
digest on apply. No image, resources, port, privileges or other fields
are accepted from the fixture's catalog descriptor. False acknowledgement
is rejected on both routes; fresh preview and denial preserve the exact
durable state bytes, absence of prospective cell disk/snapshot/socket
paths, and absence of managed publication. The actual checked apply
must create the expected dedicated running cell and workload.

A separate **read-only** generic preview of the exact fixed typed request
must then match the persisted request digest, independently confirming
the requested numeric identity, image, fixed arguments, privileges,
resources, volume and guest-only port without claiming live kernel
identity. Replaying the catalog apply must return the exact 409 stale
rejection with no state or publication changes. After workload deletion,
the retained owner must produce a catalog conflict with no digest;
catalog replay remains denied, with the retained state unchanged.
Only the existing generic checked manual same-owner recovery path is
then used to verify unchanged app bytes and private lifecycle.

The actual strict catalog-route phase-two run
[53047730128](https://github.com/Dantiox/ironcell/actions/runs/53047730128)
on exact [70bef0d](https://github.com/Dantiox/ironcell/commit/70bef0dab4644b98001f36496a6038e23f8aa20c)
completed with exactly one success marker and no failure marker. This
accepts the fixed Admin catalog plan/apply, acknowledgement/replay and
retained-owner denial, descriptor receipt, host-local direct HTTP app
setup and private data lifecycle under the tested packet path. The
combined disposable Brave/Chromium UI/API fixture is separate; it does
not prove a live Memos app, successful browser-based setup, or real
operator SSH/proxy. The accepted advanced catalog route requires
separately authorized trusted-host access and has no built-in setup
transport. Installed-host behavior, actual kernel process identity and
capability masks, rootless Podman, general setup sessions, backup restore,
and production signed release remain beyond this evidence. See
[MEMOS-PRIVATE-CATALOG-API.md](MEMOS-PRIVATE-CATALOG-API.md).

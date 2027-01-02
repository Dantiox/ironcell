# Optional web administration

IronCell provides an opt-in administrative interface served by the daemon
on its HTTPS management origin. The web interface uses the same REST API
and authorization rules as ironcellctl and the TUI; it does not create a
separate management endpoint or grant privileges that the supplied bearer
credential does not already have. The interface is localized in Russian by
default; wire-level fields, image references, request IDs and operational
values remain unchanged. The visual theme uses the neutral dark
[Omarchy Solitude palette by HANCORE-linux](https://github.com/HANCORE-linux/omarchy-solitude-theme/blob/main/colors.toml):
background `#101315`, foreground `#cacccc`, accent `#798186` and active
border `#a8adb0`. Layered surfaces and semantic status colors are
contrast-aware adaptations; no external theme assets are loaded.

In the existing `[api]` section of `/etc/ironcell/config.toml`, enable the
remote listener and web UI:

```toml
[api]
listen_tcp = true
tcp_addr = "127.0.0.1:9443"
web_ui_enabled = true
```

Choose the appropriate management address for your deployment. After applying
the configuration using your established service-management workflow, open
`https://<management-address>:9443/admin/` in a browser on the same HTTPS
origin. Do not expose the interface to an untrusted network without your
deployment's independent management-network protections.

## Browser trust and authentication

- The browser must trust the TLS server certificate for the management
  hostname/IP address. Use a properly provisioned and trusted certificate;
  do not bypass certificate validation or browser security warnings.
- If the listener requires client certificates via the optional
  [mutual TLS configuration](MTLS.md), the browser must already be configured
  with a valid authorized client identity. mTLS authenticates the transport,
  not the bearer credential or its role.
- Supply an existing bearer credential through the web UI. The UI keeps
  authentication in the current page's memory, uses explicit Authorization
  headers, and makes same-origin requests. It does not use authentication
  cookies, browser credential storage or cross-origin (CORS) access.
- An issued scoped credential's token is returned only once. The UI displays
  it in the current ephemeral view with an explicit copy action; dismissal,
  refresh or leaving the view removes the reveal. Save it to an approved
  secure location before dismissing. Remember that your operating system
  clipboard is separate from application memory.
- The overview and sidebar display the current authenticated role from
  `GET /v1/auth/whoami`; the overview shows the scoped credential's absolute
  expiry in UTC. The endpoint returns only the caller's role, authentication
  kind and expiry (if applicable), never a token, credential ID or label.
  A legacy or unavailable identity endpoint shows an unknown role; actual
  permissions remain enforced by the API on every request.
- Use the least privileged role required. Viewing maintenance status is a
  viewer operation; changing maintenance mode, viewing/revoking/issuing
  credentials, reading and exporting audit pages, and host OS update status,
  check, stage and rollback require an admin credential.
  The API, not the web controls, enforces permissions.

The Maintenance view controls the existing durable admission freeze. Entering
maintenance does not stop healthy workloads; exiting can start deferred
recovery. Credentials have finite lifetimes (1 second to 30 days), and
revocation invalidates their bearer use. Audit filters apply only to the
current fetched page (10–200 events), not to unbounded server history. Newest
starts a fresh traversal; Older follows the node's opaque cursor. Expired
pages require restarting from Newest. Download page JSON explicitly saves
the entire current page including its continuation cursor, even when local
filters hide some records. Treat these exports as private operational data.
The node's bounded local audit log is not independently tamper-proof.


## Management views

- **Metrics:** logical allocation reservations and limits, aggregate workload/port state, persistence and maintenance, plus measured Linux load, memory availability and state-filesystem headroom. Host measurements are not per-cell utilization; missing samples are shown as Unknown. Aggregate API counters and histogram percentile bounds reset on daemon restart and do not measure VMM boot latency.
- **Diagnostics:** read-only workload preflight with pass/warn/fail/unknown results; not upgrade safety proof. Prepare and explicitly download a redacted support report with viewer access; it contains only fixed preflight statuses and allowlisted aggregate metrics, no logs, secrets or names. Review before sharing.
- **Overview:** node status, cell and workload counts, host checks, and management endpoint information.
- **Cells:** list resources; create, start, stop and delete cells. The daemon enforces allocation limits and safe lifecycle state. Pending deployment recovery is shown separately, with explicit administrative deletion only. Each cell with an unambiguous creation timestamp offers a Viewer-readable exact jump to its registered containers. Fresh bounded cell/container registry reads must match that cell creation stamp, unique names and registered member count; missing, recreated, duplicated or inconsistent records show Unknown, not another cell. No guest probe, log or process observation is automatic. Refresh and workload-action refresh recheck the same cell selection; explicit show-all or navigating to another section leaves scoped inventory.
- **Containers:** deploy using the existing placement policy, inspect workload state, view logs, stop and delete workloads; only supported request fields are shown. Recorded vCPU demand is displayed; legacy unknown demand is never treated as zero. A separate read-only stack preview compares typed JSON manifests with registered state.
- **Access map (Ports):** Viewer-readable local filter over registered container, cell, project and port intents. The separate bounded GET responses are checked for matching workload/cell/port/scope and target IP; inconsistent or failed reads show Unknown rather than partial guesses. Guest-only entries have no registered node DNAT, but this view does not test actual ingress/exposure. No guest IP or app URL is offered, no network probe or mutation occurs. Exact registry navigation rechecks both workload and cell creation timestamps, image, mode and port mapping; a changed/missing record is not silently selected. This is not a live container object identity or an access authorization.
- **Snapshots:** list and create offline snapshots of stopped cells. An authenticated Admin can publish an already locally staged export using the exact same surviving stopped cell, snapshot ID and both independently trusted disk/manifest SHA-256 digests. The browser has no upload or server-path selector; staging requires the local root CLI. Import does not restore or start the cell, and an unconfirmed outcome is not automatically retried. Restore is a separate explicitly confirmed action; delete removes only the named snapshot without touching the live disk/recovery copy. Cross-node or recreated-cell recovery is not supported. See [snapshot limitations](SNAPSHOTS.md).
- **Maintenance, Credentials, Audit:** the management operations described above.
- **OS updates:** administrator-only bootc status, metadata check, stage and queued rollback on an explicitly enabled node; never an automatic reboot.

### Host operating system updates

The OS update view is a client of the dedicated administrator-only host
update API. It is not a general shell or package manager. The opt-in
`[api] host_update_enabled` setting controls access: the configuration
schema and development example default to false; the installed appliance
explicitly enables it in its shipped configuration. Set it to false to
disable updater access from this daemon. Enabling the web UI alone is not
sufficient. The separately confined root-only, socket-activated updater
service and its private local socket must be available; the web-facing daemon
does not acquire arbitrary host mutation privileges.

- **Status / Check:** inspect observed booted, staged and rollback
  deployments and fetch metadata for the currently tracked image. Check
  can run without enabling maintenance; it does not stage an update.
- **Stage:** after reviewing the candidate, explicitly enable maintenance,
  stop all managed cells and workloads, confirm that durable state is healthy
  and that no live guest handles, active publications, pending deployments
  or desired cell restart intent remain, then confirm the staging action.
  Stage resolves the existing trusted signed channel again; a prior check
  is advisory and does not pin the digest that will be staged.
- **Rollback:** the same explicit confirmation and maintenance/stopped-workload
  safeguards apply. With no change already queued, it selects a previous
  signed same-channel deployment for the next boot. It is not a workload,
  snapshot or data rollback.

Only the existing trusted signed IronCell repository channel is eligible
(`ghcr.io/dantiox/ironcell:home-beta` or `:latest`, with the effective
`containerPolicy`/`sigstoreSigned` policy and pinned shipped public key).
The API cannot select an arbitrary image, command, channel, trust key or
signature bypass. Missing trust, updater availability or unsafe state is
reported instead of silently switching sources or relaxing policy. A
reported or cached digest is not independent proof of a release signature.

None of these operations reboots the machine, applies an update live, starts
or stops workloads, or changes maintenance automatically. Review the actual
queued deployment before arranging a separate local operator-controlled
reboot. Maintain local console/bootloader recovery access. An uncertain
operation requires local inspection and reconciliation; the UI has no
remote marker-clear or recovery bypass.

Understand [bootc filesystem semantics](https://github.com/bootc-dev/bootc/blob/main/docs/src/bootc-filesystem.7.md)
before updating. With the normal deployment model, upgrades merge local
`/etc` configuration into new deployments; a rollback returns to the
previous deployment's `/etc`, so subsequent changes may not carry over.
`/var` is shared and persists across deployments: IronCell's default stored
state, workload disks and application data there are not reverted by an OS
rollback.
Independently verify configuration and data backups, compatibility of
persistent state with the prior OS, and the recovery path before rebooting.

The same operations are available through the authenticated CLI:
`ironcellctl os-update status`, `ironcellctl os-update check`,
`ironcellctl os-update stage --yes` and
`ironcellctl os-update rollback --yes`. See the
[operator update guide](OS-UPDATE.md),
[host OS update API and helper safeguards](HOST-OS-UPDATE.md) and
[signed release/channel promotion guide](SIGNED-UPDATES.md) for precise
configuration, commands and trust requirements. The helper is integrated
with the real bootc command path, but fixture/browser verification is not
a signed release, a real installed-node upgrade or an A→B→A reboot/rollback
acceptance result. Those gates remain open.

### Named-volume workloads

In **Контейнеры** (Containers), optional guest-local writable named
volumes may be declared one per line as `data:/app/data` (maximum eight),
with explicit isolated placement. The **Стэки** checked manifest similarly
accepts a `volumes` array with the same strict claims and
`"placement":"isolated"`. The backend enforces the supported guest
capability, namespace and admission policy; these are not arbitrary host
paths or mount options. Both write flows warn about retention and schema
compatibility before submission. The inventory shows declared claims and
the cell's durable logical owner, not a live check of mounted data,
volume sizes, ownership inside the guest or application health. Each workload with valid
declared claims offers an explicit **Проверить метаданные томов** action
(Operator/Admin). The read-only request verifies registered owner-labelled
local volume and writable mount metadata against the node's current
registry at observation time only. The response supplies claim names,
not target paths; a displayed path may be stale after a redeployment with
the same name/claim but changed target. A match does not verify the
displayed path; refresh the inventory. It does not check file contents, storage capacity, active mount namespaces, or application
health. No automatic polling occurs. Unknown/denied/unsupported or changed
registry states are shown explicitly; stale results from a replaced
view or credential session are discarded. See [observation API](VOLUMES.md#read-only-observation-of-registered-workload-claims).

Workload stop/delete and cell stop/start leave the retained guest disk and
owner pin intact. The same logical workload and claim deployed into its
same surviving dedicated cell may reuse that data; replacing/deleting the
cell destroys its named volumes, not a portable backup, and the retained
ownership prevents unrelated workloads from entering that cell. There
is no separate list/delete/prune/migration or volume sharing operation.
Deletion of an entire cell is explicitly destructive; application-
consistent backups are the operator's responsibility.

First durable reservation advances inventory to schema v2 even if guest
creation later fails; the schema fence remains after all cells are deleted.
Managed OS stage/rollback are currently refused until exact target image
schema compatibility has been independently verified. The fence does not
cancel an already queued deployment or govern external boot selection;
do not reboot into unverified target images. See [named volumes](VOLUMES.md)
and [OS update compatibility](HOST-OS-UPDATE.md#named-volume-state-compatibility-fence).

Dedicated real KVM [acceptance run 52816722550](https://github.com/Dantiox/ironcell/actions/runs/52816722550)
on commit `89179df` verified retained named-volume bytes after workload
recreation and microVM restart, and rejection of cross-owner placement.
It did not verify application-specific database recovery, every image's
initial user ownership, or a portable import. The held Uptime Kuma
candidate remains outside the shipping store until its own dedicated KVM
gate; see [candidate acceptance](STATEFUL-CATALOG-CANDIDATES.md).

### Public Docker Hub discovery and checked installation

The store's separate **Публичные образы Docker Hub** section is a
read-only, manually initiated search of public repositories on **docker.io**
only, not a universal OCI registry browser. The daemon sends normalized
search text to Docker Hub; do not enter credentials or private queries.
Results are bounded to twenty repositories per page and five pages,
with explicit pagination. The browser presents canonical repository
names and registry-reported metadata, not upstream HTML, descriptions,
provider links, or application installation recommendations.

Select a result, enter an explicit tag, and request its linux/amd64 digest
metadata. If confirmed, the browser shows the exact digest reference
`docker.io/namespace/repository@sha256:…` for explicit copy only.
The tag and digest are reported by Docker Hub; IronCell does not verify
OCI manifest bytes, signatures, vulnerabilities, runtime privileges or
compatibility through this feature. A Docker Official Image marker and
pull counts are upstream metadata, not an endorsement. Neither searching,
selecting, resolving nor copying pulls or starts an image. Metadata alone never authorizes
installation. There is a separate, explicit checked installation form
for a successfully resolved image after an additional explicit immutable
config inspection has yielded a fresh actor-bound install permit.

Invalid inputs, older daemons, unavailable/ambiguous results and request
throttling are reported without raw provider errors. Editing the input,
changing selection/view/session or cancelling the wait discards any
stale result; cancellation does not guarantee that the server's outbound
metadata request was interrupted. New requests are not sent automatically.
The separate **Установка непроверенного публичного образа** form
requires an explicit OCI metadata check using the recent actor-bound
resolver ticket (five-minute lifetime), a separate v2 install ticket, and
a unique instance name. The node builds the fixed sensitive isolated
workload (1 vCPU / 512 MiB) with no added capabilities, managed
named-volume claims, environment or command overrides, or secrets.
The tag lookup alone does not inspect OCI config. The separate explicit
inspection verifies the exact manifest and referenced config bytes against
their digests, requires linux/amd64, and refuses declarations in
`Config.Volumes` or uninspectable config before installation. It fetches
metadata only, not layers. This is not a mount-free or stateless guarantee,
nor does it establish publisher identity, application compatibility, data
retention, or backup/recovery. Do not assume the workload data is protected.
UID/GID 1000:1000 is the default, with no automatic
root or privilege fallback if the image cannot start. Preserving the
OCI image's USER requires deliberately selecting and acknowledging that
mode; it may be UID 0 inside the container. A single TCP publication is
optional and off by default; both port numbers and explicit private
access acknowledgement are required. This is not a network security
configuration or a claim that the application is safe.

The form sends only the resolved repository/tag/digest, ephemeral
v2 install ticket (in the existing resolution_ticket field) and these
bounded options to the dedicated public plan/apply endpoints. The server
verifies the actor-bound install ticket and
uses a create-only checked plan against the exact pinned digest; there
is no generic deployment fallback or reuse. A separate affirmative
confirmation is required. Editing the form discards the plan. A stale
or expired ticket/plan requires a fresh explicit tag resolution and config
inspection; no
automatic retry, re-resolution, capability escalation or rollback
occurs. An uncertain result requires inspecting inventory. Ticket and
plan digest remain in current page memory, never displayed, copied,
stored or inserted into an image reference. A metadata-only older
resolver can copy its digest reference but cannot install.

Separate read-only [Quay](PUBLIC-QUAY.md) and [GHCR](PUBLIC-GHCR.md)
sections copy digest references after verifying the exact index/manifest
bytes; they furnish no install token or plan/apply endpoints. Quay also
offers bounded provider-only repository candidate search; selecting a
result only fills the known-repository field. The tag and resolve action
remain explicit. GHCR supports only known repository/tag resolution, not
search. Neither provider verifies publisher signatures, config or layer
bytes, or runtime compatibility. No global cross-registry search,
automatic install, or fallback to another registry is implied.

The curated catalog below remains a separate checked installation flow.

### Homelab catalog (Магазин приложений)

The bundled local catalog contains a curated set of single-workload OCI
templates for quick homelab deployment. It lists settings supported by the
real deployment API, not an external app store or an image registry. Select
a template and choose a unique instance name. For the six stateless
templates, select vCPU/memory and optionally publish the declared port,
then review the authenticated read-only live stack plan. A separate
affirmative confirmation submits its exact digest and single typed workload
to the checked apply API; Uptime Kuma uses the dedicated fixed-preset
contract below. Only a new isolated
cell and workload may be created: an existing workload or orphan cell is
not reused, modified or restarted. An expired, consumed or stale plan does
not authorize deployment. A partial or uncertain result requires inventory
inspection and a new review, with no automatic retry or rollback and no
fallback to unchecked deployment. The API makes the actual placement,
policy and resource decision; the plan is not a reservation or guarantee.

Images are third-party references, not endorsed by IronCell; mutable tags
may change. The six stateless templates keep their existing generic checked
stack flow and do not request persistent named volumes. Their OCI image
USER is preserved and may be UID 0 inside the container; absence of
added capabilities is not proof of a non-root identity. The two
port-80 presets explicitly request `NET_BIND_SERVICE`; IT-Tools also
retains its reviewed CHOWN/SETUID/SETGID startup requirements. Other
high-port presets and the non-root pinned Uptime Kuma preset request
no added capabilities. No automatic
external catalog downloads, host mounts, devices, registry credentials
or secret injection are offered. The catalog does not claim network
availability merely because the node registered a running container.

Uptime Kuma is the separate, stateful template. Its dedicated read-only
preview and checked apply routes accept only a logical instance name and
optionally one host TCP port (plus the reviewed digest on apply); the
daemon constructs the fixed Linux/amd64 pinned 2.5.13-slim-rootless
image, isolated 1 vCPU / 1024 MiB workload, UID/GID 1000, sensitive
flag and named claim `data:/app/data`. No generic route fallback or
reuse of retained microVM data is offered. The exact candidate passed
[dedicated KVM run 52822454889](https://github.com/Dantiox/ironcell/actions/runs/52822454889);
this does not certify trust, vulnerabilities, another architecture,
or the application's readiness on an operator's own node.

Port publication defaults off. If explicitly enabled, the UI requires a
separate acknowledgement of private first-admin setup: restrict access
to a trusted private network or independently configured HTTPS proxy,
then create the initial app administrator. The UI does not create
credentials, configure TLS, or enforce network restrictions through
that acknowledgement. Without publication there is no host port.

The volume remains tied to its surviving, owner-pinned microVM; deleting
the container retains the volume, deleting the microVM destroys it. The
catalog is for initial installations only: recovery of the same owner
and claim in a retained microVM is a separate manual operation, never
a store redeploy. The durable schema v2 fence and managed OS update
limitations are explicitly warned before apply. Keep independent
application backups; the volume is not portable or independently backed
up by this template.

### Stack deployment (Стэки)

The local draft constructor adds, edits and removes supported rows before
any API request. It accepts a pinned SHA-256 OCI reference, explicit
nonzero numeric UID:GID, isolated placement and CPU/memory, optionally
one TCP mapping scoped **guest_only** (no node DNAT or access tunnel).
No added capabilities, environment, commands, volumes, sharing, or
automatic deployment are generated. This is launch intent, not proof of
non-root execution or rootless isolation. Advanced raw JSON remains
available; rows with any unsupported field are not round-tripped by the
visual constructor. Open a local .json file up to 256 KiB with strict
UTF-8 and the same duplicate-key/field validation. It stays in the local
draft (replacement requires confirmation), with no upload, persistence
or automatic preview. Invalid/unknown/duplicate fields leave the existing
draft unchanged. Editing a row only updates the raw draft when saved
and invalidates any prior review. Apply remains the separate confirmed
checked operation. Explicit **Скачать черновик JSON** saves only a fully
validated visual draft as `ironcell-stack-draft.json` in the user's browser
download location. Pending edits/imports, advanced raw manifests and busy
operations disable export. The file contains only the reusable typed draft,
not server inventory, plan digests, tokens, or arbitrary commands/env/volumes.
Names/images can still be sensitive; inspect before sharing. Reopening the
file is local and requires a fresh checked plan before any apply.

The **Стэки** view previews and applies a typed JSON manifest using the
authenticated checked stack endpoint. Preview and apply require separate
explicit confirmations. The browser sends the exact reviewed opaque
`plan_digest` and manifest to the server, which recomputes under the
mutation lock; there is no second client-side plan/batch race or fallback.
Conflicts, unknowns, absent digests, frozen admission and unhealthy
persistence disable apply. Matching specifications are no-ops even for
stopped workloads. Older daemons without checked apply cannot deploy from
this view.

A stale-plan rejection reports that no entry was attempted and permits a
fresh preview. A partial response identifies created, matched, failed,
drifted and skipped entries; later entries are not attempted after failure
or drift, and no automatic restart, retry or rollback occurs. An uncertain
response requires inspecting current inventory before retrying. Manifest
values are never saved in browser storage, displayed in error receipts or
sent to an external service. See [checked apply](STACK-CHECKED-APPLY.md).

### Read-only live stack preview

In **Контейнеры** (Containers), paste a typed JSON batch (not TOML), for example
`{"containers":[{"name":"web","image":"alpine"}]}`, then select
**Preview stack (read-only)**. This requires Operator or Admin authorization;
Viewer credentials cannot use the preview endpoint. It accepts 1–128
workloads, up to 256 KiB in the browser, and at most 128 port mappings per
entry. Unknown fields, malformed values and duplicate names or host
port/protocol mappings are rejected locally; the daemon remains authoritative
for policy and capacity. The form never triggers deployment or reservation,
is independent of the Deploy workload form, and discards results when edited.
Inputs are ephemeral to the current view; Clear removes input and output.

Preview sends the typed manifest, including any environment/command values,
over the console's authenticated HTTPS connection. Use the CLI offline
`--check` when you do not want those values transmitted. The preview
does not display raw manifest secrets or server error payloads. Its output
contains only registered/planned names, action, reason, cell/state and global
admission blockers. It cannot establish runtime drift, guest readiness or
physical resource availability; Match means the saved request matches, not
that the live guest is in sync. Results may change before apply. See
[stack preflight and live plan](STACK-PREFLIGHT.md).

The console is an additional client, not a new orchestration service. It does
not implement interactive shells, live migrations, off-node backup, cluster
management, or per-project authorization. Use the same operational limits as
the API and keep valuable data backed up off-node.


## Verification

The CI smoke checks the bundled HTTPS assets with strict TLS validation,
CSP and cache headers, role enforcement, disabled-by-default behavior, and
mTLS denial without a valid certificate. It also starts a disposable Chromium
instance in an isolated network namespace and exercises browser sign-in,
viewer denial, maintenance changes, navigation, cell deletion/cancellation,
one-time credentials, audit role denial, page traversal, actual JSON download, mobile layout and reload logout. The
existing KVM workflow separately verifies actual VMM and workload operations.
Run `python3 -B scripts/test-web-palette.py` for the targeted Solitude token,
text and control-contrast regression checks (not a complete accessibility
audit). Browser and helper tests do not establish that an independently
signed release has been published, or that a real installed host can boot
A, stage and boot B, and then roll back to A with compatible state.

### NGINX Read-only

The distinct local catalogue card **NGINX Read-only** requests the fixed
`nginx_readonly_v1` profile and exact pinned NGINX unprivileged image
`docker.io/nginx/nginx-unprivileged@sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8`.
The original NGINX mutable-tag template is unchanged. The reviewed profile
requires a new isolated cell, 1 vCPU and 128 MiB, no overrides or persistent
volumes, and an optional single TCP 8080 publication (off by default).
The form exposes only an instance name and optional host port. Checked
preview/apply, explicit confirmation, existing authorization and stale-plan
rejection remain mandatory.

The disposable KVM acceptance (a24ce6c, run 52936771521) observed HTTP,
read-only root and bounded 16 MiB /tmp tmpfs, UID 101, no unapproved writable
mounts, and repeated observation after a cell restart. It did not perform a
write probe or certify publisher provenance or every installation. Absence of
persistent volumes does not imply the VM disk itself is read-only. This profile
is not applicable to other images. First persisted use creates the sticky
schema-v3 fence, even after deleting the cell, blocking managed stage/rollback
until trusted OS/state compatibility is established. An existing staged boot
is not automatically cancelled. Verify its compatibility before rebooting.

### Explicit user identity for new container creation

The ordinary deployment form requires canonical nonzero numeric UID:GID or
the unchecked explicit USER compatibility acknowledgement. Compatibility
may execute UID 0 inside a dedicated isolated microVM; it is not user-namespace
remapping and is never implicit. SETUID/SETGID also require this compatibility
acknowledgement. No numeric UID is forced on an unrelated image. Mutable local
catalogue templates require explicit image USER acknowledgement before
preview; the existing pinned readonly NGINX and typed Uptime Kuma identities
are unchanged. Registry installers keep their existing explicit user-mode
selection and acknowledgement. Requests still express intent, not measured
runtime process identity or publisher authenticity. Existing workloads are
neither recreated nor reclassified; exact legacy checked matches remain
read-only and explicit lifecycle retains existing settings. New incompatible
or unacknowledged requests are rejected rather than retried with more privileges.

### Traefik whoami Read-only

The distinct local catalogue card **Traefik whoami Read-only** selects the
closed `whoami_readonly_v1` runtime profile and exact Linux/amd64 image
`ghcr.io/traefik/whoami@sha256:4f90b33ddca9c4d4f06527070d6e503b16d71016edea036842be2a84e60c91cb`.
It uses a new isolated cell with a fixed 1 vCPU / 128 MiB request,
`identity_policy: non_root_numeric`, UID:GID 65534:65534, fixed argument
`--port=8080`, no added capabilities or custom command, environment, user,
volume, or host mount. The single optional TCP publication targets 8080
(the suggested host port is 8085; publication is off by default).
The ordinary mutable Whoami template, its port 80/capability exception,
and the existing NGINX Read-only payload are unchanged.

The actual disposable Whoami acceptance for exact 914a34a (run 52959123031,
attempt 2) observed HTTP and the kernel runtime policy, including read-only root,
fixed UID/GID, zero caps, no unapproved writable application mounts, and
repeated observation after cell restart. Unlike NGINX Read-only, this profile
does not add a writable /tmp tmpfs. Generated runtime files and kernel pseudo
mounts may remain writable. This does not claim an EROFS filesystem, global
read-only kernel state, publisher signature, rootless/remap, or compatibility
on every installed node. No destructive write probe was performed.

Whoami reflects HTTP request information, including headers; use it only
inside a trusted laboratory network and never send secrets, tokens or passwords.
First persisted admission fences state at schema v6 or later. Deleting the
instance or cell does not lower the schema; managed OS stage/rollback
remain blocked until trusted compatibility evidence exists. A pre-existing
staged boot is not automatically cancelled. Verify compatibility before reboot.
The UI requires a checked create-only preview, separate explicit confirmation,
and current matching plan digest. No pull or workload is created by review.

### CyberChef Read-only

A separate curated CyberChef 11.7.0 card uses the closed
`cyberchef_readonly_v1` profile and pinned Linux/amd64 image
`ghcr.io/gchq/cyberchef@sha256:5b13e8c8bd766da40d9905987a6dc84059975535aa1f313bc82fe668ce3b9947`.
The ordinary mutable CyberChef template and the NGINX/Whoami cards
are unchanged. Fixed isolated placement, one workload vCPU, 128 MiB,
`non_root_numeric` and UID:GID 101:101 are required. The exact stock
entrypoint and command are retained; user-supplied argv, environment,
extra capabilities, volumes and host mounts are forbidden. Optional TCP
publication targets port 8080 (suggested host port 8086; off by default).
The only application tmpfs exception is /tmp (16 MiB, rw,nosuid,nodev,noexec);
there is no persistent application storage.

Dedicated disposable KVM acceptance at e1fcab2, run 52966141591 attempt 1,
observed actual HTTP/static assets and kernel security/mount evidence.
The profile requires guest capability `cyberchef_readonly_profile:1`;
the checked plan alone does not establish guest compatibility.
Generated runtime files and pseudo mount points may remain writable.
This is not EROFS, a publisher signature, rootless/remap, or a blanket
security or confidentiality guarantee. Do not use an unverified image
for sensitive data. First persisted admission irreversibly fences the
registry at schema v8 or later; deletion does not undo this. OS stage and
rollback through IronCell remain blocked pending compatibility evidence;
previously staged boots are not automatically cancelled. Verify boot
compatibility first. Like the other readonly cards, browsing, selection,
and plan preview do not deploy, and a separate explicit confirmation of
a current checked plan is required.

### Explicit start of an existing typed container

The container inventory offers **Запустить** only as a candidate control
for an operator or administrator, on a stopped registered closed-profile
container (NGINX Read-only, Whoami Read-only, CyberChef Read-only, or the
exact remap profile) in an already running isolated cell with a
registered process identity, no pending deployments, and no named-volume
ownership. Frozen/unhealthy/unknown admission state, unknown role, active
or unverified container/cell metadata disable it. The daemon remains
authoritative for guest capability, identity and port evidence; older
typed objects without the new production label may be rejected. This
does not activate a new store template or imply universal profile support.

After explicit confirmation the panel sends only
`POST /v1/containers/{name}/start` with no body. CLI equivalent is
`ironcellctl container start NAME`. A successful typed receipt confirms
the existing workload is running, not application HTTP availability.
No image is pulled, no container/cell is recreated, no sibling starts,
and only previously registered ports can be published after proof.
A stopped cell must be started separately. Unknown results require
inspection of inventory and ports; the CLI/UI never retries automatically,
substitutes deploy, or silently restores missing proof. Existing stop,
generic exact reapply, cell lifecycle, and historical volume recovery are
unchanged. The exact hosted typed-start gate passed on
[948f33c, run 53055499925](https://github.com/Dantiox/ironcell/actions/runs/53055499925);
the rebuilt remap bundle's separate compatibility boundary is in
[REMAP-PROFILE.md](REMAP-PROFILE.md). This is not an installed-host or
old-pin migration claim.

### Наблюдение процессов VMM
В разделе «МикроВМ» отдельная таблица показывает RSS процесса Cloud
Hypervisor на хосте и его накопленное время CPU (не процент загрузки).
Неизвестные/неподтверждённые значения не равны нулю. Это не использование
ОЗУ внутри гостя и не метрики отдельных контейнеров. См. [METRICS.md](METRICS.md).

### Selected container init-process security observation

In **Контейнеры** (Containers), choose **Наблюдать процесс init** for
one registered workload. Viewer, Operator and Admin can explicitly
request this bounded read-only observation; opening or refreshing the
view never queries a workload's security endpoint. No mutation, polling,
automatic retry, aggregate pass/fail score or profile certification is
provided. A stopped, busy, unsupported or unverified guest returns an
explicit unknown reason, not a passing or failing security assertion.

For an observed version-one receipt, the panel separately displays the
configured numeric Podman identity comparison (including not-numeric),
whether all four guest UID values and separately all four GID values
are nonzero, supplementary root group,
all five capability sets zero, NoNewPrivileges, seccomp filter presence,
and the selected init's own current cgroup-v2 pids.max equals 512.
Negative facts are valid observations. They are not raw numeric IDs or
capability masks, descendant observations, rootless Podman proof,
identification of the seccomp program, or a guarantee of effective
ancestor limits. The selected name is checked against the response;
there is no assertion that previously displayed registry state or the
original deployment request was measured.

Close the panel to discard a pending result, or explicitly select
another workload. The browser aborts the previous request and stops
waiting at a seven-second client deadline; an already issued request
may still complete at the node, but its result is not displayed after
selection change, close, refresh, navigation or session change.
No polling resumes; request another sample explicitly if needed.
Only exact HTTP 200, at most 4096 response bytes in strict UTF-8 without
BOM, duplicate-free JSON object keys (including escaped equivalence),
and the exact literal integer version 1 are eligible for typed validation.
Unknown, unsupported, malformed or stale responses show no individual facts. See
[the precise endpoint contract](INIT-SECURITY-OBSERVATION.md).

The disposable browser Viewer test uses the real production HTML/JS
and same-origin API client with deterministic sanitized observation
responses; it does not run a guest. Separately, actual ordinary
host/guest API observation passed in the exact
[70b9319 normal hosted KVM run 53058146979](https://github.com/Dantiox/ironcell/actions/runs/53058146979)
for the fixed running zero-cap and explicit root/cap fixtures, stopped
unknown and missing 404, and same-cell restart. This is not a live browser or
CLI observation on an installed node, a remap observer, or a rootless
engine guarantee. See [INIT-SECURITY-OBSERVATION.md](INIT-SECURITY-OBSERVATION.md)
for exact evidence and limits.

### Поиск уже развёрнутых экземпляров

В локальном каталоге кнопка **Найти экземпляры** выполняет один ручной GET /v1/containers с правами Viewer и выше. При входе в магазин запрос не выполняется; фильтр работает локально по последнему снимку. Совпадение точной зарегистрированной ссылки и профиля (для закреплённых профилей) включает и вручную созданные нагрузки. Для изменяемых тегов это не доказательство текущего digest. Отдельно сравниваются заявленные тома и режим/назначение портов, но не полный исходный манифест, идентичность процесса, содержимое тома или доступность приложения. Не совпадающие заявки видимы без раскрытия их путей или исходного текста ошибок. При недоступном или недопустимом ответе результат неизвестен, а не «экземпляров нет». Управление по-прежнему выполняется явно в разделах «Контейнеры» и «Проекты»; просмотр не запускает гостя, новый план, внешний запрос, проброс порта или автоматический повтор.

### Переход к конкретной нагрузке

Из «Проекты» или найденного экземпляра в магазине кнопка «Открыть в контейнерах»
переходит к точному имени нагрузки и повторно читает обычный реестр. Если
запись отсутствует или неоднозначна, никакая другая запись не выбирается.
Переход не запускает гостя, журнал, наблюдение init-процесса, проверку томов или
любую мутацию. Наблюдатель и оператор видят только уже разрешённые действия.

«Показать все» снимает точный фильтр. В обычном режиме поле фильтра локально
ищет по имени нагрузки, микроВМ или стека (до 48 символов), не выполняя запросов.
Фильтр и одноразовый переход не сохраняются в URL, локальном хранилище или
следующей сессии; обычное обновление страницы раздела сбрасывает фильтр.

### Центр резервных копий

Раздел «Резервные копии» доступен для чтения администратору. При открытии
или ручном обновлении панель выполняет один ограниченный GET
`/v1/snapshots/inventory?schema=2`. Для Наблюдателя, Оператора и неизвестной роли
запрос не выполняется; проверка полномочий на сервере обязательна.
Фильтр по имени микроВМ или снимка работает локально, без повторного
запроса, и не изменяет общие итоги узла. Другие разделы не опрашивают
эту сводку. Панель не выполняет экспорт, создание, удаление, импорт или
восстановление. Кнопка зарегистрированной микроВМ открывает «Снимки»
только для того же имени и времени создания: актуальный реестр проверяется
до и после чтения списка снимков и перед явно подтверждённым действием. Это не атомарная гарантия изменения: окончательные проверки остаются на сервере. При замене или исчезновении микроВМ другая
не выбирается. Для перехода к остальным микроВМ потребуется явная кнопка.
Для отсутствующих в реестре имён автоматического перехода нет.
Отсутствие именованных снимков не означает отсутствие иных резервных копий.

Сводка показывает именованные локальные снимки, заявленные логические
байты, время последнего снимка, наличие имени микроВМ в реестре и связь
времени создания с текущим экземпляром. Видны и зарегистрированные
микроВМ без снимков, и сохранённые снимки имён, отсутствующих в реестре.
Совпадение времени создания микроВМ не подтверждает возможность
восстановления. Физические занятые байты не измеряются; временные
импорты и восстановительные копии не учитываются (их размер
неизвестен). Здесь не пересчитываются контрольные суммы дисков, не
проверяется шифрование, вынос копии с узла, защита данных или
восстановимость.

Принимается только полный согласованный JSON версии 1 (HTTP 200,
не более 256 КиБ, строгий UTF-8 без BOM, без повторяющихся ключей,
с безопасными целыми числами, не более 256 групп и 1024 снимков).
Проверяются уникальные отсортированные имена, итоги по каждой группе
и всему узлу, и самое позднее время создания, включая доли секунды.
Несогласованные, частичные, недоступные и просроченные ответы не
отображаются как нулевой итог. Ожидание ограничено десятью секундами;
смена раздела или сессии прекращает ожидание результата. Нет фонового
опроса или автоматического повтора. Тесты
`node scripts/test-backup-center-ui.js` проверяют закрытый формат,
права и отрисовку на детерминированных данных, не реальный снимок/гостя.

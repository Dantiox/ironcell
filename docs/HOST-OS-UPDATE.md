# Host OS update API

IronCell can query and stage bootc updates and queue a rollback of the
**host operating system**. These operations do not update a Podman workload,
a guest image, its disk, or the user's configuration automatically. No
endpoint reboots and no endpoint accepts an arbitrary image, path, command,
channel, signature option or trust key.

## API and availability

The installed appliance enables `[api] host_update_enabled = true` in its
shipped configuration. The core/schema default and example are false,
so development/test daemons do not contact the real host updater. Use false
to disable all updater access through this daemon. A dedicated root-only
local Unix socket and fixed helper are required. The hardened daemon remains
unchanged; it cannot itself perform bootc filesystem mutations.

All four methods below require an administrator bearer (or the explicitly
configured trusted local Unix admin access):

- `GET /v1/os-update`: bounded observed status, including unavailable state.
- `POST /v1/os-update/check`: empty body or an empty JSON object. Fetches
  update metadata using `bootc upgrade --check`; does not stage a deployment.
- `POST /v1/os-update/stage`: exactly `{"confirm":true}`. Runs
  `bootc upgrade` against the currently tracked source, queues the resulting
  deployment for a future operator-controlled reboot if an update exists.
- `POST /v1/os-update/rollback`: same confirmation. Runs
  `bootc rollback` only with a previous signed same-channel deployment and
  no already queued change. It queues that previous deployment for next boot.

Success returns the same redacted status schema as GET: state/reason codes,
optional booted/staged/rollback/cached update digest and bounded version,
boot order, action capability booleans, maintenance state and whether a
different image is queued. A false or absent candidate is not proof of no
available update; bootc's cached metadata can be stale. Stage resolves
the tracked signed registry channel again. It does **not** guarantee the
digest observed in a prior check; review the actual staged digest before
rebooting.

Local status also distinguishes the allowlisted tracked channel
(`home-beta` or `latest`), the exact next-boot observation (`none`,
`download_only`, `queued_update`, `queued_rollback`), and whether the
candidate is present only as advisory bootc cache metadata. Older helpers
or unknown local state return null for missing observations; a missing
candidate is not proof of no signed update. `release_signature_verified_here`
is always false: this status is not the independent signed release
verification workflow. It does not query GHCR or prove any channel currently
contains a signed image. A download-only slot is not selected for a normal
next boot; IronCell does not expose activation of such a slot. The existing
maintenance, state compatibility, trust checks and mutation controls still
apply; these fields add no new bootc command or activation path.

Stage/rollback require healthy durable state, enabled maintenance, and all
registered managed cells and containers stopped, without live process
identity, guest sockets/TAP interfaces, active publication rules, pending
deployments or desired cell restart intent. This protects the managed
inventory; it is not an exhaustive audit of every process or data volume
on the host. Make and independently verify backups, including both
configuration and workload data, before changes. A rollback to a prior OS
deployment can revert `/etc`; `/var` data is not rolled back. Check schema
compatibility and have local recovery access before reboot.

### Named-volume state compatibility fence

Persisted schema v2 and later carry sticky named-volume ownership semantics.
The previous daemon cannot safely read this state. Until IronCell has trusted
**exact target-image schema compatibility evidence** and an installed
upgrade/rollback compatibility test, the management API refuses stage and
rollback for schema v2+ with HTTP 409, before contacting the root helper.
The status reports `schema_compatibility_unverified` when the helper would
otherwise be ready; metadata check and status remain available subject to
their existing trust, authorization and health prerequisites. Schema v1
retains the previous updater behavior. This is a conservative temporary
restriction, not an assertion that v2 updates or rollback are supported.

The fence does not cancel a deployment already queued before the node first
persisted v2, nor control external root commands or a manually selected boot
entry. If status shows such a queued change, **do not reboot into it** until
the exact target's schema compatibility has been independently established.
Manually booting an older image against new volume state is unsupported;
the old daemon should fail closed rather than use that state. Backups and
local recovery access remain essential. A future release must verify signed
exact-target schema metadata and installed A→B→A compatibility, and prevent
first v2 activation while an incompatible target is already queued.

The socket helper accepts only four precise line-delimited fixed verbs,
uses absolute command paths, fixed environment, bounded output and execution
time, and no shell. The daemon checks the socket's root ownership, private
mode and kernel peer UID; the activated helper independently requires the
accepted stream's kernel peer UID to be root. The helper requires bootc v1 status with a
registry source of `ghcr.io/dantiox/ironcell:home-beta` or `:latest`, an
explicit `containerPolicy` signature mode, and an exact effective
`sigstoreSigned` policy for the approved repository and pinned shipped
public key. It checks system policy precedence and refuses narrower
repository overrides and per-root policy overrides. It will not switch an
unsigned or unknown installed origin into signed mode, change policy, or
create keys. If signed releases are not published under the installed
trusted key, updates remain unavailable. A cached digest or a bootc status
report is not independent proof of a release signature, secure boot or
installed image provenance.

The helper also requires known automatic OS update timer/service pairs to
be persistently masked or absent and inactive; known optional uupd units
must not be active or enabled. The packaged image masks known native
automatic-updater units. Do not manually run bootc or start parallel OS
updaters while IronCell is managing an operation.

## Interrupted or ambiguous operations

Stage and rollback hold the daemon mutation lock and write a private durable
request marker before invoking the root helper. The helper separately
serializes and writes a private durable operation marker before changing
boot order. Any uncertain operation fails closed: subsequent operations and
leaving maintenance are blocked until reconciliation. Metadata-only check
failure does not change boot order and does not retain an operation marker.

If reconciliation is required, **do not simply retry, reboot, or delete
markers**. Keep the node in maintenance and inspect `bootc status` and the
root updater service journal at the local console. Verify no updater process
is running, the actual staged/rollback state and trusted source, and the
backups and safety of the next boot. After an administrator has independently
reconciled the outcome and stopped the daemon/helper, remove only the
applicable marker files `/var/lib/ironcell/os-update-request.pending`
(or the daemon's configured state directory) and
`/var/lib/ironcell-host-updater/operation.pending`, then restart and inspect
status again. This is intentionally a local operator action, not an API
shortcut to clear uncertain state. The API never reboots automatically.

Tests use a fake absolute bootc executable and isolated state directories:
`python3 -B scripts/test-host-update.py`. These validate fixed arguments
and failure handling, not a physical installed A→B→A boot or availability
of an independently signed update. The installed acceptance process must
separately validate those conditions.

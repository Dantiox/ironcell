# Held design: first closed numeric Echo host lifecycle

Source: 849f186; actual disconnected selected-init fixture run 53082904659
accepted for exact offline Echo. This document proposes host release
integration, not runtime activation, public selector, release publication,
general numeric remap, rootless Podman or HTTP readiness.

## Immutable scope and independent artifact

Only one exact linux/amd64 candidate: Docker Hub
`docker.io/hashicorp/http-echo@sha256:2c213d6c05a0f68adfe9c7fe1a78a314e5c4fee783e2ee8592d49f10d0c4513f`,
config sha256:04fa556e62bddac2a783622a3cccc35d6d5c599199eecf75b6b4f2bc76c8c825.
Stock entrypoint/CMD, fixed UID:GID 1000:1000, child mapping
0:65536:65536 inside outer 0:0:131072, observed 66536:66536; one
exclusive isolated cell; workload 1 CPU/128 MiB (cell allocation remains
existing separately bounded VMM policy). No host or guest port mapping,
named volume, environment, commands, capabilities, device, stack, generic
image/identity overrides or snapshot. No service accessibility claim.

The verified build-only `guest-remap-numeric-v1` bundle and previous
root-remap bundle are never overwritten/retagged/reused. A separate
production release feature `guest-remap-numeric-echo-v1`, fixed distinct
asset path proposed `/usr/share/ironcell/guest-remap-numeric-echo-v1`,
with strict source/init/agent/kernel/rootfs/manifest binding, is required.
Keep health-only marker and root-remap release behavior unchanged. Exact
release guest image verification must be independently tested: the accepted
fixture had an injected signed Skopeo and host-verified offline dir import,
not an ordinary release guest. Production exact pinned pull must verify
immutable repository receipt, local config/image ID, manifest, no image
VOLUME and fail closed on acquisition failure; no tag, fallback, caller
seed or manufactured RepoDigest. If release pull needs a reviewed
different trust/content mechanism, pause host activation rather than
assuming the offline fixture authorizes it.

## Private guest contract (coordinated, final implementation reviewed separately)

- Authenticated no-store health only advertises
  `guest_variant=disjoint_numeric_echo_release_v1,numeric_echo_profile=1` when the
  actual release feature verifies its outer map and security prerequisites.
  The health-only bundle cannot satisfy capability.
- POST `/guest/v1/numeric-echo/admit` strict body `{"name":"<canonical owner>"}`
  only; fixed closed server descriptor. GET `/guest/v1/numeric-echo`
  zero-or-one exact array of `{name,image,status,container_id_sha256}`
  with status running/stopped; valid retired empty is []; uncertain
  Posting/Retiring/invalid always 503. GET
  `/guest/v1/numeric-echo/{name}/proof`; POST same prefix
  `/{name}/start`, `/{name}/stop`, DELETE `/{name}`, POST
  `/guest/v1/quiesce` all empty body. No generic guest workload/exec/port
  or arbitrary inspection routes. Host uses strict exact bounded HTTP200
  JSON, no redirects, no duplicate fields, closed request/response sizes
  and deadlines, authenticated fixed current cell endpoint; absence is
  explicit, never inferred from generic transport failure.
- Admit/start/proof return exact closed name/image/status running/profile
  http_echo_numeric_v1/version1, stable full-Podman-ID SHA256 (not raw ID),
  exact immutable manifest/config, outer UID/GID counts131072, child UID/GID
  base65536/count65536, actual guest UID/GID66536, distinct namespace,
  all-zero capability sets, NNP and seccomp filter, pids512 and no_ports.
  Selected-init evidence only; no all-descendants/host-root or app HTTP
  claim. Repeated proof must independently rebind selected object, process
  ticks, namespace/cgroup membership, exact map+identity and security
  flags; no cache or historical proof reused as current facts.
- Stop/delete exact receipt is `{name,status,container_id_sha256}` with
  stopped/deleted and exact previously known full-object digest. No
  reconciliation/clear route in the initial slice; uncertain Posting or
  Retiring stays unknown/503. Guest must confirm the same immutable
  object/owner label, not a mutable name alone.
- Guest independently durably journals one owner, Posting before
  creation, Registered stable digest, Retiring before removal, Retired
  after verified empty; interrupted Posting/Retiring/Registered failure
  is not fresh and cannot accept a different name. Guest and host
  journals cannot substitute for one another. On uncertain result,
  host keeps restrictive intent and reports unknown. Final summary and
  cleanup wire is subject to guest implementation review; no host code
  until agreement.

## Host transaction and durable model

Inert schema10 already accepts only a literal empty private ledger and
rejects populated. Use the same explicit 10 for this next format only
because old inert reader rejects any populated ledger, and 1–9 reject the
marker. Keep schema sticky forever after first cell reservation. Reject
unknown versions and marker omission/null/duplicate keys and unknown
metadata using strict canonical schema10 decoder. No migration of old
state, no extra runtime selection merely from empty marker.

Replace the empty ledger with private typed record keyed canonical
`isolated_cell_name(owner)`, closed prospective numeric Echo variant and
fixed source/build pin. No old runtime_profile or root-remap_owner alias;
standard/root-remap records unchanged. Use explicit numeric variant
matching throughout host code; the old `!is_standard()` test alone
is insufficient. CellInfo must project immutable bundle manifest/kernel/
rootfs pin; ledger binds init and release agent/build/source IDs, exact
image/config/map version and owner, domain-separated canonical descriptor
hash, expected UID/GID + mapped IDs. No caller path/pin/ID or public
receipt-derived trust. All normal maps plus numeric ledger must validate
on read AND before write; strict duplicate-key canonical schema10.

Reserved: under global mutation discipline verify fresh canonical name,
owner, prospective canonical unused IPv4, no foreign pending/registered/
desired/spec/root-remap/volume/guest-only/snapshot/retained disk aliases,
old artifacts or stale DNAT (even mislabelled same target IP). Verify
exact immutable release asset before any disk/VMM/TAP. Persist cell,
token, numeric record, schema10 and empty desired/port/container intent
atomically. Only this in-flight transaction gets nonclone/nonserialized
fresh-boot permission. Lost/interrupted Reserved must not clone/reboot
or become fresh. No implicit same-owner retry.

Posting: immediately before guest mutation persist exact pending marker
and irreversibly admitted attempt, VMM identity, owner, descriptor; no
desired workload, no active/public port. Verify health and exact current
VMM/process/token/IP binding before POST. No second POST on transport
failure/cancel/unknown response or stale receipt. No new cells sharing
this owner or reserved cell, even through generic checked reapply.

Registered: only after exact successful response AND independent proof
bound to same stable digest/name/image/map/descriptor/current VMM, atomically
register the exact container/spec hash/ledger digest and remove pending.
No publication; first conservative slice records explicit desired intent
false and does not auto-resume on daemon restart. Existing observed running
must not be reinterpreted as desired. A subsequent explicit start can be
enabled only after checked same-object lifecycle accepted; no new run or
recreation. If reboot/recovery cannot prove exact identity then keep
unknown, desired false, no side effects; safe explicit cell stop must
remain possible without trusting a guest's proof.

Retired: only verified explicit deletion of the known same object plus
empty inventory, retaining canonical owner, immutable pin and stable
digest until cell deletion. No first-slice transition from uncertain Posting
to Retired through guest RPC; future explicit reconciliation must be
separately reviewed. If no stable digest was recorded, no online clear.
Never redeploy same owner into this cell, including after delete or
guest journal says retired. No implicit retry, no reused retained disk.
Explicit cell deletion under existing authorization must confirm exact
stopped VMM identity/no unresolved process/FD/socket/TAP, guest state
reconciled or explicitly destroyed with cell disk according to existing
delete semantics. Remove ledger only after verified disk and snapshot
absence; failure retains ledger/fence. Sticky schema10 remains.
Never remove foreign object or host artifact on unknown evidence.

## Source-specific integration points

`api.rs::PersistedState`, `inert_schema::check_canonical`,
`validate_remap_reservations`, `validate_guest_only`,
`validate_runtime_profiles`, pending and volume checks, `write_state_with_limit`
and `read_state`: explicit typed numeric dispatch and ledger projection
matching all rows/aliases, desired flags and counts. Keep previous
profile schema fence and no fallback. `stack_plan::snapshot` retains
private ledger and exact marker; checked preview/apply future dedicated
HMAC domain + actor/epoch/current-state bind; never accept generic claim
or current exact-match as numeric permission. No public selector in
first host foundation. `ensure_cell_exists_and_start`, VMM start/recovery
and `guest_assets::verify_for_variant`: new distinct fixed bundle, no
ordinary/root-remap fallback, no reused disk, require original pin every
boot. `workload_admission::check_existing`, direct checked deploy and
stack classify refuse reserved/retired owner+cell before ordinary
existing-match path. All publish wrappers
(`api::publish_workload_port`, `checked_start::publish`) and prospective
IP allocation must reject numeric owner/cell or numerical IP regardless
of labels; never synthesize inactive port intent. Existing nft policy
unchanged. `recovery::prepare_recovery`, resume/forget/boot/checked_start
need exact variant dispatch, no legacy running-state desired resurrection.
`snapshots::stopped_identity` and offline backup/restore/import path:
continue nonstandard refusal, numeric valid snapshots cannot exist,
fresh path checks physical aliases. Existing ordinary offline exports
unchanged. `os_update` schema>=2 still blocks stage/rollback. Security
observation generic ordinary route must continue to refuse numeric,
not delegate to a generic observer. No mutation to host trust or network
policy for convenience.

## Small independently reversible phases

1. Hold release guest+immutable package and offline unit tests; prove closed
   capability distinct from health-only and actual release pinned image
   acquisition/proof/stop/delete in disposable hosted namespace. Preserve
   health-only/old remap bytes/paths and no production selection.
2. Hold host pure/private ledger/variant dispatch and phase validator
   extension while leaving populated state inert in production unless
   the complete lifecycle and cleanup gates are present. Test raw parser,
   canonical collisions, cross-map owner/IP aliases, all publication paths
   and unknown variants/fields; no API activation. The old empty marker
   remains only live accepted representation until integration.
3. Hold private fixed transaction and recovery/cleanup with fault-injected
   actual host route seams, old variants unaffected. Required negative
   cases: absent/wrong/changed release bundle, missing disk or orphan,
   no health/capability, owner/descriptor/cell hash mismatch, stale VMM,
   duplicate/oversized/non200/malformed/stale proof, wrong stable ID,
   response loss/cancellation/crash between every phase, Posting retained
   and no second POST, explicit retirement and no re-admit, uncertain delete
   retains ownership. At each failure assert no DNAT/publication and no
   undesired restart; exact standard and old root-remap fixture still
   works. No application readiness or reboot automatic claim.
4. Only after independent integrated offline QA and separately reviewed
   actual hosted disposable gate, test exact fixed production bundle,
   real anonymous fixed registry acquisition in fresh disposable guest (no
   seed), exact RepoDigest+config/manifest verification, selected init
   proof, stop/start same object with egress disabled and no pull,
   daemon/cell restart behavior (initial conservative no-auto-resume),
   explicit retirement, disk removal, sticky schema, no public or guest
   publication and no ordinary/root-remap leakage. Existing achieved
   offline selected-init evidence is not this gate. Application readiness
   (e.g. fixed no-publication guest-local HTTP observation) is a separate
   reviewed assertion; no automatic app store card or broad user policy.
5. A subsequent explicitly approved API selector + typed checked plan/apply,
   CLI/UI only after real gates, no exposed private generic guest action.

No implementation, runtime change, OCI pull, KVM, push or dispatch is
performed by this design.

## Held refinement oracle

The test-only `release_echo` module in
`crates/ironcelld/tests/numeric_remap_ledger_design.rs` refines the earlier
two-candidate ledger/projection model to this one release Echo. It requires
the closed release variant, exact candidate and schema10, desired=false
in all phases, same-object double receipt before registration, immutable
known-ID Retiring before delete, same-ID deletion and independent empty
inventory before Retired. Nonserial model permits are unavailable to
a restarted transaction; uncertain Posting/Retiring cannot replay,
re-reserve or become an ordinary exact-match admission. The model
independently rejects all host publication intents by numeric IP, owner
or cell (including mislabeled inactive rules), canonical slug collisions,
unknown or duplicate fields, and uncertain snapshot absence.

Existing production schema10 is still **empty-only**. The test projection
is deliberately not the actual persisted daemon format or API. Authentic
current VMM binding, durability, verified artifact/storage absence and
guest proof provenance are separate projected test facts; none are
established by these model tests. There are no actual effects or guest
routes in this host slice.

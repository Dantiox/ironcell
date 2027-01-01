# Held integration plan: distinct disjoint numeric remap

Source revision: 70b9319. The executable descriptor design oracle at
032a9f4 is test-only. This document proposes **future** code and acceptance
slices; no public request, route, state format, guest launch or runtime
behavior is changed by the document. The existing HTTP Echo workload-root
remap and ordinary mode stay available under their own current contracts.
This is remapped workload identity, not rootless Podman.

## 1. Smallest private durable record and checked transitions

The existing state already has a distinct cell artifact pin
(CellInfo.guest_variant, guest_bundle_pin), exact process identity,
guest token, pending_deployments, spec_hashes and desired intent.
The new mode needs a private map in PersistedState, keyed by the exact
canonical cell name. Do not overload remap_container_ids (currently only
HttpEchoRemapV1) or guest_only_owners (currently standard one-TCP scope).
Proposed fields after the new variant is separately accepted:

- owner: validated canonical workload name; map key must equal the
  existing isolated_cell_name(owner) helper and exact embedded cell.name,
  including long/repeated-hyphen behavior. Owner globally unique across
  numeric ledgers, registered names, pending names and incompatible
  retained owners; reject a fresh reservation on any existing logical
  or physical cell/snapshot/socket artifact.
- descriptor: closed candidate enum HttpEcho1000 or Nginx101 (fixed
  image/manifest/config, exact positive UID:GID, stock argv, 1 CPU/128
  MiB, sensitive isolated, no ports/volumes/env/caps/stack/devices).
  Persist canonical immutable manifest/config, map version 1 and
  expected UID/GID; cross-check against the candidate constants rather
  than trust caller-supplied values. Fixed outer 0:0:131072, child
  0:65536:65536; no arbitrary mappings. Explicit no-publication
  semantics, not an optional public port choice.
- request_sha256: 64 lowercase hex of canonical typed request and
  distinct domain/candidate (for example
  ironcell.numeric-remap.disjoint.v1); never a generic spec_hash alone.
  On registration also publish only that digest into existing private
  spec_hashes, and require equality on every load. No raw env or user
  secrets. Generic identical request is not a numeric replay or start.
- Bundle identity: reuse the existing cell GuestBundlePin of exact
  manifest, kernel and rootfs SHA-256; require the new exact variant.
  Store the verified GUEST-BUILD source_commit (40 lowercase hex) in
  the private ledger; verifier must expose the exact source from the
  same pinned build file/manifest. Existing manifest binds GUEST-BUILD
  and init evidence. Do not duplicate raw artifact paths or trust a
  caller's SHA. These are provenance identity, not signature trust.
  No replacement of deployed old remap bundles.
- A monotonic private phase, not independent mutable booleans:
  Reserved, Posting, Registered { object_sha256 }, Retired {
  object_sha256: optional }. Posting is the irreversible
  ever-admitted/possibly-observed latch, durably set before any guest
  creation RPC. Registered requires the exact private stable Podman
  object ID fingerprint. Retired is the irreversible no-reuse tombstone
  after confirmed workload removal/reconciliation, even if a failed
  creation left no verified object. Keep a known digest in the retained
  record; never replace it. A never-posted Reserved cell is also never
  reusable and may be retired/decommissioned, not admitted on retry.

Use a closed deny-unknown-fields record and exact phase enum. Bound and
reject duplicate map keys during deserialization of the new ledger;
do not allow a malformed or duplicate owner to be overwritten by map
insertion. Validate all cross-record invariants on both read and write:
one exact isolated numeric cell ↔ one ledger; no ordinary/old remap cell
with numeric ledger, no numeric cell without ledger; zero or one matching
registered/pending row; no cross-cell owner, no volume/co-location/
old runtime_profile/guest-only markers, no registered or pending ports
(including rules with a different label targeting the same canonical IP).
Registered has exactly one matching container with exact spec digest,
identity, placement, allocation and stable object hash. Posting has one
matching pending row, no registered record or desired intent; Reserved
and Retired have neither pending nor registered workload nor desired
intent. Use existing pending row bound to canonical numeric cell/owner;
numeric-specific dispatcher checks the ledger and variant before any
pending cleanup or guest call. If explicit new private pending marker is
needed, append it with serde default/skip-absent, require exact agreement;
never reinterpret existing rows. Desired intent and runtime state remain
separate, particularly for Registered unknown/quarantined states.

Reservation order under the existing global mutation discipline:

1. Validate exact closed descriptor, existing node capacity, unique name
   and canonical cell selection, physical absence (VM directory, rootfs,
   snapshot directory, socket and no stale TAP/partial launch), candidate
   variant artifact and source pin, prospective numeric IP and conflicting
   rule targets. No registry mutation if invalid/unverified. Plan reads
   only; no image pull, spawn, guest RPC or raw credentials.
2. Persist schema fence + cell Starting + token + private Reserved
   ledger + exact request/pin/owner in one pre-VMM save, before clone,
   TAP/network or Cloud Hypervisor. Failed durable write means no
   external effects, normal persistence latch. Fresh initialization
   permission lives only in this in-flight verified creation, consumed
   once; persisted Reserved never grants a later clone/boot. On daemon
   restart/cancellation, even absent disk is ambiguous; use existing
   interrupted-launch RecoveryRequired fence, no reinit or blind retry.
3. Once the actual exact variant VMM is verified, authenticated health
   and empty strict inventory checked, persist Posting plus pending
   reservation and no port/desired intents **before** guest POST. If any
   RPC timeout, malformed receipt, cancellation, mismatch or ambiguous
   inventory, Posting stays durable; no implicit retry or ordinary
   fallback. Existing fresh Reserved cell cannot be claimed by another
   workload, even before the first guest POST.
4. Use only the new variant's fixed typed create/proof operation.
   Validate exact immutable selected image/config/local ID, full ID cgroup
   membership, maps and guest-visible identities, groups, cap/NNP/filter/
   pids facts, live VMM and private stable object fingerprint under
   bounded authenticated strict transport. Then atomically persist
   Registered + fingerprint + container record + spec hash + desired
   intent, remove pending. No node publication anywhere. Return success
   only after durable write, never a proof-by-registry read.
5. On explicit stop keep Registered + stable object digest, clear
   desired workload intent before uncertain operations per checked-start
   discipline. On authenticated exact delete or confirmed pending
   reconciliation, persist Retired and remove container/pending/hash
   records as applicable, keep owner/map/pin/digest with the cell.
   Never re-admit even the same owner into that retained cell. Explicit
   Admin cell deletion of conclusively stopped/decommissioned cell
   removes disk, socket, token and ledger only after confirmed storage
   removal; retain ledger on failed stop/delete/storage or durable write.
   Schema floor stays sticky even when no cells remain.

The first slice may keep all uncertain Posting/launch state inaccessible
except existing authorized safe stop/delete. If a valid exact empty or
owned target cannot be proven, deny container cleanup; no arbitrary
orphan removal. The existing interrupted-launch fence may require local
operator reconciliation before online deletion; no new force bypass.

## 2. Source-specific host integration boundaries

### State and version fences

At api.rs:62-84, 105-143, 305-309, 438-565 and 594-600, read_state
enumerates supported 1-9, write_state uses schema_allows_named_volumes,
validate_guest_only requires exact ==9, profile_schema_allowed and
validate_colocation_markers enumerate old floors, and
validate_remap_reservations treats every nonstandard cell as old HTTP
Echo. A prospective new supported version (10 if still next unused when
integrated) must be explicit in read and write; add
schema_allows_numeric_remap and one exact supported-schema helper.
Append 10 to existing permitted named-volume/co-location/runtime-profile/
old-remap/guest-only predicates, preserving old cases and only allowing
guest-only **standard** cells at 9 or 10. Unknown later schemas reject,
nonempty numeric ledger under 1-9 rejects, and no removal downgrades.
Ordinary serialization (skip absent/empty), old request hashes and
old snapshot fingerprints stay byte-identical. Do not automatically
migrate ordinary or old remap cells. Match closed variants explicitly
in validate_remap_reservations and validate_runtime_profiles; an old
HttpEchoRemapV1 record must require exact old WorkloadRootRemapV1, never
binary !is_standard() as substitute. Keep old inactive schema4 behavior.

Other known predicates: workload_admission.rs:329-350 bumps old floors
with max (preserve 10); stack_plan.rs:1095 guest-only projection uses
max; api.rs:652-655 only legacy schema1 named-volume migration;
volume_observation.rs:70 uses exact named-volume helper;
security_observation.rs:104 has numeric range 1..=9 and must use the
new explicit known-schema predicate for ordinary observations while
still refusing all remapped variants. The updater
os_update.rs:298-307 and 437 already blocks stage/rollback for >=2;
preserve this fence and test 10, including existing queued-boot status.
Do not grant support for unknown higher schemas or signed-target
compatibility from the mere version bump.

### Descriptor, placement and checked apply

Current DeployContainerRequest, GuestRunRequest, IdentityPolicy and
RuntimeProfile are public/old typed contracts in ironcell-core/types.rs
and validate.rs. Do not repurpose the old root acknowledgement or add
a permissive flag to generic run. Prefer first a private distinct
closed selector (name + reviewed candidate after explicit authorization)
that constructs the complete fixed typed descriptor and domain; only
later expose a dedicated checked preview/apply route after acceptance.
Keep old wire/hash absent behavior exact; old and ordinary guest route
must reject unsupported numeric mode. A future general optional
namespace selector is a separate API compatibility project.

In api.rs deploy_checked (1327 onward), name/pending/guest-only checks
and existing hash reapply occur before placement. Add early private
ledger owner/cell guard so generic direct deploy/reapply/stack or
ordinary create_cell cannot enter numeric cell or match numeric data by
same-name hash. Existing check_existing in workload_admission.rs:42
rejects nonstandard; keep it, do not broaden. Exact numeric placement is
fresh canonical Isolated only, fixed capacity and path absence, no
named/shared/auto/stack/old cell. Use allocation accounting as existing,
including pending/failed/stopped/retired cell resources until deletion.

stack_plan.rs:108 fingerprint and :286 current_plan, :721 apply, :784
snapshot and :849/871 classifier need explicit numeric domain and
bounded private projection including ledger owner/phase/spec pin,
not guest tokens or raw proof. Preserve current ordinary HMAC when
ledger is empty/unchanged if feasible; any actual ledger/condition drift
must invalidate a reviewed plan. Do not model a synthetic successful
numeric registration as a generic spec/hash or pretend physical guest
proof. New catalog-like fresh-only plan: exactly one create with
creates_cell=true and canonical fresh path, no match/restart/recreate;
revalidate path/bundle/actor/state/maintenance/persistence under
mutation lock before effects. Foreign actor, ordinary digest, old remap
digest, name change, consumed/stale or retained owner all reject before
attempt. No fallback to generic batch.

### VMM/variant and publication

api.rs:1965 ensure_cell_exists_and_start currently selects one old
remap tuple (owner,pin), bumps schema7 and persists cell before
start_microvm; it does not persist complete request or pending until
later. Refactor to closed exact internal launch reservation transaction
with Numeric only when the new dedicated ledger is written first.
vmm.rs:67 start_microvm and :326 restore_cell_network currently use
!is_standard() and pin checks; exact variant match, verify private
numeric ledger/pin/source before each clone/boot/adoption and never
reinitialize missing disk. guest_assets.rs:253-300 build manifest parser,
:473-480 verify_for_variant and caches must recognize new independently
packaged guest-remap-numeric-v1 path/schema/marker, exact map/init/build
source, no fallback to standard or old remap. Separate cache identity by
variant, no overriding already-pinned old artifact. Tests missing/wrong/
changed artifact, wrong source/init/digest/variant all before disk/TAP/VM.

No ports, **including incorrectly labelled rules targeting the same
numeric guest IP**, in new descriptor/ledger/registered/pending/published
state. Extend source-backed rule target checks from api.rs:383-438
and both actual publish wrappers api.rs:1635-1643 and
checked_start.rs:219; use separate numeric no-publication predicate
rather than guest_only_owners (which deliberately requires one TCP and
standard variant). Preflight prospective allocation against all existing
and pending targets, check exact canonical numeric IP uniqueness,
recheck both runtime publication boundaries and recovery. No DNAT or
guest-only port combo yet. Keep existing unrelated public mappings and
guest-only sticky owner behavior unchanged; no host firewall bypass.

### Pending and recovery/lifecycle

workload_admission.rs:250 reserve performs authenticated inventory,
old typed profile branch and durable pending write; numeric must be
its own exact closed branch/transaction after verifying reserved
ledger, not standard check_existing fallback. Existing guest POST
and confirm_and_publish_guest must never dispatch numeric to ordinary
GuestRunRequest or old remap proof; private exact route/capability,
strict bounded status/receipt and proof. No public run or debug exec.
Pending cleanup (:401 onward) and api.rs delete_container must check
numeric ledger, exact immutable static guest owner and stable ID if
known before any mutation; only confirmed removal/empty may retire.
Stop/delete cannot erase ledger or recreate disk. api.rs:1199 delete_cell
already confirms stop_microvm then storage removal before registry
removal; include ledger only at same final removal (retain on failure).

api.rs:1017 boot_existing currently assumes nonstandard schema7+ old
record/pending and allows only standard empty disk initialization.
Numeric boot allowed only known Registered with exact stable digest/
owned disk/current pin and explicit safe state; never Posted/Reserved/
Retired or missing disk. Startup recovery.rs:25-59 restores desired
standard running cells and **any running non-HttpEcho item**; exclude
numeric owner explicitly, preserve only original validated Registered
desired intent, never resurrect from observed state or incomplete fence.
quarantine_remap (:74) and forget_container (:85) specialize old profile;
numeric branch retains ledger/fingerprint, disables desired cell and
workload on uncertainty, no automatic retry. restore_on_startup (:106),
restore_workloads (:225), reapply and resume (:347-415) must use closed
variant/owner and stable object proof dispatch, not old nonstandard assumption or
generic reapply. Verify exact bundle, VMM and guest proof before
restored running; unknown remains quarantined. No desired publication.
Maintenance frozen startup can preserve verified Registered desired
intent but never start/restore workload; permit authenticated safe stop
control only, no silent enabling. Existing interrupted-launch latch
is not bypassed.

checked_start.rs:45 select + :108 verify_vmm + :137 health + :164
start_guest + :194 write_fence + :254 compensate + :334 execute use
old public RuntimeProfile and optional remap_id. First leave new
variant refused until a separate exact numeric start path is complete;
then require stopped/reconciled Registered same object in same running
verified VMM, prior desired=false, no pending, exact pin/health and
stable proof before/after. Persist nonretry fence before guest start,
atomically restore desired only with proof+durability, compensate
only authorized exact owned object on ambiguity. No pull/run/replace,
sibling mutation or public port. Existing ordinary typed and old
remap start semantics remain exact. Explicit cell stop/start recovery
allowed only after real proof suite, not a phase-A shortcut.

### Snapshot, export, and operational visibility

snapshots.rs:433 stopped_identity already refuses !standard cell; keep
closed new numeric deny for create/restore and preserve ordinary
snapshot identity hashes. Fresh selection must refuse preexisting
snapshot directory; no numeric snapshot may ever be created. Offline
backup.rs accepts snapshot schema1 only; do not broaden private
registry reads or pretend old snapshots authenticate new identity.
No valid numeric snapshot/export/import/portable recovery in this
slice; tests ensure live create/restore refusal and no valid artifact
to export. Existing offline ordinary export remains unchanged.
Future portable numeric backup requires explicit variant-bound manifest
and permission/ledger proof; no data migration or force chown.
Volume observation continues refusing nonstandard; public ordinary
security observation must return unsupported_guest_variant for numeric,
no raw ledger/proof/PID/paths. Existing diagnostics/metrics/maintenance
must keep unrelated cells operable without implying support for new
runtime mode. No new UI or catalog activation before actual acceptance.

## 3. Implementable gated slices and negative matrix

A. Inert schema/variant ledger foundation: strict known schemas 1-10
and exact enum, read/write/default/cache changes, private validators and
nonstandard dispatch refusal, no new public selector or active runtime.
Tests full mixed schema9 ordinary + volumes + co-location + old typed
profiles + guest-only unchanged when schema10 fence exists, sticky 10
after empty, old reader rejects, future unknown rejects, numeric field
under 1-9 rejects, duplicate/unknown fields, canonical name/owner,
wrong variant/source/pin/hash/phase, mismatched registered/pending/
desired rows, wrong image/map/identity, foreign labels targeting numeric
IP, no snapshot and unknown observation. Legacy request/snapshot hash
bytes unchanged. Retain all existing fixtures.

B. Exact private fresh reservation and bundle dispatch only after new
variant package independently verifies: no caller entrypoint. Tests
missing/wrong/changed bundle, source/init pin, fresh duplicate/retired/
orphan disk/socket/snapshot/TAP, allocation lowered, wrong numeric IP
and mislabeled pending/public rules, write failure before clone, crash
after reservation before/during launch, no restart/reinit and no desired
for unconfirmed reservation. No real local VMM. Existing root remap
binding fix must have passed its own actual KVM gate first.

C. Exact numeric admission/proof lifecycle in internal fixtures:
durable Posting before any guest POST, strict old/wrong/missing
capability denied, empty authenticated inventory, bounded malformed/
timeout/cancellation, wrong manifest/config/UID/GID/map/ns/group/
cap/filter/pids/full ID/cgroup membership/stale process/object digest,
no fallback/publish/running/desired before durable confirmation;
failed final write remains quarantined. Confirmed explicit delete
retires, same owner reuse refused, foreign owner and generic reapply
denied, safe cell deletion only after confirmed stop/storage,
failed cleanup retains ledger. Restart/maintenance/recovery preserve
only verified desired Registered state; explicit start after stop
requires exact old object; wrong proof leaves unknown no retry.
Full ordinary/old remap/typed-start/snapshot/update regression.

D. Dedicated disposable hosted KVM candidate, only after full ordinary
gate and exact new bundle/guest/host integration. Both reviewed fixed
apps, independent actual immutable image and mapped UID/GID proof,
no volumes/ports/host DNAT, strict lifecycle and old remap unaffected.
A positive runtime requires real application readiness evidence using
an independently reviewed no-publication probe; a guest-only TCP
combination is a separately designed gate, not permission to weaken
no-port contract. If a required app cannot be observed under this
closed first slice, hold it rather than broadening capability/map/port
or using arbitrary shell/observer. Only after exact independent
acceptance, add explicit reviewed private selector and on-demand
CLI/UI; no universal/default remap or rootless claim. No new wire,
runtime activation or production behavior is authorized by this plan.

## Held schema projection oracle (source 7e78397)

The test-compiled `RegistryProjection` in
`crates/ironcelld/tests/numeric_remap_ledger_design.rs` intentionally is
**not** the installed `PersistedState` or its wire schema. It adds a second
stage to the monotonic ledger model: verify that a record binds the unique
canonical cell and IPv4 address, exact closed variant, owner, bundle/source
pin, descriptor, phase-specific registry rows, resource counts, and
exclusive publication/ownership policy. It rejects duplicate projected map
keys, malformed records, cross-record aliases, stale pending/registered
rows, and host publication intents even with mismatched owner/cell labels
when the destination IP is the numeric cell. Ordinary and guest-only rows
may coexist independently; the existing full validation of those rows is
still mandatory and not replaced by this projection.

### Schema admission before any actual lifecycle

The prospective explicit supported set is 1,2,3,4,5,6,7,8,9,10. Preserve
each existing floor, missing legacy schema behavior and old serialization;
do not infer support for 11 or higher. Before 10 the new numeric field must
be absent, including rejection of explicit empty and null fields. At 10 a
well-formed explicit ledger is required, even when empty. Retirement or
verified removal never lowers the floor. Schema 9 guest-only ownership
remains sticky, and existing standard guest-only rows can continue under
10 after the corresponding predicate update. The existing per-profile,
named-volume, remap, colocation, guest-only and pending validation must
still run. Numeric state must not be interpreted by existing root-remap
branches. No implicit migration is proposed.

The conservative **inert** reader/writer (a future separate production
slice) should admit only a valid empty numeric ledger on schema 10 and
refuse any numeric variant/record until its lifecycle/stop/recovery paths
are independently reviewed. It must not create that new schema on legacy
load or persist, and must not expose a caller selector or raise the floor
merely on ordinary admission. The model tests that narrower predicate,
alongside structural validation of hypothetical populated phases for a
later lifecycle slice. The fresh-selection test is also hypothetical:
only 10, exact private reserved descriptor, no conflicting registry row
or IP/rule, and independent absence of snapshot/orphan storage; it is not
an admission function for the inert reader.

### Concrete projection callsites

- `api.rs::PersistedState` owns `cells`, `containers`, `port_forwards`,
  `guest_only_owners`, `guest_tokens`, `desired_cells`,
  `desired_containers`, `spec_hashes`, `remap_container_ids`, and
  `pending_deployments`. In a future parser add strict duplicate-key
  detection for newly persisted ledger and exact identity-critical maps
  before materializing into a BTreeMap. Existing serde maps may otherwise
  collapse duplicates; decide legacy compatibility deliberately and test
  raw bytes, not a Value already stripped of duplicates. Keep 64MiB
  bounded private file read/write, no-follow metadata and atomic publish
  unchanged. Both `read_state` and `write_state_with_limit` require
  identical full predicates; read_state additionally checks named-volume
  ownership/pending port identities after its current profile checks.
  The new validator must not rely on write-only or recovery projections.
- `schema_allows_named_volumes`, `schema_allows_active_remap`,
  `profile_schema_allowed`, `validate_guest_only`,
  `validate_runtime_profiles`, `validate_remap_reservations` and
  `validate_colocation_markers` need explicit known 10 support for the
  existing modes only. Replace broad nonstandard assumptions by exact
  variant dispatch; inactive root-remap floors 4–6 cannot silently become
  active merely due to adding a numeric mode. `security_observation.rs`
  currently has an inclusive 1–9 check; use a shared exact supported-set
  predicate. Updater >=2 block already covers 10; prove it stays blocked.
- `CellInfo` canonical key/name, `ip_address`, isolated `kind`,
  variant-specific `guest_bundle_pin`, absent legacy `remap_owner` and
  `volume_owner`, fixed resources and actual registered/pending counts
  derive the cell projection. A numeric source/init/build identity needs
  a distinct immutable private pin verified from guest assets: never
  accept its values as caller evidence. `guest_tokens`, actual
  `ProcessIdentity`/VMM state, private launch permission and verified
  runtime receipt must be checked separately before any live adoption;
  they cannot be inferred from this projected row.
- `ContainerInfo` contains the exact registered name/key, `cell_name`,
  request-derived image, resources, placement, ports, volumes, stack and
  profile/co-location/scope marker. Its missing durable original USER
  means the numeric descriptor needs its own private exact binding;
  `spec_hashes` is compared, not regenerated from historical inventory.
  `workload_admission::PendingDeployment` contains the reserved key,
  cell, VMM identity, port intents, named-volume and typed profile/scope.
  A new private numeric pending identity must bind exact descriptor and
  candidate before POST. Do not overload the old root-remap stable ID map.
- `check_guest_only_selection` and `check_guest_only_new_ip` illustrate
  the required **all** durable public/pending intent checks. Add the
  numeric guard to prospective allocation, direct and checked plan/apply,
  publish `api.rs::publish_workload_port` and `checked_start.rs::publish`
  before external nft mutation, not just validation after writes.
  Compare numeric IPv4 destinations, owner and cell independently of rule
  labels; no new publication at all, including inactive pending intents.
  `workload_admission::check_existing` and stack planner must reject
  numeric ownership aliases before ordinary match/reapply or placement.
- Snapshot/orphan directory absence is an independent physical storage
  check before reservation (not a caller field or registry-derived
  boolean). The model represents the absence as one closed projected
  fact with Unknown and alias refusal. `snapshots::stopped_identity`
  currently rejects nonstandard; keep export/restore/import/creation
  unavailable for numeric, and preserve standard offline behavior.
  Check existing cell disk, snapshot storage, state marker and reparse
  canonical owner under the mutation lock before any clone.
- `recovery::normalize` and resume/boot hooks must distinguish numeric
  Registered from all incomplete/retired phases before restoring intent;
  `checked_start` must not treat a numeric candidate as existing root
  remap. A later exact bound guest capability, fixed asset verification,
  strict response framing, stable object digest and lifecycle proof are
  needed. The inert predicate intentionally avoids activating any of
  these paths.

These are structural projections and design tests, not actual installed
state migration, verified disk facts, runtime adoption, isolation,
publication enforcement, or proof of host kernel behavior.

## Held inert production parser slice (base cacf6f1)

The only new production representation in this slice is the private
`numeric_remap_ledger: {}` marker accepted at exact schema 10. There is
no production promotion, no public API, variant or workload policy, and
no numeric runtime. Schema 10 **must** contain that exact empty object,
never null/array/populated; schemas 1–9 must omit it, and all unknown
future schema versions are refused. Existing old schema defaults,
named-volume-only migration, guest-only and typed profile semantics remain.
Explicit existing schema 10 may retain ordinary legacy records, including
standard guest-only ownership under the exact 9-or-10 predicate. Every
existing schema increment is lower than 10 and either uses a monotonic
max or the old schema-1-only migration; the plan snapshot retains the
private marker. No code issues a marker or raises the floor.

The schema-10 reader additionally compares the original JSON stream to
the serialized typed semantic tree. Whitespace and object-field order do
not matter; duplicate keys, unknown or omitted canonical fields, duplicate
set entries, noncanonical typed values, and ignored numeric metadata fail
closed. This is intentionally only the new schema, not a retroactive
change to legacy JSON. The checker consumes the canonical tree during
bounded deserialization, not a second unbounded raw tree; the existing
64MiB limit, default serde_json recursion limit, private nofollow file
read and atomic bounded write remain. The writer emits the canonical
representation; all old ownership/profile/pending validations still run.
No schema-10 file is generated from legacy load or intentionally migrated
by this slice. Manual editing of private host state is not a supported
activation mechanism.

The actual disposable file parser/atomic-write tests cover old 1–9 load
and serialization, explicit unknown/empty/null marker refusal on old
schemas, malformed/unknown/duplicate metadata and schema-10 marker
requirements, mixed old NGINX/Whoami/CyberChef/root-remap/guest-only
named-volume/co-location records, unknown numeric variant refusal,
unchanged bytes after failed writes and load, and retained private mode.
Existing volume/security observation predicates use the exact schema
fence; the host updater blocks stage/rollback at 10 as before (>=2).
This is an inert storage foundation, not admission, runtime or verified
numeric remapping. The separate health-only bundle must remain unselected.

## Held typed populated-ledger parser/writer (base 6009e40)

This slice introduces a private actual persisted schema-10 record map
while keeping all populated records **inert**. The previously accepted
empty marker remains byte-compatible; the old inert daemon rejects
nonempty marker objects, and schemas 1–9 never accept the marker or the
new closed `disjoint_numeric_echo_release_v1` cell identity. No runtime
selector, promoter, transition constructor or migration is introduced.
All populated ledger state is refused at `AppState::load_state` before
main creates auth/audit, configures networking or runs recovery. Runtime
save and planner snapshot also reject populated state; the former latches
persistence unhealthy. Numeric guest asset dispatch explicitly refuses
spawn and does not fall back to ordinary/root-remap assets.

The actual private typed parser/writer checks exact owner/canonical cell,
IPv4, resource allocation, source/agent/init and guest bundle pins,
fixed Echo manifest+config+descriptor, UID/GID mapping, distinct variant,
private guest token and process metadata; no active/desired intent, no
ordinary profile, volumes, guest-only, sharing or any published/pending
port to the owner, cell or actual destination IP. Posting requires the
exact pending row and VMM identity. Registered/Starting/Stopping/Retiring
require the one exact registered row and known immutable object digest;
transitional rows are unknown, desired false. Retired keeps its digest
and no workload/pending/spec rows. Any unknown phases/fields, duplicate
ledger keys or other ambiguous canonical JSON are refused. Existing old
profile/volume/guest-only/state validation remains. The parser does not
claim runtime proof or validate actual on-disk bundle contents.

Direct internal file read/write tests use only disposable synthetic state,
cover every phase, old schema/empty marker refusal for numeric cells,
bad pin/owner/mapping/phase/count/intent aliases and stale publication
IP, failed bounded write preserving the previous bytes, and fail-closed
restart/no runtime save. No test creates a VM or modifies live state.
No supported operational procedure generates a populated ledger yet.
Future explicit reservation/transition functions, actual pinned artifact
selection, verified disk/snapshot absence, private strict guest transport,
recovery/control-only quarantine, monotonic durable retirement and
publication guards must be integrated and tested **before** lifting the
startup fence. Existing offline release Echo guest KVM acceptance does
not prove any future host behavior.

## Held actual-state transaction primitives (base 18a4eb42)

The test-compiled `api/numeric_ledger/transaction.rs` stages the proposed
fixed release Echo transitions over the **actual** typed persisted state
reader/writer, not the earlier JSON-only projection. This is intentionally
test-only: the production startup/save/planner/asset fences remain intact,
no production constructor, promoter, transition API, guest call or VM
operation exists. The test module uses synthetic independently verified
artifact/storage/VMM/receipt inputs and an actual validated
`NumericEchoObjectId`, not evidence from a running guest.

The first reservation verifies the fixed artifact pin and separately
verified absent storage/snapshots and aliases, then atomically persists
schema10/cell/token/Reserved before issuing an in-memory nonserial fresh
permission. Before guest mutation, a second successful durable write binds
Posting and matching pending row to the exact source, IP, token and VMM
process identity. Lost/cancelled/invalid proof or response leaves Posting,
and the fresh/attempt permission cannot be recovered on restart. Only
matching checked receipt, independently verified same-object proof and
exact inventory permit registration. Stop/start/delete each record
Stopping/Starting/Retiring with known object digest and observed unknown
state before any proposed RPC; only a same-owner/same-ID result plus
independent evidence completes the transition. A deleted receipt without
explicitly verified empty inventory (including unknown/error) cannot retire.
Retired keeps its immutable digest and cell binding; never retry or
re-admit. Desired sets and all port intents remain false/absent.

The disposable transaction refuses stale durable snapshots and latches
write failure; a failed reservation write returns no permission and
preserves the previous file, and a failed final save retains Posting and
requires external reconciliation. Tests exercise exact state changes,
first write failure, dropped post, wrong identity, unknown inventory,
same-object lifecycle and permanent retirement. A real integration still
needs the existing global mutation discipline, actual atomic writer
failure latch, privately verified source/storage/VMM facts, exact strict
transport results, no-portal/network lease policy, and safe control-only
restart/reconciliation. Do not lift the startup fence merely because
these tests pass. The separate proposed sealed acquisition/run lease will
require its own closed variant/phases and actual packet/runtime acceptance.
## Held sealed schema-11 persistence (base 1dd7fae)

The sealed release uses the distinct `disjoint_numeric_echo_sealed_v1`
stored cell identity and `sealed_numeric_echo_ledger` marker only at
exact schema11. Schema11 also requires the old `numeric_remap_ledger:{}`
marker empty: no migration/coexistence with an unsealed populated ledger.
Schemas1–9 retain absence of both markers; schema10 retains its exact
previous empty-or-validated-populated-but-startup-refused behavior.
Both empty markers may round-trip at11 with old ordinary/guest-only
records. Any populated sealed record refuses startup before any effects;
runtime save latches unhealthy and planner/asset dispatch refuse. No
promotion or production constructor, no route/API, no actual lease or
network command.

The typed record binds immutable exact sealed Echo descriptor, build
evidence schema5 separate from old schema4, source/init/agent/bundle
pins, owner (literal acquire refused), canonical cell, /24 subnet/gateway
and allocator range, private token hash and one-shot session fingerprint.
Physical binding is absent only in Reserved, then exact TAP/MAC and
bridge/uplink name+index, table, nonzero unique lease mark and installed
guard hash. Lease fields exist from LeaseOpening onward: immutable unique
generation, same historical host boot/VMM PID/start ticks, bounded
planned boottime interval (<=120s), three fixed authority A sets (1–16
each, <=48 total, public canonical IPv4, no duplicate/guest overlap) and
TTLs at least planned duration. These are stored binding *metadata*, not
actual DNS provenance, kernel readback or proof of current expiry.

Phases Reserved, ClosedFenceInstalled, LeaseOpening, Acquiring, Acquired,
LeaseRevocationUncertain, LeaseRevokedVerified, RunPosted, Registered,
Starting, Stopping, Retiring and Retired have closed typed shape.
Acquired stores exact cache receipt SHA; uncertainty may retain known
receipt or explicit null; revoked/run/registered history binds both
receipt and closed-readback hash; registered/lifecycle/retired preserve
stable object SHA. LeaseOpening burns a future one-shot intent before
kernel mutation; through RunPosted requires matching durable pending
row, no registered item, desired intent or host publication. Revocation
uncertainty can retain historical VMM identity even after a verified
stop; it cannot grant retry. Typed registered/transitional rows bind
exact descriptor and fixed resources, no profile/port/volume/stack,
transitional unknown and desired false. Retired has no live workload
rows and retains immutable source/network/lease/object history. The
parser rejects owner/cell/IP aliases, duplicate stable/session/mark/lease
generation/receipt identifiers, guest-only/old remap/volume and any
mislabeled public or pending DNAT to the actual numeric IP, plus duplicate
or unknown canonical fields.

The actual disposable file tests exercise all phase shapes, schema1–10
and future unknown floors, mixed old registry, wrong source/physical/
TTL/receipt or port identities, duplicate keys, unchanged failed bounded
writes and refused restarts. A future host transaction must still
independently verify physical disk/snapshot/config allocation and source,
permanent guard before TAP-up, exact packet/readback/expiry and mark
uniqueness beyond the stored ledger, pre-acquire guest capability, one
live session permit and AcquirePosted intent, then verified revoke and
same cache-proof **after** revoke before RunPosted. No reopening on
restart, failure or maintenance; no inference that these stored hashes are
current proofs. Existing combined release schema4 KVM evidence is not
sealed host evidence. Lift the startup fence only after all independently
reviewed lifecycle/control-only cleanup and actual hosted gates succeed.

## Held sealed transaction model over actual durable writer (base 58930a7)

The test-compiled `api/sealed_ledger/transaction.rs` exercises the **actual**
schema11 private typed state reader/writer with disposable files, not a
second persisted format. No production constructor, startup un-fencing,
network or guest call is introduced. Verified physical, DNS, bundle,
storage, VMM and guest receipt facts are explicitly **synthetic projections**
in this test module, not evidence from a running node.

Nonclone/nonserialized permissions advance only from a successfully
persisted Reserved before storage to ClosedFenceInstalled after the
exact observed down-TAP permanent guard and **before** any UP/boot;
LeaseOpening irrevocably burns a single opening attempt before nft
mutation; Acquiring is durable before acquire POST only after same
physical/generation/session/VMM and exact active timed lease readback.
Strict exact ten-field cached-image receipt and same session can advance
Acquired. Failed/unknown/only-expired revoke records uncertainty with
known receipt or no receipt; it cannot grant run. Only independent
verified permanent deny and empty TLS/DNS timed sets advance
LeaseRevokedVerified; the same session and exact cache proof observed
*after* revoke, plus fresh closed readback, precede RunPosted fsync.
Only then may the nonserial run permission exist. A stored hash never
reconstructs any acquire/run permission after cancellation or restart.

Registration requires same-object checked running response, independent
proof and exact inventory under closed guard. Starting/Stopping/Retiring
persist unknown observed state and stable digest first; success requires
same-object response, appropriate independent running proof or stopped
inventory, and verified empty (not unknown) inventory for delete, while
the exact same guard remains closed. Retired keeps its immutable digest
and all lease history, never grants a new admission. Desired and port
intents stay absent. The model tests wrong owner/session/cache/guard,
timed expiry, dropped permissions, first reservation and lease burn
write failure, failed verified revoke / RunPosted / final registration
writes, stale mislabeled public destination, same-object lifecycle and
unknown deletion. Writer failure latches the transaction unhealthy and
preserves the previous authoritative bytes on bounded-write failures.
Host startup remains refused for every populated phase.

Actual production integration still requires exact source and current
physical/VMM verification, cancellation-safe per-owner kernel commit
and readback, actual strict sealed client nonserial permits, existing
global mutation and maintenance discipline, control-only quarantine and
cleanup after any uncertainty, and separate hosted packet and guest
runtime acceptance. This held model provides no rootless, application
readiness, host enforcement or current kernel proof.

# ADR: Incremental durable-state migration and reconciliation (IC-01)

**Status:** Proposed at 1dbe265; neither a SQLite backend nor a complete
operation reconciler is implemented. Prioritize crash boundaries and
downgrade safety over a database replacement for its own sake.

## Existing guarantees and gaps

The node has one in-memory typed registry (PersistedState) and a process-local
mutation mutex. Each state.json publication serializes the whole registry,
writes a new 0600 file, fsyncs it, renames it and fsyncs the parent directory.
Write errors set persistence_failed and normally block later mutations.
Startup validates persisted schema, retained volume ownership and pending
port/name reservations before authentication/network initialization; invalid
state does not silently parse as blank. The schema-2 fence for named volumes
is durable before their guest POST and sticky even after the last cell is
removed. The existing snapshot and boot update interruption markers add
separate recovery boundaries.

These are valuable atomic registry guarantees, not end-to-end operation
transactions. Important remaining boundaries in the current code:

- read_state in crates/ironcelld/src/api.rs uses an unbounded file read,
  accepts missing state.json as an empty node, and does not explicitly
  verify regular-file/owner/mode/link identity at that read boundary. A
  missing state file after provisioning or reverted /etc configuration
  is not equivalent to first boot of a new node.
- save_state serializes synchronous filesystem I/O under an async registry
  read guard. Several handlers alter in-memory state before commit;
  concurrent read-only API requests can see a projected or failed write.
  A failed parent fsync after rename has an uncertain durability outcome.
  An in-memory mutation freeze alone does not establish a safe restart.
  The mutex is not a cross-process lease.
- Workload admission is a useful precedent: it commits owner pin and pending
  name/port/capacity reservation before guest creation, only then records
  the resulting inventory. Cell creation/start likewise reserves before
  VMM launch; the verified runtime identity may still be lost between
  launch and the next commit. Stale process, TAP/socket, DNAT and guest
  inventory are not made atomic by committing a state record.
- Explicit cell/container stop and delete currently perform external actions
  before publishing final desired state. A crash or uncertain guest reply
  in this gap can leave prior restart intent in the registry or stale
  reservations after deletion. For example, a confirmed guest stop before
  the final durable write must not become an automatic restart on reboot.
  Failed deletion must not be interpreted as permission to recreate storage.
- boot_existing refuses a missing guest disk when registered workloads
  exist, but that condition alone does not cover retained owner pins or
  pending claims after deletion/failed admission. The VMM starter can
  initialize absent disk storage. An established/pinned stateful cell
  must never silently receive a fresh base disk. This needs an explicit
  guarded distinction between never-initialized provisioning and lost
  established storage.

## Decision and ordering

### 1. Harden the current registry first

Introduce a single authoritative store boundary with testable load,
validate, commit(expected revision), and next-operation interfaces.
Initially keep the existing atomic JSON backend. Initialize only via an
explicit new-node path; after provisioning bind a fixed private shared
/var marker to the node, canonical state directory and store format.
Refuse unknown/missing/malformed state, path changes, duplicate records,
insecure filesystem objects and incomplete migrations. Use a securely opened
local private state directory and a lifetime single-daemon process lock;
the current mutation lock remains for serializing appliance effects.

Validate the complete typed model on read and before commit: map keys agree
with record identity; cell and workload referential integrity; unique
guest IP and host port/protocol reservations, including pending admissions;
token and spec-hash ownership; logical quotas with stopped/pending/failed
resources counted; validated names and volume claims/pins; exact sticky
schema floor; bounded sizes, collections and approved local filesystem.
Do not silently edit corrupt data, discard orphaned claims or recalculate
security-sensitive identities. Derivable counters can be compared/recomputed
only under a documented invariant-preserving reconciliation.

Separate the committed view from tentative state. Build a candidate under
the serialization boundary and publish the new committed in-memory
revision only after durable commit. Keep filesystem I/O on a bounded
blocking executor; use a single writer, no lock held across external
network calls. After uncertain commit, freeze admission, report degraded/
unknown status (not a successful optimistic registry) and reload/reconcile
the authoritative revision before another mutation. Do not retry an
external effect automatically because persistence failed.

### 2. Make external effects recoverable

Persist a bounded operation record in the same commit as reservations
and desired state before the relevant side effect. A record includes
opaque operation ID, action, stable cell/workload identity and incarnation,
requested state, validated resource reservations, phase and fixed result/
uncertainty code. Never persist plaintext workload environment, raw
credentials in operation history, arbitrary command output, or a full
unbounded deployment body. The separate guest token store remains private.

Use explicit phases, for example reserved, effect_in_progress,
observed, committed, reconcile_required. Commit before calling external
systems; observe the real effect via verified VMM/process identity,
authenticated guest inventory and owned network/storage resources before
committing final state and releasing reservations. No SQL or filesystem
transaction spans a VMM/Podman/NFT call or guarantees it happened.
Retries are conditional on external identity and proven idempotence;
unknown outcomes retain ownership/reservations and do not replay arbitrary
guest creation/deletion. Failed requests and cancellation are not proof
that no effect occurred. Operations that require unrecoverable secret
inputs become explicit reconciliation rather than stored plaintext retries.

Implement this first for cell/workload stop, delete and launch:
record explicit no-autostart/delete intent before mutation; preserve
reservations and data until positively reconciled; distinguish newly
provisioning disks from lost established disks; never kill/reuse an
unverified process or replace an existing container. Startup recovery
must install the closed network baseline, reconcile durable pending intent
and runtime observations, and only then allow new admission. Preserve
maintenance freeze and do not restart explicitly stopped workloads.
The existing checked-stack plan digest remains actor/daemon/revision bound,
advisory and nontransactional across its multiple operations.

### 3. Adopt SQLite only after the two boundaries are testable

SQLite is a reasonable local single-node store when operation history,
constraints, targeted updates and atomic batches of registry mutations
justify the dependency. It is not a distributed lock, workload filesystem,
backup guarantee or replacement for reconciliation.

Initial SQLite backend: a singleton metadata/registry row holding typed
canonical state + store format + monotonically checked revision, plus
a bounded operation table. This minimizes semantic changes and permits
one transaction for typed state, revision and operation phases. Later,
normalize cells/workloads, common resource reservations and history with
explicit unique/foreign-key/check constraints only after equivalence and
load tests. Foreign keys must be enabled/checked on every connection
([SQLite foreign key documentation](https://sqlite.org/foreignkeys.html)).
Use prepared statements, no SQL from requests, no extension loading, a
single bounded blocking writer, and bounded size/history/lock waits.

Start with a local-supported filesystem, private directory/file modes,
single process ownership, rollback journal DELETE and synchronous EXTRA
verified on the actual connection. EXTRA adds directory sync after journal
unlink ([SQLite PRAGMAs](https://sqlite.org/pragma.html#pragma_synchronous)).
Never use OFF or NORMAL for these durable reservations. WAL is a later,
measured option only with an explicit sidecar/checkpoint, backup and
recovery policy; its WAL is part of persistent data
([SQLite WAL documentation](https://sqlite.org/wal.html)). Treat storage
I/O errors, disk full, unexpected schema and failed integrity/semantic
checks as fail-closed. Test the actual supported backend/device; SQLite's
[atomic commit assumptions](https://sqlite.org/atomiccommit.html) do not
make broken fsync hardware safe. Review Cargo dependency, SQLite library
security update policy, packaged RPM and build provenance; no SQLite
dependency is present in the current daemon lockfile. Do not introduce the
database just to mark IC-01 complete.

## Offline migration and downgrade fence

Do not transparently switch live stores or dual-write JSON and SQLite:
a crash can split authority. A database-only start or simply renaming
state.json is unsafe because older JSON readers initialize missing state
as empty. Both v1 and v2 old daemons must be fenced, including after volumes
are removed. See the [OS schema compatibility ADR](UPDATE-SCHEMA-COMPATIBILITY.md).

Proposed one-way opt-in migration, only on a compatible bridge release:

1. Verify signed compatible bootable OS slots, fixed shared state path,
   no queued/uncertain boot transition, maintenance, stopped managed
   resources and single-daemon lock. Stop the daemon and independently
   verify a complete private backup (registry, guest disks, snapshot tree,
   separate maintenance/credential metadata and compatible configuration).
   Unknown active/pending effects are not an excuse to drop records:
   reconcile first or migrate explicit retained/quarantined operations
   losslessly with the same restrictions.
2. Write a durable migration marker with exact source digest, revision,
   node/store identity and phase; create an exclusive private candidate
   database. Import all typed state including cell incarnation, owner pin,
   desired/observed intent, quota/port reservations, guest tokens, spec
   hashes and pending operations. Preserve sticky logical schema 2,
   even when inventory has no current volumes. Store-format version is
   separate from logical schema. Validate integrity and semantic round-trip,
   source identity and exact backup digest; sync candidate and directory.
3. Before any database-backed mutation is allowed, retain the original
   registry in the separately verified private backup and atomically
   replace the legacy canonical state.json with a deliberately unsupported
   schema/format fence (e.g. schema 3 for all previously released JSON
   parsers, after actual binary tests). The original path must never be
   absent or contain a stale writable v1/v2 registry. Install/verify the
   fixed shared /var format/path gate and publish a single authoritative
   database identity with a durable transition state. If interrupted
   between these separate commits, the bridge refuses service pending
   local verification. Old binaries ignoring the new marker are fenced
   only if they read the same legacy path; do not claim protection against
   unknown old boot code or root choosing another state directory.
4. Restart the compatible daemon only when database, fence, marker and
   state-dir identity agree. Do not silently fall back to the backup,
   JSON or a new database when one is missing. Once database mutations
   occur, restoring an old JSON backup is a separate data recovery
   operation, not a cheap format downgrade. Require verified compatibility
   with the [signed bootc bridge](UPDATE-SCHEMA-COMPATIBILITY.md) and
   independent backups before OS rollback. /etc can roll back; /var cannot.

Keep raw guest disks, same-cell snapshot manifest format, incarnation,
allocation fingerprint (including volume ownership), digest validation
and interrupted-restore marker semantics unchanged. Snapshot restoration
must never replace the registry or release a volume owner pin. SQLite
metadata backup is not a guest/application backup; use the [SQLite backup
API](https://sqlite.org/backup.html) under a compatible quiesced/consistent
operator procedure, not a casual live file copy. Protect the database,
temporary files, journal, old registry and backups like existing private
guest tokens (SQLite does not encrypt them); never export them to support
bundles. No portable clean-node recovery or application consistency claim.

## Required regression and acceptance gates

- Current JSON and candidate SQLite backend run the same semantic fixture
  and API tests for v1/v2, legacy volume migration, sticky owner without a
  container, pending admission and port collision, lowered quotas,
  stale/missing state, insecure paths, corrupt/duplicate/oversized data,
  concurrent writers and prior daemon refusal. Compare committed revisions,
  not just HTTP responses.
- Kill subprocess at every durable boundary: before/after state sync,
  rename/directory sync, before/after guest POST, VMM launch, observed
  stop/delete, network withdrawal/publication, disk removal, snapshot
  restore, migration marker/fence/DB publication. Inject disk exhaustion,
  fsync and rename/SQLite commit failures, client disconnection, ambiguous
  guest timeout and second daemon. Assert no duplicate admission, no
  silent restart of deleted/stopped workload, no stale public port, no
  lost ownership, no disk recreation, no successful uncommitted response.
  Unknown outcomes must be explicitly recoverable or fail closed.
- Disposable actual KVM tests of restart/reconcile: stateful named volume
  data survives container restart/replay, owner-pinned cell rejects lost
  disk and different workload, pending operations survive host daemon
  death; verify process/socket/TAP identity and ingress policy on retry.
  Existing [snapshot](SNAPSHOTS.md) manifests and restored DB query/bytes
  remain valid after registry migration; verify snapshot/fingerprint
  mismatch still denies.
- Installed bootc bridge A→B→C (compatible rollback B), migrate only with
  verified state path and signed slots, reboot and roll back /etc while
  retaining DB and /var. In a separate disposable test intentionally boot
  old JSON readers of both schema generations against the legacy fence:
  they refuse before runtime/network/auth side effects. Simulate missing
  fence or changed state_dir and require the bridge to refuse. Never
  exercise these tests against user workloads.
- Retain real crash/recovery and before/after fixed-hardware measurements
  (commit latency, workload recovery, bounded memory/storage and history).
  Do not advertise capacity, HA, safe downgrade or clean-node data recovery
  from synthetic tests or this design alone.

The near-term recommendation is to land steps 1–2 and regression coverage
before introducing SQLite. A storage abstraction and reliable intent
reconciliation make future persistence changes smaller and safer;
database choice alone does not close IC-01.

# ADR: Durable-state compatibility across signed host updates (IC-07/IC-10)

**Status:** Proposed. Exact-digest staging, signed compatibility metadata,
a bridge release and installed rollback acceptance are not implemented or
established by this ADR. The target is a single installed bootc appliance.

## Context and interim safety restriction

Named-volume reservations commit persisted schema 2 with the owner and
pending admission before contacting the guest. Valid legacy named-volume
state migrates durably at startup. Schema 2 is sticky, even after deleting
the last affected cell. A node that has never admitted named volumes can
retain schema 1. See [named volumes](VOLUMES.md).

An earlier daemon that accepts only schema 1 rejects schema 2 before
network setup, credentials/audit initialization, workload recovery and API
listeners **if it reads the same state file**. That is a data-safety
boundary, not a compatible rollback: management and workload recovery
can be unavailable. OS rollback can revert /etc while /var remains
shared. A reverted state_dir configuration, missing state file, or
older unverified implementation might bypass this particular refusal.
Never lower a schema number or initialize a blank registry to recover.

The [host update helper](HOST-OS-UPDATE.md) restricts bootc to signed
IronCell repository channels, masks native automatic updaters, requires
maintenance/stopped managed workloads for mutation and persists interruption
markers. However, bootc upgrade re-resolves the mutable channel; a prior
check's digest/version is advisory. Neither a bootc status record nor an
unsigned build correlation report authenticates target schema support.
A previous deployment can be signed yet schema-incompatible.

**Interim restriction (work in progress):** deny managed stage and rollback
on sticky schema 2, while allowing metadata check/status under existing
trust policy. This is intentionally conservative and does not establish
compatible updates. Removing the last volume must not bypass it.
An additional race exists in the reverse direction: an incompatible update
or rollback can be queued while still on schema 1, before the first
volume admission writes schema 2. Refuse first schema-2 activation if
a boot transition is staged (including download-only), rollback queued,
interrupted/uncertain or otherwise unverified. A disabled API or missing
helper is not proof of safe boot order on an installed appliance.
This interim restriction cannot prevent a local root or bootloader
selection of an older image; document that limitation and require
independently verified backups and physical/local recovery access.

## Decision: authenticate compatibility and stage exactly what was verified

1. **Signed target metadata.** Put versioned, bounded compatibility labels
   in each eligible OCI image config. Define a strict contract specifying
   supported readable schemas, preserved writable schemas, the ability
   to retain the sticky floor across mutations, and a bridge/floor
   protocol generation. For example, future bridge B must read schema 1
   and 2, preserve/write the schema it opened, and reject unsupported or
   missing state according to the shared floor. It must not activate
   v2 admissions until the migration gate approves them. Missing, unknown,
   malformed or duplicate labels are not compatible. Couple release build
   and signing to actual persistence regression tests; a signature
   authenticates the publisher's claim, not its correctness.

2. Resolve the currently tracked channel once to an immutable manifest
   SHA-256 with bounded, verified-TLS public registry access. Independently
   hash the exact single linux/amd64 image manifest and its bounded config
   blob and verify the exact immutable source against the existing pinned
   repository signature policy. The existing
   [signed release verifier](SIGNED-UPDATES.md) demonstrates a policy-checked
   Skopeo copy and exact config hash validation; extend its verification
   contract and explicitly package required runtime tooling, or use
   the signed-release metadata alternative below. Do not treat
   Skopeo inspect alone, bootc version strings, a successful HTTP fetch,
   or an unsigned BUILD-CANDIDATE-CORRELATION.json as authentication.
   [Build correlation](BUILD-CANDIDATE-CORRELATION.md) is not provenance.

3. **Stage by digest, preserve the current channel.** With supported
   packaged bootc and only the helper-derived approved current channel
   (home-beta below, or the already tracked latest), use fixed arguments
   equivalent to:

   ~~~sh
   bootc switch --enforce-container-sigpolicy \
     --target-imgref docker://ghcr.io/dantiox/ironcell:home-beta \
     ghcr.io/dantiox/ironcell@sha256:<exact-verified-manifest-digest>
   ~~~

   This is a proposed helper command, not instructions to run on a live
   appliance. The positional reference fixes the image fetched now;
   --target-imgref records the existing floating origin for later updates.
   No caller-controlled ref/transport, arbitrary channel change, local
   source, trust bypass, immediate reboot or unguarded upgrade fallback.
   Require explicit container signature policy on both source/origin,
   unchanged pinned-key and policy-precedence checks, masked native
   updaters and bounded time/output/resources. Before mutation, recheck
   the current booted/staged/rollback state and trusted policy under
   existing locks. Persist the intended exact digest, current booted
   deployment and channel in the operation marker. On completion independently
   require the exact verified staged digest, intended channel and signature
   mode, unchanged running deployment and expected boot order. Unexpected,
   interrupted or ambiguous outcomes retain durable markers and maintenance
   freeze until local reconciliation. A post-stage check is a guardrail,
   not a substitute for staging only the preverified immutable reference.

4. **Rollback by verified deployed identity.** Before queuing the previous
   slot, require its exact observed manifest digest and deployment identity,
   trusted channel and compatible authenticated read/write/floor metadata.
   A bounded root-private receipt may cache verified metadata for that actual
   deployment, including trust-key identity, signature-policy identity and
   exact digest, so a known local slot can be assessed offline. Unknown,
   stale/revoked, unverified or mismatched metadata is a refusal, not a
   guess based on version or channel. Recheck exact rollback slot and boot
   order after the command. An offline registry failure denies new staging
   before mutation; the existing uncertainty protocol applies if a mutation
   may already have occurred. Retain the current root-only helper, daemon
   mutation lock and maintenance requirements.

### Required bootc version and evidence

Upstream merged the independent update-origin switch option in
[PR #2603](https://github.com/bootc-dev/bootc/pull/2603). It is present
in [v1.17.6 CLI](https://github.com/bootc-dev/bootc/blob/v1.17.6/crates/lib/src/cli.rs#L2569-L2586)
and absent in [v1.17.5 CLI](https://github.com/bootc-dev/bootc/blob/v1.17.5/crates/lib/src/cli.rs);
normal switch otherwise changes the tracked source
([bootc update semantics](https://github.com/bootc-dev/bootc/blob/main/docs/src/bootc-upgrades.7.md)).
Require v1.17.6+ or a verified equivalent distro backport, actual flag
capability in the built image and a disposable installed test of those
semantics. A version number alone is not that acceptance.

More importantly, the green IronCell build
[run 52810247684](https://github.com/Dantiox/ironcell/actions/runs/52810247684)
(commit 386b6a2) recorded bootc **0:1.17.1-1.fc45.x86_64** in
[host-build-evidence artifact 18267015369](https://github.com/Dantiox/ironcell/actions/runs/52810247684/artifacts/18267015369);
the artifact ZIP and internal checksum manifest were verified. That
observed package is below the upstream minimum. The Containerfile currently
inherits bootc through a moving secureblue base; other builds may differ.
The built-image host RPM inventory, actual capability probe and backend
test must gate enabling the exact-digest switch. Do not assume the tested
image supports this flag or change the current channel to force a workaround.

### Alternative if full image verification is impractical on the appliance

A dedicated, root-only release metadata file can instead be an explicitly
installed, signed, bounded allowlist of exact registry manifest digests.
Verify its detached signature over exact raw bytes with a pinned,
purpose-defined public metadata key; include a format/domain version,
repository/channel, exact manifest and config digests, readable/writable
schema sets, sticky preservation/floor version and validity policy.
Strictly reject duplicate fields, unknown versions and inconsistent or
revoked records. Use verified local atomic root-private storage and
separate signer/release procedures, not an API upload of arbitrary trust
data and not an unsigned CI report. This alternative authenticates the
compatibility claim independently of the registry image configuration,
but does **not** replace bootc's existing repository signature enforcement
or the immutable staging requirement. Without the supported channel-
preserving switch, retain read-only/check behavior and deny managed
mutation rather than falling back to mutable-channel staging.

## Bridge rollout and shared-state fence

- **A:** existing schema-1 reader/writer, older rollback unsafe after schema
  2. Keep schema 1 and back up state/workloads independently.
- **B:** a signed bridge release with both schema readers and preserving
  writers, fail-closed startup and a shared version floor/state-path binding
  in root-private fixed /var independent of deployment-owned /etc.
  Ship the supported bootc/helper. Keep first v2 activation disabled.
  Boot B normally and retain A only while state is still v1.
- **C:** another signed v2-compatible release, staged as an exact verified
  digest through B, then booted without changing the existing channel.
  Before activation, require a verified compatible B rollback slot and no
  other unverified/incompatible bootable deployments (including pinned or
  manually retained slots), no staged/queued/uncertain operation, and
  matching shared state path/floor. Enumerate bootable deployments reliably
  rather than equating a single rollback field with all possible boot
  entries. If inventory is unavailable, activation remains refused.

On an already deployed schema-2 node, do not pretend A is compatible or
offer a direct downgrade. Local verified recovery/upgrade may be necessary.
New production activation and legacy-volume migration must preserve
atomicity and serialization with boot transitions; handle a crash between
updating a fixed floor marker and state.json by refusing startup until
safe reconciliation, never by recreating lower-schema state.
The floor must guard missing/changed state paths before credential, network,
audit or recovery side effects. Keep movement of state a separate local
verified operation. These protections apply to bridge-aware releases;
root or legacy boot code not implementing them cannot be constrained by
the management API. The A→B→C sequence and compatible C→B rollback must
be demonstrated on an installed appliance, not inferred from unit tests.

## Acceptance plan (required before enabling or claiming support)

- Extend scripts/test-signed-update.py and scripts/test-signed-update-crypto.py
  with strict compatibility fixtures and real disposable signature
  verification. Test wrong signer/repository, substituted manifest/config,
  duplicate/missing/unknown metadata, v1-only candidate for v2, image index,
  and a channel tag changing after immutable digest resolution. Never use
  a real release signing key in tests.
- Extend scripts/test-host-update.py with exact fixed switch argv, no
  legacy fallback, unsupported package/flag, unknown or mismatched rollback
  identity, stale receipt, network failure before mutation, and changed
  staged digest/channel/boot order after mutation. Assert no unintended
  command, no reboot, retained ambiguity markers and freeze where required;
  test offline known-compatible local rollback using the validated receipt.
- Add daemon tests for stage-before-first-volume (also download-only,
  rollback queued, missing helper and pending marker) and volume-before-stage.
  Refused admission must precede owner/pending/schema writes and the guest
  POST; check same lock ordering at restart/legacy migration. Inject crash
  between floor and state writes, changed/missing configured state path,
  unknown schema, last-cell deletion and restart. Verify sticky schema and
  zero unintended runtime/network/auth/audit side effects on refusal.
- Build signed disposable A, B and C images with package inventory and exact
  digest evidence. Install A, boot B, confirm v1 and incompatible A retained;
  confirm first v2 admission is denied. Boot C using exact digest with
  existing channel and confirm the set of bootable slots is compatible.
  Verify all expected pre/post status fields, activate schema 2 through a
  real named-volume workload, test persistence across cell restart, perform
  C→B rollback with actual reboot and exact retained byte checks, and boot C
  again. Include offline exact-slot rollback, registry failure, tag
  mutation during stage, interruption, /etc rollback and shared
  /var data. Deliberately exercise manual legacy A boot using isolated
  copied fixture state: known A must refuse before side effects rather
  than overwrite state; verify local recovery into B/C. Keep backups
  separate from the test node. See [installed update acceptance](OS-UPDATE.md).
- Record signed candidate digests, packaged bootc RPM/feature probe,
  actual staged/booted digest and unchanged tracked channel, verified slot
  identities, before/after state identity/schema and retained workload data.
  Record negative cases, interruptions and rollback boot outcomes. Do not
  claim signed release, safe automatic updates, verified boot or clean-node
  disaster recovery from synthetic fixtures or this proposal alone.

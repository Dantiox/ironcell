# Guest-local named data volumes (first phase)

IronCell supports bounded **workload-local named Podman data volumes on the
existing persistent microVM disk** for explicitly dedicated isolated workloads.
A volume is not a host directory, external disk, network filesystem, shared
volume claim, portable storage pool or backup. No host paths, bind mounts,
arbitrary Podman flags, plugins, device mappings or custom drivers are
accepted. Shared, named and auto placement are currently refused for a request
with volume claims, even if a policy heuristic would choose isolation.

## Declare a volume

The API and declarative TOML stack use the existing `volumes` field. For
example, using a local or appropriately trusted OCI image:

```toml
[[containers]]
name = "example"
image = "docker.io/library/alpine:latest"
placement = "isolated"
command = ["sh", "-c", "sleep infinity"]
volumes = ["data:/data"]
```

```bash
ironcellctl container deploy --name example \
  --image docker.io/library/alpine:latest --placement isolated \
  --volume data:/data
```

The mount syntax is exactly `NAME:/absolute/container/path`, maximum eight
claims per workload. The claim is a 1–48 character lowercase slug (letters,
digits and hyphens, beginning alphanumerically). The target is a normalized
ASCII absolute container path, maximum 256 bytes, with no empty, dot or
parent segments, trailing slash, whitespace, delimiters or extra option
suffix. Sensitive system/runtime mount namespaces (including ancestors
which would cover those namespaces) are refused. Duplicate names, duplicate
targets and nested overlapping targets are refused.

The host and guest independently validate the request. The host checks that
the guest explicitly advertises named-volume contract version 1 before
reserving or sending the deployment. Older guests that silently ignore
new fields cannot receive a volume-bearing deployment; existing
volume-free requests remain compatible. Deployments with volumes are
registered with their validated claims in the workload metadata and the
existing spec hash.

## Lifecycle and isolation

Inside the dedicated microVM only, the agent derives the actual Podman
volume name from a domain-separated SHA-256 of the workload name and
logical claim, not from a caller-selected storage path. It creates or
checks the local driver volume with fixed owner/claim/schema labels and
no driver options, refusing mismatched existing volumes. It attaches an
exact generated volume name and validated target with Podman's fixed
`nocopy` option, and confirms the actual writable named mount before
admission succeeds. The mount is initially empty, not copied from the
container image. The image must handle initialization and permissions;
there is no arbitrary host-side chown or UID-mapping control.

* Stopping a workload or the cell does not remove its Podman volume.
  Existing workload recovery starts its container in place, rather than
  replacing its filesystem.
* Admin deletion of a workload removes its Podman container but retains
  managed named volumes on the surviving cell's disk. Re-deploying the
  same logical workload and claim with explicit isolated placement **in
  the same surviving dedicated cell** refers to that retained volume.
  A new/recreated cell has its own empty volume store. Do not assume a
  successful redeployment implies continuity of data.
* Different workload names cannot request another workload's managed
  volume, even with the same logical claim name. Before the guest request
  a durable owner pin is recorded on the isolated cell, retained through
  failed/pending admission and workload deletion. Neither explicit
  named placement nor automatic placement may admit another workload to
  that surviving VM. Inconsistent volume-bearing state without the
  pin causes startup refusal. The stopped-cell snapshot allocation
  fingerprint binds this pin; snapshots made before pinning or under
  another owner cannot be restored into a pinned cell. No sharing,
  migration, host access or cross-cell resolution is provided.
* The first durable named-volume reservation upgrades node inventory
  to state schema **v2**, atomically with the owner pin and before any
  guest volume creation. The fence is sticky even after the last cell
  is deleted. This prevents a volume-unaware daemon (schema v1 only)
  from silently reading and rewriting the inventory without the new
  ownership metadata. Valid v1 volume-bearing development state is
  durably fenced during startup before guest recovery; a failed write
  aborts startup. This cannot reconstruct ownership already stripped
  by an earlier downgrade. Do not manually lower the schema version.
  A rollback to a volume-unaware OS can boot but its daemon will
  intentionally refuse startup; verify target daemon schema compatibility
  before OS updates/rollbacks and keep independent application backups.
  The node inventory schema fence does not change the separate snapshot
  or backup manifest format; those still bind the stopped cell and
  recorded owner and do not authorize a portable state/disk import.
* Admin deletion of the entire cell deletes its guest disk and all data
  volumes in it. There is no separate per-volume delete/list/prune API;
  retained orphan data consumes the existing cell disk allocation and
  must be accounted for. A failed or ambiguous deployment can also leave
  a retained managed volume; use the existing explicit pending workload
  reconciliation rather than silently replacing data.
* Disk snapshots copy the entire stopped guest disk, not independent
  volumes. Existing same-cell snapshot identity/recovery rules still
  apply; volume-specific end-to-end KVM snapshot restoration has not
  yet been validated. Always maintain independent application backups
  before deleting a cell or relying on recovery.

These are writable, workload-sensitive data volumes, not independently
encrypted or independently quota-managed storage. The existing logical
cell disk bound applies to all of the guest data; it does not reserve
separate physical space for each named volume. No portable import,
read-only/shared claim mode, remote volume plugin or volume-level
snapshot/resize functionality is claimed.

## Read-only observation of registered workload claims

`GET /v1/containers/{name}/volumes` requires an Operator or Admin
management credential. It accepts a registered canonical workload name
only, no query parameters or guest storage paths. Example response:

```json
{
  "name": "database",
  "declared_claims": ["data"],
  "status": "verified_metadata",
  "reason": "metadata_matches"
}
```

The declared claim names come from durable registration (not discovery of
all storage). A successful observation confirms that, at observation
time, every declared name resolved to the deterministic owner-labelled
local volume with empty driver options, and that Podman's inspected
container mount metadata matched the expected writable destination.
It does **not** prove an active mount namespace, files or content, sizes,
application health, free space, persistence across reboot or a usable
backup. It never returns Podman IDs, actual mount/source paths, labels,
other volumes, raw guest responses or guest credentials.

The status is all-or-nothing to avoid representing a failed inspection
as proof that a particular claim is absent. `not_declared` means the
registered workload has no claims; this is not a storage inventory.
An unavailable observation returns HTTP 200 with `status: "unknown"`
and a fixed reason such as `node_busy`, `pending_deployment`,
`workload_not_running`, `vmm_unverified`, `invalid_registry`,
`persistence_unhealthy`, `guest_capability_unavailable`,
`guest_unavailable` or `metadata_unverified`. A missing registration
returns 404 and insufficient permissions return 401/403. Authenticated
observation responses, including missing registrations, use
`Cache-Control: no-store`. No volumes are
created or modified to perform this check. Deleted workloads and their
retained orphan data cannot be inspected via this endpoint; the existing
cell owner pin remains visible in registry responses.

The node uses its lifecycle lock without queuing, verifies the dedicated
owner and live VMM process identity, validates the configured guest
address and uses the existing per-cell authenticated channel. The guest
must explicitly support the separate observation capability. Old agents
fail closed. The internal RPC has a 4 KiB input/response bound; the
guest serializes with lifecycle mutations without queuing and bounds
the read-only Podman inspection at eight seconds total, with an output
limit of 64 KiB per command. The host request has separate bounded
health and observation deadlines (2 + 10 seconds). Local external guest
root actions and application activity are not controlled by these locks.
The web inventory shows declared claims/targets and the registered owner.
For a workload with valid declared claims, an explicit **Проверить метаданные
томов** action invokes this authenticated read-only endpoint (Operator/Admin).
It does not poll automatically. A successful response is an observation at
request time only against the node's current registry, not a current
guarantee. The redacted response gives claim names only; the browser's
previously loaded target paths may be stale if the same name/claim was
redeployed with a changed target. A matching receipt does not verify
those displayed paths: refresh the inventory. Changing the view or session
discards an in-flight result; refresh before repeating if the registry differs.
An older host returning 404 cannot be distinguished from deletion, so the UI
reports both possibilities. No backend paths, free-form errors or unknown
reason values are shown.

## Verification scope

Rust tests cover strict path/claim/namespace validation, host and guest
policy, refusal of old/mismatched guest capability before the guest POST,
durable inventory propagation, and rejection of incorrect Podman driver,
options, labels or actual mount metadata. The offline
`scripts/test-named-volume-podman.sh` fixture uses locally generated
static executable bytes and a temporary isolated Podman root/runroot.
It checks actual Podman volume inspection and retained data bytes across
container deletion/replacement without pulling any image or using
network services. Dedicated real KVM [run 52816722550](https://github.com/Dantiox/ironcell/actions/runs/52816722550)
on commit `89179df` additionally verified retained named-volume bytes
after workload recreation and microVM restart and cross-owner placement
denial. This verifies the generic named-volume contract, not per-app
initialization, database consistency, or volume-specific snapshot recovery.
The web catalog deliberately does not offer stateful templates or claim
application-level durability without the exact app's own acceptance gate.

# Offline cell disk snapshots (IC-10 foundation)

This feature is an **offline, same-cell raw disk copy**, not a live snapshot,
encrypted backup, cross-node migration, or full-appliance recovery system.
It captures the cell's ext4 disk only, not host desired-state metadata or
management/guest credentials. The disk itself contains workload data and may
contain passwords, application environment values, and other sensitive
information. Treat snapshot and recovery disks like the original guest disk.

## API

These endpoints require the Admin role (legacy admin bearer, scoped admin,
or configured trusted local Unix identity). They take no JSON request body:

| Endpoint | Result |
| --- | --- |
| `POST /v1/cells/{name}/snapshots/{snapshot}` | 201: new snapshot metadata |
| `GET /v1/cells/{name}/snapshots` | 200: array of metadata |
| `POST /v1/cells/{name}/snapshots/{snapshot}/restore` | 200: restored checksum and recovery ID |
| `DELETE /v1/cells/{name}/snapshots/{snapshot}` | 204: named snapshot removed; no response body |

Both identifiers use the existing 1–48 character cell slug rules. Snapshot
creation and restore require a successfully stopped, quiesced cell; the daemon
rejects recorded active processes, desired-running cell state, non-stopped
workloads, active port forwarding, socket/TAP remnants, and observable Cloud
Hypervisor processes holding the original disk. Do not manually launch or
modify a VMM outside the management API. The daemon serializes these operations
against lifecycle mutations, but does not support external disk writers.
Deletion addresses only the private named snapshot tree, so it is allowed
even while the cell is running, and during maintenance. Named snapshots of
a deleted cell remain listable and deletable by the original cell name; they
cannot be restored into a recreated cell. Missing snapshots return 404.

Snapshot metadata contains format/schema version, cell and snapshot names,
UTC timestamps (including cell incarnation), logical disk byte count,
SHA-256 of the complete logical disk, public allocation fingerprint and
workload names/creation times. It excludes environment values, workload spec
hashes, tokens and credentials. Listing reads manifests only; it is **not**
a full checksum verification of every stored disk.

## Bounded named snapshot retention

The host configuration provides finite per-cell-name limits for new snapshots.
Legacy configurations without this table receive the following defaults:

```toml
[snapshots]
max_snapshots_per_cell = 4
max_logical_bytes_per_cell = 34359738368 # 32 GiB
```

The daemon counts every published named snapshot for that cell name, including
earlier cell incarnations. It uses logical disk byte length (not allocated
sparse blocks), verifies readable matching manifests and regular private disk
files, and uses checked arithmetic. If a directory, manifest or disk length
is invalid, or an unfinished private staging/deletion entry remains, the
daemon refuses new creation rather than guessing usage. It does not re-hash
all existing disks for every admission; the restore operation still checks
the actual SHA-256 before replacing a live disk.

A new snapshot is permitted at the exact limit and rejected with 409 when
either limit would be exceeded. A zero value in either dimension disables
new creation. Existing valid snapshots remain listable, restorable and
deletable after lowering limits, even while already over cap. **There is
no automatic deletion or oldest-first eviction.** An administrator must
explicitly choose a named snapshot to delete before creating another.

This is a logical per-cell budget, not a physical-space or node-wide quota.
The live disk, unpublished stages, deleted-cell names and pre-restore
recovery copies need separate storage monitoring; no recovery copy is
automatically removed or counted as a named snapshot.

## Storage and restore procedure

Snapshots are stored under the configured state directory (default
`/var/lib/ironcell`):

```text
snapshots/<cell>/<snapshot>/rootfs.ext4
snapshots/<cell>/<snapshot>/manifest.json
```

Directories and files are created with mode 0700 and 0600 respectively.
Paths are fixed; symlinks, unsafe IDs, linked/special files, and writable
untrusted directories are rejected. The complete copy is hashed, written and
synced before atomic no-replace publication. Existing named snapshots are
never overwritten. Sparse all-zero blocks remain holes, but checksum and
verification read the entire logical disk, so large snapshots may take minutes.

1. Stop the cell through the API and confirm success.
2. Create a uniquely named snapshot. Copy the complete snapshot directory to
   independently protected storage if using it as a manual export. This does
   not encrypt or upload the data.
3. Before restoring, stop the **same cell incarnation** again. The allocation,
   disk byte length and immutable workload identities must match the captured
   manifest. A changed or recreated workload/cell is refused.
4. Restore the named snapshot. The daemon verifies SHA-256 while writing a
   separately staged copy. Only a verified complete copy can replace the
   current disk through an atomic Linux `RENAME_EXCHANGE`.
5. The previous disk remains at
   `vms/<cell>/<recovery_id>/rootfs.ext4` under the state directory. Response
   includes `cell_name`, `snapshot_id`, `restored_sha256`, `recovery_id`.
   Inspect the workload after starting it normally. The restore does not start
   the cell or change host workload intent.

If an operation is interrupted, an unpublished `.stage-*` directory can be
left after snapshot creation. During restore, a `recovery-*/pending.ext4`
may hold either the verified staged copy or (after the atomic exchange) the
**previous disk**; do not delete it blindly. The daemon refuses to start,
snapshot or restore that cell while a pending file exists, even after restart.
Reconcile the current and pending disk against known checksums offline before
manually resolving the interrupted recovery directory. If final fsync or
retaining the previous disk fails after exchange, the daemon preserves the
prior disk and disables mutations until operator recovery.

## Explicit deletion and interrupted cleanup

An Admin can explicitly delete a named snapshot through the DELETE endpoint
without stopping the source cell. The daemon checks the snapshot's name and
manifest identity, requires exactly the expected singly-linked private
regular disk and manifest files, and atomically renames the directory to a
private `.delete-<UUID>` tombstone. It syncs the unpublish and then removes
only those two known files, not a recursive directory tree. The cell's
current disk and the prior-disk recovery copies are not touched. A damaged
data checksum or disk length may be discarded if the manifest identity and
file ownership remain valid. Invalid manifests, unexpected files, symlinks,
hardlinks or unsafe names are refused with 409; operator inspection is needed.

An interrupted deletion can leave a hidden `.delete-*` directory holding
some or all of the explicitly selected snapshot. It is absent from the
published snapshot listing and cannot be restored or deleted by its hidden
name via the API. New snapshot creation is blocked until an operator
reconciles the private leftovers. Verify identity and contents offline,
ensure no operation is still active, then either safely complete the
intended deletion or recover a complete directory under a valid unused
snapshot name if it was not meant to be discarded. Never treat a
`vms/<cell>/recovery-*/pending.ext4` file as a deletable snapshot tombstone;
it may contain the previous live disk.

This layer uses local storage without physical-space quota or scheduled
retention, encryption, cryptographic authenticity,
application-consistent snapshots, or an automated recovery/export import
workflow. Checksums detect corruption, not tampering by a privileged host
administrator who can replace both manifest and disk. Protect the snapshot
directory and recovery copies; deletion of a cell may remove its in-cell
recovery directories, but does not delete the named snapshot tree. Monitor
available storage before taking snapshots.

Tests cover exact disk bytes, sparse logical hashing, restoration with a
retained prior disk, corrupted checksum, changed identities/allocation,
truncated input, symlinks and traversal, open VMM disk handle, interrupted
restore, exact retention boundaries, lower/zero limits, invalid entries,
explicit delete without current/prior disk mutation, interrupted deletion
tombstones, and real router role, orphan and runtime-state gates. Full KVM application
recovery evidence is a separate acceptance requirement.

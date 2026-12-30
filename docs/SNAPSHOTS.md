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

Both identifiers use the existing 1–48 character cell slug rules. Snapshot
creation and restore require a successfully stopped, quiesced cell; the daemon
rejects recorded active processes, desired-running cell state, non-stopped
workloads, active port forwarding, socket/TAP remnants, and observable Cloud
Hypervisor processes holding the original disk. Do not manually launch or
modify a VMM outside the management API. The daemon serializes these operations
against lifecycle mutations, but does not support external disk writers.

Snapshot metadata contains format/schema version, cell and snapshot names,
UTC timestamps (including cell incarnation), logical disk byte count,
SHA-256 of the complete logical disk, public allocation fingerprint and
workload names/creation times. It excludes environment values, workload spec
hashes, tokens and credentials. Listing reads manifests only; it is **not**
a full checksum verification of every stored disk.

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

This layer uses the same local filesystem as the guest disk, without
quota/retention scheduling, encryption, cryptographic authenticity,
application-consistent snapshots, or an automated recovery/export import
workflow. Checksums detect corruption, not tampering by a privileged host
administrator who can replace both manifest and disk. Protect the snapshot
directory and recovery copies; deletion of a cell may remove its in-cell
recovery directories, but does not delete the named snapshot tree. Monitor
available storage before taking snapshots.

Tests cover exact disk bytes, sparse logical hashing, restoration with a
retained prior disk, corrupted checksum, changed identities/allocation,
truncated input, symlinks and traversal, open VMM disk handle, interrupted
restore, and real router role and runtime-state gates. Full KVM application
recovery evidence is a separate acceptance requirement.

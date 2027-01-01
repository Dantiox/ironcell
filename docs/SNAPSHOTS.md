# Offline cell disk snapshots (IC-10 foundation)

This feature is an **offline, same-cell raw disk copy**, not a live snapshot,
encrypted backup, cross-node migration, or full-appliance recovery system.
It captures the cell's ext4 disk only, not host desired-state metadata or
management/guest credentials. The disk itself contains workload data and may
contain passwords, application environment values, and other sensitive
information. Treat snapshot and recovery disks like the original guest disk.

## API

These endpoints require the Admin role (legacy admin bearer, scoped admin,
or configured trusted local Unix identity). Except import, they take no JSON request body:

| Endpoint | Result |
| --- | --- |
| `POST /v1/cells/{name}/snapshots/{snapshot}` | 201: new snapshot metadata |
| `GET /v1/cells/{name}/snapshots` | 200: array of metadata |
| `GET /v1/snapshots/inventory` | 200: bounded node-wide published snapshot inventory |
| `POST /v1/cells/{name}/snapshots/{snapshot}/restore` | 200: restored checksum and recovery ID |
| `POST /v1/cells/{name}/snapshots/{snapshot}/import` | 201: publish a staged same-incarnation backup as a local snapshot |
| `DELETE /v1/cells/{name}/snapshots/{snapshot}` | 204: named snapshot removed; no response body |

The import endpoint is the only one accepting a JSON request body, containing both independently trusted SHA-256 digests (see below). Both identifiers use the existing 1–48 character cell slug rules. Snapshot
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

## Node-wide published snapshot inventory

Admin-only `GET /v1/snapshots/inventory` (also HEAD) reports exact registered
cell names, including empty groups, and remaining published names of deleted
cells. The version-1 response contains the aggregate snapshot count and logical
byte total, `cells` sorted by name, and for each group registration status,
count, logical bytes, newest snapshot timestamp (null if empty), and named
snapshot entries sorted by ID. An entry contains ID, creation time, logical
disk bytes and an incarnation label: `current` when the captured cell creation
time matches the registered cell, `previous` when strictly older, and
`unknown` when unregistered or the timestamp does not establish that order.
This label does not prove restore eligibility; allocation, workload identity,
runtime stop state and actual disk checksum are still checked separately.

The no-query endpoint retains the exact version-1 response. Explicit
`?schema=2` requests schema version 2, adding `cell_created_at` to each
group (the current registered creation time from the same locked inventory
read, or null for an unregistered name). Other query shapes return 400.
This is selection identity, not proof of restore eligibility or a new
mutation precondition; existing action authorization and checks are unchanged.

The inventory reads only the fixed private published snapshot tree. It checks
exact manifest identity, bounded manifest size, fixed regular singly linked
files and matching logical disk length. It does not open guest disk contents
for reading, hash disk bytes, inspect application data, or infer physical
allocated storage. Staged imports and retained pre-restore recovery copies
are explicitly marked `excluded_unknown`; neither they nor external/exported
copies, current guest disks or off-node protection are included.

The complete projection is bounded to 256 groups (including registered empty
groups), 1024 snapshots, 16 MiB aggregate manifest bytes, 256 KiB serialized
response and JavaScript-safe exact logical byte totals. A malformed, unknown,
hidden/incomplete, unsafe, changing or over-limit entry returns conflict (409)
without partial totals. Busy nodes or unhealthy persistence return 503;
there is no queue or automatic retry and no mutation. Responses are no-store.
No inventory limit changes the existing per-cell deletion or retention policy.

The scan uses the same local filesystem type allowlist as staged import
(ext2/3/4, Btrfs, XFS, F2FS, tmpfs, overlayfs) on the state directory and
each traversed snapshot directory/file descriptor. This is a type check,
not evidence that the underlying device, overlay backing or filesystem is
healthy. The configured state path must reside on trusted, healthy local
storage. Directory traversal and filesystem metadata reads are synchronous
under the daemon mutation guard; there is no hard wall-time guarantee if
storage stalls. The bounds limit enumeration and bytes, not individual
kernel I/O deadlines. The projection is mutually exclusive with managed
mutations, not an atomic filesystem snapshot or a security guarantee
against concurrent changes by a privileged host administrator. Do not
modify, remount or replace its storage outside the management API.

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
2. Create a uniquely named snapshot. Use the local export/verify commands
   described below to prepare a complete verified copy. This does not encrypt
   or upload the data.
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

## Local backup export and offline verification

A local root administrator can explicitly prepare a verified copy of a
published named snapshot without any API listener, bearer token, guest
connection, live disk access or automatic network transfer. The CLI
copies only the existing manifest and raw disk (neither the daemon state
database nor live VM/recovery files). No remote API path or server-side
destination is accepted. An existing immutable named snapshot can be
exported even while its original cell is running or after deletion.

**The exported bundle is plaintext and highly sensitive.** Use trusted,
private local staging storage; encrypt the complete bundle with approved
backup/encryption tooling, including the explicit local encryption command
below, **before it leaves trusted storage or is transferred off-node**.
The export itself never encrypts automatically. The CLI does not implement
upload, off-node retention/scheduling, remote storage, decryption or
recovery-key management. Do not select
an untrusted or network-backed block device as a staging location. The CLI
rejects unknown/network/FUSE filesystem formats at the source and destination;
supported Linux staging formats are ext2/3/4, Btrfs, XFS, F2FS, tmpfs and
overlayfs (the latter two still depend on trusted, durable backing storage;
tmpfs is volatile). Filesystems must support private permissions and atomic
directory no-replace rename.

For example, with a trusted local filesystem mounted at `/mnt/backup`:

```bash
sudo install -d -m 0700 /mnt/backup/ironcell
sudo ironcellctl snapshot export alpha before-update \
  --destination /mnt/backup/ironcell --confirm
sudo ironcellctl snapshot verify /mnt/backup/ironcell/alpha__before-update
```

The two-file bundle is published under `<destination>/<cell>__<snapshot>`.
The destination must be an existing absolute, private root-owned directory
outside the daemon state tree; no symlink component is accepted. Mount topology
is trusted: do not use a bind mount aliasing an IronCell state descendant or
change mounts while exporting. The default
source state directory is `/var/lib/ironcell`; if the daemon uses a different
local state directory, specify `--state-dir /absolute/path`. Export requires
effective UID 0 and explicit `--confirm`. Verification needs only the local
owner of a private bundle, not a root privilege or daemon credentials;
on another trusted machine after decrypting, preserve or explicitly assign
private ownership/permissions to the verifying operator.

Export validates the original version-1 manifest, exact two-file layout,
cell/snapshot identities, logical size, private ownership and regular
singly-linked files. It copies into a mode-0700 staging directory with
mode-0600 files, preserving zero-block holes; hashes both the copied source
and the actual staged destination, and checks that the original source
directory and file identities remain stable before atomic no-overwrite
publication. Concurrent deletion of the source cannot redirect reads to a
different file. If publication fails before rename, known staged files are
cleaned up. An interrupted operation can leave private
`.ironcell-export-*` directories; inspect them only after ensuring the export
has stopped. A final directory-sync failure after publication leaves the
complete bundle in place: re-verify it before transfer.

Both commands enforce an explicit finite logical disk byte bound before
reading the disk. The default `--max-bytes` is 34359738368 (32 GiB);
operators may supply another positive byte limit up to 1099511627776 (1 TiB).
Export reads the entire logical disk twice (source and verified destination);
verify reads it once. Sparse blocks are hashed as zeros. Allow time and
physical destination space for the complete operation; these external
copies are not counted in the daemon's named-snapshot budget.

Commands emit a JSON verification receipt with cell and snapshot identity,
timestamps, disk size, SHA-256, local bundle path and verification result,
without workload environment, tokens or disk contents. Keep the digest
independently in trusted storage and, after decrypting a transferred bundle,
pass it back as:

```bash
ironcellctl snapshot verify /absolute/private/decrypted-bundle \
  --expected-sha256 <trusted-64-hex-digest>
```

The manifest checksum alone detects corruption, not authenticity. A trusted
out-of-band digest checks disk bytes, not the authenticity of manifest
identity fields. There is no automated verified import, cross-node restore,
state-inventory restoration or disaster-recovery workflow yet. Export
preparation does not authorize manually inserting a bundle into a daemon's
private snapshot tree; existing same-cell restoration remains separate.

## Explicit local authenticated encryption

`ironcellctl snapshot encrypt` prepares an encrypted archive of a private
version-1 snapshot bundle. It requires an existing **trusted public
OpenPGP recipient** provided by the operator. There is no default recipient,
key creation, private-key import, keyring lookup, passphrase prompt,
decryption or automatic transfer. Verify that the recipient public key
fingerprint/digest belongs to the intended recovery recipient through an
independent trusted channel before running the command.

Provide a binary transferable public key export, containing exactly one
primary public key and its public signatures/subkeys. ASCII-armored,
multiple-primary-key, secret-key/subkey and non-public packet classes
are rejected before invoking GnuPG. A valid encryption subkey is selected
by GnuPG; its existing validity and supported algorithms are required.
Do not provide a private key, even an encrypted one. The recipient must
retain its corresponding private key and be able to recover on a trusted
machine. The CLI inspects the supplied file bytes and rejects secret-key
packet classes before invoking GnuPG; no private key is loaded or used by
GnuPG.

Using a private local destination directory and a public-only recipient
file obtained independently from the recovery recipient:

```bash
sudo install -d -m 0700 /mnt/backup/ironcell-encrypted
sudo ironcellctl snapshot encrypt /mnt/backup/ironcell/alpha__before-update \
  --recipient-file /root/recovery-recipient-public.gpg \
  --destination /mnt/backup/ironcell-encrypted --confirm
```

The operator must own the source bundle, public recipient file and private
destination. Absolute paths without symlinks are required, and destination
must be outside the input bundle. The same local filesystem format
allowlist and logical input byte bound as export/verify apply
(`--max-bytes`, default 32 GiB, hard maximum 1 TiB). Provide the public
key locally; recipient files are limited to 256 KiB and must be regular,
singly linked and not writable by others.

Optional utilities needed only for this encryption command: locally
installed, system-owned GNU tar at
`/usr/bin/tar` and GnuPG 2.4-series or newer at `/usr/bin/gpg`, with
`--force-aead` and `--aead-algo OCB` support (fail closed otherwise).
This mode was tested with GnuPG 2.4.9, not every older 2.4 build; verify recipient-side interoperability
and recovery with disposable data before relying on it. The output uses
AES-256 OCB authenticated encryption; the CLI independently checks that
GnuPG emitted an AEAD packet rather than CFB/MDC or plaintext.
GnuPG's AEAD data format (including its tag-20 format) is not universally
supported by all OpenPGP implementations. Unsupported options, algorithms,
keys/filesystems, or unexpected output fail closed, never falling back to
unencrypted output. Use the normal host user namespace: a mapped-root test
namespace may report the system utility owner as unmapped and is deliberately
rejected rather than weakening executable ownership checks.

The CLI binds reads to validated open file descriptors, verifies the source
disk checksum and rechecks the input bundle identity after streaming. GNU
tar produces exactly the two fixed archive members `manifest.json` and
`rootfs.ext4` (sparse POSIX archive). The archive is streamed into GnuPG;
**no additional plaintext tar file is staged on disk**. GnuPG runs in an
isolated temporary private home with options, default keyrings, key lookup,
automatic imports and network key services disabled. The public recipient
and verified manifest are passed via sealed anonymous memory descriptors.
No user keyring is read by GnuPG. The encrypted stream has a finite
write bound (logical input plus manifest, 1% and 64 MiB archive/AEAD headroom);
the pipeline fails if no ciphertext is emitted or the utilities do not
exit within five minutes of the last ciphertext progress. Only its owned
child processes are killed and reaped on failure; no global utility
processes are affected. This idle limit is not a total transfer timeout
and does not bound kernel-blocked filesystem I/O.
The complete ciphertext is synced and independently hashed before atomic
no-overwrite publication.

Output: `<destination>/<cell>__<snapshot>.tar.gpg`, mode 0600. The JSON
receipt contains source cell/snapshot identity, source SHA-256, public
recipient file SHA-256, ciphertext SHA-256 and size, encryption format
and archive path. It contains no disk contents or private key data. Save
the ciphertext digest independently for checking transport corruption.
The receipt confirms the verified source, successful utility execution,
AEAD packet form and ciphertext bytes; **it does not prove possession of
the corresponding private key, successful recipient decryption, signer
identity or disaster recovery.** No signer key is used. At the trusted
recipient, verify the ciphertext digest, perform authenticated decryption
with a compatible external utility under that operator's own key handling,
require decryption success before using any plaintext, safely extract only
the two expected fixed archive members into a private directory, and use
`snapshot verify` on the recovered bundle with the trusted source digest.
There is no automated encrypted import or restore.

The original plaintext snapshot bundle remains unchanged; manage its
retention and secure storage separately. An interrupted encryption can leave
a private `.ironcell-encrypt-*` directory holding incomplete ciphertext
and GnuPG transient random-seed state. Never treat it as a valid backup;
inspect after confirming no encryption process is running. Published
ciphertext is never overwritten, and a final sync error leaves the named
archive for explicit inspection. Off-node transfer remains a separate
operator action; do not transfer the original plaintext.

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
application-consistent snapshots, or an automated verified import or
disaster-recovery workflow. Checksums detect corruption, not tampering by a privileged host
administrator who can replace both manifest and disk. Protect the snapshot
directory and recovery copies; deletion of a cell may remove its in-cell
recovery directories, but does not delete the named snapshot tree. Monitor
available storage before taking snapshots.

Tests cover exact disk bytes, sparse logical hashing, restoration with a
retained prior disk, corrupted checksum, changed identities/allocation,
truncated input, symlinks and traversal, open VMM disk handle, interrupted
restore, exact retention boundaries, lower/zero limits, invalid entries,
explicit delete without current/prior disk mutation, interrupted deletion
tombstones, and real router role, orphan and runtime-state gates.
Local export tests cover exact private copy, logical byte bounds, checksum
failure, symlink/hardlink refusal, no-overwrite, concurrent unpublish
identity checks and the actual offline CLI entry point. Encryption tests
use an existing public-only dummy-data test recipient (never private key
material), check packet framing, fixed tar member names, rejected secret/
multiple-key packet inputs, actual GnuPG AEAD execution, bounded/corrupt
source failures, isolated home cleanup and no overwrite. Recipient
decryption and recovery remain separate acceptance work. Full KVM application
recovery evidence is a separate acceptance requirement.

## Portable restore planning (read-only)

### Restore an exported backup to its surviving original cell

If the original cell incarnation and workload inventory still exist, a
local root administrator can restore access to an exported backup even
after the named local snapshot was deleted. This is **same-incarnation
snapshot re-import**, not a portable cell import. Decrypt separately in
trusted private storage if necessary. Record both the independent disk
SHA-256 and exact original `manifest.json` SHA-256 when exporting. Both
`snapshot export` and `snapshot verify` report `sha256` (logical disk bytes)
and `manifest_sha256` (exact raw manifest bytes, including whitespace).
Preserve both from the trusted export receipt separately from the backup.
A later verify receipt reports what was read; by itself it is not
independently trusted evidence.

```bash
sudo ironcellctl snapshot stage-import /mnt/backup/ironcell/alpha__before-update \
  --expected-sha256 "$TRUSTED_DISK_SHA256" \
  --expected-manifest-sha256 "$TRUSTED_MANIFEST_SHA256" --confirm
ironcellctl cell stop alpha
ironcellctl snapshot import alpha before-update \
  --expected-sha256 "$TRUSTED_DISK_SHA256" \
  --expected-manifest-sha256 "$TRUSTED_MANIFEST_SHA256" --confirm
ironcellctl snapshot restore alpha before-update --confirm
```

Staging is local only, requires local root, no token or API, and uses the
same strict backup reader and logical cap (default 32 GiB; maximum 1 TiB).
It copies only the exact manifest and disk to the fixed private directory
`snapshot-incoming/<cell>/<snapshot>` in the local state directory (default
`/var/lib/ironcell`, override with `--state-dir`). No supplied arbitrary
server path is accepted. The copy is hashed, verified again and synced,
then atomically published without replacing any existing staged name.
Staging does not open the target live disk or register a snapshot.

Import is a separate Admin-only API mutation, allowed during maintenance,
with exact JSON `{"expected_sha256":"...","expected_manifest_sha256":"..."}`.
It verifies the same stopped original cell identity, allocation, workload
incarnations and disk size with the existing snapshot/restore gates,
requires local private two-file staging and independent digests, and
applies named snapshot retention. The fully verified copy is atomically
published as an ordinary named snapshot; it never replaces existing
snapshot files, changes the live disk, starts the cell or deletes the
staged backup. Import and restore are intentionally separate; restore
retains the previous live disk as before. No automatic retries or
cleanup of an ambiguous published snapshot. The import CLI accepts only
a bounded, well-framed HTTP 201 JSON receipt with matching cell, snapshot
and disk SHA-256, strict metadata fields and valid allocation digest/ordered
workload identities. A missing, malformed or mismatched response does not
prove that publication failed; inspect the named snapshot before any manual
retry. It never follows with a restore.

Staged incoming copies are sensitive plaintext, separate from the named
snapshot budget, and intentionally retained after import. A local
administrator must inspect and securely remove their explicit staged copy
when no import/other operation is using it; no implicit recursive cleanup
or API deletion is provided. Keep enough local space for incoming plus
named snapshot plus retained restore recovery disk. Failed import does
not authorize manual live disk replacement.

A verified portable export is **not an importable cell**. Version-1
snapshot metadata contains the source incarnation, allocation fingerprint,
workload name/creation identities and disk digest, not a reconstruction
specification. `plan-import` compares that bundle with explicit
operator-declared target facts without creating, changing or contacting
any destination, daemon, workload or live disk. It uses no credentials,
keys or target-state files. Decrypt an encrypted archive externally in
private trusted storage before supplying the exact two-file bundle.

```bash
ironcellctl snapshot plan-import /mnt/backup/ironcell/alpha__before-update \
  --expected-sha256 "$TRUSTED_DISK_SHA256" \
  --target-cell alpha \
  --target-disk-bytes 8589934592
```

Record the source disk digest independently at export, and if possible
record the exact `manifest.json` file SHA-256 separately (for example via
`sha256sum` in the trusted export environment). To independently compare
that metadata digest, pass `--expected-manifest-sha256 DIGEST`. The disk
digest alone does not authenticate the manifest; neither digest proves
signer identity. The report distinguishes matching independently
supplied disk and manifest digests. A source integrity/validation failure
returns nonzero, including a wrong independently supplied digest.

Optional declared target identity details, if independently known:

* `--target-created-at RFC3339`: exact target cell incarnation.
* `--target-config-sha256 DIGEST`: exact daemon allocation fingerprint,
  not a hash of the entire configuration file.
* Repeat `--target-workload NAME=RFC3339` for the **complete** target
  inventory, or pass `--target-empty-workloads` only if known empty.
  Without either, the inventory is unknown.

The source bundle uses the same strict paths, ownership, schema,
checksums, local filesystem allowlist and logical input cap as verify
(`--max-bytes`, default 32 GiB, hard maximum 1 TiB). Target disk length
must be declared within 1 byte to 1 TiB; matching checks require exact
logical length, not mere free capacity, because current daemon restore
does too. No actual target is opened or observed. Target identity
comparison is an operator-declared claim, not attestation.

A valid plan returns JSON with individual `matches`, `mismatch` or
`unknown` checks, independently matched digest indicators and a list
of unresolved blockers. Mismatches and unknown checks are planning
results, not command failures. **Every portable planning report has
`import_supported:false` and `restore_authorized:false`**, even if
`all_identity_checks_match:true`. A successful command exit only means
that a valid plan was produced. Actual target quiescence, disk handles,
recovery state, ownership, free space, guest filesystem consistency and
runtime compatibility are not checked. Version-1 does not carry
reconstructable cell allocation/network configuration, deployment
specifications or credential reprovisioning information. Existing
daemon restoration remains restricted to its own stopped-cell snapshot
tree; the explicit same-incarnation re-import above can publish a verified
backup into that tree. Never manually insert a bundle or replace a target disk
based on this planning receipt.

## Verify encrypted transport without a private key

After encryption or an operator-managed transfer, a remote recovery
operator can perform a local ciphertext-only check using the ciphertext
SHA-256 recorded independently from the encryption receipt:

```bash
ironcellctl snapshot verify-encrypted /mnt/backup/ironcell-encrypted/alpha__before-update.tar.gpg \
  --expected-sha256 "$TRUSTED_CIPHERTEXT_SHA256"
```

This command reads only the supplied ciphertext file. The absolute path
must traverse no symlinks, with a private operator-owned parent directory
and singly-linked regular private file on the same permitted local
filesystem types as other backup commands. `--max-bytes` is a ciphertext
read bound (default 32 GiB plus 1% and 64 MiB/manifest headroom; hard
maximum 1 TiB plus the same proportional and fixed headroom).
No destination is created; no GnuPG, keyring, agent, private key,
passphrase, network, daemon or plaintext is accessed.

The CLI streams ciphertext SHA-256 against the independently supplied
digest, verifies exactly one bounded public-recipient session key
packet followed by a complete supported declared AES-256 OCB data
packet (GnuPG tag 20 version 1 or tag 18 version 2), and rejects
truncated/extra packets, unsupported framing and indeterminate lengths.
Definite lengths and finite streaming partial-body chains with
chunks of at least 512 bytes and a definite terminating length are
accepted. All file bytes, including packet length headers, are hashed;
source identity and length are rechecked before reporting. This is
specific to the IronCell encryption envelope, not a general OpenPGP
parser. The read bound does not bound kernel-blocked filesystem I/O.

The report labels the algorithm as **declared** rather than proven, and
always returns `aead_authentication_verified:false`,
`recipient_key_verified:false`, `plaintext_verified:false`, and
`restore_authorized:false`. A successful command means that framing
and an independently supplied ciphertext digest matched, not that any
AEAD authentication tag is valid or the recipient can decrypt. For
example, altered ciphertext with its own attacker-supplied digest can
remain syntactically valid. Do not treat a digest delivered with the
untrusted archive as independent evidence.

The command does not offer a private-key import or anonymous decryption
pipeline. Authenticated decryption with the intended recovery key
must be performed by its authorized holder in a compatible external
utility and trusted environment (see the encryption section), requiring
successful authentication before using plaintext. Only after that
separate recovery step can the exact two-file bundle be validated
using `snapshot verify` and `snapshot plan-import` with independently
trusted disk and manifest digests. Neither command authorizes portable
import or replacing a target disk.


## Disposable recipient recovery regression

The workspace CLI integration test now executes a real synthetic
recipient recovery using GnuPG. On a trusted Linux developer/CI system
with GnuPG 2.4+ supporting the encryption mode and GNU tar:

~~~sh
cargo build --locked -p ironcell-ctl
python3 -B scripts/test-encrypted-backup-recovery.py --cli target/debug/ironcellctl
# Also included in cargo test --workspace --locked.
~~~

This test takes no existing backup or key. It creates a new disposable
RSA primary/encryption subkey only in a unique private temporary
GNUPGHOME, exports its public key, and exercises the actual offline CLI
encryption and ciphertext-only verification. The corresponding temporary
recipient must successfully authenticate and decrypt the produced
AES-256 OCB ciphertext; GnuPG must exit successfully, report the expected
synthetic key and algorithm and not emit any explicit failure. In
particular, GnuPG [T7042](https://static.dev.gnupg.org/T7042.html) documents
older OCB decryption builds emitting misleading success statuses after a
real authentication-tag failure; the upstream correction is recorded in
the [2.4.6 release notes](https://static.dev.gnupg.org/T7030.html).
Do not use a status token alone as authorization to process plaintext.
Use a maintained release with the fix, require a successful process exit
and reject contradictory failure indications. An independent Python tar reader
then verifies the exact two regular members in memory (including the
logical bytes of a sparse synthetic disk), exact original manifest bytes,
disk size and independently computed SHA-256. No archive member is
extracted to disk, and no restore or target state is accessed.

The regression rejects decryption without the private key and independently
flips an actual first encrypted chunk byte and a final authentication-tag
byte (not a clear packet header or partial-length octet). Each altered
ciphertext still passes the recomputed transport digest and framing check,
but must fail the real recipient decrypt with nonzero exit and explicit
OCB tag authentication-failure evidence. It also rejects wrong disk
contents, traversal/absolute member names, links, duplicate
and extra members, and appended nonzero archives. Unauthenticated
plaintext output is never parsed. The test stops only its temporary
GnuPG agents and removes the private temp fixture. Existing user keyrings
are never supplied or used.

This is cryptographic interoperability and synthetic recovery evidence
for the tested GnuPG version, **not verification of your actual recovery
key, backup, off-node transfer or application-level restore**. The
production CLI still does not import a private key, decrypt or extract
an encrypted backup. Keep independent backup digest/key evidence and
test recovery of your own data separately in the authorized trusted
recipient environment.

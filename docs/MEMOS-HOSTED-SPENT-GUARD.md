# Held host one-use Memos fixture guard

This helper implements only the host-side generation reservation for the
held Memos object binding design. It does not create, inject, boot, stop,
or remove any VM or image; it does not authorize public or production access.

A future exclusive manual build.yml job calls scripts/kvm-memos-spent.py
module reserve(env) after the independently verified schema-1 source
artifact and exact hosted runner preflight, before creating the clone.
Its fixed flags are MEMOS_OBJECT_BINDING_ONLY=true and
EXPECTED_MEMOS_SOURCE=<exact SHA>; the job must pass the exact GitHub
workflow ref/SHA, run ID and attempt 1 with all competing inputs false.
The helper independently checks the exact repository, feature branch,
workflow, source Git HEAD, root identity and canonical workspace.
All ten competing environment flags must be explicitly present as false,
including VIKUNJA_ONLY (the workflow environment name, not the input name).

The private root-owned mode-0700 directory under RUNNER_TEMP is
ironcell-memos-object-binding-spent, separate from the disposable
ironcell-memos-object-binding-<run> clone directory. The exclusive
0600 run-<id>-attempt-1.spent file records only source/run/attempt and
the generation SHA-256. It is not a permission that can be read and
reused. File, parent and runner temp are synced; failed writes or fsync
burn the attempt, and the marker is never cleaned up by this helper.
A second invocation cannot derive or issue a replacement generation.
The same in-memory guard releases its 64 lowercase ASCII hexadecimal
characters (32 bytes of entropy encoded as hex) only once for the fixed
launch-file injection; the digest hashes those exact 64 ASCII bytes, not
the decoded bytes. The host spent file is a separate internal record, not
the Rust guest adapter launch/consumed record or a guest permit. An uncertain injection is not
recoverable. The bearer is a separate driver responsibility.

After independently verified injection and fsck, bind_clone receives
the already known source and exact preboot clone SHA-256 values.
The source is fixed dist/guest/rootfs.ext4; the clone is fixed
<run>/rootfs.ext4. Their distinct regular, singly linked descriptors
and canonical parent identities are pinned; the clone is 0600. It is
not hashed again while running because the VMM can legitimately change
its contents. The driver calls recheck before/after health/proof, and
consume_post before the first POST. Recheck validates pinned marker,
canonical parents, unchanged source file identity/stamp and same clone
inode/size. It does not verify VMM PID/TAP/socket identity or current
guest state; these must be checked independently by the eventual driver.
On lost response, close the guard, never retry; cleanup may remove only
the owned clone after proven VMM exit, not the spent directory. A
deliberate negative replay after a confirmed first response must not
obtain another host permit.

The guard detects observable symlink, hardlink, path replacement,
metadata/content drift and same-run replay on the still-present local
filesystem. It is not a root/runner rollback or deliberate removal
defense, cross-run replay-proof storage, distributed permit, or power-loss
durability guarantee beyond the filesystem's successful fsync contract.
A disposable runner can be destroyed, and the original source bundle is
not independently authenticated by this helper. Tests use actual private
temporary files, simulated fsync failure and concurrent reservations;
no network or real VM executes.

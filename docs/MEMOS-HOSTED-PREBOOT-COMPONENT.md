# Held disposable Memos preboot component

This module has no CLI, workflow route, VMM boot, networking, package
installation, or cleanup handler. It is an isolated source candidate.
The tests deliberately use ordinary temporary files or mocked debugfs
calls; no actual ext4 clone, filesystem resize, or injection is accepted
as tested by this commit.

Call the imported kvm-memos-preboot.py module's spent.reserve(env) only in
the future exclusive hosted fixture job. Then call prepare(guard,
expected_assets, fixture_sha, seed_receipt_sha, skopeo_receipt_sha,
descriptor_sha, token_sha) exactly once. The independent same-run
expected_assets mapping must contain exactly SHA256SUMS.txt,
GUEST-BUILD.txt, GUEST-RPMS.txt, vmlinux and rootfs.ext4. Before mutation
the host spent guard must already exist, and its generation is consumed
once. The helper uses standard schema 1 with exact source and stock
Cloud Hypervisor kernel, existing read-only ext4 evidence verifier and
exact ordinary 65536 UID/GID init tail. Standard release agent, source
disk and all five source evidence files are checked unchanged. The source
must not contain the new fixture marker, seed directory or Skopeo tool.

The debug agent must be independently hash-pinned and staged as a
singly linked regular file at target/memos-object-binding-fixture/staged/
ironcell-guestd; the marker/health/proof routes must match and other
variant or observer markers must be absent. The source seed path is
RUNNER_TEMP/ironcell-memos-seed/memos-dir: the separate held validator
rechecks the exact five OCI compressed layers, their expanded hashes,
config, manifest and volume metadata. Its canonical sorted compact JSON
plus LF SHA must match the independent selected receipt. Each named
seed file is copied from a pinned regular FD into private staging and
checked before/after copy and injection. That does not infer a production
registry association from dir transport.

Proposed Skopeo staging contract for the separate future preparation
job: RUNNER_TEMP/ironcell-memos-skopeo contains skopeo, skopeo.rpm,
builder-rpms and SEED-PROVENANCE.json. The latter must contain the same
source/run/attempt, exact signed RPM/tool pins (known Fedora45 package),
exact builder ID and RPM inventory hash, with no seed facts mixed into
this receipt. Host-side preboot independently matches the selected
receipt SHA and pinned package/executable bytes; signed header/payload
verification must actually have run separately. No signature or
dependency execution proof is fabricated here. This staging contract remains a prerequisite for actual driver wiring.
The independently verified Rust descriptor vector is pinned to
1211fb8f5734e8160edb7f6ec25ce5a68e40cf0e58ff01afa9fc8b83a7d4b281;
other descriptor hashes are refused.

The private clone is created exclusively via file descriptors under the
one authorized work directory, sparse copied, hashed/read back, and may
grow to the existing guard's 2 GiB bound only. No fallback or automatic
growth beyond that bound; if Memos runtime storage is insufficient,
the fixture is refused. Reuse existing disk metadata/canonical
path and debugfs helpers; only the private clone may be changed.
Verify the independent original init remains byte-identical and label
unchanged. Inject only the fixed agent, exact Skopeo executable, verified
seed directory and root-owned private launch/ready record. The latter
contains the exact 64 ASCII hex generation and required independent
source/run/attempt, descriptor/image/token digest fields. The sibling
used must be absent. Verify launch directory has exactly ready, seed
directory exactly the validator names. Remove only the two private host
generation-copy files after verification, then fsck/sync and bind the
clone in the host guard by exact preboot hash. The returned dictionary
contains hashes only; no generation, bearer, paths, raw data or logs.

The eventual boot driver must independently bind the same exact source,
run/attempt, generation SHA and authentication hash in the guest cmdline,
plus verify the actual owned VMM/TAP/socket and current clone identity.
On any failure the host guard closes without removing the spent marker.
The caller discards the private clone only after confirming no live
owned VMM; no retry or repair. The root/runner rollback threat boundary
remains unchanged. Nothing here establishes a production permit, app
reachability, actual ext4 compatibility, selected-init runtime proof, or
successful hosted KVM execution.

### Explicit runner-to-root seed handoff

The acquisition runs as the nonroot Actions runner and its seed validator
requires current-owner files. The hosted root driver is a direct sudo
invocation by that runner; sudo itself supplies SUDO_UID and SUDO_USER.
The workflow must not inject or override either field (and must preserve
the trusted sudo boundary if using a sanitized environment). The root
guard corroborates the nonzero UID against the passwd name and the held,
canonical RUNNER_TEMP directory owner. The acquired seed parent and
memos-dir must be exact runner-owned mode0700 directories; all eight
source files must be single-linked, runner-owned, non-world-writable
regular files of their expected sizes. The helper pins and rechecks the
source directory, inode and entry stamps, and copies each exact SHA via
checked FDs into a new root-owned mode0700 staged/memos-dir with mode0600
files. The original acquisition is not chmod'd, chown'd or modified.
The unmodified existing seed verifier operates on the root-owned copy and
must produce the independently selected canonical receipt hash before
any clone injection. No imported layer is trusted merely because a
runner receipt exists. Failed handoff consumes the attempt and never
reuses a partial root copy. Tests use synthetic ordinary files and a
mock verifier; they do not exercise an actual root privilege transition.

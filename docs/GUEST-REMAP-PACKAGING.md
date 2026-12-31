# Inactive production workload-remap guest bundle (Phase A)

The ordinary guest remains the existing `dist/guest` bundle and maps precisely
65536 IDs. It is not replaced or widened. A separate, inactive build artifact
`dist/guest-remap-v1` is packaged at `/usr/share/ironcell/guest-remap-v1`.
Its outer guest mapping is exactly 131072 UIDs and GIDs. This alone does
not enable a production workload profile or prove nested workload remapping.
Neither the disposable KVM observer binary nor its rootfs is shipped.

The second build uses a separate release Cargo target and the guestd
`guest-remap-v1` feature. The fixed build mode requires the appropriate
feature marker, exact output directory, known source revision and no KVM
fixture mode. Production package verification rejects either debug observer
route marker. The remap-only guest release has its own startup policy;
the host's future selection must be explicit, per-cell and fail closed.

Both bundles have canonical sibling `vmlinux`, `rootfs.ext4`,
`GUEST-BUILD.txt`, `GUEST-RPMS.txt`, and `SHA256SUMS.txt`. The latter
contains exactly four fixed-name hashes. Ordinary metadata remains schema 1
with its original nine fields. Remap schema 2 has those same fields plus:

```
guest_variant=workload_root_remap_v1
outer_uid_count=131072
outer_gid_count=131072
init_sha256=<64 lowercase hexadecimal SHA-256 digits>
```

CI independently verifies both bundles' pinned kernel, exact evidence
fields, source revision, rootfs length, and manifest hashes. It extracts
only /sbin/init and /usr/local/bin/ironcell-guestd with read-only debugfs
(no mount or execution), checks the init mapping, remap init hash,
guest agent hash, exact feature-marker presence/absence and absence of
debug observer routes. The host OCI build repeats both checks, and
installed acceptance requires both artifacts, matching source revisions
and QEMU-free package/executable gates.

The two guest evidence artifacts are uploaded separately. The existing
OCI/ISO release envelope is unchanged: no publication, signing, trust
policy or updater behavior is altered by this foundation. The second
rootfs increases package/build storage consumption; actual combined CI
and installed-image results must be measured independently. Neither
ordinary workload behavior nor remap workload admission is considered
proven by these packaging gates; actual standard and distinct variant
KVM acceptance remains required.

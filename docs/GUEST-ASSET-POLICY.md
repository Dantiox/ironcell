# Runtime guest asset integrity policy (IC-07)

Before a new Cloud Hypervisor process can boot, the daemon checks the packaged
guest bundle. This is a fail-closed **integrity and supported-build check**, not
a signature verifier or a substitute for an authenticated installed bootc
image.

## Supported bundle

The configured `runtime.guest_kernel` and `runtime.guest_rootfs` must be
absolute paths to canonical siblings `vmlinux` and `rootfs.ext4` in the same
admin-controlled directory (installed default `/usr/share/ironcell/guest`).
The following artifacts are required:

- `vmlinux` and base `rootfs.ext4`;
- `SHA256SUMS.txt` with exactly those two entries plus the next two evidence
  files, without any extra, duplicate, malformed or path-based names;
- `GUEST-BUILD.txt` (schema 1, amd64, expected Fedora minimal base repository
  and tag 45, recorded digest-form base reference, pinned Cloud Hypervisor
  guest kernel release/digest, recorded source revision and guest-agent
  digest, and rootfs logical size matching its recorded MiB count);
- `GUEST-RPMS.txt` (recorded RPM inventory, checked as bytes rather than a
  security assessment of each package).

The daemon's kernel release and SHA-256 pin must match the pinned values in
`scripts/build-guest.sh`. A regression test detects drift. The actual kernel
digest must match this pin even if a manifest and metadata have been
regenerated consistently with different bytes. The Fedora base digest record
is checked for the expected repository and digest syntax, not independently
verified against the registry; the builder still resolves a mutable tag and
RPM repositories. The recorded guest-agent hash is checked for format, not
extracted from the guest filesystem by the daemon. A locally built bundle may
retain the builder's documented `source_commit=unknown` evidence.

Files must be regular, nonempty, not symlinks, and not writable by the group
or other users. The configured directory must be a non-symlink directory not
group/other writable. Regular hardlinks are permitted for bootc/OSTree-style
immutable package storage; their bytes and metadata are checked. The
verification bounds are 4 KiB manifest, 128 MiB kernel, 8 GiB base rootfs,
16 KiB build evidence and 2 MiB RPM inventory. No path supplied by manifest
text selects a filesystem object.

## Spawn and caching behavior

On the first VM spawn or authenticated diagnostics check, SHA-256 is streamed over every manifest artifact.
One blocking verifier is permitted at a time; the spawn waits at most
90 seconds, and any timed-out task retains its slot until it exits. Diagnostics
reports unknown while a separate verification holds the slot, and false workload
readiness until the current bundle has passed. A matching rejected stamp is
reported as failed without repeated hashing; a deliberate spawn may retry. A
spawn waiting for the diagnostic worker uses the same 90-second total deadline. No VM,
TAP or disk clone is created before verification succeeds. Admission may
retain a degraded cell reservation and surface HTTP 503; deletion/recovery
procedures remain explicit. A missing, unsupported or corrupt bundle never
silently disables the policy.

To avoid hashing the same large base rootfs on every guest restart, the
daemon caches one successful result in memory. All artifact and directory
identity stamps (device, inode, mode, owner/group, link count, size, mtime and
ctime) must remain unchanged, and the configured directory and kernel pin
must match. Any detectable replacement, alias mutation or modification of
the same path invalidates the cache. Stamps are rechecked before cloning,
after copying the base image, and before starting the VMM. A changed source
during copying is not published as a new cell disk. An existing incomplete
clone is not overwritten; reconcile it deliberately.

These checks assume the administrator-controlled configured bundle directory
and parent paths are protected from unauthorized changes (as expected for
installed immutable package content). They do not defend against an attacker
with sufficient privilege to replace or manipulate the daemon, its metadata
observations, or the packaged rootfs and corresponding unsigned evidence.
There is no independent rootfs signature, installed-host measured boot,
live TPM attestation, package provenance, or full policy audit.

Existing per-cell rootfs images are intentionally mutable workload state and
are **not** compared to the base-image SHA-256, nor replaced just to satisfy
the manifest. For an existing-cell restart, packaged base assets are still
checked; this does not authenticate the existing writable disk or promise
cross-version guest/kernel compatibility. Existing surviving VMMs are not
rebooted to reverify their assets. Upgrade/rollback and guest protocol
compatibility continue to require explicit real-VM and installed-host tests.

# Installer integrity and release verification (IC-07)

This procedure verifies the bytes in an IronCell installer bundle before
reassembly, publication or installation. It is an **integrity check, not an
installer signature, provenance attestation, Secure Boot test or installed-host
update verification**.

## Verify the downloaded bundle

Use a trusted checkout of IronCell's verifier, not a program supplied by
an untrusted download. Download all assets listed by the expected release into
a fresh, dedicated directory. Supported layouts are exactly:

- `ironcell-beta-x86_64.iso` and `SHA256SUMS.txt`; or
- two or more contiguous `ironcell-beta-x86_64.iso.part.00`, `.01`, … and
  `SHA256SUMS.txt` containing each part's SHA-256 **and** the complete ISO's
  SHA-256. Do not put an already reassembled ISO or unrelated files beside the
  parts during this verification.

From the trusted checkout:

```bash
python3 scripts/verify-release-assets.py /path/to/bundle
```

For the split layout, the verifier streams every part in exact numeric order,
validates the separate part digest and independently validates the SHA-256 of
the combined byte stream without creating an ISO. It rejects missing,
duplicate, out-of-order-numbered/gapped, extra, malformed and non-regular
entries; manifest paths cannot select arbitrary filesystem files. Symlinks,
hardlinks, zero-length files, directory changes during verification and
oversized manifests/images fail closed. Only the exact installer name is
accepted. The verification bound is 100 parts, 16 KiB manifest and 64 GiB
combined ISO; each split part must be at most 2,000,000,000 bytes.

## Establish a manifest pin independently

A matching SHA-256 manifest downloaded alongside the ISO **does not authenticate
the publisher**: replacing both bytes and manifest can pass the consistency
check. If you have obtained the expected SHA-256 of the entire manifest from
a separately authenticated release authority (e.g. a signed announcement
verified under already trusted keys), pass it explicitly:

```bash
python3 scripts/verify-release-assets.py /path/to/bundle \
  --manifest-sha256 "$TRUSTED_MANIFEST_SHA256"
```

Set `TRUSTED_MANIFEST_SHA256` to the independently acquired 64-character
lowercase hex digest. The verifier rejects any manifest whose actual digest
differs from that pin before hashing assets. This is a digest pin, **not signature verification**;
its value depends on how the expected digest was authenticated. Copying the
pin from the same untrusted directory or verifier output does not create
independent trust. The tool does not generate keys, sign manifests, contact
registries, or modify trust policies. Keep staging files under trusted local
control once checked; checks cannot prevent modification after verification.

## Reassemble only after verification

For a split bundle, after successful verification, use a fresh destination
outside the checked bundle. Example with Bash (noclobber prevents opening
an existing destination for truncation):

```bash
bundle=/path/to/bundle
destination=/path/to/new-location/ironcell-beta-x86_64.iso
(
  set -e -o noclobber
  LC_ALL=C cat "$bundle"/ironcell-beta-x86_64.iso.part.[0-9][0-9] > "$destination"
)
```

Calculate `sha256sum "$destination"` and compare the resulting digest to the
complete ISO entry in the already verified manifest before booting the image.
Keep the source parts to permit an independent check. If a moving release tag
has leftover assets from a prior layout, the strict verifier intentionally
rejects a mixed directory: obtain the exact current bundle from a trusted source,
not every file attached to a reused tag.

## CI and signing limits

The build workflow runs verifier adversarial tests, requires exactly one ISO
from the builder, verifies its generated checksum manifest before Actions
artifact upload, and records the manifest digest as a separate build-job output.
The publication job verifies the downloaded complete ISO against that exact
digest before release asset packaging. The CI job-output pin is separate from
the artifact archive but is not independent publisher authentication for users. If the publication layout is split, CI verifies each final
part and the combined stream before the existing publication action. This
detects corruption and packaging mismatches; it does not authenticate a
manifest generated inside compromised build infrastructure.

IronCell's separate container trust configuration uses the repository-specific
Sigstore public key and inherited default-deny policy for OCI images. This
installer verification does not validate OCI Sigstore attachments, assert that
a signed update is available, or alter bootc policy. Do not weaken inherited
signature checks to make an update succeed. Signed release provenance,
verified OCI updates with existing trust roots, installed-host upgrade /
rollback, Secure Boot and encrypted state acceptance remain independent gates.

The publication job also rechecks the combined ISO's original one-line
manifest digest after splitting and performs a bounded, authenticated read-only
lookup of the exact destination GitHub release. When a reused tag already has
installer asset names absent from the freshly verified local bundle (old whole
ISO, old parts or extra parts), publication fails closed. It does not delete
or reconcile remote assets. Same-name replacements remain allowed by the
existing publication policy. Publish jobs for the same tag are serialized;
manual changes outside that workflow can still race its final check.

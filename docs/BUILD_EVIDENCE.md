# Build evidence and integrity gates

The CI workflows build and test using Ubuntu 24.04, Rust 1.99.1 and immutable
commit references for third-party GitHub Actions. The action commits are the
upstream targets of the version references recorded beside them; update and
review them deliberately, together with the Rust toolchain. Cargo still uses
`Cargo.lock` with `--locked`.

CI defaults to read-only repository contents. Checkouts do not persist
credentials. The OCI build job has package-publishing permission and the
separate release job has release-publishing permission. The feature branch and
pull requests do not publish OCI tags or GitHub releases. The release job
downloads the same run's installer artifact and checks its SHA-256 digest
before publishing or splitting it.

## Guest artifact evidence

`scripts/build-guest.sh` resolves the Fedora guest base tag to a digest and
builds against that resolved reference. It validates the downloaded kernel
against its independently recorded expected SHA-256 checksum, checks the
guest's installed RPM package inventory for forbidden QEMU packages, and
checks the newly made ext4 filesystem. On success, `dist/guest/` contains:

- `vmlinux` and `rootfs.ext4`: the actual guest boot assets.
- `GUEST-BUILD.txt`: the source commit (when supplied by CI), guest base tag
  and observed digest, architecture, expected kernel checksum, guest-agent
  executable checksum and configured rootfs size.
- `GUEST-RPMS.txt`: sorted package name, epoch, version, release and architecture
  evidence from the guest-builder image before exporting its root filesystem.
- `SHA256SUMS.txt`: an exact manifest covering both assets and both evidence
  files. An incomplete build does not preserve a previous checksum manifest.

CI verifies all four entries before the KVM run and before making the OCI
image. The host image copies the evidence and independently checks the embedded
files during its own build. CI also publishes the small evidence files as a
run artifact. To verify a built or extracted set of guest assets:

```sh
python3 scripts/verify-guest-assets.py dist/guest
python3 scripts/test-guest-assets.py
```

A missing, corrupt, duplicate, unexpected, path-traversing, or symlinked
manifest/asset entry fails closed. For installed guest assets, the evidence is
under `/usr/share/ironcell/guest/`.

## Scope of assurance

This is build-time integrity and input/output evidence, not cryptographic
attestation or byte-for-byte reproducibility across dates. The Fedora RPM
repositories and host/builder base tags remain mutable. A new build can select
different RPMs and ext4 metadata may differ. The guest checksum manifest is
generated locally, not independently signed; an attacker with permission to
replace all assets and the manifest could regenerate it. The daemon now
checks the packaged guest bundle on the actual VM spawn path, including a
pinned kernel and supported Fedora/architecture/build-evidence metadata. See
[GUEST-ASSET-POLICY.md](GUEST-ASSET-POLICY.md). It still does not enforce an
independently signed manifest, certify a mutable cell disk, or authenticate
the recorded Fedora/RPM inputs. IC-07 remains open for reviewed immutable
input locks, signed provenance, SBOM and safe update/rollback acceptance.

The KVM workflow is a separate integration gate for real microVMs on a
disposable runner. It does not certify the installed ISO, signed boot, or
physical hardware.

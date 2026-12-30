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

## Locked Rust package inventory

After the locked Rust release build, CI compares `Cargo.lock` with the exact
checked-out Git revision and generates/verifies a separate
`rust-dependency-inventory` artifact (14-day retention). Its
`CARGO-LOCK-INVENTORY.json` is canonical, deterministic JSON schema 1:
the 40-hex source commit, lock format 4, SHA-256 of exact lock bytes, package
count, local/registry counts and sorted unique package identities (name,
version, source kind, source, recorded checksum). Crates.io registry entries
must have a lowercase SHA-256 checksum. Local/path packages have no source
or registry checksum; their source files are **not** hashed by this evidence.

The offline Python 3.11+ standard-library tool accepts the repository's current
lock format and crates.io registry only. New source types or fields require
explicit review rather than silently misclassifying packages. The lock and
artifact are bounded to 4 MiB each, with at most 4096 packages; duplicate or
malformed package identities, missing/invalid checksums, and noncanonical or
tampered evidence fail closed. It does not resolve or fetch dependencies.

With the matching source checkout, generate or verify:

```sh
commit="$(git rev-parse HEAD)"
git show "$commit:Cargo.lock" | cmp - Cargo.lock
python3 -B scripts/cargo-lock-inventory.py generate --lock Cargo.lock \
    --commit "$commit" --inventory CARGO-LOCK-INVENTORY.json
python3 -B scripts/cargo-lock-inventory.py verify --lock Cargo.lock \
    --commit "$commit" --inventory CARGO-LOCK-INVENTORY.json
python3 -B scripts/test-cargo-lock-inventory.py
```

This is a locked package inventory, not CycloneDX/SPDX, a resolved feature or
target-specific build graph, license analysis, vulnerability scan, independently
signed provenance, or proof which libraries were linked into an installed
binary. Registry checksums are copied from the committed lock; this tool does
not independently authenticate crate bytes or registry operators.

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

## Host OCI build evidence

The host OCI build resolves the current Containerfile secureblue tag for
linux/amd64, passes the observed immutable manifest digest to FROM and
checks the resolved base image ID after building. This is the same
resolve-at-build pattern as guest builds: the configured source tag and
registry trust policy are unchanged, but two builds on different days may
still select different upstream images. CI records the checked-out source
commit and local output OCI image ID, not a guessed registry digest.

Before existing publication and ISO generation, the workflow queries the
actual output image ID with networking disabled. It saves a separate
`host-build-evidence` workflow artifact with a 14-day retention period:

- `HOST-BUILD.json`: canonical local build observation, source commit,
  architecture, base source tag, observed base manifest digest and image ID,
  actual output image ID, and eight installed payload SHA-256 digests.
- `HOST-RPMS.txt`: complete sorted installed RPM name, numeric epoch, version,
  release and architecture, as tab-separated records from the final image.
  Imported RPM OpenPGP keys may appear as `gpg-pubkey` pseudo-packages with
  architecture `(none)`; their key ID/fingerprint and RPM release fields
  are recorded without changing the configured trust roots. Ordinary packages
  still require a nonempty architecture field.
- `SHA256SUMS.txt`: exact checksums of the two evidence files.

The four installed IronCell executables must match the downloaded CI-built
inputs. Cloud Hypervisor, ch-remote and the two firmware files must match the
Containerfile SHA-256 pins. Malformed, duplicate, oversized or missing
evidence and mismatched input hashes fail the evidence step.

Inspect a downloaded evidence artifact from the Actions run:

```sh
python3 scripts/host-build-evidence.py verify host-build-evidence/
python3 scripts/test-host-build-evidence.py
```

With the same checkout and downloaded binaries, additionally compare input
expectations using `--commit "$(git rev-parse HEAD)" --containerfile Containerfile
--bins dist/bin`. The output image ID identifies the runner's stored image
configuration; it is **not** necessarily the digest of the pushed registry
manifest. This RPM inventory does not include every unowned/manual file,
transitive source dependency, runtime-installed package or vulnerability scan.
The evidence is observed by the same builder, locally checksummed and not
independently signed; it is neither a complete SBOM nor independent provenance
or proof of what later boots on physical hardware.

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

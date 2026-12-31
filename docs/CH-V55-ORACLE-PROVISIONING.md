# Held CH v55 parser-oracle provision and offline compile plan

Metadata-only follow-up to [the parser fixture](CH-V55-CONFIG-ORACLE.md).
No actual asset archive downloaded/extracted, compiler installed, build,
VM, runtime change or actual signature verification performed. A held
manual-only compile workflow and provisioning/sandbox scripts now
implement this plan; they have not been dispatched. Activation remains a
separate decision after interrupted-launch crash acceptance.

## Cloud Hypervisor source and vendor input

The pinned official [v55.0 release](https://github.com/cloud-hypervisor/cloud-hypervisor/releases/tag/v55.0)
and [release metadata](https://api.github.com/repos/cloud-hypervisor/cloud-hypervisor/releases/tags/v55.0)
identified the vendor archive:

- Release ID 452031782, asset ID 769582330, uploaded by github-actions[bot]
  on 2026-11-19, 32,738,340 bytes.
- [cloud-hypervisor-v55.0.tar.xz](https://github.com/cloud-hypervisor/cloud-hypervisor/releases/download/v55.0/cloud-hypervisor-v55.0.tar.xz)
  SHA256 **20cdf2d0cc5ff73d35ee978dab352563ccac78f83d14c686e204c07497771208**.
- The release reports immutable=false; GitHub's published digest is
  independent of the bytes fetched later, not a publisher signature.
  The public attestation endpoint for this digest returned 404; no
  accessible artifact attestation was established.
- The [annotated v55.0 tag](https://api.github.com/repos/cloud-hypervisor/cloud-hypervisor/git/tags/564250bc9e4844dee555c2d022c9cb81992a3c82)
  is object 564250bc9e4844dee555c2d022c9cb81992a3c82, peeled commit
  96bd3afd6d618102dcd4ca4782276468bb62f3ab. GitHub reports the tag SSH
  signature valid (tagger Bo Chen), while the commit itself is unsigned.
  The public SSH key embedded in that signature has fingerprint
  SHA256:xqDAseHEg9bvYe9cjN7tzA7RiBU+aBU6hsy40yEXmg8. The peeled
  commit's published GitHub author/committer account is likebreath (Bo
  Chen); its independently published [SSH signing keys](https://api.github.com/users/likebreath/ssh_signing_keys)
  list key ID473123 with that same fingerprint. The held provisioner
  pins the exact public key bytes, checks fingerprint with ssh-keygen,
  and requires actual git verify-tag using an isolated allowed-signers
  file. The embedded key fingerprint alone is not trust, and GitHub
  verification metadata is not a local signature check.
- [Pinned official release workflow](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/96bd3afd6d618102dcd4ca4782276468bb62f3ab/.github/workflows/release.yaml)
  copies the source tree before build, then runs cargo vendor and writes
  its source replacements before packaging. The archive is expected to
  include Cargo.lock and git dependencies, but **actual contents were
  not inspected**. The CH crate declares Apache-2.0 AND BSD-3-Clause;
  each vendored dependency has its own license/provenance.

In a later explicitly authorized provision stage, fetch only these fixed
official inputs into a private disposable executor. Verify exact tag
object/commit and approved signer, then verify archive length/SHA before
extracting. Reject absolute/escaping paths, dangerous links, special
files, duplicate paths, excess count/expanded bytes and unexpected
archive roots; do not follow a link when copying out vendor/config.
Compare the source snapshot and Cargo.lock against the exact trusted
committed source tree before using the vendor payload. The current test
runner expects the pinned Git object and verifies the main.rs/lock/release
workflow SHA pins. Do not execute anything from the release archive's
source tree; only use its validated vendor material and Cargo-generated
source-replacement config, with the trusted pinned Git tree used by the
runner. Reject unexpected Cargo config or source replacements and fail
closed on missing dependencies or changed lock.

The exact [Cargo.lock](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/96bd3afd6d618102dcd4ca4782276468bb62f3ab/Cargo.lock)
contains precisely one Git package: micro_http 0.1.0, repository
https://github.com/firecracker-microvm/micro-http, immutable commit
7975fe0e59000e8c41cb1d58fbd39ffa102e5b27. Independently obtain this exact
commit (no mutable main lookup), verify it from the official repository
and compare the vendored package's tracked files to that commit, accounting
only for documented Cargo vendor packaging transformations. Registry
crates must match locked checksums and Cargo's vendor file checksums.
A self-reported vendor checksum does not authenticate a Git crate.
Any unaccounted source or vendor change is a blocker, not a reason to
permit network Cargo resolution. Archive metadata alone does not prove
that this vendor comparison will pass.

## Rust 1.89.0 host compiler and musl target

Pinned release.yaml specifies Rust 1.89.0, static x86_64-unknown-linux-musl
release build with --all --release --features mshv and default kvm/io_uring.
The official dated
[channel-rust-1.89.0.toml](https://static.rust-lang.org/dist/2025-08-07/channel-rust-1.89.0.toml)
is dated 2025-08-07, version 1.89.0 (29483883e 2025-08-04), SHA256
fbd1662e100e7b305908ece23b441cb7536c5f173ff08d1cec174a1; its published
[checksum](https://static.rust-lang.org/dist/2025-08-07/channel-rust-1.89.0.toml.sha256)
matches. The
[detached signature](https://static.rust-lang.org/dist/2025-08-07/channel-rust-1.89.0.toml.asc)
exists and carries key ID 85AB96E6FA1BE5FE.
[Rust Forge](https://forge.rust-lang.org/infra/other-installation-methods.html)
identifies the official
[release signing key](https://static.rust-lang.org/rust-key.gpg.ascii);
the primary public-key packet fingerprint was independently calculated
as 108F66205EAEB0AAA8DD5E1C85AB96E6FA1BE5FE. No detached signature
verification was performed here. In provision, use an isolated keyring
and independently pinned approved official key fingerprint, no keyserver
or host trust-store modification, require valid exact signer and successful
signature/checksum verification, then verify every selected component
SHA below. Fail if crypto policy rejects the signature/key; no weakening
or bypassing verification. The date/manifest/checksum alone is not
authenticated unless the signature is verified.

All component URLs use the fixed prefix
https://static.rust-lang.org/dist/2025-08-07/:

| Exact file | HEAD byte length | xz SHA256 from channel manifest |
|---|---:|---|
| rustc-1.89.0-x86_64-unknown-linux-gnu.tar.xz | 81862808 | b42c254e1349df86bd40bc28fdf386172a1a46f2eeabe3c7a08a75cf1fb60e27 |
| cargo-1.89.0-x86_64-unknown-linux-gnu.tar.xz | 10120792 | 99fc10be2aeedf2c23a484f217bfa76458494495a0eee33e280d3616bb08282d |
| rust-std-1.89.0-x86_64-unknown-linux-gnu.tar.xz | 28894028 | 2719470dcd78b3f97d78b978c8f85a1a58d84ff11b62558294621c01bca34d49 |
| rust-std-1.89.0-x86_64-unknown-linux-musl.tar.xz | 37965644 | b098c201e26a4810536efd13f1c265ae340463cd477ad8a073b89be98d3f1f9f |
| rust-1.89.0-x86_64-unknown-linux-gnu.tar.xz (standalone alternative) | 201436760 | c4f2796b10ee886001f0799bc40caea38746403a33c379d77878c4f4683f9b51 |

The standalone GNU installer plus musl std component is a straightforward
private-prefix choice (includes rustc, cargo, rustdoc); minimal component
installation can save bytes if it yields the exact direct binaries and
both std libraries. Verify the resulting toolchain version and target
library availability. No Rustup network auto-update/fallback, host
installation, PATH proxy or alternate compiler. The runner requires
direct compiler/linker paths and exact Rust 1.89.0. Rust's archived
release is used only for this historical source-test lane, not installed
as a supported security-maintained production compiler.

The musl target std is not a trusted external C linker. Upstream installs
musl-tools; an explicit disposable Ubuntu 24.04 runner or pinned build
container can acquire musl-tools, musl-dev and musl (Noble package
metadata currently lists 1.2.4-2 for all three), with amd64 GCC/binutils
and any C tooling required by the pinned crate graph. This is package
discovery, not a verified exact linker installation. Before compilation
pin the base image digest or record the exact hosted runner image and
approved Ubuntu package set. Use Ubuntu's
[signed archive verification chain](https://documentation.ubuntu.com/security/software-integrity/archive-verification/):
trusted Ubuntu archive key -> signed InRelease -> hashed Packages index
-> exact deb checksum; record package versions, hashes, compiler/linker
paths and versions, and immutable snapshot/index identity if needed for
repeatability. Pin musl-tools/dependencies and use only already verified
packages in the disposable provision stage; no unsigned direct deb,
unverified PPA, missing component workaround, unrelated toolchain or
live-host install. The exact upstream historical linker bytes are not
established, so this is parser/source equivalence, not a bit-identical
reproduction of CH static release.

## Separate connected provision, disconnected compile

A proposed opt-in workflow has two clearly separate stages, with job
permissions read-only, no credentials/secrets embedded in downloaded
material, no publish step or /dev/kvm access, no changes to running
IronCell. Only GitHub-hosted disposable runners, never a self-hosted
production node. Pin all actions and source inputs by immutable identity.

1. Connected **provision** performs the above checked metadata/signature,
   archive extraction, source/vendor and toolchain/package verification.
   Produce a private local input directory with exact trusted Git objects
   (no promisor/partial clone), vendor/config, private toolchain and
   signed package receipt. Fail closed before any compile if a component,
   signer, Git dependency, archive content or expected hash is missing.
   Do not allow arbitrary user-supplied URLs or commands. No VMM execution.
2. **Compile** must have enforced network denial, not merely Cargo
   --offline. Prefer a digest-pinned trusted disposable build container
   run with network=none, nonroot user, cap-drop=ALL, no-new-privileges,
   read-only base, private scratch and no host Docker/SSH agent/API socket
   or credentials mounted. Verified source/vendor/toolchain mounts are
   read-only; only isolated IronCell test checkout and its private
   scratch are writable. No devices, host network, privileged mode or
   shared runtime namespace. Alternatively a reviewed dedicated root-
   created network and mount namespace on the disposable hosted VM,
   then unprivileged cap-drop/NNP execution with no inherited sockets
   and no access to host proxy sockets; do not rely on unprivileged
   userns availability (prior runner restrictions) or merely route
   absence. Do not change global firewall/forwarding settings. Verify
   the actual environment before executing: distinct netns, no
   external interfaces/default route, zero capabilities, NNP and
   no reachable host service/socket. If confinement cannot be
   established, fail closed; never rerun with network enabled.
3. Invoke the exact test fixture command in the
   [parser oracle](CH-V55-CONFIG-ORACLE.md) with the verified explicit
   paths. The fixture uses scratch CARGO_HOME/HOME, locked/offline build,
   exact x86_64-musl target, upstream feature flags and only the uniquely
   named synthetic parser test. Require single test marker and exactly
   one passed test, unchanged dependency lock hash, no upstream
   integration tests. Collect only bounded sanitized receipt identifying
   source/tag/lock/vendor/toolchain/linker and confinement; no secrets,
   source paths or raw compiler logs. Reclaim only fixture-owned scratch.
   A compile/test failure is a truthful NOT VERIFIED result, no fallback.

Even a passed parser test is not a boot or security equivalence claim.
Real KVM, launch barrier crash acceptance and new durable schema design
remain separate; the current recovery_required fence and production
direct CLI launch remain unchanged.

## Held workflow implementation (not dispatched)

The existing registered `.github/workflows/kvm.yml` contains a separate
manual-only `ch-v55-config-oracle` job selected by
`ch_v55_config_oracle=true` (default false). A standalone new workflow
not present on the default branch cannot receive workflow_dispatch.
All 21 older flags are mutually excluded: any mixed selection fails
the oracle's first guard before checkout and every other job is
suppressed; push behavior is unchanged. The job retains contents:read,
ubuntu-24.04 GitHub-hosted and 45 minute timeout.
It runs guard tests, then `scripts/ch-v55-oracle-hosted.sh`, which
refuses non-hosted/non-manual contexts before any operation, restricts
APT to signed Ubuntu Noble sources, installs exact musl 1.2.4-2 components
and bubblewrap in that disposable runner, and checks package versions,
signed-index SHA/byte size and downloaded exact deb bytes for musl,
sandbox and actual C toolchain binary owner packages. A missing package
or version absent from signed index fails; no alternate repo or
unverified linker workaround. Existing runner OS remains the trusted
base, not reproducible historical Ubuntu image.

The connected provisioner uses HTTPS only with fixed origin and
allowlisted official redirect hosts (github.com,
release-assets.githubusercontent.com, objects.githubusercontent.com or
static.rust-lang.org according to origin), byte-bounded streaming
downloads, exact artifact SHA/length and bounded regular-file-only tar
extraction. Git retrieval is fixed shallow ref/object, no redirects,
no submodules, timeout, per-pack-file size and total on-disk object
inventory bounds. APT metadata/install has time/per-file bounds;
package-artifact downloads additionally use exact signed index byte
length and SHA. These are storage/transfer bounds for the stated
mechanisms, not a claim that arbitrary upstream network protocols
have an OS-enforced total traffic quota. Source tree comparison includes
regular-file content and executable modes, exact lock and refuses
symlink/hardlink archive entries. The micro_http comparator explicitly
allows only the reviewed simple Cargo manifest normalization (dependency
strings to version objects, fixed implicit lib and known auto-target
metadata), validates source file content/executable modes, and checks
its vendor metadata/checksum inventory. An unforeseen upstream vendor
normalization fails closed instead of being silently accepted.

After provisioning, an **unprivileged** bubblewrap --unshare-all,
--cap-drop ALL, --clearenv sandbox exposes only read-only /usr, verified
read-only inputs, private writable test checkout, fresh /proc/minimal
/dev, empty /run and tmpfs. The compile script verifies distinct netns,
loopback-only links/no route, no inherited socket, no KVM/host Docker
socket, zero capabilities and NoNewPrivs before running the verified
standalone Rust installers into a private prefix and the exact offline
parser test. No fallback to a root or network-enabled build; hosted
user namespace restrictions may block bubblewrap, in which case the
job fails. The actual cargo child exit code, exactly one named test
summary and fixed marker are required; zero tests, failed child or
duplicate/ambiguous receipts fail. No raw compiler/credential logs,
artifact publication, KVM or runtime changes.

Current local evidence is only Python guard tests, shell syntax and
workflow structure; **no** actual release extraction/verification,
package installation, userns sandbox or parser execution has occurred.

# Held parser-only configuration equivalence fixture

This test-only follow-up to the
[API-only VMM launch design](VMM-API-ONLY-LAUNCH-DESIGN.md) does not modify
the daemon, run a VM, mount an image, open KVM or activate a new launch
path. A reproducible fixture is supplied, but **the actual upstream
parser test has not yet been built or executed**. The local laptop had
no cached Cloud Hypervisor source checkout, no complete vendor cache
(missing micro-http and other pinned crates), and no exact existing
Rust 1.89.0 toolchain. Do not fetch/install replacements or infer
configuration equivalence from the Python guard self-tests.

## Immutable inputs

IronCell base commit `35017efd9b88e00b78e209a1228b18373e5e9136`, current
Containerfile pins v55.0 static x86_64 binary SHA256
`ce7133bf535ed5a4e2a63ea1f26025445a5b1241f73ddfb81ff2fbcb2e803a59`.
The actual pinned source oracle uses the official annotated tag object
`564250bc9e4844dee555c2d022c9cb81992a3c82` (v55.0), peeled source commit
`96bd3afd6d618102dcd4ca4782276468bb62f3ab`, independently checked against
official GitHub. Its
[release.yaml](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/96bd3afd6d618102dcd4ca4782276468bb62f3ab/.github/workflows/release.yaml)
builds cloud-hypervisor-static for x86_64-unknown-linux-musl, Rust 1.89.0,
--all --release --features mshv and default kvm/io_uring. That workflow
also produces an official vendored source archive. Source/lock/workflow
pins checked by the runner:

| File | SHA256 |
|---|---|
| Cargo.lock | c1f4091f94fc2521efb0debce841fa754efb65a22e32bc9f9a5b8af304858edf |
| cloud-hypervisor/src/main.rs | ead0b444561a4257a2bc7ea9900146cc6e9d9cdfb59df7535e01193c1052f0db |
| .github/workflows/release.yaml | 76e5cce7162a9d3a260e1fa129958dcab29735f4adf2ba387365f9537dea3c58 |

The fixture requires an operator-provided **already trusted local Git
repository containing the exact tag and commit**, not a mutable directory
or automatically downloaded tarball. It extracts the committed tree with
git archive into a private disposable directory (rejects gitlinks and
unexpected ancestor Cargo configuration), then verifies the above hashes.
The reviewed test module is appended only to the extracted main.rs copy.
The source repository and IronCell production code are not modified.

The operator must separately provide trusted complete Cargo vendor
directory and its Cargo-generated source-replacement config, covering
all Cargo.lock registry **and git** sources, and the direct existing
1.89.0 cargo/rustc/rustdoc binaries and musl linker/target. The runner
checks that the config contains only vendor replacements, rewrites its
directory to the supplied path, uses private CARGO_HOME/HOME/TMPDIR and
target output and an offline locked build. Cargo checks locked registry
checksums; for vendored git source material a crate-checksum file by
itself is not an independent authenticity proof. Provision and verify
the vendor archive against an independently trusted exact artifact in
the disposable environment beforehand. No implicit downloads, package
installation, toolchain substitution or fallback. Cargo offline mode
does not sandbox upstream build scripts; use a genuinely disconnected
or OS-network-denied disposable executor for the actual test. No network
namespace setup or host setting changes by this runner.

## Reproducible command

Once the above trusted local inputs are in the disposable test executor,
run from the isolated IronCell checkout (do not run on a live IronCell
node):

```sh
python3 -B scripts/ch-v55-config-oracle.py --self-test

python3 -B scripts/ch-v55-config-oracle.py \
  --source-repo /trusted/local/cloud-hypervisor-git \
  --vendor-dir /trusted/local/ch-v55-vendor \
  --vendor-config /trusted/local/ch-v55-vendor-config.toml \
  --cargo /trusted/rust-1.89.0/bin/cargo \
  --rustc /trusted/rust-1.89.0/bin/rustc \
  --rustdoc /trusted/rust-1.89.0/bin/rustdoc \
  --linker /trusted/existing/bin/musl-gcc
```

All build scratch is under the isolated IronCell checkout and cleaned
at completion. The exact test command uses
`cargo test --workspace --locked --offline --release --features mshv --target x86_64-unknown-linux-musl --bin cloud-hypervisor ironcell_config_oracle::exact_cli_vs_manually_typed_api_json -- --exact --nocapture`.
It runs only the unique fixture test (not upstream KVM or integration
tests). A zero-matching-tests success is rejected: require both exact
fixed marker and one-passed test receipt. The source-lock hash must
remain unchanged. A missing input, missing dependency, invalid vendor
replacement, unsupported toolchain or failed test is NOT VERIFIED.
No raw build logs are published.

## What it compares (when executed)

For synthetic 1/2/4-vCPU and 128/512/1024-MiB cases the test invokes the
actual private CLI parser through
`Cli::try_parse_from` -> `VmParams::from(&cli)` -> `VmConfig::parse`
with the same options as IronCell vmm.rs. No inherited descriptor
arguments. Compare its entire normalized serde JSON tree with an
independently authored closed API JSON shape, decoded using the same
concrete VmConfig and explicitly validated. It checks CPU maximum,
memory size/backing defaults, raw disk enum, fixed MAC/TAP and net
offloads/queues, serial file/virtio console off, default entropy,
disabled optional devices and Landlock; all remaining defaults are
compared across the complete serialized structures rather than
assuming missing keys are equivalent. API-only CLI parse also checks
no configured payload/restore and the same seccomp Trap default.
Negative variants reject or differ when memory shared/prefault/THP,
network TSO or explicit raw disk type changes; lower-case raw is
rejected by serde. Paths, guest IP and token hash are synthetic.

The test is a static parser/config proof only, not evidence that the
production artifact was reproducibly built from this source, that VM
creation validation timing is equivalent, or that actual boot,
seccomp, memory backing/storage/network, recovery and isolation work.
The upstream HTTP create path stores a configuration and precreates
console resources; validation can happen later than direct CLI parsing.
Hosted stock/remap KVM and crash-boundary tests remain required before
any runtime change. Unknown interrupted cells remain fenced.

## Locally completed evidence

Python guard self-tests exercise source hash refusal, mandatory absolute
trusted inputs, malicious/non-vendor configuration refusal, and exact
offline one-test command shape. These tests run without upstream
source or dependencies. Rust fixture syntax and source API signatures
can be reviewed against immutable upstream source; the actual compile,
serde equality/negative tests and marker are still pending in a trusted
offline build environment.

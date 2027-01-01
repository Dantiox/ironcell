# Separate numeric-remap guest: build-only asset contract (held)

This slice introduces a distinct artifact identity, not a deployable profile.
The matching guestd feature is guest-remap-numeric-v1; the only supported
guest variant identity is disjoint_numeric_v1. Build on a disposable authorized
build runner from an exact source commit, using that release binary only:

    cargo build --locked --release -p ironcell-guestd --features guest-remap-numeric-v1
    IRONCELL_BUILD_COMMIT=<exact-40-lowerhex> bash scripts/build-guest.sh \
      dist/guest-remap-numeric-v1 target/release/ironcell-guestd disjoint_numeric_v1
    python3 scripts/verify-guest-assets.py dist/guest-remap-numeric-v1 \
      --production-variant disjoint_numeric_v1 --expected-source <exact-40-lowerhex>

The prospective bundle is restricted to that separate destination, exact
schema 3, exact source, same Fedora guest package evidence and pinned Cloud
Hypervisor kernel, outer UID/GID counts 131072, and hashed ext4 init and
agent. The verifier checks the exact exec mapping/invocation by read-only
ext4 extraction, kernel and artifact hashes, and the numeric-only agent
marker; root-remap and debug/seed markers are forbidden. Schema 1/2 and
ordinary/closed HTTP Echo root-remap defaults remain intact. The verifier
requires explicit variant and source for the named numeric bundle; a
checksum manifest alone neither authenticates nor establishes deployment.

The initial source slice ran only synthetic ext4 verification and rejection
preflight tests; subsequent exact hosted build-only evidence is recorded
below. No KVM boot, OCI/ISO package, host selection or install is claimed
by those build tests.
Health-only guest identity is not proof of positive workload identity,
least-privilege enforcement, rootless Podman, or workload admission.

## Held manual hosted build-only gate

GitHub documents that a workflow file must exist on the default branch
for workflow_dispatch (https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflow_dispatch).
Rather than assume a new feature-only workflow will be dispatchable, the
held route uses the existing build.yml, whose default-branch version already
has workflow_dispatch. No change to main or beta is needed for the proposal.
The exact build-only hosted acceptance is recorded below.

Select precisely feat/ironcell-roadmap and set numeric_guest_build_only=true
and expected_numeric_source to the exact reviewed branch HEAD (40 lowercase
hex digits), with numeric_guest_health_only=false; no dispatch is performed
by these docs. An incomplete or invalid combination fails preflight before
runner provisioning. Normal push, pull request and manual runs with all
default inputs retain their original Rust/OCI/ISO
and release guards. Numeric mode is read-only GitHub token permissions,
hosted x86_64, exact checkout SHA and Cargo.lock, pinned actions and Rust.
It builds the separate guest only, never starts a VM, runs a container
workload, builds/publishes host OCI or ISO, or installs anything on an
existing IronCell host.

On a future successful run, the small
numeric-guest-build-evidence-attempt-N artifact contains exactly
GUEST-BUILD.txt, GUEST-RPMS.txt, SHA256SUMS.txt and NUMERIC-BUILD-CI.json.
The latter binds source SHA, feature ref, run ID and attempt, variant,
manifest SHA256 and all four payload/evidence hashes. The runner must first
verify the complete bundle including the actual ext4 and pinned kernel;
the uploaded evidence deliberately excludes the large kernel/rootfs
payloads and the release binary. A reviewer can independently verify the
small files and exact run/job/step identity but cannot independently
re-extract the kernel/rootfs or establish publisher authenticity from that
artifact alone. A green run is build-only evidence, not boot/runtime,
installation, workload admission, or signed release acceptance.

The separate build-only job was actually accepted on exact
`047a77a9af3a71c14e770bf31c6ec1b17b56000f` in hosted run
[53068199637](https://github.com/Dantiox/ironcell/actions/runs/53068199637),
evidence artifact 18371439064. This is historical exact build evidence,
not a KVM boot or installation claim.

## Held separate hosted health-only KVM lane

The existing registered `build.yml` has a distinct default-false
`numeric_guest_health_only` manual mode, independent of the build-only
job. Select only `feat/ironcell-roadmap`, exact reviewed source SHA in
`expected_numeric_source`, `numeric_guest_health_only=true` and
`numeric_guest_build_only=false`. Both true is rejected by the build-only
preflight before provisioning; a source-only or incomplete pair is also
rejected rather than falling through to ordinary Rust/OCI/ISO or publishing.
All three ordinary jobs remain reciprocally excluded on either non-default
numeric mode; their previous default behavior and release conditions are
unchanged. No additional KVM workflow input or default-branch change.

The health-only lane independently checks hosted x86_64 identity, exact
checkout SHA and Cargo.lock, pinned actions/read-only permissions and
Rust toolchain. It builds its own isolated optimized numeric guest,
verifies the separate schema-3 bundle and builds the small same-run
metadata receipt. It never uses the historical build-only evidence ZIP as
a boot payload. Only then does it acquire the two exact digest-pinned
Cloud Hypervisor utilities from the reviewed Containerfile and check
disposable KVM/TUN availability.

The fixed direct-boot probe is launched in its own network namespace
with only the explicitly scoped CI identity environment, a bounded
timeout, no host daemon/registry selection, no workload image or
application execution and no publication. It must observe authenticated
exact three-field health, anonymous/wrong-auth denial, wrong method and
all prohibited method/path pairs denied, no egress, child teardown and
cleanup. The central output gate requires an actual zero exit and one
exact singleton success marker; only closed failure stages can be
reported, never raw guest logs or credentials. A separate bounded
same-run receipt verification must pass before any artifact upload.

The dedicated `numeric-guest-health-evidence-attempt-N` artifact contains
only GUEST-BUILD.txt, GUEST-RPMS.txt, SHA256SUMS.txt, NUMERIC-BUILD-CI.json
and NUMERIC-HEALTH-CI.json. It contains neither kernel/rootfs nor agent
binary, guest token, console, raw HTTP response or private host path.
A successful future hosted run would prove only the actual health-only
release guest boot and route boundary under the fixed disposable probe,
not runtime positive workload remapping, host admission, state schema
activation, rootless Podman, installed-host compatibility, or signed
release. This source wiring is held; do not dispatch before the exact
probe and independent review are integrated and the ordinary gate passes.

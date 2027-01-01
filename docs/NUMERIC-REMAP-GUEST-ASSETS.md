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

Only synthetic ext4 verification and rejection preflight tests have been
run in this slice. No actual guest image/kernel pull, generated release
bundle, KVM boot, OCI/ISO package, host selection or install is claimed.
Health-only guest identity is not proof of positive workload identity,
least-privilege enforcement, rootless Podman, or workload admission.

## Held manual hosted build-only gate

GitHub documents that a workflow file must exist on the default branch
for workflow_dispatch (https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflow_dispatch).
Rather than assume a new feature-only workflow will be dispatchable, the
held route uses the existing build.yml, whose default-branch version already
has workflow_dispatch. No change to main or beta is needed for the proposal.
Dispatch remains unverified until separately authorized on the reviewed
feature revision.

Select precisely feat/ironcell-roadmap and set numeric_guest_build_only=true
and expected_numeric_source to the exact reviewed branch HEAD (40 lowercase
hex digits); no dispatch is performed by these docs. Either non-default
input routes exclusively to the numeric job, and an incomplete or invalid
pair fails preflight before runner provisioning. Normal push, pull request
and manual runs with both default inputs retain their original Rust/OCI/ISO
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
artifact alone. A green run would be build-only evidence, not boot/runtime,
installation, workload admission, or signed release acceptance.

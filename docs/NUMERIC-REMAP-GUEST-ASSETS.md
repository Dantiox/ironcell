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

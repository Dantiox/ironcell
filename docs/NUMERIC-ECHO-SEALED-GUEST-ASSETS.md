# Held numeric Echo sealed-acquisition guest asset contract

Separate release feature guest-remap-numeric-echo-sealed-v1, identity
disjoint_numeric_echo_sealed_v1, schema 5 and fixed distinct output
dist/guest-remap-numeric-echo-sealed-v1. The schema 4 release and preceding
guest variants retain their existing formats and output paths; no host
selection or fallback is introduced.

The closed schema 5 package records the same thirteen fields as schema 4,
with exact reviewed source commit, amd64 Fedora 45 base digest and stock
Cloud Hypervisor kernel pin, outer UID/GID counts 131072, exact init
invocation/SHA-256 and exact extracted agent SHA-256. It rejects older
variant or admission markers, debug/fixture/import markers, Skopeo and
QEMU packages, fixed offline fixture paths, unexpected asset files and
oversized or aliased files. The exact acquire, cache-proof and run
route/capability literals must be present in the release binary. The
rootfs is read via debugfs without mounting it. Neither literal scanning
nor build evidence proves live route behavior or a host network fence.

On an explicitly authorized disposable builder, after integrating the
matching reviewed guest feature:

    cargo build --locked --release -p ironcell-guestd \
      --features guest-remap-numeric-echo-sealed-v1 \
      --target-dir target/numeric-echo-sealed-v1
    IRONCELL_BUILD_COMMIT="$(git rev-parse HEAD)" bash scripts/build-guest.sh \
      dist/guest-remap-numeric-echo-sealed-v1 \
      target/numeric-echo-sealed-v1/release/ironcell-guestd \
      disjoint_numeric_echo_sealed_v1
    python3 scripts/verify-guest-assets.py dist/guest-remap-numeric-echo-sealed-v1 \
      --production-variant disjoint_numeric_echo_sealed_v1 \
      --expected-source "$(git rev-parse HEAD)"

The sealed output directory must be absent before build; do not overwrite
a previous bundle or select another variant's existing path. The manifest
is not advertised until the schema 5 verification succeeds. Unit tests use
real synthetic ext4 extraction and a deliberately failing fake download,
not actual registry access or guest boot. No separate hosted workflow,
runtime acceptance, host activation, installed OCI/ISO package, signing
or publication is introduced by this slice.

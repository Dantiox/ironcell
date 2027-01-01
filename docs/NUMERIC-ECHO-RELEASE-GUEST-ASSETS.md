# Distinct numeric Echo release guest asset contract (held)

This build/verification slice concerns the prospective production-shaped
one-profile numeric Echo guest agent. It does not activate a host profile,
include the guest in a host OCI/ISO package, publish an image, or establish
runtime acceptance. The prior numeric health-only variant remains distinct.

Matching release feature: guest-remap-numeric-echo-v1. Exact identity:
disjoint_numeric_echo_release_v1, separate fixed output
dist/guest-remap-numeric-echo-v1, manifest schema 4. On an authorized
disposable reviewed builder, after integrating the matching guest feature:

    cargo build --locked --release -p ironcell-guestd \
      --features guest-remap-numeric-echo-v1 --target-dir target/numeric-echo-release-v1
    IRONCELL_BUILD_COMMIT="$(git rev-parse HEAD)" bash scripts/build-guest.sh \
      dist/guest-remap-numeric-echo-v1 target/numeric-echo-release-v1/release/ironcell-guestd \
      disjoint_numeric_echo_release_v1
    python3 scripts/verify-guest-assets.py dist/guest-remap-numeric-echo-v1 \
      --production-variant disjoint_numeric_echo_release_v1 --expected-source "$(git rev-parse HEAD)"

Schema 4 uses the same nine ordinary and four extended evidence fields
as the preceding schemas, with an exclusive schema/variant pair. Outer
UID/GID counts are 131072, exact source revision and existing pinned
amd64 CH kernel, exact three-line init mapping invocation and SHA-256,
agent and complete manifest hashes. Require exact fixed release marker,
numeric_echo_profile and dedicated admission/quiesce route literals; reject
other variants, generic container routes, fixture-only debug/seed/import
markers and fixed Skopeo or offline fixture paths/RPM. Static literal and
payload checks are not a live health/capability or isolation measurement.
The complete asset manifest is not written until the separate numeric
variant verification succeeds. Existing valid schema 1 (standard), schema
2 (closed workload-root remap), and schema 3 (health-only numeric remap)
artifact fields, init and output paths are unchanged.

Offline tests include real synthetic ext4 extraction, marker/schema
cross-variant rejection, incorrect init/map/source/agent/manifest, missing
or unexpected fixture files and RPM, and builder refusal before any
download for wrong variants and destinations. Positive builder preflight
test substitutes an explicit failing fake curl, not a network request.
Actual optimized guest release binary marker matrix and hosted asset build
remain separate acceptance steps after the matching guest code is reviewed.
No manual CI dispatch route is introduced in this slice.

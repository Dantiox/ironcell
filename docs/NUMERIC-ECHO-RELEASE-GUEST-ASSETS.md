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
are separate acceptance steps after the matching guest code is reviewed.
The build-only route and later runtime-only route are tracked below.

## Manual hosted build-only lane

A separate optional numeric_echo_release_build_only input on the existing
build.yml selects only the schema4 guest build job. It requires the exact
reviewed feature branch/source SHA and all three previous numeric options
false; wrong branch/incomplete/multiple selection fails the preflight
before tool installation or guest downloads. All existing ordinary,
build-only, health-only and offline Echo paths retain their prior payloads
and guards when this flag is false. No new standalone workflow or default
branch change is required; dispatch requires separate review and authorization.

The hosted amd64 job builds the genuine release binary in an isolated
target with locked Rust dependencies, tests/Clippy and exact marker gates.
The full schema4 guest verifier runs during and after asset construction,
then a small numeric-echo-release-build-evidence-attempt-N artifact
contains only GUEST-BUILD.txt, GUEST-RPMS.txt, SHA256SUMS.txt and
NUMERIC-ECHO-RELEASE-BUILD-CI.json. That closed receipt binds schema4,
source/ref/run/attempt, manifest and all four asset hashes. The ordinary
schema3 build evidence script and fixture receipts remain unchanged.
External readers can independently validate small evidence bytes and
metadata, not re-extract full rootfs/kernel from this artifact alone.
No VM, runtime admission, OCI/ISO package, signing or publication.

## Observed hosted gates (immutable source)

- Build-only exact 4cf8462c7df429960d574b6f6052c6576246f058:
  [run 53086209613 / evidence 18380675875](https://github.com/Dantiox/ironcell/actions/runs/53086209613/artifacts/18380675875)
  accepted schema 4 asset construction, exact optimized release markers,
  ext4 init/agent verification and closed small receipt; no guest boot.
- Runtime-only exact 6009e40857517b64cceca684dd305ec0e7bed11e:
  [run 53088415654 / evidence 18380109229](https://github.com/Dantiox/ironcell/actions/runs/53088415654/artifacts/18380109229)
  accepted the same-run separately built schema 4 guest and actual narrow
  lifecycle. The release agent hash matches the earlier build-only gate.
  See [source-pinned runtime evidence and limitations](NUMERIC-ECHO-RELEASE-GUEST.md#source-pinned-hosted-runtime-acceptance).

Neither gate enables host selection, ships a host OCI/ISO, or signs or
publishes a production image. No external full payload rehash is implied.

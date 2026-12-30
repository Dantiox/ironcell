# Correlating a signed OCI candidate with host build evidence (IC-07)

The local host build records an OCI image ID, but the registry assigns a
separate **manifest digest** on publication. An OCI image ID identifies the
image configuration JSON, not the complete registry manifest. Do not equate
these fields, or infer the built source revision from a mutable commit tag.

Before a release candidate is promoted, correlate three independently
obtained inputs on a trusted verification machine:

- the exact raw registry manifest retrieved using the independently selected
  immutable `ghcr.io/dantiox/ironcell@sha256:…` reference;
- a successful `SIGNED-UPDATE-VERIFICATION.json` report from the signed
  candidate verifier (see [signed updates](SIGNED-UPDATES.md)); and
- the `host-build-evidence` artifact directory from the source build run
  (see [build evidence](BUILD_EVIDENCE.md)).

Obtain the expected source commit and registry manifest digest from the
reviewed build/run record, not from either downloaded report or a moving tag.
For example, on a dedicated machine with the existing public verification
tooling and trusted checkout:

```bash
set -euo pipefail
[[ "$REVIEWED_SOURCE_COMMIT" =~ ^[0-9a-f]{40}$ ]]
[[ "$REVIEWED_REGISTRY_DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]]
ref="ghcr.io/dantiox/ironcell@$REVIEWED_REGISTRY_DIGEST"
# Read exact bytes by digest. This inspection alone is not signature verification.
skopeo inspect --tls-verify=true --raw "docker://$ref" > manifest.json
python3 -B scripts/verify-signed-update.py -- "$REVIEWED_REGISTRY_DIGEST" \
  > SIGNED-UPDATE-VERIFICATION.json
python3 -B scripts/correlate-update-candidate.py \
  --commit "$REVIEWED_SOURCE_COMMIT" --digest "$REVIEWED_REGISTRY_DIGEST" \
  --manifest manifest.json \
  --signature-report SIGNED-UPDATE-VERIFICATION.json \
  --host-evidence host-build-evidence \
  > BUILD-CANDIDATE-CORRELATION.json
```

The correlation checker is offline. It validates the exact manifest SHA-256,
single-image media type/descriptor bounds, the strict signed report schema
(including repository, digest, configuration digest, platform, verification
kind and SHA-256 of shipped public key), and existing canonical host build
observation, RPM inventory and evidence checksum manifest. It then requires
the verified registry manifest's config digest to equal the build's recorded
local image ID. If this relationship differs (e.g. configuration conversion
during publication), reject rather than infer an identity mapping. A different
manifest digest remains distinguishable even if two manifests share a config.

The JSON output names the strictly compared commit/digests and SHA-256 of
both evidence inputs. It is an **unsigned consistency record**. The signed
verifier checks the image's repository signature only, not the report's
publisher or a source-build attestation. This correlation does not reverify
the image signature offline, authenticate the CI reports, prove that all
manifest layers were built from claimed source, show what the host actually
booted, or validate vulnerability/licensing policy. It assumes all reports
are collected from trusted runs and files remain under the verifier's local
control. An attacker able to replace the reports and select all input pins
could forge a consistent result. A cryptographically signed provenance
statement whose subject is the exact registry digest, separately verified
builder identity, full SBOM, policy evaluation, and installed update/rollback
acceptance remain independent gates.

Offline adversarial and CLI test:

```bash
python3 -B scripts/test-correlate-update-candidate.py
```

No registry write, package promotion, signing key access, installed-host
mutation or CI workflow execution is performed by the correlation checker.

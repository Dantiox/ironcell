# Held signed Skopeo staging for the Memos fixture

A future exclusive hosted first-attempt build job invokes
bash scripts/ci-prepare-memos-skopeo.sh as its nonroot runner after the
ordinary schema-1 guest build. The helper requires the exact feature
repository/ref, workflow ref and SHA, run/attempt, clean tracked source,
canonical workspace/runner temp, MEMOS_OBJECT_BINDING_ONLY=true,
EXPECTED_MEMOS_SOURCE and all ten competing flags explicitly false.
No ordinary or production job is routed to it.

Reuse the previously accepted numeric Echo signed Fedora package
verification pipeline, without its image pull: inspect the already built
exact local Fedora45 guest builder by immutable ID, use only
network-none/pull-never/read-only disposable container invocations, and
match its sorted RPM inventory byte-for-byte to the ordinary bundle
inventory. Verify the exact packaged Fedora45 primary public key using
its pinned 1672-byte SHA and sole fingerprint. Verify the exact fixed
Skopeo RPM SHA/size, then use an isolated temporary RPM database inside
that identical builder to check the exact signer fingerprint, signed
header and payload SHA256, NEVRA and signed executable member digest
and permissions. Extract only ./usr/bin/skopeo to a private file, compare
its independently pinned digest/size, verify actual dependency resolution
in the identical builder without installing a package, and require the
exact full version string. No host RPM database is modified; the
existing read-only disposable builder setup is the runtime prerequisite.

The package URL is one fixed official direct Fedora host path:
https://dl.fedoraproject.org/pub/fedora/linux/updates/45/Everything/x86_64/Packages/s/skopeo-1.25.1-2.fc45.x86_64.rpm
The held downloader deliberately does not follow redirects, uses no
ambient proxy, curlrc or credentials, permits HTTPS only, accepts exact
HTTP200, and bounds response bytes and time. The previous accepted
numeric workflow used a Fedora redirector; this direct URL has not yet
been tested in the held Memos lane. Any mismatch, redirect or missing
package fails rather than falling back to another mirror or unsigned
source.

Private intermediate files and logs stay in a fresh mode0700
RUNNER_TEMP/ironcell-memos-skopeo-work. Only after all actual signer,
header, payload, package, executable, dependencies and version checks
pass, the producer creates fresh mode0700
RUNNER_TEMP/ironcell-memos-skopeo with exactly four files: skopeo,
skopeo.rpm, builder-rpms, SEED-PROVENANCE.json. Each staged copy is
exclusive, single-linked, mode0600, byte-verified and fsynced. The closed
receipt is written last and synced; a partial/failed output is not
repaired or reused. The independent same-run driver selects the receipt
SHA and the preboot consumer rechecks all bytes. A JSON receipt by itself
does not authenticate the RPM or replace the producer's actual signature
verification. No raw log, image contents, credentials or RPM bytes need
be uploaded. No image acquisition, guest mutation, VM, host package
install or production trust change is performed by this component.

Offline tests mock HTTP, use temporary ordinary files for the exact
publication/preboot reader cross-contract, and inspect fixed command
ordering. They do not execute the signed RPM producer, install packages,
fetch the URL or prove future hosted builder compatibility.

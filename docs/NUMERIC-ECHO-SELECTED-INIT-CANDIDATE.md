# Held fixed numeric Echo selected-init candidate

This is a distinct disposable CI-only acceptance proposal after the
successful separate health-only KVM gate. The production-shaped schema3
guest, image/runtime admission, store and host installation are unchanged.
No actual numeric workload run, OCI pull or boot of this fixture has
occurred while preparing this slice.

The sole immutable Docker Hub Http Echo amd64 child is
sha256:2c213d6c05a0f68adfe9c7fe1a78a314e5c4fee783e2ee8592d49f10d0c4513f,
config sha256:04fa556e62bddac2a783622a3cccc35d6d5c599199eecf75b6b4f2bc76c8c825.
Bounded anonymous manifest metadata was independently verified: Docker
schema2, config 3087 bytes, ten distinct gzip layer descriptors totaling
4,625,474 compressed bytes. OCI archive conversion would change the
schema/media type and therefore digest; see the containers/image
maintainer explanation https://github.com/podman-container-tools/skopeo/issues/1692 .
Use fixed dir transport and preserve-digests only; independently hash
manifest, config, compressed blobs and gzip uncompressed diffIDs, reject
undeclared files, symlinks, unknown media types, VOLUME, excessive
expansion or any mismatch. Dir transport has no intrinsic Docker
repository reference; see
https://github.com/containers/image/blob/main/directory/directory_transport.go .
This fixture verifies exact *offline content*, not a manufactured
RepoDigest association or authentication of the image publisher.

The signed fixture tool candidate is Fedora45 x86_64 Skopeo
1:1.25.1-2.fc45, official stable package
https://packages.fedoraproject.org/pkgs/skopeo/skopeo/fedora-45-updates.html .
The fixed public RPM URL returned 200 with Content-Length 8955739 on
metadata-only HEAD; signature verification of actual bytes remains a
required hosted step, not a result of that HEAD. The exact Fedora45
primary key fingerprint is 4F50A6114CD5C6976A7F1179655A4B02F577861E
(https://fedoraproject.org/security/). The verified health-only guest
RPM inventory already includes all declared package dependencies.
Require exact same local builder inventory, sole-key private RPM
database, valid RPM signature/header/payload digest, exact NEVRA and
signed executable hash/mode, then extract solely /usr/bin/skopeo (never
install the RPM). Validate dynamic dependencies and tool version inside
the same disposable exact builder. No global installation or trust
change, no production rootfs package modification, no alternate
version or unsigned fallback.

The manual build.yml route selects exclusively numeric_echo_proof_only
and exact expected_numeric_source. Existing ordinary, build-only and
health-only paths remain unchanged when this flag is false. Wrong
branch, incomplete/dual selection, source mismatch or absent tools
fail before actual KVM. Anonymous fixed image preparation takes place on
the disposable GitHub runner outside the guest; no credential or
network proxy is supplied to the VM. The verified source schema3 disk
is preserved. A private detached clone receives only the distinct debug
fixture agent, signed Skopeo executable and verified directory files,
using exact root-owned metadata, independent extraction/hash checks and
read-only fsck. No mount, no host platform daemon and no changed init.
The guest fixture performs fixed local import and independently hashes
raw local storage manifest/config, then starts the sole fixed no-port
container with exact positive UID/GID and disjoint mapped IDs, zero caps,
NNP, seccomp and pids512. Missing local raw hash or any mismatch denies
the whole test. No registry network fallback or tag-only proof.

Actual direct KVM would require fixed authenticated fixture health,
anonymous/wrong-bearer and prohibited-route denials, exact one-shot
selected-init receipt, no uplink/guard counter and reaped owned VMM.
It does not prove a workload HTTP response, all descendants, universal
user namespace policy, automatic deployment, rootless Podman or signed
release. The bounded result contains only small build/evidence files
and exact typed receipt, source and same-run manifest/tool/seed/clone
hashes, no full payloads or credentials. Clone hash is an observed
hosted value, not externally rehashable from the small artifact.

## Fedora45 packaged key relocation

The first dedicated run on ef667c7 reached the verified schema3 bundle
and stopped at the combined `fedora-key` stage (key read/identity) before the RPM/image fetch. Fedora45's
fedora-gpg-keys 45-1 package now stores the actual key in
/usr/share/pki/rpm-gpg/RPM-GPG-KEY-fedora-45-primary; the legacy /etc
location is only a directory. This is documented by the
[official file inventory](https://packages.fedoraproject.org/pkgs/fedora-repos/fedora-gpg-keys/fedora-45.html)
and [Fedora45 package spec](https://src.fedoraproject.org/rpms/fedora-repos/raw/f45/f/fedora-repos.spec).
Use that exact canonical key in the same pinned local builder, no fallback.
Require 1672 bytes and SHA256
846912c73a910dab32da8ef0c0d68cb89d11ff514f598d2d1dd96d04d58b2425
before checking its full primary fingerprint. The independently obtained
[official public key](https://src.fedoraproject.org/rpms/fedora-repos/raw/f45/f/RPM-GPG-KEY-fedora-45-primary)
matches these constraints and contains one primary key, no subkeys.
RPM signature gates and private sole-key database are unchanged.

## Signed Skopeo executable identity

The corrected 928d1f0 hosted run passed the packaged key and signed RPM
checks, then stopped at the combined fixture-executable stage before
image preparation or KVM. The exact public stable RPM was independently
verified against the sole pinned Fedora45 key in a private temporary RPM
database, extracted without installation, and inspected. RPM
8,955,739 bytes SHA256
d3ed4f5d207fd107a870d74ebe79eec8a2288a30fb4d1e266da678ece885c3fb;
signed /usr/bin/skopeo mode755, 28,201,048 bytes SHA256
0e6ca9bfd1fb368914e1a02f39f9c2a698c5c0d8b2dc37a7953113d27ef633f0.
Its Go build info embeds vcs.revision
849f8f0f9443e56435f4302f81ccadcf6a56da21. The Skopeo
[v1.25.1 version command source](https://github.com/podman-container-tools/skopeo/blob/v1.25.1/cmd/skopeo/main.go)
appends that commit where present, and independent local execution of
the verified public package confirmed the full version text. The prior
bare version expectation could not match even a correct executable.
The hosted exact extraction, executable identity, dependency and
version checks now have distinct closed diagnostic stages; Ubuntu host
cpio extraction method is unchanged, and the actual hosted failing
subcommand was not exposed by the old combined stage. All observed
ELF dependency providers, including shadow-utils-subid/libsubid.so.6,
are present in the prior guest RPM inventory and are still verified in
the exact same builder before use. These are preparation corrections,
not selected-init workload or deployment acceptance.

## Accepted exact disconnected fixture (2027-01-01)

The actual dedicated hosted run
[53082904659](https://github.com/Dantiox/ironcell/actions/runs/53082904659)
on exact source 849f186b50753f7bfe534fe0ae269a8c4040d458,
attempt 1, passed all required stages. The preceding b82127b run had
passed the signed seed and exact VMM but failed before clone at the fixture
binary because Cargo's public debug output had an additional hardlink.
A distinct owner-private, byte-identical single-link staging copy fixed
that preflight without weakening the bounded artifact reader.

The [bounded evidence archive](https://github.com/Dantiox/ironcell/actions/runs/53082904659/artifacts/18379011723)
is 5,401 bytes, SHA-256
cc5e5f5ae9198022c74d1fc3b57de070e088450ae061cf587165cda41e1dd7ea.
Its closed receipt NUMERIC-ECHO-CI.json SHA-256 is
db50b07eeb13c39d53eca599650a951d9ad093c1afeba3607e76f7248d539dbc.
Both receipt and independently verified manifest evidence bind the source,
attempt, exact CH 55.0 pins, signed Fedora Skopeo, and pinned image seed.
The actual VM confirmed outer map counts 131072, child mapping base/count
65536, selected init UID/GID 66536, separate user namespace, all capability
sets zero, no-new-privileges, seccomp filter, pids limit 512, no ports,
empty containers and volumes after removal, no uplink, egress guard,
reaped VMM, unchanged source disk and authenticated replay denial.
Full seed and disk hashes were verified in the hosted test; the small
archive does not contain those payloads.

This fixture acceptance is not the release guest. Its isolated offline
seed, injected debug agent and signed Skopeo are not shipped. The separate
schema4 release gate must demonstrate actual anonymous pinned registry
acquisition and same-object lifecycle in a disposable hosted guest; the
host admission path remains disabled until its own acceptance. No HTTP
availability, blanket rootless/descendant, production signing or universal
container deployment claim follows from this report.

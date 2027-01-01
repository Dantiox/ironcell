# Held private Vikunja feasibility candidate

Vikunja is an independent personal task and project dashboard. The proposed
disposable fixture is not a catalog template, host exposure, installed
acceptance, instance-admin bootstrap, or signed release.

## Exact upstream evidence

Release 2.9.1, [upstream source](https://github.com/go-vikunja/vikunja/tree/69a5f97cf68a876a313444642949f3c3f8d12138).
Public GHCR tag index SHA-256
16a1048ae97df4a591b5f58e7481445c96a1fbc66bf63c0d76533259612f200a;
unique linux/amd64 child
ghcr.io/go-vikunja/vikunja@sha256:9b267e4fa1c8545c95cdd1431168b6eaff8e5227298e4a6d3213b29808136f70;
config SHA-256
e6331f7da8f3aaf681640e2d04544cf768773f81d7756bc92317ae14d0348345.
Actual public small manifest and config bytes were independently hashed;
no image layers were retrieved. Config has USER 1000 (group unspecified),
entrypoint /app/vikunja/vikunja, no command, TCP3456 and no declared VOLUME.
Upstream [installation](https://vikunja.io/docs/installing/) and
[security hardening](https://vikunja.io/docs/security-hardening/) describe
nonroot operation and separately writable database and attachment paths.
The fixture requests explicit UID:GID1000:1000, no extra capabilities or
privilege, isolated 1 CPU/512 MiB and two owner-pinned managed claims
db:/db and files:/app/vikunja/files, guest-only TCP3456 and no host publish.
The image's exact actual ability to write both claims and start with this
identity still requires KVM acceptance.

## First private user and persistence

The fixed API-only fixture uses a loopback PUBLICURL from the disposable
configuration, no browser or publicly reachable URL, SQLite, local files,
mailer disabled, link sharing/CalDAV/public teams disabled. The disposable
daemon uses no TCP management listener and its own InternetOnly configuration.
A separate synthetic routed peer in the owned hosted test topology observes
denial; no port or host forwarding rule is published for the application.
No privileged mount, generic guest exec, external email, or host service is
introduced. A new random fixture user/password is held only in a private
0600 temporary file deleted on completion; no real user data, token or body
is emitted. A fresh login is required after restart.

Source-reviewed API v1 registration returns HTTP200 when enabled and
404 when disabled; login returns JWT, creating private project and task
returns201, multipart attachment field files returns200 and the download
endpoint returns bytes. Test first fresh user and exact project ownership,
task identity and attachment bytes; anonymous requests denied. The free
edition first user is not a globally privileged instance administrator
(the official [CLI](https://vikunja.io/docs/cli/) documents instance admin
as a licensed feature). Do not advertise one-click instance-admin setup.
Signup remains enabled only during the private disposable setup and first
same-cell restart. Delete the workload through the existing API, retain
its same owner/cell/two volumes, obtain a new checked generic plan that
changes only VIKUNJA_SERVICE_ENABLEREGISTRATION to false, apply and
independently verify registration 404 and the same project/task/file
receipts. If the platform rejects this explicit ownership-preserving
configuration change, or the private setup path fails, discard the fixture;
never enable public registration or use generic exec as fallback.
This is feasibility of a controlled private setup, not generic public
provisioning. A later catalog proposal needs an authorized trusted-host
access workflow and proven registration closure before any exposure.

## Held hosted integration plan

The held exclusive mode uses the already registered `build.yml` manual
input `vikunja_private_candidate=true`, with `expected_numeric_source`
equal to the exact reviewed feature-branch commit and all nine other
build-mode booleans false. It calls `kvm.yml` with its distinct
`workflow_call` input, not a 26th manual KVM input. The existing normal KVM
preparation, exact guest asset and 13-timing gates run first, followed by
the private fixture with `IRONCELL_KVM_VIKUNJA_ACCEPTANCE=vikunja-private-v1`
in the hosted disposable runner. The caller and called workflow both
verify exact branch, source and exclusivity before any KVM setup.
The fixed success marker and exact allowlisted failure stages cross the
existing candidate-output gate; no raw app responses, credentials or
candidate logs are uploaded. The ordinary bounded timing evidence remains
separate. No OCI/ISO publication is part of this mode.
The scripts have pure synthetic application response tests and Bash syntax
checks; no live app pull, KVM, host routing, production registration, or
release publication has been performed by this slice.

# Private Vikunja catalog acceptance

Vikunja is an independent personal task and project dashboard. The fixed
private catalog route has passed dedicated disposable hosted KVM acceptance.
This does not verify installed-host acceptance, public exposure,
instance-admin bootstrap, automatic registration closure, universal
rootless operation, or a signed release.

## Exact upstream evidence

Release 2.9.1, [upstream source](https://github.com/go-vikunja/vikunja/tree/69a5f97cf68a876a313444642949f3c3f8d12138).
Public GHCR tag index SHA-256
16a1048ae97df4a591b5f58e7481445c96a1fbc66bf63c0d76533259612f200a;
unique linux/amd64 child
ghcr.io/go-vikunja/vikunja@sha256:9b267e4fa1c8545c95cdd1431168b6eaff8e5227298e4a6d3213b29808136f70;
config SHA-256
e6331f7da8f3aaf681640e2d04544cf768773f81d7756bc92317ae14d0348345.
Actual public small manifest and config bytes were independently hashed;
no image layers were retrieved during that metadata-only observation.
Config has USER 1000 (group unspecified),
entrypoint /app/vikunja/vikunja, no command, TCP3456 and no declared VOLUME.
Upstream [installation](https://vikunja.io/docs/installing/) and
[security hardening](https://vikunja.io/docs/security-hardening/) describe
nonroot operation and separately writable database and attachment paths.
The fixture requests explicit UID:GID1000:1000, no extra capabilities or
privilege, isolated 1 CPU/512 MiB and two owner-pinned managed claims
db:/db and files:/app/vikunja/files, guest-only TCP3456 and no host publish.
The exact generic checked-workload fixture passed [hosted KVM run 53164776886](https://github.com/Dantiox/ironcell/actions/runs/53164776886), including both claims, private first user, retained project/task/attachment data and closed registration. The dedicated catalog route subsequently passed its own exact hosted KVM gate, documented below.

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
This validates a controlled private setup, not generic public provisioning.
The dedicated catalog requires a separately authorized trusted-host
administration path. It does not expose the app, even after closure.

## Hosted acceptance integration

The exclusive mode uses the already registered `build.yml` manual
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
The scripts also have separate synthetic application response tests and
Bash syntax checks. Actual hosted KVM evidence is identified below;
no production registration, installed-host validation or release
publication is implied.


## Private catalog contract (dedicated hosted acceptance passed)

Admin-only POST `/v1/catalog/vikunja/plan` takes exactly a canonical name,
`trusted_host_access_acknowledged:true` and
`private_registration_setup_acknowledged:true`. A separate explicit
`/v1/catalog/vikunja/apply` request adds the reviewed plan_digest. A plan
is create-only for a fresh isolated cell and cannot adopt existing data.
Both routes refuse a node without the configured InternetOnly egress policy;
they do not edit the node configuration or independently attest current
kernel firewall state. Guest-only TCP3456 never creates a host DNAT port.

Registration is **enabled initially**. Only use this advanced private setup
from a separately authorized trusted-host administration path. The catalog
does not create accounts, provide a web proxy, verify that the operator
actually has that access, or make the first personal user a global instance
administrator. No public registration, host exposure or automatic closure
is offered.

A separately tested manual procedure is to verify the retained same owner,
both claims and the exact original fixed configuration before deleting only
the workload, preserve its cell and disks, and obtain a new checked generic
plan for that same owner and cell with the exact same fixed configuration
except VIKUNJA_SERVICE_ENABLEREGISTRATION=false. Review and apply only that
plan, then independently verify signup returns 404, fresh authenticated
access and the existing task/project/attachment data. If ownership, data or
the exact original configuration is uncertain, stop rather than recreate.
The catalog has no closure endpoint and does not attest that an application
registration has been closed. Deleting the cell destroys its local retained
data. Take a verified offline backup before risky data lifecycle changes.

### Dedicated catalog KVM acceptance

The existing exclusive manual mode is reused on the new exact reviewed
source. The earlier hosted feasibility run
[53164776886](https://github.com/Dantiox/ironcell/actions/runs/53164776886)
proved the generic checked request, not the dedicated catalog route.
The extended fixture first proves both dedicated routes reject the
unrestricted node without durable state or publication changes, then
restarts its private daemon under InternetOnly. It verifies anonymous,
Viewer and Operator denial, both required acknowledgements, actor and
plan-domain binding, exact create/apply receipt, and read-only matching of
the server-generated immutable descriptor against the registered request.
Consumed replay and retained-owner catalog admission are denied before
the existing explicit generic same-owner recreation (registration false).
The original application, attachment, persistence, no-DNAT and routed
ingress checks remain mandatory.

Only the distinct singleton success marker
`Vikunja private catalog KVM acceptance completed` with producer exit
zero and all prior normal/timing gates constitutes this new hosted
acceptance. This passed on exact feature source
`3c163f0082bd1e8a04f6ca2fb9bef9468b1d48af` in
[hosted run 53201445716](https://github.com/Dantiox/ironcell/actions/runs/53201445716),
attempt 1, integration job 164749337666. All mandatory ordinary steps,
the dedicated fixture and its summary succeeded; the distinct success
marker and seven ordinary markers were each independently observed once,
and the other 27 of 29 jobs were skipped. The
[13-window timing artifact](https://github.com/Dantiox/ironcell/actions/runs/53201445716/artifacts/18426907888)
was independently verified; ZIP SHA-256
`d27a6da3f9eae4865a07899acf078b3cf8851efd3bfc81be6b69d3ffd78ef1b5`.
These are test results for the exact dedicated catalog API and application
fixture above, not for arbitrary workloads or a physical deployment.

### Russian store integration

The private Vikunja card uses only the dedicated administrator plan/apply
route, with two distinct unchecked acknowledgements, explicit reviewed
digest and separate deployment confirmation. No browse/select/plan
operation starts a workload. InternetOnly must already be configured on
the node; the card cannot change it or offer host publication. It displays
the initial private registration requirement, two fixed retained volumes
and manual same-owner recreation procedure above before confirmation.
The first account is not a guaranteed global administrator. IronCell
does not create accounts, provide SSH/tunnels or close registration.
Registration completion and actual application reachability are not
inferred from a successful checked apply receipt.

The Node fixture validates role, separate acknowledgements, bounded
closed plan/apply receipts, cancellation, stale input and no fallback.
Ordinary disposable browser smoke covers the real policy refusal on
a default unrestricted node, without modifying its network policy.
The dedicated API KVM gate described above has passed. It is not a
positive real-browser deployment of this card: the Node fixture is
synthetic and the ordinary browser smoke covers the refusal path.
No UI-level successful live application setup, account closure,
public exposure, or release publication is claimed.

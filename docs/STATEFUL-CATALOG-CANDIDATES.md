# Stateful catalog acceptance

The first exact pinned Uptime Kuma preset is now implemented through a
dedicated server-enforced fresh-create catalog API. The previously held
candidate passed the actual opt-in KVM application acceptance in
[run 52822454889](https://github.com/Dantiox/ironcell/actions/runs/52822454889)
on commit `44a3302`. This is evidence for that exact app and guest fixture,
not proof of the new dedicated catalog endpoint on KVM or a production
security certification. The dedicated endpoint's own KVM acceptance
remains required. Other stateful applications are not enabled by this result.

## First candidate: Uptime Kuma (slim, non-root)

A useful home-lab status monitor can run without host sockets, browser
automation, external databases or guest-root privileges. Limit this
candidate to ordinary HTTP/TCP monitoring of explicitly approved
laboratory targets and the app's local SQLite storage; never point it
at the IronCell management interface, guest agent, host credentials or
other private administrative services.

| Candidate field | Reviewed value |
|---|---|
| Upstream stable release at review | 2.5.13 (2026-12-01) |
| Published tag | 2.5.13-slim-rootless |
| Linux/amd64 manifest digest | `sha256:095cd15bbd8cb5dee65bdfa52456eabbe0e6b8985341250d6632769b08ba30b2` |
| Multi-platform index digest, informational | `sha256:fcd08ebd043fbd3ab05a5d58d908d64fe72d05afab67aa0616aa7e623c4bd227` |
| Process identity | Image declares `USER node`; upstream documents UID/GID 1000:1000 |
| Application protocol | HTTP/TCP 3001 (not the management API) |
| App data directory | `/app/data` (local SQLite/storage) |
| Dedicated workload request | 1 vCPU / 1024 MiB memory, explicit isolated placement |
| Guest mount | `data:/app/data` |
| Host publication | None by default; manual, separate approved test port only |
| Credentials | None supplied; operator creates its own first app admin account |
| Capabilities | No added capabilities, no privileged mode or host sockets |

Image digest evidence is the upstream publisher's registry metadata, not
an IronCell container attestation, vulnerability assessment or signature
verification. The package size reported by the registry is approximately
177 MB compressed. The version and digest must be reviewed again if the
candidate is revised. We select the architecture-specific manifest
rather than a moving tag or an architecture selected by the registry.

Sources reviewed 2026-12-30:

* [Official stable release list](https://github.com/louislam/uptime-kuma/releases/)
  identifies v2.5.13 as the latest stable release, separate from v3 beta.
* [Publisher's exact amd64 image metadata](https://hub.docker.com/layers/louislam/uptime-kuma/2.5.13-slim-rootless/images/sha256-095cd15bbd8cb5dee65bdfa52456eabbe0e6b8985341250d6632769b08ba30b2)
  distinguishes the manifest/index digests and reports non-root image
  user, service port and image entrypoint.
* [Tagged Dockerfile](https://github.com/louislam/uptime-kuma/blob/2.5.13/docker/dockerfile)
  is the corresponding release build definition.
* [Official container tags / non-root notes](https://github.com/louislam/uptime-kuma/wiki/Docker-Tags)
  document UID/GID 1000 and the omitted embedded MariaDB/Chromium in
  slim variants, as well as rootless limitations.
* [Official installation guide](https://github.com/louislam/uptime-kuma/wiki/%F0%9F%94%A7-How-to-Install)
  documents the application port and local data folder.
* [Podman named volume behavior](https://docs.podman.io/en/v5.6.2/markdown/podman-run.1.html)
  describes initial mount ownership handling for unused, empty local
  named volumes. This evidence does **not** prove first-write behavior
  under IronCell's exact guest image, confinement and `nocopy` policy.

The proposed TOML under
[`config/catalog-candidates/uptime-kuma.toml`](../config/catalog-candidates/uptime-kuma.toml)
is an offline acceptance input, **not an instruction to deploy
on a production node**. The requested explicit non-root UID/GID is
consistent with the publisher's documented user and image configuration.
The memory request is a conservative test starting point, not a measured
minimum or a capacity recommendation. It does not change runtime
permissions or grant ownership privileges.

### Active catalog boundary

The preset is fixed to the reviewed Linux/amd64 image, UID/GID, isolated
placement, 1 vCPU / 1024 MiB request, sensitive workload and one declared
named volume. API callers can choose only a canonical instance name and
optionally one TCP host port targeting container port 3001. Default is
no publication. The app supplies its own first-admin setup; there are no
preset credentials, custom images, commands, environment variables,
capabilities, mount paths or host sockets.

`POST /v1/catalog/uptime-kuma/plan` takes
`{"name":"uptime-kuma","host_port":null}` and returns a read-only checked
registered-state plan. For an eligible new cell it includes an opaque
plan digest. `POST /v1/catalog/uptime-kuma/apply` adds the exact
`plan_digest` to the same request. Both require Operator or Admin
credentials; the daemon binds the canonical preset, actor, registered
state, policy and epoch to a dedicated HMAC domain. A generic stack
digest is not a catalog authorization. The apply route rechecks fresh
creation under the mutation lock, refuses registered or retained cell
reuse and rejects pre-existing/uninspectable target VM, snapshot owner
or runtime socket paths. A stale/conflicting apply returns 409 before
entry execution; uncertain or incomplete outcomes are not retried or
rolled back automatically. Inspect inventory and retained data before
any deliberate manual recovery. Existing owner recreation is supported
only through separate explicit checked stack review/apply, not by the
catalog.

CLI example (a different local credential or API URL must be configured
through the normal authenticated CLI options):
```sh
ironcellctl catalog uptime-kuma uptime-kuma --plan
ironcellctl catalog uptime-kuma uptime-kuma --apply-plan REVIEWED_DIGEST
```
For private test publication, supply the same explicit `--host-port`
on both commands. The first HTTP setup is unauthenticated until the
operator creates an app admin. Do not expose it to an untrusted network.

### Dedicated KVM gate

Use an independently provisioned disposable KVM daemon and isolated test
network, not an installed/user node or an open Internet port.

1. Prove the candidate exact amd64 digest resolves under the guest image
   trust policy, without disabling any signature policy, SELinux,
   capability restriction or no-new-privileges setting. Check that the
   actual guest app runs with non-root identity 1000:1000 and the fixed
   named local volume mounts at the intended path. Do not mount the
   outer host or guest Podman socket.
2. Run a read-only checked plan of the candidate. Verify create-only
   placement, healthy persistence, no maintenance gate and no existing
   logical owner/workload conflict. For the disposable fixture only,
   add one explicit approved test TCP publication to container port
   3001 within the isolated test network, rerun the plan, and apply the
   exact reviewed digest. The real catalog must default publication off
   and provide a separate warning about first-admin setup and plain
   HTTP; test port values are not release defaults.
3. Through an isolated browser or app-specific supported setup client,
   choose local SQLite and initialize a unique test-only app admin
   account. Generate credentials at test runtime and do not log them,
   embed them in the template or send them to unrelated services.
   Assert normal app setup/login succeeds without adding capabilities,
   forcing root, granting a Docker socket or manually changing guest
   data directory mode/owner. If the image or app fails at any step,
   fail the acceptance gate; do not broaden privilege or use a mutable
   replacement image to pass the test.
4. Create a test monitor against an already-approved disposable HTTP
   fixture with a unique marker. Observe the app version and successful
   database write through the app UI/API, not only an HTTP 200 or
   container registration. Never use a host-management endpoint.
5. Stop the cell, start it, and verify login and marker survive. Stop
   safely and test the existing same-cell snapshot/restore path with a
   changed marker; read the restored app state after restart.
6. Admin-delete only the container with its cell surviving. Verify the
   cell remains owner-pinned and unrelated named placement is refused.
   Re-deploy the same logical owner and the same exact pinned app/claim
   in that same cell. The account and unique marker must still be
   present. This specifically distinguishes persistent volume bytes
   from the previous container's writable layer. Tear down the fixture
   cell and test-owned data only after evidence has been recorded.
7. Record the precise daemon/guest digest, app manifest digest, safe
   setup/login result, stop/start and deletion/recreation persistence,
   and snapshot result. No production data, token or account secret
   goes into CI logs. Approval of this exact image and contract is needed before changing app defaults.

The [acceptance source](../scripts/kvm-uptime-kuma-candidate.py)
implements the above sequence using the pinned application's versioned
setup/login and monitor controls. The exact upstream controls were
reviewed in [SetupDatabase.vue](https://github.com/louislam/uptime-kuma/blob/2.5.13/src/pages/SetupDatabase.vue),
[Setup.vue](https://github.com/louislam/uptime-kuma/blob/2.5.13/src/pages/Setup.vue),
[Login.vue](https://github.com/louislam/uptime-kuma/blob/2.5.13/src/components/Login.vue)
and [EditMonitor.vue](https://github.com/louislam/uptime-kuma/blob/2.5.13/src/pages/EditMonitor.vue).
The script requires root on an empty, disposable x86-64 GitHub KVM
runner, explicit opt-in, the existing isolated `client` namespace and
standard state directory/socket; it does not provision these or change
the guest's trust/network policy. The runner must provision Python
Playwright/Chromium and e2fsprogs, and the private peer route must work.
It uses one fixed test-only publication, generated in-memory credentials,
fresh browser contexts, and a private in-namespace HTTP peer. It
requires the actual database inode in an offline stopped-cell snapshot
to be a nonempty regular file owned by UID/GID 1000, as observed by
read-only debugfs. It does not mount or read database contents. The
different-owner check is a read-only checked plan, not an attempted
foreign deployment.

In addition to local synthetic/mock and offline CLI manifest checks,
the held script passed the dedicated manually opted-in KVM
[run 52822454889](https://github.com/Dantiox/ironcell/actions/runs/52822454889)
at exact `44a330202ce71b5bd29288e3176fbb002c9a2f39`. The successful
candidate summary records the pinned amd64 image's first-admin setup,
non-root DB ownership, stop/start and snapshot restore, owner-pinned
workload recreation and disposable teardown. This is the held candidate
fixture, not acceptance of the subsequently added active catalog API/UI
path at `5c9360e`, for which real KVM validation remains pending.
The separate [ordinary KVM timing report](PERFORMANCE.md#subsequent-real-kvm-runs-on-the-same-source-commit)
predates the opted-in fixture within that run and contains no
candidate-specific performance measurement. No installed appliance,
application backup or clean-node recovery has been demonstrated.
The KVM workflow exposes this held fixture only on a manual
workflow_dispatch with stateful_candidate=true. Push and ordinary
manual runs do not invoke it or fetch its image. The opt-in job requires
the GitHub-hosted Ubuntu amd64 runner. On that runner only, a temporary
Python venv installs exact Playwright 1.58.0, pyee 13.0.0, greenlet 3.3.0
and typing-extensions 4.15.0 wheels; no source builds or browser download
are permitted. Playwright launches the runner's already installed
/usr/bin/google-chrome without Chromium sandboxing only inside the
existing disposable isolated client namespace. The native browser
version is logged before any app setup. The protected local daemon Unix
socket uses the disposable daemon bootstrap bearer for the same admin
actor on checked plan and apply; implicit Unix trust stays disabled.
The bearer is read into Python memory from its owner-only file and not
passed to the app/browser, process arguments, or environment. Existing
network and management authentication policies remain unchanged.
The normal KVM timing JSON is written before the fixture and verified
independently, even if the opted-in fixture fails. A successful candidate
summary requires the full fixture and post-cleanup inventory checks.
The shipping store card uses the dedicated catalog API; it never invokes this test fixture. On a disposable failure,
leave state for runner teardown; raw logs and browser output are withheld
for the entire opted-in run. Only fixed stage/result lines are emitted,
never app credentials or raw response payloads.

For a real installation, the first app admin setup must occur
on a private trusted network (or via an independently configured HTTPS
reverse proxy). The app's HTTP port is not a request for access to
IronCell's host administration. If no host publication is chosen, the
catalog must not imply that the operator can reach that app through a
published host port. Use independent app-data backups and be aware
that deleting the dedicated microVM destroys its volume store.

## Second candidate considered, not prepared for deployment: Memos

Memos is attractive for lightweight personal notes. Its
[official Docker documentation](https://usememos.com/docs/deploy/docker)
specifies port 5230, SQLite default, data under `/var/opt/memos`, and
UID/GID 10001:10001. The [26.11.3 release](https://github.com/usememos/memos/releases/tag/26.11.3)
and [versioned entrypoint source](https://github.com/usememos/memos/blob/26.11.3/scripts/entrypoint.sh)
show that the standard root entrypoint performs a recursive ownership
operation and switches to the app user; its non-root path avoids that
branch. Under IronCell, any candidate must explicitly select the
documented non-root identity and prove initialization/first write with
a fresh local named volume, not rely on root/chown allowances.

An exact Linux/amd64 manifest tied to this versioned official tag could
not be independently established in the registry evidence available
during this review; the moving stable tag was not substituted. No
Memos manifest or executable catalog entry is provided. If the
publisher's exact pinned manifest and non-root initialization can be
verified, repeat the same dedicated KVM gate with app-specific
first-account creation, private-note write/read, and deletion/recreate
retention. Its [first-account setup guide](https://usememos.com/docs/getting-started)
also makes private setup particularly important.

Linkding's [official Compose configuration](https://github.com/sissbruecker/linkding/blob/master/docker-compose.yml)
mounts data under `/etc/linkding/data`, which is deliberately outside
the allowed named-volume targets. Do not relax system namespace
validation to add this template.

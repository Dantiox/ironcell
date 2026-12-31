# Trusted host-admin private setup (manual, not an IronCell tunnel)

This is a manual operational path for an **already reviewed and running**
guest-only service. It does not install an application, enable SSH, grant a
new account, change a firewall, or promote the service to host publication.
The dedicated hosted guest-only KVM acceptance proves a trusted host can
reach its private guest while the tested routed peer cannot reach the node
tuple or direct guest destination. Later dedicated Memos hosted acceptance
also proved the exact fixed app protocol over direct trusted-host HTTP.
Neither is a universal ingress guarantee, a test of SSH on an installed
node, or proof that this administrator already has host access.

## Preconditions

- An administrator already has trusted shell/SSH access to this specific
  node, with authorization for local forwarding and a previously verified
  SSH host key. Do not enable SSH, change `sshd_config`, bypass a host-key
  warning, or change node policy to make this example work. If the existing
  connection or forwarding is unavailable, stop.
- Use a trusted operator workstation, trusted browser/profile, and the
  existing trusted node shell. Everyone able to administer the node or use
  the operator workstation is inside this trust boundary. A loopback SSH
  listener is not authenticated separately against other local processes.
  Do not use shared/untrusted workstation environments.
- The service was explicitly reviewed and deployed with
  `publication_scope: "guest_only"`, explicit isolated placement and one
  exact TCP mapping. No public promotion exists. This guide assumes a
  known application and its expected image, owner, cell and mapping, not
  user-supplied arbitrary URLs, ports or host destinations.
- Reserve a short supervised setup window. Stop if cell/workload identity,
  guest address, policy or maintenance status changes. Do not let a
  forwarding session survive workload deletion, stop, daemon/node restart
  or reassignment of a guest IP.

## Inspect without changing the node

From the existing authenticated host-admin shell on the **node**:
```sh
ironcellctl --json metrics
ironcellctl --json container list
ironcellctl --json cell list
ironcellctl --json ports
```

These use the existing protected Unix API by default. Keep the existing
approved authentication method; do not copy credentials into SSH commands.
The equivalent authenticated read routes are `GET /v1/metrics`,
`GET /v1/containers`, `GET /v1/cells` and `GET /v1/ports`. Never disable
remote API TLS verification if using a previously configured remote CLI.

Inspect the returned records together. Do not select the first matching
address, extract an arbitrary destination from text, or assume a cell name
from a prefix.

- Metrics: `persistence_healthy == true` and `maintenance_enabled == false`.
- Containers: exactly one matching `name` with expected immutable `image`,
  `state == "running"`, `publication_scope == "guest_only"`, and an exact
  one-entry `ports` array with protocol `tcp`, expected `host_port` and
  `container_port`. For the fixed advanced Memos descriptor both ports are
  5230. `host_port` here means a **guest-local mapped port**, not an
  externally published node port. Require the exact reviewed volume claims
  if data is involved.
- Cells: select the exact container `cell_name`, check matching cell
  `name`, `kind == "isolated"`, `state == "running"`,
  `container_count == 1`, no pending deployments
  (field absent or empty), present canonical IPv4 `ip_address`,
  positive `pid` and present `process_identity`. For retained data,
  `volume_owner` must be the exact workload name. The canonical private
  owner ledger is enforced by server admission/state validation, not a
  separate public inspection field. The recorded PID and process identity
  are not themselves a fresh independent runtime liveness proof. The
  administrator must also verify current local routing/reachability, below.
- Ports: there must be **no record** (including inactive) with that
  workload name, cell name or `target_ip`. Unrelated public cells may use
  the same numeric host tuple; their rules do not make this guest public.
  The port inventory shows managed intents only, not arbitrary services
  or manually installed forwarding on the node. If uncertain about
  manually changed routes/firewalls or unmanaged exposure, stop.

On the node, manually substitute only the verified guest IP and exact
reviewed guest-local port. The following illustrates the shape using
documentation addresses; it is **not a live-node acceptance test**:
```sh
# Substitute the actual verified IPv4 address, never the API/host address.
guest_ip=192.0.2.10
ip -4 route get "$guest_ip"
# Require the intended local IronCell guest network, not an uplink/default
# route or a different destination. For an already reviewed service use its
# fixed unauthenticated health route only; do not send credentials here.
curl --noproxy '*' --connect-timeout 2 --max-time 5 \
  --silent --show-error --fail --output /dev/null \
  "http://$guest_ip:5230/healthz"
```

The fixed Memos fixture verified its health path in disposable KVM;
confirm the current deployed app contract before use. If the local route,
expected HTTP response, or current inventory is wrong/unavailable, stop. A reachable
HTTP health endpoint does not itself authenticate the app or prove network
denial. An independently tested peer-denial gate is required for the
actual node/policy before treating first-admin setup as private.

## Existing SSH path, supervised and loopback-bound

On the **trusted workstation**, precheck that the local port is unused
and that the existing SSH connection configuration has no additional
forwards. Use the same previously authorized node/login/host-key setup;
substitute its known SSH destination and the verified guest IP. Do not
substitute a server URL, accept a new SSH key blindly or request remote
forwarding. For the reviewed fixed Memos guest-local 5230:
```sh
ssh -N -T -o StrictHostKeyChecking=yes -o ExitOnForwardFailure=yes \
  -o ControlMaster=no -o ControlPath=none -o ForwardAgent=no \
  -o ForwardX11=no -o GatewayPorts=no \
  -L 127.0.0.1:15230:192.0.2.10:5230 <existing-trusted-node>
```

Here `192.0.2.10` is a documentation placeholder for the verified guest
address and `<existing-trusted-node>` is a placeholder for the already
authorized SSH destination, not a shell redirection. This example does not
create a management API route, arbitrary TCP tunnel feature, proxy or
additional guest privileges. OpenSSH's `ExitOnForwardFailure` confirms
creation of the forwarding listener, not ongoing guest reachability.
Before opening the browser, verify the local listener is only
`127.0.0.1:15230` (for example inspect local `ss -ltn`), not
`0.0.0.0`, a workstation LAN address, or a wildcard IPv6 listener.
If the current connection creates unexpected additional forwards or
listeners, terminate it immediately.

Only open `http://127.0.0.1:15230` in the trusted local browser, never the
management/admin HTTPS origin or the node's external address. Make sure a
browser/system proxy is not intercepting localhost. SSH encrypts the
workstation-to-node leg; the exact node-to-guest HTTP leg is not
application TLS. This is not suitable for untrusted host/workstation
administrators. Do not send management bearer tokens, API keys, or other
credentials to the application. The operator creates any app-local account
explicitly in the application, using app-specific credentials; IronCell
does not generate, collect, log or store them for this manual procedure.

## Finish, or abort if identity changes

Use only the application-specific reviewed setup steps. Do not assume a
success page proves anonymous registration disabled. Verify the app's
explicit administrator role, disable further self-signup using its own
supported administrative control, and verify a fresh anonymous second
account attempt is rejected with synthetic data if the reviewed app
workflow permits. Missing proof means setup is not confirmed complete;
the workload stays guest-only, with no public fallback or automatic retry.

Close the application tab, terminate the foreground SSH process (Ctrl-C),
and verify the loopback forwarding listener is gone. Recheck the exact
container/cell/managed port inventory. Do not stop or delete unrelated
workloads, change policy, or retain an unattended tunnel. If app setup
fails, close the forwarding session; the guest remains guest-only.

This is conventional SSH under the existing host-admin trust boundary,
not IronCell node-role authorization or an actor-bound setup session.
IronCell cannot attribute app requests to a scoped management actor,
audit forwarded payloads, revoke that SSH tunnel on credential expiry,
maintenance or workload stop, or prevent a still-open raw SSH forward
from reaching a later reused IP. The manual supervision and timely
termination requirements are essential. Do not advertise this as an
Operator-only feature or offer it to users with only IronCell API roles.

## Memos advanced catalog evidence and limits

The reviewed immutable Memos 26.11.3 advanced catalog route has dedicated
disposable hosted KVM evidence, not installed-node or production
acceptance. This manual guide is not approval to deploy it on a user host.
The exact runs and their scopes are recorded in
[MEMOS-PRIVATE-CATALOG-API.md](MEMOS-PRIVATE-CATALOG-API.md) and
[Private catalog bootstrap design](PRIVATE-CATALOG-BOOTSTRAP-DESIGN.md):

- [53041809470](https://github.com/Dantiox/ironcell/actions/runs/53041809470),
  source `d625cdd`: fixed numeric nonroot request, managed volume,
  guest-only TCP5230 health, stopped SQLite inode UID/GID 10001:10001,
  and same-cell restart health, with tested peer denial.
- [53044311317](https://github.com/Dantiox/ironcell/actions/runs/53044311317),
  source `b7c9e121`: generic checked deployment and direct trusted-host
  HTTP fixture, synthetic first administrator and signup disable,
  anonymous registration/read denial, authenticated memo and attachment
  bytes after restart and explicit same-owner volume recovery.
- [53047730128](https://github.com/Dantiox/ironcell/actions/runs/53047730128),
  source `70bef0d`: actual Admin-only Memos catalog plan/apply, reviewed
  acknowledgement and request receipt, replay and retained-owner denial,
  with the same direct HTTP app lifecycle and private packet-path checks.

Each strict hosted gate completed with one success marker and no failure
marker. The fixed descriptor requests numeric UID:GID 10001:10001 and no
added caps; the stopped DB inode proof is not an independent kernel
process identity/capability/NNP/seccomp measurement or rootless Podman
claim. The combined disposable Brave/Chromium admin fixture tested UI/API
interaction, not a live Memos app or successful browser-based signup.
The actual app fixture used synthetic app-only credentials from direct
trusted-host HTTP, not an SSH tunnel or management-origin browser.

Before using this manual guide, the particular administrator must already
have authorized trusted host shell/SSH access and verify the actual node
inventory, local forwarding, network boundary and app setup themselves.
The catalog acknowledgement does not verify or grant access. No built-in
setup tunnel, Operator-scoped session, automatic app account, universal
ingress/egress guarantee, backup restoration, external identity/S3,
disk quota or public promotion is established. Installed-host behavior
and production signed release are not certified by these tests.

An eventual built-in setup transport is a separate security feature:
fixed typed catalog target, no management-origin app JavaScript, no
arbitrary destinations, short actor-bound session and revocation before
lifecycle effects, bounded protocol and no app or management secret
logging. Do not implement a generic forwarding facility as a shortcut.

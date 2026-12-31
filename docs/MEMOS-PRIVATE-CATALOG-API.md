# Held advanced private Memos catalog API

This held implementation is conditional on successful dedicated Memos
phase-two KVM acceptance and independent integration review. It does not
create a management-to-guest setup tunnel, proxy, SSH facility, onboarding
account, application credential, public listener or browser URL. It is
for administrators who already have separately authorized access to the
trusted host. The request acknowledges that prerequisite; it does not
verify or grant that access. A user with only a management API credential
must not install this preset expecting a usable setup path.

## Fixed server-generated descriptor

Both routes require Admin authorization and a strict JSON body. There is
no read/list endpoint, registry lookup, automatic retry or fallback to a
generic deployment. The exact immutable image is
`docker.io/neosmemo/memos@sha256:5466b9cc0b652b7f93bba3a3e5f4d77fd8552420c6e98ea07508a04d4bcef86a`,
with Linux/amd64 config expected by the dedicated fixture
`sha256:a950c1e80f4f9df9baf7f65a21590b076bab594045b588e2b92aea8e155a3eb3`.
Image pinning is not independent publisher authentication. It requests
numeric UID/GID 10001:10001, non-root numeric identity, one vCPU, 512 MiB,
dedicated isolated standard cell, sensitive placement, exactly one
owner-scoped named `data:/var/opt/memos` volume, no added capabilities or
caller-supplied command/environment/device/volume/identity overrides, and
fixed flags:

- `--data=/var/opt/memos`
- `--driver=sqlite`
- `--port=5230`
- `--trusted-proxies=none`
- `--config-apply=off`

The sole TCP5230 mapping is `guest_only`: a listener within that dedicated
guest, reachable from the trusted host subject to its network policy.
There is no node DNAT or host publication, no optional port, no promotion
or cross-owner adoption. Node-wide egress policy is unchanged. The fixed
workload request is not a new measured kernel privilege profile.

## Two-step contract

`POST /v1/catalog/memos/plan`

```json
{"name":"memos-private","trusted_host_access_acknowledged":true}
```

This is read-only. The ordinary `live_registered_preview` response uses
the existing checked stack schema. Review exactly one `create` entry,
`creates_cell:true`, its proposed isolated cell, and the 64-lowercase-hex
`plan_digest`. A conflict, pending or existing name, retained cell, disk,
snapshot or socket, maintenance, or unhealthy persistence never gives an
applicable create-only receipt. No host paths, ports, credentials or setup
URLs should be inferred from this plan.

`POST /v1/catalog/memos/apply`

```json
{"name":"memos-private","trusted_host_access_acknowledged":true,"plan_digest":"<reviewed exact digest>"}
```

The digest is bound to the dedicated Memos domain, actor, exact generated
workload and current registered state/epoch. The mutation lock revalidates
credentials and conditions; apply is create-only and refuses stale,
foreign, consumed, mismatched or retained plans before any entry is
attempted. Unknown, omitted, false or invalid acknowledgement and unknown
request fields are rejected. Both responses (including errors) use
`Cache-Control: no-store`. Existing generic manual API behavior and
authorization are unchanged; these are Admin-only **catalog** routes,
not an assertion that arbitrary images cannot be manually deployed by an
operator under the ordinary policy.

Only a `checked_registered_apply` receipt with `complete:true`, exactly
one `created` action and `registered_state:running` confirms creation.
A failed or uncertain entry does not trigger rollback/retry. Maintenance
or unavailable persistence refuses mutation; conflict requires a new
explicit plan. Catalog never recreates retained data: existing same-owner
manual recovery remains a separate explicit workflow. App first-admin
setup and disabling signup must be completed through the administrator's
already-authorized trusted-host access, never through an automatically
exposed guest or a management token. No credential is created by the
catalog.

# Public image discovery (Docker Hub only)

The two authenticated, read-only routes `GET /v1/catalog/public/search?q=nginx&page=1`
and `GET /v1/catalog/public/resolve?repository=library/nginx&tag=alpine`
discover anonymous public repository/tag metadata. They are separate from the
reviewed, curated catalog. They never pull, deploy, reserve or mutate workloads,
and no result is an IronCell runtime, publisher-signature, vulnerability,
licensing or release guarantee. Docker Hub's official badge is an upstream claim,
not an IronCell approval.

Search uses Docker Hub's currently available global search JSON endpoint;
that HTTP route is not listed in Docker's current Hub API 2-beta reference.
Discovery may become unavailable if the provider changes it. The exact tag
lookup uses the [documented Hub tag API](https://docs.docker.com/reference/api/hub/latest/operations/GetRepositoryTag/).
No universal OCI global catalog is assumed: the OCI Distribution specification
standardizes tag listing of a known repository, not global text search over
unrelated registries. No fallback to another registry, legacy search API or
an arbitrary URL is performed.

Search is limited to 20 results per page and five pages. Tag lookup supports
exactly one active Linux/amd64 manifest with no extra platform variant.
It returns the reported child digest and canonical `docker.io/NAMESPACE/REPOSITORY@sha256:...`
reference, not the mutable tag or multi-platform index digest. The digest is
from provider metadata only: IronCell has not fetched or independently hashed
the manifest bytes, its layers, or verified a publisher signature.
Each resolution also returns a five-minute opaque, actor-bound node resolution
ticket. It binds the exact canonical repository, tag and reported digest; it
is issued after shared cache reads, never cached or logged, and is invalidated
when the daemon restarts. It is not a bearer credential or publisher signature.
Normal guest registry trust and workload admission still apply. The
ticket is ephemeral and scoped to the currently authenticated actor;
copying a reference must not copy this ticket.

Requests use only `hub.docker.com:443` with OS CA validation and the
hostname verified through TLS. No caller-supplied host, bearer, cookie,
credentials, proxy settings, redirects or provider links are accepted.
The transport rejects local/private/non-global addresses and uses only vetted
IPv4 addresses; IPv6-only nodes may see an unavailable result. The public
metadata response is tightly bounded (128 KiB including headers), with an
8-second total timeout, up to 2 concurrent requests, 30 upstream requests
per rolling minute, and an in-memory cache of at most 32 positive receipts
with a 60-second lifetime. The HTTPS API response always has `Cache-Control:
no-store`, including cache hits. Each receipt records its original observation
time. These are best-effort public metadata lookups, not an installed node
readiness check.

The search or selected repository/tag necessarily reaches Docker Hub from the
node's network. Search only for public image names; never enter credentials or
private infrastructure information. The daemon sends no IronCell management
bearer or configured registry credentials. This feature is independent of
the existing curated preset and no automatic deployment is performed.



## Checked installation of an exact public image

This is a distinct, generic public-image path, not a curated application
template. It does not claim that a discovered image can actually run,
that setup is complete, or that its image is trusted. The safer fixed
default uses UID:GID 1000:1000, one vCPU, 512 MiB RAM, a new dedicated
isolated sensitive cell, and no added Linux capabilities, default host
publication, managed named-volume claims, environment overrides, command
overrides, secrets, host sockets or devices. The public install gate separately verifies exact OCI image metadata and refuses
image-declared `Config.Volumes` and uninspectable configurations. This is not a
guarantee of a mount-free or stateless container, runtime compatibility,
data retention, ownership model, or backup/recovery.
Treat application data as unprotected until separately reviewed and
independently backed up.

An Operator or Admin may explicitly preview a fresh install using the
v2 install ticket returned by successful immutable metadata inspection of
their own resolved tag. For example, the
request to POST /v1/catalog/public/plan has this shape (placeholder
digest/ticket cannot authorize an actual request):

```json
{
  "repository": "library/busybox",
  "tag": "1.36.1",
  "manifest_digest": "sha256:<exact-64-lowercase-hex>",
  "resolution_ticket": "<opaque-v2-install-ticket>",
  "name": "my-busybox",
  "user_mode": "non_root_default",
  "port": null,
  "publish_acknowledged": false
}
```

The only optional privilege compatibility mode is
"user_mode":"image_user_acknowledged": this respects the image's
configured USER, which **may be UID 0**, unlike the default numeric
override. It still grants no additional capabilities. Never infer that
an arbitrary image's USER is safe, or automatically broaden privileges
on failure. The optional port is exactly one TCP pair, e.g.
{"host_port":18080,"container_port":8080,"protocol":"tcp"}, together
with "publish_acknowledged":true. Review the actual app first: the
service could expose unauthenticated setup or sensitive data. Use a
trusted private network; the catalog does not configure app
authentication or TLS. No port is published by default. An application
requiring different resources, credentials, command arguments, managed
named volumes or capabilities must use a separate explicitly reviewed manual flow.

Review the returned single-entry registered-state plan and confirm the
deployment separately. POST /v1/catalog/public/apply accepts the
same exact descriptor plus the returned plan_digest. Both endpoints
verify the actor-bound v2 install ticket locally; neither performs a second
tag resolution, substitutes a moving tag, or sends a ticket to Docker
Hub or the guest. The only image reference constructed for deployment
is docker.io/NAMESPACE/REPOSITORY@sha256:.... The guest may need to
retrieve that exact image through its ordinary configured registry policy.

Apply rechecks the exact actor, request, ticket, policy, registered
state and mutation epoch under the node mutation lock. A generic stack
or curated catalog digest is not a public-install authorization. Only
a new isolated cell and workload are allowed; existing, pending,
retained, or uninspectable target disk/snapshot/socket paths are refused.
An expired or mismatched ticket, stale plan, or conflict is rejected
before any entry executes. Resolve and inspect explicitly again and review a new
plan; no automatic retry, privilege escalation, rollback, or legacy
deployment fallback occurs. A partial/uncertain result requires
inventory inspection before attempting further work. The registered
running receipt is not an application health or network availability test.

The local API/core tests prove the fixed request and denial behavior;
real KVM validation of an exact public install must still pass on the
target guest/runtime build before making any runtime compatibility claim.

## Optional live metadata probe

Normal tests are deterministic and never contact Docker Hub. To explicitly
verify anonymous DNS, TLS with system trust, bounded HTTP framing and the
same typed search/child-digest projection against Docker Hub, run this
ignored test on a development or disposable CI machine:

```sh
cargo test --locked -p ironcelld live_anonymous_public_hub_metadata -- --ignored
```

It performs only two fixed public metadata GET requests (nginx search and
the nginx:alpine tag); it starts no daemon, sends no account credentials,
downloads no image layers, and deploys nothing. A provider outage, schema
change or rate limit can make the opt-in test fail; it is deliberately not
part of ordinary CI or installed-node readiness.

### Optional real public installation acceptance

The separate workflow_dispatch flag public_catalog_candidate=true runs
only after normal disposable KVM verification and its independent timing
artifact. Do not select it together with the Uptime Kuma candidate.
It uses one fixed public image not part of the curated catalog:

- repository: hashicorp/http-echo; tag: 1.0.0
- Linux/amd64 child manifest: sha256:2c213d6c05a0f68adfe9c7fe1a78a314e5c4fee783e2ee8592d49f10d0c4513f
- publisher's [Docker Hub layer metadata](https://hub.docker.com/layers/hashicorp/http-echo/1.0.0/images/sha256-2c213d6c05a0f68adfe9c7fe1a78a314e5c4fee783e2ee8592d49f10d0c4513f)
  distinguishes that child from its multi-platform index.
- the [tagged Dockerfile](https://github.com/hashicorp/http-echo/blob/v1.0.0/Dockerfile)
  uses a distroless nonroot base, a fixed entrypoint, and an image-defined
  default response text. The application-specific Dockerfile contains
  no VOLUME declaration or host mount. This is upstream source evidence,
  not a live check for inherited/anonymous image volumes.
- the [tagged application source](https://github.com/hashicorp/http-echo/blob/v1.0.0/main.go)
  documents the high TCP service port 5678 and deterministic root/health
  responses. No command, secret, override or added capability is needed.

The fixture uses an authenticated IronCell operator request to the actual
public resolver; Docker Hub itself is accessed anonymously by the normal
daemon. It requires the returned exact reviewed digest and registry-
reported-unverified evidence, and fails closed if metadata is absent,
different, ambiguous, or the provider is unavailable. It never substitutes
a synthetic ticket, alternate image/tag, pre-pull or weakened policy. It then
performs the actual metadata inspection, requiring exact config digest
`sha256:04fa556e62bddac2a783622a3cccc35d6d5c599199eecf75b6b4f2bc76c8c825`,
verified manifest/config bytes and no declared image volumes. It refuses v1
lookup-only, foreign-actor and altered config-bound tickets before effects.

The fixture previews no publication, then a different explicitly approved
private test TCP mapping on 23002:5678. It verifies foreign actor,
different descriptor and consumed plan rejection without persisted state changes,
applies the exact one checked creation, observes registered isolated state
and real HTTP/health through the isolated peer, and removes only its own
test workload/cell/port/temporary operator credential. The fixed default
numeric UID/GID and zero capability request are validated by the policy
entrypoint; the separate mandatory capability fixture measures actual
process capability masks. Docker Hub bearer credentials are not used; the
IronCell bootstrap and issued operator bearer/ticket remain only in
fixture process memory. Raw candidate diagnostics are withheld on failure.
A successful optional run would prove only this exact image and runtime
fixture; it is not an installed ISO, signed image or general compatibility
certificate. Ordinary CI executes offline contract tests and does not
contact the public metadata API or deploy this candidate.

### Immutable metadata gate for public install

Discovery and copy-reference remain metadata-only. Before a **new generic public**
install, explicitly POST `/v1/catalog/public/inspect` as the same authenticated
actor with `repository`, `tag`, `manifest_digest` and the v1
`resolution_ticket` from resolve. The read-only endpoint contacts Docker Hub
anonymously by exact digest (not mutable tag), retrieves the manifest and image
config only, and independently checks the raw SHA-256 digest of both, config
descriptor byte length, Linux/amd64, and image manifest/descriptor structure.
No layers are fetched and no image is run. Ambiguous, unsupported, unavailable,
or corrupted metadata fails closed. Requests are bounded and share discovery's
upstream concurrency/rate limits. Registry authorization is scoped anonymous
pull only; a single registry config redirect to the documented
`production.cloudfront.docker.com` HTTPS origin may be followed without bearer.
Other CDN origins, redirects, proxy or custom CA configuration are unsupported.

The successful response reports `registry`, `repository`, `tag`, `platform`,
`manifest_digest`, `config_digest`, `verification: "metadata_digest_verified"`,
`volumes: "none_declared" | "declared"` and `install_ticket` (string or null).
An absent, null, or empty image config `Volumes` map permits a new install;
a declared volume returns a null ticket, and malformed/uninspectable metadata
returns a fixed error. This deliberately does not claim that runtime mounts
are absent, nor that an image is safe, scanned, publisher-signed, or supported.
No raw config, registry token, redirect URL, environment or label values are
returned.

Plan/apply must now use the v2 `install_ticket` as their existing
`resolution_ticket` field. The original v1 ticket remains valid only for
inspection and cannot authorize install. The v2 ticket binds the actor, exact
repository/tag/manifest/config digests and volume policy, expires no later than
the original resolve receipt, and cannot survive daemon restart. Keep it
in memory only. On 409, explicitly resolve and inspect again before reviewing a
new plan; never retry an apply automatically. Manual, curated and recovery
paths retain their separate policy; the gate does not retrofit running workloads.

Offline parser/redirect/ticket tests run in ordinary unit suites. An optional
metadata-only network probe is
`cargo test -p ironcell-client live_http_echo_config -- --ignored`; it checks
the existing pinned HTTP Echo linux/amd64 manifest and config without pulling
layers or launching a container. Actual workload deployment still requires the
separate opt-in KVM acceptance.

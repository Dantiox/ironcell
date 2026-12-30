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
Each resolution also returns a five-minute opaque, actor-bound node resolution\nticket. It binds the exact canonical repository, tag and reported digest; it\nis issued after shared cache reads, never cached or logged, and is invalidated\nwhen the daemon restarts. It is not a bearer credential or publisher signature.\nUse an explicitly reviewed workload flow for an eventual deployment; normal
guest registry trust and workload admission still apply.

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


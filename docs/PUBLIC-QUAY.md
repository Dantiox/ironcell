# Public Quay image reference lookup (copy-only)

The authenticated read-only endpoint

```text
GET /v1/catalog/quay/resolve?repository=prometheus/prometheus&tag=v3.5.0
```

accepts a known public Quay repository and explicit tag, not a URL or
global search query. This provider is deliberately separate from Docker
Hub search/install and the curated catalog. It provides only a copyable
pinned reference; no resolution ticket, plan/apply route or implicit
fallback is available. It cannot pull, deploy or reserve workloads.

The fixed `quay.io:443` HTTPS origin uses the OS CA bundle and verified
hostname, resolves only public unicast IPv4 destinations and connects to
a vetted address. Requests never include registry or management
credentials, proxy settings, arbitrary hosts or redirect targets. Known
repository names use two canonical lowercase segments and OCI-style tags.
A private, unavailable or unsupported repository fails closed.

The resolver reads only the two OCI Distribution manifest metadata
documents from the fixed repository (initial tag and selected child).
It verifies the parent bytes against the SHA-256 registry digest,
requires a supported image index or manifest list with exactly one
Linux/amd64 image descriptor without extra platform requirements, then
retrieves the child by exact digest. The child bytes must match the
descriptor's SHA-256, byte size and media type, and the registry digest.
Both documents must have schema version 2 and valid image media types;
unsupported artifacts, foreign descriptor URLs, embedded data,
ambiguous architecture descriptors, nested indexes, or malformed
manifests are rejected. A single manifest supplied directly by a tag is
not accepted because the manifest alone lacks reliable platform evidence
without retrieving its referenced config blob.

The receipt contains `registry`, `source`, `repository`, `tag`,
`platform`, `index_digest`, `manifest_digest`, `manifest_bytes`,
`manifest_media_type`, `image_reference`, `verification` and
`observed_at`. Verification value:
`manifest_bytes_verified_publisher_unverified`.

That means the fetched manifest bytes match their content-addressed
hashes, and the platform is declared in the verified index. It does
**not** constitute publisher authentication, a signature, verification
of image layer/config bytes, vulnerability/licensing review, or evidence
that the app runs safely on IronCell. No config blob or image layer is
accessed by this lookup.

Each lookup is limited to 8 seconds total, 128 KiB per response including
headers and transfer framing, 64 index descriptors and 256 declared
layers. This Quay provider has its own global limit of 15 lookups per
rolling minute (at most 30 registry GETs), 2 concurrent lookups, and a
32-entry positive in-memory cache with a 60-second lifetime. Every API
response uses no-store; cache hits retain the original observation time.
Only a public repository/tag is sent to Quay. No raw upstream error or
metadata links are returned.

[OCI Distribution Specification](https://github.com/opencontainers/distribution-spec/blob/main/spec.md)
defines known repository/tag manifest requests, not a universal global
catalog. Quay has a separate [provider search API](https://docs.redhat.com/en/documentation/red_hat_quay/3.14/html/red_hat_quay_api_reference/search);
global cross-registry search is not part of this feature. Quay-specific\nrepository search is described below.

Normal deterministic tests never contact Quay. To run the optional
public anonymous metadata probe on a development or disposable CI
machine:

```sh
cargo test --locked -p ironcelld live_anonymous_quay_manifest_metadata -- --ignored
```

It requests only the public Prometheus v3.5.0 index and its Linux/amd64
child manifest, verifies the same byte/descriptor constraints, starts
no daemon and performs no image pull. It is not part of mandatory CI.


## Public repository candidate search

The authenticated Viewer-or-higher endpoint
GET /v1/catalog/quay/search?q=prometheus&page=1 queries only the fixed,
documented Quay public repository search endpoint. It uses normalized
ASCII literal query terms (2–64 characters), pages 1–5, and the provider's
reported bounded page size (at most ten). A changed provider page shape or
oversized response fails closed. It never follows a provider link,
searches another registry, fetches repository details or resolves tags
automatically.

The response contains registry=quay.io, source=quay_repository_search,
query, page, has_more, results, verification, and observed_at. Each result
contains only a canonical repository name, kind=repository, is_public=true
and a bounded plain-text description (no raw markup, href, avatar or
provider token). Search reports public repository candidates:
verification=public_repository_candidates_unverified. Quay search results
may refer to artifacts or unsupported tags, not necessarily deployable
Linux images. Only a separate, explicit tag lookup invokes the existing
manifest byte check. Search itself does not return a digest, pinned image
reference, resolution ticket or install action.

The search feature uses independent bounds: at most ten admitted upstream
search requests per rolling minute, one concurrent search, an eight-second
deadline and 128 KiB HTTP response cap. At most sixteen positive search
receipts are cached for sixty seconds, retaining the original observation
time. Search uses the same fixed public Quay HTTPS origin with the OS CA
store, vetted public IPv4 destinations, no credentials or redirects, and
no-store API responses. No N+1 per-repository detail requests are made.

To explicitly probe provider search metadata (ordinary CI does not do
so), run:

    cargo test --locked -p ironcelld live_anonymous_quay_repository_search -- --ignored

This requests one fixed public Prometheus repository search page without
starting a daemon, reading credentials, pulling a manifest or deploying
anything.

### Held exact config transport (no API or install activation)

The client includes separate `public_quay::inspect_exact(repository, digest)`
and `public_ghcr::inspect_exact(repository, digest)` metadata-only operations.
They accept only canonical repository names and immutable manifest digests,
not URLs, and return a small `VerifiedConfig` observation (config digest,
byte count, declared-volume boolean). The caller must establish the parent
index-to-child platform proof, actor and provider binding, install policy,
and admission/rate limits separately. No routes or deployment behavior are
changed by this transport.

The exact child manifest's config descriptor must be a supported Docker
or OCI image config, bounded to 128 KiB, with no external URL or embedded
data. Raw config content must exactly match descriptor length and SHA-256,
and declare Linux/amd64 with no incompatible platform variant. The runtime
config must be an object; malformed or ambiguous volume declarations and
case-folded aliases of security-relevant JSON fields are refused. A declared
volume is only an observation; absence of a declaration does not prove that
an application is stateless or safe.

Only one absolute HTTPS redirect is allowed for config descriptor GETs,
never for manifests, tokens, or arbitrary URLs. Documented Quay destinations
are `cdn.quay.io` and `cdn01.quay.io` through `cdn06.quay.io`; the GHCR
destination is `pkg-containers.githubusercontent.com`. A separate direct,
public-IP-checked TLS connection sends no registry Authorization, cookies,
or caller credentials to the CDN. No second redirect; no signed URLs,
anonymous tokens or raw image config in output, storage, or logs. Unknown
destinations or framing fail closed. Sources:
[Red Hat registry CDN guidance](https://access.redhat.com/kb/7084334),
[GitHub package domains](https://docs.github.com/en/actions/reference/runners/self-hosted-runners#accessible-domains-by-function),
[OCI Distribution Specification](https://github.com/opencontainers/distribution-spec/blob/main/spec.md).

The ignored opt-in test
`cargo test --locked -p ironcell-client live_exact_quay_ghcr_config_metadata -- --ignored --nocapture`
uses upstream NGINX unprivileged 1.28.0-alpine, a previously independently
resolved Linux/amd64 child digest on each registry
(`sha256:a6bd0e0995ab4723fb65068665f8016decb67dc6a6a32eddc415c7d1229cada6`).
It reads only the exact manifest and config, no image layers; it requires
public registry/CDN access and may later fail if the digest is removed.
Matching digests across providers do not authorize a provider alias; they
are not signature or runtime acceptance evidence.

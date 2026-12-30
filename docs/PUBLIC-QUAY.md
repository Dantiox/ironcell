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
global search is not part of this narrow feature.

Normal deterministic tests never contact Quay. To run the optional
public anonymous metadata probe on a development or disposable CI
machine:

```sh
cargo test --locked -p ironcelld live_anonymous_quay_manifest_metadata -- --ignored
```

It requests only the public Prometheus v3.5.0 index and its Linux/amd64
child manifest, verifies the same byte/descriptor constraints, starts
no daemon and performs no image pull. It is not part of mandatory CI.


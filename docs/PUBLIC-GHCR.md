# Public GHCR image lookup and checked install

`GET /v1/catalog/ghcr/resolve?repository=home-assistant/home-assistant&tag=stable`
is an authenticated Viewer-or-higher read-only lookup of a known public
GitHub Container Registry repository and exact tag. It has its own fixed
provider route and cache, separate from Quay, Docker Hub search/install,
and the reviewed curated catalog. It returns a copyable pinned reference and an ephemeral actor/provider-bound
resolution ticket for a separate explicit inspection. There is no generic
fallback or global GHCR search.

GitHub [documents anonymous access to public container images](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry).
Its separate [Packages REST API](https://docs.github.com/en/rest/packages/packages)
organization package listing requires authorization and is not used.
The OCI Distribution specification supports known repository/tag manifests,
not a universal search index.

The resolver accepts only two canonical lowercase repository segments and
an explicit OCI tag. It uses a fixed compile-time registry origin
`ghcr.io:443`, OS CA trust, hostname verification, vetted public IPv4
addresses connected directly, and no caller URL, proxies, redirects,
account tokens, cookies, PATs or management credentials.

The first manifest request is anonymous and must return the exact Bearer
challenge with realm `https://ghcr.io/token`, service `ghcr.io` and scope
`repository:<canonical-namespace/repository>:pull`. Additional/altered
scopes, realm, service, duplicate challenges or malformed fields are
rejected. The challenge realm is **not** followed dynamically: the next
GET is constructed from the fixed local token endpoint and validated repo
scope. The anonymous token response is bounded to 16 KiB, its opaque
header-safe token is bounded to 8 KiB, and the token is retained only in
one resolution's process memory. It is not cached, serialized, logged or
returned to the operator. It is sent only against the same fixed GHCR
origin for the selected repository's tag manifest and exact child digest.
An unexpected status or any redirect fails closed.

The same [read-only image manifest byte verification](PUBLIC-QUAY.md)
as Quay verifies the raw index against the registry SHA-256, selects
exactly one Linux/amd64 image descriptor with no extra platform variant
or requirement, then retrieves its exact child manifest. Registry SHA-256,
computed body hash, descriptor digest/size/type, image schema version and
config/layer descriptor types must all match the narrow supported policy.
No config blob or image layer is fetched, and no nested index, foreign
descriptor URL, embedded data, unsupported artifact, ambiguous architecture
or plain tag manifest without index platform evidence is accepted.

Receipt fields are the same manifest-integrity shape as Quay, with
`registry: ghcr.io`, `source: ghcr_registry_manifest`,
`image_reference: ghcr.io/NAMESPACE/REPOSITORY@sha256:...`,
and `verification: manifest_bytes_verified_publisher_unverified`.
The resolve receipt also includes a v1 resolution ticket binding the exact
index and child digests; only a separate inspection may issue a v2 install
ticket. The checked bytes at resolve are only the registry manifests; this does not authenticate a publisher, verify the
image config/layers/signature, or establish that a workload is safe,
vulnerability-free, licensed or runnable under IronCell.

GHCR has a separate limit of 7 admitted lookups per rolling minute, at
most 4 GET requests per lookup, 2 concurrent lookups, 12 seconds total,
128 KiB per manifest HTTP response, and 32 positive cached receipts for
60 seconds. A cache hit returns the original observation time, never an
anonymous token. All API responses use no-store.

The normal deterministic tests never contact GHCR. To opt in to an
anonymous public metadata-only probe on a development or disposable CI
machine:

```sh
cargo test --locked -p ironcelld live_anonymous_ghcr_manifest_metadata -- --ignored
```

This probe requests only a fixed public Home Assistant stable index and
its Linux/amd64 child plus the public-scope anonymous token handshake.
It starts no daemon and downloads no image layers.

The explicit GHCR `/v1/catalog/ghcr/inspect`, `/plan` and `/apply`
routes follow the separate provider checked installation contract in
[PUBLIC-QUAY.md](PUBLIC-QUAY.md#provider-specific-checked-installation).
The immutable config metadata is fetched only from the fixed GHCR origin
and its explicitly approved config CDN redirect, without forwarding the
anonymous GHCR token to the CDN. Unknown metadata or declared image volumes
deny install. GHCR tickets/plans are invalid for Quay or Docker Hub, even
if the manifests are byte-identical.

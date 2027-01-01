# Held Memos object-binding seed: verified public metadata only

This is source evidence for a future disconnected disposable guest fixture,
not implementation, image transfer, actual local import, runtime proof, or
publisher authenticity. The existing private Memos KVM acceptance used
normal online acquisition; it does not prove this offline route.

## Actual bounded registry observation (2027-01-01)

The repository pins Memos 26.11.3 Linux/amd64 child
`docker.io/neosmemo/memos@sha256:5466b9cc0b652b7f93bba3a3e5f4d77fd8552420c6e98ea07508a04d4bcef86a`.
The raw child and exact config were retrieved directly by digest from the
public Docker registry, not by tag or platform-index fallback. The
anonymous token was obtained in memory from the fixed auth.docker.io
scope repository:neosmemo/memos:pull without a user's credentials or
credential storage. HTTPS only, bounded response reads (64 KiB each),
duplicate JSON keys rejected. Child response accepted only HTTP 200
without redirect. Config retrieval followed one HTTPS redirect to the
exact observed host production.cloudfront.docker.com, without forwarding
the bearer; no signed redirect URL was retained or disclosed. Both raw
SHA-256 values and the config length were independently verified.
**No layer was requested or downloaded.** The listed layer sizes and
diff IDs are digest-pinned metadata, not measurements of layer bytes.

- Child: exactly 1,240 bytes, SHA-256
  `5466b9cc0b652b7f93bba3a3e5f4d77fd8552420c6e98ea07508a04d4bcef86a`.
- Child schemaVersion: integer 2; media type
  `application/vnd.oci.image.manifest.v1+json`; exact keys
  config, layers, mediaType, schemaVersion.
- Config: exactly 2,672 bytes, SHA-256
  `a950c1e80f4f9df9baf7f65a21590b076bab594045b588e2b92aea8e155a3eb3`.
  Config descriptor media type `application/vnd.oci.image.config.v1+json`.
- Config OS linux, architecture amd64, rootfs.type layers, five diff_ids.
  Image default User is root (not evidence of safe execution).
  Exact image VOLUME declaration is `{"/var/opt/memos":{}}`; the only
  allowed explicit claim is `data:/var/opt/memos`. Fixed requested
  UID:GID10001:10001 is explicit launch intent, not observed here.
  Entrypoint is ["/usr/local/memos/entrypoint.sh",
  "/usr/local/memos/memos"]; Cmd is null.
- All five layer descriptors have exactly the OCI gzip media type
  `application/vnd.oci.image.layer.v1.tar+gzip`; no foreign URLs.
  Aggregate advertised compressed bytes: **30,626,305**; largest
  layer 26,585,075 bytes (the old Echo 8 MiB per-blob cap is insufficient).

Ordered compressed descriptors / expected uncompressed diff IDs:

| # | Advertised bytes | Compressed digest (sha256:) | Uncompressed diff ID (sha256:) |
|---|---:|---|---|
| 1 | 3,625,402 | 871d48e9bf6b789a439a4a19c1e152009924d818e60f7c51e498573223cd7cda | 42cc7504d9d5f918d6ca52d96706e7b602c8ffca5b80b1cad44e004e1c69fb70 |
| 2 | 414,832 | b0a26e82fc9c645c0b843f9cd28f8a6612144bca2ff2e40ccb29fa04d858056d | 20ad2b85b389f474c6c0451ac90e2fd4f60891f5c69b6648cbd20661c7e9bd85 |
| 3 | 26,585,075 | 346346137a261dc1892c5d5f6aaa3e81ed434fbd0b27f7406ec36584f38334bc | b08d0686934332a5171565816ca5961a5770b2b0cae823f014583495e5890ad4 |
| 4 | 964 | a219a520b0c1978af8b4991d05bef401851606b5af2f1a8b037bda0dc826b95d | 022ee9cfc4cdd218f29f1be3200ad84f7c317203886349dcb3d4b4a1ad717030 |
| 5 | 32 | 4f4fb700ef54461cfa02571ae0db9a0dc1e0cdb5577484a6d75e68dc38e8acc1 | 5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef |

## Source-reviewed compatibility, not proven Memos import

Tagged upstream Skopeo v1.25.1 and Podman v6.2.1 both declare
`go.podman.io/image/v5 v5.42.1` and
`go.podman.io/storage v1.65.1`:
[Skopeo go.mod](https://github.com/containers/skopeo/blob/v1.25.1/go.mod),
[Podman go.mod](https://github.com/containers/podman/blob/v6.2.1/go.mod).

- [Skopeo vendored dir destination](https://github.com/containers/skopeo/blob/v1.25.1/vendor/go.podman.io/image/v5/directory/directory_dest.go#L40)
  defaults to PreserveOriginal compression, reports no explicit manifest
  MIME restriction (line 104), and writes original manifest bytes via
  PutManifest (lines 230–237). [Copy options](https://github.com/containers/skopeo/blob/v1.25.1/vendor/go.podman.io/image/v5/copy/copy.go#L118)
  define PreserveDigests as fail when unable to preserve; the
  [single-image copy](https://github.com/containers/skopeo/blob/v1.25.1/vendor/go.podman.io/image/v5/copy/single.go#L134)
  sets cannotModifyManifestReason when that option is true.
- [Podman vendored storage destination](https://github.com/containers/podman/blob/v6.2.1/vendor/go.podman.io/image/v5/storage/storage_dest.go#L150)
  explicitly accepts OCI image manifest plus Docker schemas, asks for
  PreserveOriginal compression and unmodified embedded reference.
  PutManifest clones exact raw bytes and records digest (lines 1644–1656).
  [Storage source](https://github.com/containers/podman/blob/v6.2.1/vendor/go.podman.io/image/v5/storage/storage_src.go#L239)
  retrieves manifest BigData, while opaque config gets blob by digest
  (lines 147–154).
- [Podman libimage Pull](https://github.com/containers/podman/blob/v6.2.1/vendor/go.podman.io/common/libimage/pull.go#L164)
  parses an explicit transport and routes non-registry/non-Docker-archive
  pulls to copyFromDefault. That function's path-transport branch
  explicitly generates the ID from source rather than path, constructs
  storage reference, copies to storage and returns resolved image
  (lines 301–322). This supports local dir transport without inventing
  a registry association; it does not promise every input is imported
  unmodified. Require the exact full ID and raw stored manifest/config.
- Actual prior IronCell numeric Echo hosted proof used signed injected
  Skopeo to hash raw source and storage manifests/config, and Podman
  local `pull --quiet --policy=always --retry=0 dir:...`; it succeeded for
  a different Docker schema2 gzip image with no declared VOLUME. The exact
  Fedora Skopeo RPM was signature/hash verified and executable reported
  commit 849f8f0f9443e56435f4302f81ccadcf6a56da21; public raw source at that
  specific commit was unavailable (HTTP 404). The conclusions above are
  release-tag/vendor source observations, not proof bit-for-bit Fedora
  source equivalence. Prior successful Echo runtime is independent.

## Required hosted proof and provisional resource bounds

Implement a distinct Memos-only seed validator; do not generalize Echo's
hard-coded Docker schema2, ten layers or zero-VOLUME receipt.
Use exact anonymous host-side HTTPS fixed digest transfer to private
`dir:` with `--preserve-digests --retry-times 0`; no tag, conversion or
guest network fallback. Verify original manifest/config exact lengths
and digests, exact ordered descriptors, no duplicate fields/names,
exact version file and exact expected filenames. Open regular singly
linked files nofollow, stream compressed SHA-256 and exact sizes, then
stream gzip expansion and independently compare each diff ID. Proposed
hard safety bounds: 32 MiB per compressed layer and aggregate, with exact
30,626,305 compressed sum; stream bounded chunks (1 MiB) and at most
512 MiB total expanded (and at most 512 MiB for any single expanded
layer). **Actual expanded bytes are unknown until hosted verified layer
transfer**; if a bound fails, hold, not enlarge or retry silently.
Validate actual free private filesystem and capacity for original seed,
Podman unpacked storage and fixture, with existing private clone
resize ceiling 8 GiB; never modify the pristine 768 MiB standard bundle.
No downloaded image/blob/private disk artifacts uploaded.

Re-use earlier exact signed Fedora45 fixture Skopeo material only after
matching the ordinary builder's observed GUEST-RPMS inventory and fixed
deps; use existing RPM private database signature check, exact size/SHA
and executable/version proof (no RPM installation or trust changes).
Verify local import via absolute fixed Podman no remote or ambient
credentials and no uplink. Require exact raw stored OCI manifest/config
bytes, full ID, zero registry association, complete local inventories and
exact one declared target claim. Existing offline_numeric_selected
requires no claims; create a narrow fixture-only matching check for the
single expected VOLUME instead of loosening that helper or production.
Then actual volume metadata, fixed-ID selected init and one-shot durable
proof remain mandatory. No source compatibility claim alone completes
the fixture, and no Memos layer or Podman runtime was exercised here.

## Held validator (metadata and synthetic bytes verified)

`python3 -B scripts/memos-seed-evidence.py /absolute/private/memos-dir`
validates the fixed 1.1 dir transport, without network, extraction, import
or mutation. The directory must be owned by the verifier, mode0700, and
its path must have no symlink or parent traversal component; use the
physical path (not a symlink alias). Files must be regular, singly linked,
owned by the verifier and not group/world writable. File descriptors are
anchored to the directory, and metadata/file identity is checked before
and after reading. Keep staging isolated from concurrent writers; this
is evidence about verified bytes, not a seal against subsequent modification.
The bounded JSON receipt lists the observed expanded total and fixed
file hashes; failures produce only one fixed refusal marker on stderr.
No arbitrary source or alternate identity can be supplied.

The parser accepts the exact OCI manifest/config key sets, including the
actual 11 history records and sole declared VOLUME. Independent anonymous
metadata-only fetch reran the actual parser against both exact pinned
raw documents successfully. No layers were fetched. The streaming input
reader uses one bounded gzip member and rejects trailing bytes (including
padding), concatenation, truncation and CRC/size errors; total expansion
and per-layer expansion are capped by the remaining 512 MiB budget.
Synthetic tests validate the positive receipt, expansion boundaries,
gzip and malformed metadata rejection, nofollow/single-link/mode/ownership
policy and fixed CLI failure. Actual Memos gzip layout and expanded bytes
remain unverified: the stricter single-member requirement must be proved
on hosted acquisition and not weakened silently. No Skopeo/Podman import,
volume ownership, or live workload result is implied.

## Held hosted acquisition (not dispatched)

The separate `python3 -B scripts/ci-acquire-memos-seed.py` entrypoint
is restricted to a GitHub-hosted Linux/amd64 unprivileged first-attempt
manual run of the exact feature source in the canonical checkout,
`MEMOS_OBJECT_BINDING_ONLY=true` and matching
`EXPECTED_MEMOS_SOURCE` and `GITHUB_WORKFLOW_SHA` equal to the exact
checkout SHA. Acquisition also directly requires the exact exclusive
prerequisite mode tuple: `MEMOS_SEED_PREREQUISITE_ONLY=true` with
`MEMOS_RUNTIME_ONLY=false` for source-only, or the inverse for the
reserved runtime prerequisite stage. Missing, dual, parent-only or
malformed mode values refuse before git or any acquisition. All ten
competing mode environment variables must exist and be literal
`false`, matching the hosted generation guard. The future
workflow must also independently enforce exclusivity before provisioning;
this commit does
not add any workflow or activate acquisition. No local invocation can
claim acceptance. The script exclusively claims
`$RUNNER_TEMP/ironcell-memos-seed` before the first network request;
that directory is never repaired, reused or removed by the acquisition
script, even on failure. The newly claimed private directory must have no other writer, including
any concurrent process running as the same UID. Its permissions are not
a seal against that UID and the local claim is not a global cross-run
replay fence.

The anonymous fixed repository pull token stays only in memory. All
requests use HTTPS with fixed hosted system CA, no ambient proxy or
credentials, no tags, no retries and bounded read framing. Registry
manifest bytes and config are independently verified **before** the
first layer request. Only the exact five digest URLs may then be
requested. The manifest may not redirect; a blob may make exactly one
HTTPS redirect to the previously observed exact
`production.cloudfront.docker.com` hostname, with bearer stripped;
any other endpoint or second redirect is refused. No wildcard, fallback
or signed redirect URL logging. A different actual layer CDN or framing
fails closed. Socket operations have a 15-second timeout and the whole
acquisition has a 180-second ceiling; byte writes are limited to the
exact pinned compressed sizes. Each file is exclusively created mode0600
inside a new private staging directory. The prior validator streams,
hashes and expands without extraction. Only after successful whole-tree
verification is the directory renamed to the fixed
`$RUNNER_TEMP/ironcell-memos-seed/memos-dir` using relative directory FDs
and fsynced. A process failure at or after publication is still a failed
gate; downstream must require the successful command result and
independently revalidate immediately before transfer/import. No cleanup
or retry occurs on refusal.

All acquisition exercises in this change are synthetic mock HTTPS/local
filesystem tests. Actual layer retrieval, gzip layout, transfer into a
private disconnected guest, signed Skopeo verification and raw Podman
import identity must still pass their distinct future hosted gates.

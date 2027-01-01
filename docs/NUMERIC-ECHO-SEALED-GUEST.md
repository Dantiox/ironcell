# Held two-phase numeric Echo guest

This separate release-buildable feature is **not host-selectable**. The previously
accepted numeric Echo release variant acquired and launched in a single request;
it cannot establish that the registry egress lease was revoked before the app
started. The sealed feature `guest-remap-numeric-echo-sealed-v1` is mutually
exclusive with all other remap/fixture features. It has a distinct authenticated
health marker `disjoint_numeric_echo_sealed_v1`, capability
`numeric_echo_sealed_profile:1` and workload profile
`http_echo_numeric_sealed_v1`. Its binary, bundle and host ledger must never
be substituted for the previous release or health-only variants. Separate
package verification and host/network integration are future gates.

All new routes are authenticated, no-store, bounded and single-flight under
the same mutation lock. No generic image, path, command, credential, port,
environment, volume or capability override.

- POST `/guest/v1/numeric-echo/acquire` strict `{"name":"<canonical owner>"}`.
  Owner literal `acquire` is reserved (static route collision).
  Fsync owner/Acquiring intent first; verify exact local vfs graph/run roots,
  zero actual containers (including external), volumes, image mounts and
  images, and known credentials absent. Pull only the fixed Docker Hub
  immutable HTTP Echo image; absolute local Podman, cache policy always,
  no retry, 75s pull limit. Verify canonical RepoDigest, selected manifest,
  exact config/content ID and no declared VOLUME. Recheck no workload,
  volume or mounted image and exactly sole pinned content ID. Fsync
  Acquired before successful HTTP200.
- Exact acquisition receipt:
  `{name,profile:"http_echo_numeric_sealed_v1",version:1,manifest_digest,config_digest,cache_receipt_sha256,containers_empty:true,volumes_empty:true,image_mounts_empty:true,sole_pinned_image:true}`.
  The receipt binds owner, fixed immutable image and current process session
  through a domain-separated digest of a random process secret. It does not
  assert any firewall state. The secret never crosses the process boundary.
- The host must durably record the exact response, revoke the independently
  bounded registry lease, verify actual kernel rules/sets/ownership and
  established-flow denial, then independently read GET
  `/guest/v1/numeric-echo/{name}/cache-proof` (empty body). This verifies
  the same current-session receipt, exact local image metadata by config ID,
  and empty workload storage again. A lost acquire response must never be
  recovered into authorization using this observation.
- POST `/guest/v1/numeric-echo/{name}/run` strict
  `{"cache_receipt_sha256":"<exact receipt>"}`: only same current agent process,
  same owner, exact Acquired phase and receipt. Fsync RunPosted **before**
  cache revalidation. Inspect only the fixed local config ID, no registry
  acquisition path, then create with immutable local ID and `--pull=never`.
  Verify exact selected object and full kernel selected-init proof before
  fsync Registered, then HTTP200 same full numeric proof as previous release
  except distinct profile. A malformed receipt or mismatched owner/session
  never creates a container. Successful launch is not a service health or
  all-process security claim.
- After registration the existing exact owner/object lifecycle remains
  constrained; restart does not acquire or pull. Any intermediate phase
  causes inventory, quiesce and unrelated lifecycle to fail closed. No
  online clear; no admission after retirement. Old POST `/admit` is absent
  (method not allowed on the DELETE-only name route), not a compatibility
  fallback.

Acquisition futures have a 105s outer timeout, including 75s pull, and
other subprocesses are individually bounded. Cache proof has a 60s timeout,
run 120s. Synchronous filesystem fsync is not interruptible by Tokio timeout;
host cancellation is an uncertain outcome. Lease expiry must independently
enforce the 120s maximum and no renewal or retry. A failed operation or
network readback leaves the host durably fenced. Guest source does not prove
host lease withdrawal or host-side egress filtering.

Guest journal is distinct private `/var/lib/ironcell-numeric-echo-sealed-v1`
version 2; old journal presence refused. Acquiring, Acquired and RunPosted
are never interpreted as fresh or empty. Acquired cannot be resumed after
agent/VMM restart, because a new process secret is generated before listening.
The local journal cannot establish anti-rollback if its disk is replaced,
restored, or wiped, nor resolve ambiguous directory fsync across restart;
the separate sticky host owner/bundle/phase ledger is mandatory.
No source/asset migration or runtime activation is authorized here.

Required hosted acceptance before use: exact separate release artifact,
fresh isolated boot and deny-by-default network; fixed scoped lease only
for acquisition, no container during lease; actual lease revoke/readback and
established-flow negative test; post-revoke cache-only run and independent
kernel proof; no external/routed egress while selected workload exists,
with separately validated host-input restrictions; cold same-object restart
without acquisition; explicit stop/delete and retired rejection. Separate
fault cases for lost/late receipts, mismatched owner/session, altered cache,
expired/revocation-uncertain lease and restart during every interim phase.
No arbitrary probes, generic execution, host updates or broad rootless
claim.

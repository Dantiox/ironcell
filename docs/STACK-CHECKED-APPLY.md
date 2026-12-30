# Checked stack apply

IronCell offers a guarded, non-transactional way to apply a previously
previewed typed deployment manifest. A plan is an advisory projection of
registered state and logical capacity; it is not a reservation or live
guest, physical host, firewall, or runtime readiness test.

Use an operator or administrator credential over the existing authenticated
management API:

1. POST `/v1/containers/plan` with `{"containers":[...]}` (the same typed
   deployment request objects used by the existing batch API).
2. Review every result. Only a plan containing exclusively `create` and
   `match` entries can be applied. Copy the opaque `plan_digest` from the
   response and retain the same typed manifest. A missing digest means
   checked apply is not available for that preview.
3. POST `/v1/containers/apply` with
   `{"plan_digest":"<64 lowercase hex characters>","containers":[...]}`.
   The server recomputes the fingerprint under its existing node-wide
   mutation lock, after authorization and queued-credential revalidation.

The fingerprint is an opaque per-daemon random-key HMAC-SHA-256 of the
canonical typed manifest, bounded planner-relevant registered state and
desired intent, configuration, actor, maintenance/persistence state and
a process-local consumption epoch. It is not a naked hash of environment or
command values, and those values and the raw plan input are not reflected
in the checked response or its audit records. Unknown JSON fields and
duplicate keys, names or host port/protocol pairs are rejected by the
checked workflow. Missing defaults are interpreted by the current core
request model.

A stale or non-applicable plan receives HTTP 409 **before any entry is
attempted**; malformed requests receive 400, unauthenticated/unauthorized
requests receive 401/403, and unavailable persistence or maintenance
admission freeze receives 503. Re-preview after any accepted apply attempt,
including an all-match no-op, failed or interrupted apply: previous
digests are invalidated across daemon restarts and accepted checked apply
operations, even if the registry did not change. Plans are actor-bound, so
use the same management credential/identity for both requests.

## Outcomes and idempotence

HTTP 200 returns an envelope with mode `checked_registered_apply`,
`complete` (all entries registered-created or matched), and ordered
`entries`. Each entry reports its name, one-based position, action, fixed
reason code, observed registered cell/state, optional pending cell, and
optional underlying HTTP failure status. Actions mean:

- `created`: the ordinary admission/deployment path returned a running
  registered workload in the planned cell.
- `matched`: the saved request fingerprint matches. **No mutation or
  guest request occurs, including for a stopped workload.** This does not
  confirm runtime equivalence or resume a stopped workload.
- `failed`: deployment failed or its outcome is uncertain; a partial
  persistent reservation, VM, workload or network change may remain.
- `drift`: a later placement decision changed or actual deployment did
  not match the projected result. Further entries were not attempted.
- `skipped`: a previous entry did not complete.

Before each creation the planner checks the actual current registered
placement decision again under the mutation lock. A failure or drift stops
the remaining requests in the batch; no automatic retry or rollback is
attempted. A failed operation may leave durable state, including a cell
reservation or a pending deployment. Inspect the returned entry outcomes
and the current cell/container/port inventory, reconcile pending operations
as needed, then obtain a fresh preview. If the HTTP request is interrupted,
its outcome is unknown: inspect the registry and obtain a fresh preview,
never blindly retry the original digest.

This workflow is separate from the legacy unguarded batch apply route and
does not alter its semantics. It is not an all-or-nothing transaction,
a configuration drift controller, or a proof of live runtime equivalence.
The planner and actual deployment remain subject to server-side admission,
guest policy and external resource availability.

## CLI and web

`ironcellctl stack FILE --plan` prints the digest in its JSON preview.
Review it, then use `ironcellctl stack FILE --apply-plan DIGEST`. A bare
`ironcellctl stack FILE` now fails before constructing an API client.
A partial receipt is emitted as JSON with a nonzero process exit; unknown
or rejected outcomes use redacted error diagnostics. Network wait is capped
at 30 minutes without retry.

The separate **Стэки** web view similarly requires explicit preview and
apply confirmations and submits the exact reviewed digest directly to the
guarded apply endpoint. Editing the input invalidates the plan. Match-only
plans are allowed as registry no-ops; older daemons without a digest cannot
enable apply. A known stale rejection retains the draft for a fresh plan;
partial, complete or uncertain attempts discard the sensitive draft and
retain only a redacted receipt or status. No unguarded batch fallback.

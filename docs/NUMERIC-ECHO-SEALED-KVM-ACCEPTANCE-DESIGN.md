# Held separate sealed numeric Echo hosted KVM acceptance

Guest source b44a600045bc8955b754e4e4c944474ec22d05cd and schema 5
asset source 4ab73769e17c26baa2e2b42e5b06f166c1bc4866 are independent
prerequisites. Neither the old schema 4 runtime gate nor offline guest
fixtures demonstrate the new ordering. This is a proposed separate gate,
not a dispatched run or an activated host profile.

## Positive sequence

1. On a disposable hosted amd64 KVM runner, verify the exact same-run
   pristine schema 5 bundle before creating any clone. Capture the bounded
   build receipt separately from the closed five-file asset directory so
   later payload verification is not weakened. Verify stock CH v55.0 pins,
   private guest disk clone and unchanged source digest. No offline image
   injection, Skopeo, seed, debug observer or arbitrary route.
2. Start a fresh guest in an owned isolated network namespace with bounded
   authenticated HTTP transport, no ports, no host/global firewall edits.
   Exact health: status ok, agent ironcell-guestd, guest_variant
   disjoint_numeric_echo_sealed_v1, numeric_echo_sealed_profile 1.
   Fresh typed inventory must be empty; old admit, generic containers,
   unauthenticated/invalid-owner and fixture routes must be denied.
3. Establish only the fixed, independently time-bounded public registry
   acquisition lease using the reviewed packet fixture's actual rule/set
   identities, initial deny-state, binding, public IPv4 pins and counters.
   The lease must expire independently at no more than 120 seconds even
   if the guest/driver stalls; no renewal, broad established rule, fallback
   or retry. A destination-IP policy is not a hostname-exclusive firewall.
4. Send exactly one authenticated POST /guest/v1/numeric-echo/acquire with
   the fixed owner JSON. Acquire has a 105-second guest bound, including
   the pinned pull's 75 seconds. Require exact HTTP200 JSON/no-store:
   name, profile http_echo_numeric_sealed_v1, version 1, exact manifest
   and config digests, nonzero lowerhex64 cache_receipt_sha256, and the four
   literal true containers_empty, volumes_empty, image_mounts_empty and
   sole_pinned_image. Preserve the exact response in private memory or
   durable CI-local state without printing the cache fingerprint. Failure
   or loss of the response does not permit a cache-proof query to restore
   authorization.
5. Immediately close the transport lease, check actual kernel readback
   of both direction rule order/set membership, prove existing flow no
   longer passes as well as fresh connection denial, and establish a
   closed deny state before any launch request. Independently validate
   observed registry-forward counters from the preceding lease. Do not
   infer actual revocation from the guest receipt, a timer, config intent
   or successful nft command alone. If any fact is unknown, discard the
   owned VM; do not query or run as recovery.
6. Only after the verified deny state, GET the exact owner's cache-proof
   with empty body and a bounded deadline (guest 60s). Require byte-
   canonical response identity against the original acquisition receipt;
   wrong owner/session or any changed field refuses. Verify continued
   network denial and unchanged registry counters immediately before
   sending exactly one POST /guest/v1/numeric-echo/{name}/run with the
   original cache_receipt_sha256 only (guest 120s). Require exact HTTP200
   selected-init proof for profile http_echo_numeric_sealed_v1 and stable
   object digest, pinned manifest/config, outer maps131072, child counts
   and bases65536, actual UID/GID66536, separate namespace, zero caps,
   NNP/seccomp/pids512, no ports. Independent proof GET must match.
7. With no uplink/lease, require same object stop/start, cold guest reboot
   and start, retire/delete and retired reboot denial. Registry-forward
   counters must not advance after revocation. No reacquisition or second
   run; no new cache receipt after restart. Clean owned VMM/namespace
   teardown and source digest unchanged. Receipt contains fixed Boolean
   evidence and bounded counters (not raw bearer/cache receipt/PID/logs),
   no workload HTTP claim, host activation, full rootless or publication.

## Independent negative cases

Use separate fresh disposable clones per destructive/uncertain fault; never
reuse a failed positive case, clear a guest journal or reopen a lease.
The driver must show no RUN request on lost/late acquisition receipt,
failed revocation/readback, lease expiry before verified acquisition,
wrong cache hash/owner and cache proof mismatch. These are host-control
assertions, not guest attestation of the firewall. Test actual acquired
guest reboot (new agent session) before run, requiring old cache-proof/run
denial with no workload; discard that clone. Also test duplicate acquire,
direct old admit and malformed run on a correct fresh session. Test
interrupted Acquiring/RunPosted and altered cache only with a reviewed
fault injection mechanism that preserves genuine release agent/assets;
otherwise mark these cases untested rather than mutate the live deployed
system or add a generic execution/inspection route.

The old strict HTTP parser and bounded receipt helpers may be reused, but
the schema 4 exercise sequence must not be changed or relabeled. The
registry packet fixture and host lease planner are separate prerequisites;
production host integration still needs the durable phase/owner ledger
and real host-to-guest KVM acceptance.

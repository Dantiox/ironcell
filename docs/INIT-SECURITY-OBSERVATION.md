# Ordinary init-process security observation

This is read-only selected process observation, not an enforcement mechanism,
profile certification, proof of the original request, rootless Podman
attestation, or a claim about all descendant processes.

Viewer, Operator and Admin may call the authenticated
GET /v1/containers/{name}/security for a registered workload by validated
name. The response is no-store, strictly bounded, and either:

    {"name":"demo","status":"observed","reason":"init_process_observed","observation":{
      "version":1,"configured_numeric_identity":"matches",
      "guest_uid_nonzero":true,"guest_gid_nonzero":true,"root_supplementary_group":false,
      "all_capability_sets_zero":true,"no_new_privileges":true,"seccomp_filter":true,
      "pids_limit_512":true}}

or a closed unknown reason and null observation, e.g.:

    {"name":"demo","status":"unknown","reason":"workload_not_running","observation":null}

This is an example of wire shape, not an expected universal result.
Negative observed facts are valid results. Numeric identity is compared
to the current Podman configured numeric identity (matches/differs/not_numeric),
not to remembered credentials or durable original deployment.
The UID/GID facts require all four observed real/effective/saved/filesystem
values nonzero in the ordinary guest. Root supplementary group is a
separate fact. Capability sets are inheritable, permitted, effective,
bounding and ambient. Seccomp is filter presence; it does not identify
the filter program or demonstrate write denial. The pids fact is the
selected init's own current cgroup-v2 pids.max equals 512; it is not an
ancestor-effective or every-descendant limit guarantee. No raw UID/GID,
PID, capability mask, namespace identifier, path, process command, mount,
guest address, token or guest response is exposed.

The guest must bind both samples to the exact full Podman object ID in
its expected cgroupfs leaf and verify the selected numeric PID in
cgroup.procs. This prevents a stable but stale, recycled PID outside the
container's group from being presented as this container's observation.
For the packaged cgroupfs, rootful, no-pod/no custom-parent path this is
the exact components libpod_parent/libpod-<full 64-hex container ID>, not
a substring, alternate layout or descendant. The basis is Podman v6.2.1
[default parent](https://github.com/containers/podman/blob/v6.2.1/libpod/container.go#L30-L31),
[parent selection](https://github.com/containers/podman/blob/v6.2.1/libpod/runtime_ctr.go#L389-L415)
and [cgroupfs OCI path](https://github.com/containers/podman/blob/v6.2.1/libpod/container_internal_linux.go#L372-L375).
Any unrecognized or unreadable layout is unknown. The exact packaged
ordinary cgroupfs layout was confirmed for the selected disposable
workloads in the normal hosted gate detailed below, not every layout.

The host accepts only a running, coherent, registered standard guest and
workload, no pending deployment in that cell, healthy persistence and the
exact current VMM process identity. It checks VMM identity before and
after a private authenticated guest RPC and requires the guest's exact
init_security_observation capability and version-one strict typed
receipt. Older/remap guests are not silently treated as observed.
Both guest GETs require one exact HTTP/1.1 200 JSON response with
complete, unambiguous Content-Length or plain chunked framing, bounded
to 4096 bytes including framing; unsupported status, malformed or
conflicting HTTP headers/body, repeated recognized health keys or
invalid receipt fields never become observed security facts. No raw
response or credentials are returned.
The host try-locks the existing node mutation lock (single observation,
never queued), takes a bounded snapshot without waiting for registry
locks, and uses one absolute five-second budget for health (at most two
seconds), bounded guest receipt and liveness rechecks. Busy or timed-out
requests remain unknown rather than delaying admission indefinitely.
Existing per-IP TCP rate limits and authorization remain applicable.

Unknown reasons are node_busy, persistence_unhealthy, pending_deployment,
invalid_registry, unsupported_guest_variant, workload_not_running,
vmm_unverified, guest_unavailable, guest_capability_unavailable and
observation_unverified. Invalid names return 400, an absent registered
name returns 404, missing authorization returns 401, and existing
rate-limit/authorization behavior is unchanged. No state, desired intent,
VM, disk, guest process, networking or schema is modified. The route
does not activate a new bootstrap/runtime policy or catalog feature.
Its actual ordinary guest/host evidence and the separate local CLI/UI
presentation tests are described below.

## Accepted ordinary hosted API gate (exact source)

The ordinary mandatory KVM workload sequence now includes the existing
pinned BusyBox `cap-zero` numeric 1000:1000 workload and the existing
explicitly reviewed `cap-bind` 0:0/NET_BIND_SERVICE low-port regression
fixture. No new workload, root allowance, capability or policy is added.
Their fixed command runs the original independent process checks and then
`exec`s foreground BusyBox HTTP as the selected init, so successful HTTP
is a readiness witness rather than selecting a random child process.
Both the existing routed peer HTTP and direct host-to-guest mapped
listener must remain healthy across the new read-only observations.

A short-lived Viewer credential is issued and revoked for each bounded
GET receipt, with token only in process memory, private Unix HTTP
headers, no raw body output, and exact anonymous 401 / no-store checks.
For the nonroot sample the response must report numeric identity matches,
nonzero UID/GID, all five capability sets zero, NNP, seccomp filter and its
own pids.max=512. For the existing root/cap sample the numeric comparison
also matches, but UID/GID nonzero and all-capabilities-zero are false;
NNP/filter/pids facts must still be true. The supplementary-root-group
fact must be a boolean but is not assumed to be a particular value in
either sample. These are selected-init facts, not an exact capability
mask, original durable request, enforcement, descendant or rootless
claim. The actual typed observed response is contingent on both guest
samples passing the exact cgroup leaf and PID membership proof internally;
no raw PID, cgroup path or proc data leaves the observer.

The state file hash is checked before/after each observation (not a live
disk hash). The same zero-cap cell is stopped and reports exact unknown
workload_not_running, started with its original creation identity and a
new VMM process identity, then must again produce the exact observed
receipt and both HTTP checks. After explicit workload removal its
observation returns 404. The existing named-placement denial, cleanup,
kernel trial and 13 benchmark timing windows remain separate and
unchanged.

The actual normal hosted KVM run
[53058146979](https://github.com/Dantiox/ironcell/actions/runs/53058146979)
(attempt 1, [job 164296298188](https://github.com/Dantiox/ironcell/actions/runs/53058146979/job/164296298188))
on exact [70b9319](https://github.com/Dantiox/ironcell/commit/70b93191bb3f9731ac40c25bec08b8509243b641)
passed. The fixed helper markers for zero, zero-stopped, zero-restarted,
zero-missing and bind, plus the final authenticated selected-init
verification marker, were independently observed exactly once each,
with no failure marker. This proves actual host-to-guest ordinary API
observations for the fixed running zero-cap and explicit low-port
root/cap fixtures, stopped/missing fail-closed behavior, fresh VMM
identity after restart, preservation of HTTP paths and unchanged
registered state across each read, and cleanup. The independent
13-window standard timing artifact
[18367593893](https://github.com/Dantiox/ironcell/actions/runs/53058146979/artifacts/18367593893)
was complete, with archive SHA-256
4d9d6365be8d640f1b3993b1088a7b49fd18426c159d05d8aa0ed6b19cd78d65.

This is disposable hosted evidence for the ordinary selected-init API
path and fixed workloads, not a sampled installed node, remap guest
observation, arbitrary profile, all-descendant or rootless guarantee.

## One-shot CLI (local wire/fixture acceptance)

Run `ironcellctl container security NAME` with the usual authorized
management credential. This is a single Viewer+ GET; no deployment,
lifecycle action, background refresh or retry. Human-readable output
lists individual observed facts (including negative facts); it is not
a green/red policy verdict. Use `--json` for the strictly validated
sanitized typed wire receipt with the exact requested name.

Exit status zero means a valid observation was returned, even if some
facts are negative; it does not mean the workload passes a security
policy. A valid unknown receipt is printed (including JSON), but the
command exits nonzero. Malformed, mismatched, unsupported, rejected or
unavailable responses exit nonzero without echoing upstream response
content, credentials or partial facts. The client uses one eight-second
deadline including transport and accepts at most 4096 response bytes
including HTTP framing (one extra byte detects oversize).
Only HTTP/1.1 status 200 and a complete unambiguous JSON response are
accepted: exactly one canonical Content-Length or plain chunked framing
(with complete delimiters and no extensions/trailers). Redirects,
informational responses, other statuses, malformed or conflicting
headers, unsupported encodings and trailing/truncated data are never
interpreted as observation receipts. Connection-configuration errors
also omit endpoint and certificate path values.

The combined CLI/UI implementation has local strict-wire and disposable
API/browser fixture coverage using bounded synthetic receipts. The
ordinary hosted gate above exercises the actual host/guest API via
a direct authenticated fixture client, not a live CLI invocation of
container security or an observed running guest in the browser. The
local CLI and browser tests remain separate presentation/transport
evidence. The specialized remap/typed-start acceptance on 948f33c is
also distinct; it does not extend the ordinary observation route to
remap workloads or establish installed or signed-release acceptance.

# Held ordinary init-process security observation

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
Any unrecognized or unreadable layout is unknown; the actual packaged
guest layout must still be confirmed in disposable KVM.

The host accepts only a running, coherent, registered standard guest and
workload, no pending deployment in that cell, healthy persistence and the
exact current VMM process identity. It checks VMM identity before and
after a private authenticated guest RPC and requires the guest's exact
init_security_observation capability and version-one strict typed
receipt. Older/remap guests are not silently treated as observed.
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
VM, disk, guest process, networking or schema is modified. No bootstrap,
runtime, UI or catalog activation is claimed by this held host-only
implementation; actual accepted guest/host integration and disposable
KVM evidence are separate.

# Held workload-root remap experiment (not a production profile)

This opt-in experiment does not change ordinary boot, guest admission, state
schema, UI, catalog or existing workloads. It is not rootless Podman.
Only a disposable GitHub-hosted workflow_dispatch may build the separate
instrumented guest after normal KVM and independently verified timing pass.
The ordinary guest remains mapped 0:0:65536; the test guest init alone uses
0:0:131072 for both UID and GID. The debug-only agent refuses startup unless
those exact outer maps and effective UID/GID 0 are observed. Release builds
with the experimental feature are prohibited.

The fixed HTTP Echo image is the previously independently inspected exact
amd64 child sha256:2c213d6c05a0f68adfe9c7fe1a78a314e5c4fee783e2ee8592d49f10d0c4513f,
config sha256:04fa556e62bddac2a783622a3cccc35d6d5c599199eecf75b6b4f2bc76c8c825.
It is volume-free, with stock distroless Go application listening on TCP 5678
and default hello-world response (see PUBLIC-CATALOG.md). The explicit UID:GID
0:0 override is experimental; no assumption of root compatibility is made.
No custom command, environment, capabilities, named volume, privileged mode,
host mount, alternate image or shared guest is allowed. The isolated host
fixture creates exactly one fresh cell, one service port 23006 and 128 MiB / 1 vCPU.

The fixed additional Podman argv is --uidmap=0:65536:65536 and
--gidmap=0:65536:65536, --image-volume=ignore and an inert candidate-only
label. No --userns auto/host/keep-id, fallback, host or guest subid edit.
Podman may interpret maps as intermediate IDs in nested/rootless detection;
see https://docs.podman.io/en/latest/markdown/podman-run.1.html.
Whether current Fedora Podman/crun/vfs/pasta support this precise contract
is unknown until the dedicated real KVM gate passes.

The authenticated fixed read-only observer accepts no selectors; it checks
both exact maps, selected digest/config/container identity and live PID twice,
process start ticks, distinct user namespace inode, UID/GID 65536 as observed
by guestd, supplementary groups only within child map, all five capability
sets zero, NoNewPrivs and Seccomp filter. It returns only fixed bounded
booleans/IDs, no application data or raw diagnostics. The fixture verifies
actual HTTP, repeats observation after same-cell stop/start, and tears down
the exact workload/cell. No host namespace or credentials inspection,
arbitrary command, migration, snapshot compatibility or general rootless
claim. Existing guestd/Podman outer UID 0 is unchanged; the claim, if verified,
is only remapping workload UID 0 away from guestd UID 0.

Select only remap_candidate on the KVM workflow. Separate fixture guest
evidence is archived; a failure publishes no runtime claim. Do not select
with other candidates or install the instrumented assets on a real node.

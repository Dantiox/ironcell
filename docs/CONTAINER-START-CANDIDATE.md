# Explicit typed container start hosted acceptance

Manual hosted KVM workflow input: container_start_candidate. Mutually exclusive
with all eight other application/profile candidates and all four kernel workflow
inputs (guest_kernel_candidate, guest_kernel_performance, guest_kernel_compile_check, guest_kernel_pinned_reuse). The normal KVM
suite and independently verified
timing artifact must finish first. A distinct standard optimized guest and remap
optimized production guest are built and their source, image, init, binary and
observer exclusions are checked by the existing production bundle verifier.
The fixture changes only the disposable daemon's standard asset path and installs
the separate fixed remap bundle at its previously absent package path. No production
host or signed image is updated.

The fixture uses new exact pinned NGINX, Whoami, CyberChef and HTTP Echo remap
profiles. Each runs in a separate guest. Real HTTP, separate guest inventory,
container metadata and live VMM process identity, durable desired intent, registered
DNAT and external peer denial/success are checked through explicit stop and start.
It also tests unrelated running HTTP service continuity, already-running conflict,
generic stopped workload conflict, unknown name, unauthorized/viewer denial,
maintenance admission freeze, operator start and no implicit cell boot. CyberChef
serves a bounded referenced static JS asset after start; remap independently repeats
the full authenticated kernel receipt and requires the same private SHA256 object
identity and retained owner/bundle pin, including after stop/start. The standard
guest's checked start validates exact existing Podman object in its private route;
the public fixture cannot independently observe historical standard IDs and does
not claim otherwise. No debug guest, arbitrary exec or EROFS test is used.

Pending/unknown operation and failure compensation, old/missing label, exact
no-recreate/no-pull argv, and guest identity mismatch must be covered by isolated
Rust tests in the host and agent integration. Do not manually mutate the live KVM
state or simulate a verified production receipt to obtain a pass. Typed profiles
are isolated; the independent generic service demonstrates no cross-cell effect,
not shared same-cell support. The test does not grant generic restart, implicit
cell boot, named-volume mutation, or restore. It is not installed ISO evidence.

Status: dedicated physical hosted KVM accepted on exact
[948f33c](https://github.com/Dantiox/ironcell/commit/948f33cadfd4f5a46a3cedc10b0466149f0825ff),
[run 53055499925](https://github.com/Dantiox/ironcell/actions/runs/53055499925),
with exactly one fixed success marker and no failure marker. The
companion specialized [production-remap run 53055488095](https://github.com/Dantiox/ironcell/actions/runs/53055488095)
also passed on that source. This includes fresh rebuilt and verified
variant bundles, not old remap bundle migration, arbitrary/rootless
workloads, or an installed ISO. Synthetic script/workflow predicates
alone remain insufficient runtime evidence.

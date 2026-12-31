# Production workload-root remap-v1 hosted acceptance (Phase B)

This is a distinct, opt-in **hosted KVM gate**, not an installed-host test,
generic UID/GID mapping mechanism, rootless Podman engine, or Store card.
The earlier experiment used a disposable debug observer. The new gate uses
only the exact production release guest binary built with `guest-remap-v1`,
verified against the fixed variant schema and actual ext4 init/agent evidence.
Ordinary guest configuration and 65536-ID bundle remain unchanged.

Exact strengthened-proof source
[948f33c](https://github.com/Dantiox/ironcell/commit/948f33cadfd4f5a46a3cedc10b0466149f0825ff)
passed the dedicated physical hosted gate
[53055488095](https://github.com/Dantiox/ironcell/actions/runs/53055488095)
with exactly one fixed success marker and no failure marker. The companion
typed-start gate [53055499925](https://github.com/Dantiox/ironcell/actions/runs/53055499925)
also passed on that exact source. Both used fresh verified guest bundles
after the proof change, so the rebuilt bundle pin is not interchangeable
with an older deployed remap cell. See [REMAP-PROFILE.md](REMAP-PROFILE.md);
no old-pin migration or universal rootless/installed-host claim follows.

Dispatch only `production_remap_candidate=true` on a GitHub-hosted runner.
The ordinary KVM suite and independently validated timing artifact must
succeed first. A distinct release build and manifest evidence artifact
then precede the candidate. No debug observer feature/route or arbitrary
guest exec is used; production packaging rejects debug observer markers.
All seven candidate flags exclude each other; raw diagnostic collection
is suppressed and only fixed stage/success/failure lines are reported.

The candidate checks that missing production assets and an actual ordinary
65536-ID guest bundle substituted at the previously absent remap path both
refuse admission before durable state change, disk creation, or DNAT.
This checks wrong bundle/map identity, not an intentional runtime kernel
map corruption. It then installs only verified production bytes at the
runner's fixed `/usr/share/ironcell/guest-remap-v1` path, compares all files
against the separate built bundle, verifies evidence again, and checks
the actual durable per-cell manifest, kernel and rootfs SHA-256 pin.
No global runtime guest path is changed.

The exact reviewed request is pinned Linux/amd64 HTTP Echo image
`docker.io/hashicorp/http-echo@sha256:2c213d6c05a0f68adfe9c7fe1a78a314e5c4fee783e2ee8592d49f10d0c4513f`,
with `http_echo_remap_v1`, explicit `remapped_root_acknowledged`,
UID/GID `0:0` inside the workload, one fresh isolated cell (1 vCPU /128 MiB),
no added capabilities, arbitrary commands, environment or volumes,
and one optional approved high TCP publication (23009 to 5678 for this
fixture). Incorrect image, user, volume and shared placement are refused.

After checked plan/apply the host's internal authenticated production
proof must agree with the exact manifest/config digests and actual outer
131072-ID map, distinct child map base/count65536, guest UID/GID65536,
zero capabilities, NoNewPrivs, Seccomp and PID limit 512. The private
container fingerprint must match the durable record and survive an actual
cell stop/start with unchanged cell incarnation, image, variant and bundle.
The published HTTP endpoint serves the fixed response before and after;
it is inaccessible while stopped. An unauthenticated proof is denied,
unknown workload proof is unavailable, and the old debug observer route
is absent. Host failure to receive correct proof before DNAT must also be
covered by separate admission/recovery fault-injection tests; no fabricated
kernel mapping or proof is supplied by this fixture.

A separate ordinary guest runs the same image without a remap profile and
retains ordinary paths/identity; its remap-proof route is absent. Remap
snapshots/restore are refused. Owner and bundle pin remain after workload
deletion, fresh reuse is denied until the exact cell is removed, and final
cleanup leaves schema7 sticky, no cells, containers, pending deployment,
ports, candidate disks/sockets or stale DNAT. This is not a migration or
capacity/backup claim.

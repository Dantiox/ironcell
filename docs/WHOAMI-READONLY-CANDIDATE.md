# Held Whoami read-only runtime profile (v1)

This is a candidate-specific acceptance gate, not a shipping Store default.
The existing mutable Whoami template and NGINX profile remain unchanged.
The closed candidate is exact public GHCR Linux/amd64 image:

* manifest `ghcr.io/traefik/whoami@sha256:4f90b33ddca9c4d4f06527070d6e503b16d71016edea036842be2a84e60c91cb`
* config SHA-256 `6fee7566e4273ee6078f08e167e36434b35f72152232a5e6f1446288817dabe5`
* observed registry index SHA-256 `200689790a0a0ea48ca45992e0450bc26ccab5307375b41c84dfc4f2475937ab`.

Anonymous metadata retrieval verified the index, child and config hashes
and sizes without pulling image layers. The image config has ENTRYPOINT
`/whoami`, no configured USER or volume declarations, and exposes TCP 80.
The source label corresponds to
[upstream Dockerfile at 7e57190](https://github.com/traefik/whoami/blob/7e57190724ca7c0a74aa7f878b6cefe13b11994f/Dockerfile),
which uses a minimal scratch filesystem and the Go executable. The
[upstream README](https://github.com/traefik/whoami/blob/7e57190724ca7c0a74aa7f878b6cefe13b11994f/README.md)
documents selecting a different port. This does not authenticate the
publisher or establish runtime behavior.

The held exact typed profile forces UID/GID `65534:65534`, explicit
`non_root_numeric` identity, fixed argument vector `["--port=8080"]`,
one new dedicated isolated cell (1 vCPU / 128 MiB), no additional
capabilities, environment, volumes, or arbitrary command overrides. The
fixed rootfs flags are `--read-only --read-only-tmpfs=false --image-volume=ignore`
with no added writable tmpfs. The last flag is permitted only for this
reviewed exact volume-free profile; it is not an arbitrary image default.
See [Podman 6.2.1 run](https://docs.podman.io/en/v6.2.1/markdown/podman-run.1.html).

## Separate disposable acceptance gate

Manually dispatch the KVM workflow with only
`whoami_readonly_candidate=true` on a GitHub-hosted disposable runner.
It must first pass the full ordinary guest workload suite and independent
timing artifact. Only then is a separate debug-instrumented guest built
with `kvm-whoami-readonly-observer` and fixed fixture output path. Production
ordinary/remap artifact verification rejects its observer route/label
markers; no shipping debug observer, arbitrary guest exec, or caller
path inspection is introduced.

The candidate script preserves the actual empty sticky schema-5 registry
from the ordinary run, previews with no publication and without effects,
then applies the exact reviewed request with one isolated-peer TCP 23007
mapping to 8080. It verifies actual HTTP, registered profile and same
cell incarnation through a stop/start, and repeats authenticated,
fixed-identity kernel observation. Observer results are bounded and
require mount root readonly, no writable application tmpfs or unapproved
writable application mounts, exact UID/GID, zero caps, NoNewPrivs,
Seccomp and readonly cgroup. Runtime pseudo-filesystems, generated files
and device masks are not proof that all mounts are readonly. The held
observer now shares the existing NGINX/CyberChef exact crun 1.32 device
proof: only the six fixed standard character device binds are recognized,
with exact type, flags, rdev and matching guest device/inode at both
observations. Arbitrary writable device/application mounts remain denied.
This is a source-backed correction with synthetic tests, not actual
Whoami KVM acceptance.

The next stage admits NGINX readonly and a legacy named-volume app while
Whoami remains running, verifies the mixed registry at schema 6 and
retained named-volume metadata, then removes all three workloads/cells.
Schema 6 remains sticky; no registry reset or retained disk replacement
occurs. No stale publication remains. No attempted-write/EROFS probe is
made: scratch lacks an appropriate shell and a known writable baseline,
so incidental DAC denial would not prove mount enforcement.

The held debug observer reports only a fixed failure category (standard
device, other observation contract, or timeout), never an actual mount path,
process identity or raw error. The workflow accepts only fixed stage/success text; candidate raw logs
and diagnostic artifacts are suppressed. Failure never gives a runtime
acceptance claim. Actual KVM success is required before reporting
candidate compatibility; no installed-node, trusted publisher, general
rootless or universal application claim follows.

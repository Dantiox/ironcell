# Held NGINX read-only runtime profile (v1)

Status: **candidate only**. No curated Store/TUI/CLI default is changed, and
existing containers are never recreated, remounted or converted. Do not
ship or advertise this candidate until its dedicated runtime acceptance
passes against the actual pinned guest build.

## Decision and immutable input

The closed typed profile `nginx_readonly_v1` is allowed only on
`docker.io/nginx/nginx-unprivileged@sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8`.
The original mutable NGINX preset remains unchanged. Anonymous metadata
verification observed the following exact Linux/amd64 child from
`stable-alpine` on 2026-12-30:

* index SHA-256 `b9d79d7aac95e04034fa9db151ec63d82bf3f9dd5fdeca24407901e1e9ff8509`;
* child SHA-256 above (2614 bytes);
* referenced config SHA-256 `005e8888e201134b2cc14026d226638eb1ff8e3f011360b3cdd707c4c66cf4f1` (14026 bytes).

Raw index, child and config bytes matched their hashes and descriptor
lengths; image layers were not fetched or executed. Config declared Linux/amd64,
UID 101, NGINX 1.30.9-alpine, TCP 8080, stock entrypoint and command, and
`Volumes: null`. It reported
[upstream revision 2c14cd9](https://github.com/nginx/docker-nginx-unprivileged/tree/2c14cd91735f547d4bbf2c353387efaae9b98535).
This metadata does not authenticate the publisher or prove runtime behavior.

The stock upstream Alpine slim Dockerfile at that revision moves the PID
file and all five NGINX temporary directories under /tmp. The inherited
Alpine Dockerfile restores the numeric UID. The IPv6 entrypoint script
handles non-writable configuration gracefully, template expansion is not
enabled by this profile and worker autotuning requires explicit environment.
Review exact sources:
[Dockerfile](https://github.com/nginx/docker-nginx-unprivileged/blob/2c14cd91735f547d4bbf2c353387efaae9b98535/stable/alpine-slim/Dockerfile),
[IPv6](https://github.com/nginx/docker-nginx-unprivileged/blob/2c14cd91735f547d4bbf2c353387efaae9b98535/entrypoint/10-listen-on-ipv6-by-default.sh),
[templates](https://github.com/nginx/docker-nginx-unprivileged/blob/2c14cd91735f547d4bbf2c353387efaae9b98535/entrypoint/20-envsubst-on-templates.sh),
[autotune](https://github.com/nginx/docker-nginx-unprivileged/blob/2c14cd91735f547d4bbf2c353387efaae9b98535/entrypoint/30-tune-worker-processes.sh).

## Fixed host and guest contract

The profile requires a fresh dedicated isolated cell (1 vCPU / 128 MiB),
no overrides for command, environment, user, capabilities, named volumes,
stack, devices or host network, and at most one optional host TCP mapping
to 8080. Generic checked-plan request fingerprint and durable exact-spec
hash bind the typed profile. A legacy request without / null profile omits
the field during serialization, preserving the previous exact spec hash.
A different profile, moving tag, retained cell, existing workload, orphaned
paths or unsupported guest version is refused; no unrestricted flags or
automatic fallback. The host checks guest health before durable workload
reservation and guest POST; initial microVM boot is necessarily earlier
for a fresh guest. The guest independently validates the fixed contract
and existing PID/seccomp preflights before any Podman mutation.

The only additional Podman argv for this candidate is:

```
--read-only --read-only-tmpfs=false
--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777,notmpcopyup
--image-volume=ignore
```

[Podman 6.2.1 run](https://docs.podman.io/en/v6.2.1/markdown/podman-run.1.html)
documents these options. Disabling automatic writable tmpfs and adding
one explicitly constrained /tmp avoids implicit writable image directories.
Ignoring image volumes is safe to propose only for this reviewed exact
volume-free image; do not extend it to manual or public workloads. Runtime
pseudo-filesystems, device nodes and generated host/resolver files are not
the same as image rootfs, and the profile does not claim that every mount
is read-only. This is not rootless Podman, SELinux confinement, data backup
or arbitrary image compatibility.

## ADR: state format and signed-update compatibility

The default state schema remains v1; existing v2 named-volume semantics
remain supported. Older v1/v2 readers could silently ignore additional
record fields, so a typed reservation sets **sticky v3** in the same durable
transaction as the pending profile, before guest POST. Readers accept v3
with or without named volumes and reject profile metadata in v1/v2, invalid
profile records or unknown enum values. No startup migration is triggered
merely by upgrading code or by legacy workloads. Deleting/reconciling the
last profile does not lower schema. Subsequent named-volume admission
retains v3; v3 supports the same ownership protections as v2.
Existing OS update schema fences block stage/rollback for all schema>=2
until target compatibility is proven, while read-only status/check remain
available. No signing or trust changes follow from this candidate.

## Required dedicated runtime evidence (not yet run)

Use the exact pinned stock image through an actor-bound checked plan in
an isolated disposable KVM guest; assert profile in durable registry and
actual HTTP demo from isolated peer. Recheck HTTP after stop/start of the
same cell and confirm profile and image identity unchanged. The future independent readonly_nginx_candidate workflow first completes
ordinary KVM gates and timing with the default guest binary. It separately
builds an instrumented guest with the explicit kvm-readonly-observer Cargo
feature, records distinct guest build evidence, and starts the disposable
daemon against that guest while preserving empty schema-2 state. No
production build or ordinary run enables that feature; the observer is
refused at compile time in a release profile. The fixed
authenticated observer has no arguments, command execution or write path;
an inert fixture-only marker on the exact named typed candidate plus
selected digest/config/running process metadata guards the observation.
It returns only bounded booleans/size/mode, with no raw PID, mount paths,
logs or environment. It checks actual process UID 101 as seen in the guest
namespace (not a rootless-runtime claim), mountinfo root ro, exact /tmp
tmpfs rw,nosuid,nodev,noexec, 16 MiB and mode 1777 via statfs/stat, and no
unapproved writable image-data mounts or anonymous volume mount metadata.
Runtime pseudo mounts and exact generated runtime files are distinguished.
crun 1.32 creates six standard character-device binds in user namespaces;
a writable bind at one of these fixed paths is accepted only with
devtmpfs/tmpfs, nosuid/noexec and exact character-device numbers and the
same underlying guest device/inode. No other device path is accepted.
Unexpected or ambiguous mounts/identity fail closed. No process-root file
contents are accessed. The candidate must pass again after real cell restart,
then teardown and a legacy named-volume workload must retain schema 3.

**Explicitly not performed by this first gate:** attempted-write/EROFS
testing and a private /tmp marker persistence/evaporation test. Actual mount
flags and metadata are not empirical write-denial proof. A later
CI-only write test must prove the harmless target is writable in an
otherwise equivalent non-root mutable baseline, distinguish EROFS from
incidental DAC EACCES and clean up its own exclusive probe if a write
unexpectedly succeeds. No general guest exec surface, host filesystem
access or live installed node mutation is warranted.
All mandatory seccomp/PID/masked-mount, legacy, store and stateful-runtime
gates remain independent. Do not activate the profile in the curated UI
before this gate passes.

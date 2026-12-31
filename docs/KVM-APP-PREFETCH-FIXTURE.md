# Held paired-app seed-only guest fixture

This is a fixed debug-only compile feature, not a production or measured
guest. It has not yet been booted or pulled images in a real microVM.

Build `ironcell-guestd` with `--features kvm-app-prefetch` in a distinct
debug target directory. Release-profile and combined observer/remap features
are rejected at compile time. The ordinary bundle builder refuses both the
route and profile markers, and production ext4 verification rejects either
marker. A future hosted harness must inject the exact seed binary into a
private clone of the verified **stock** ext4, never an ordinary bundle.
Boot with the existing guest init (unchanged UID/GID mapping and vfs store).
Do not run the seed binary on the host.

Only authenticated `GET /guest/v1/health` (fixture identity
`paired_app_prefetch_v1`, no ordinary admission capability),
`POST /guest/v1/kvm/app-prefetch`, and the one-shot post-success
`POST /guest/v1/kvm/app-prefetch-halt` are mounted. POST has no query or body and
one attempt per disposable VM. No application deployment, container
lifecycle, arbitrary pull, registry, command, secret or volume input is
available. Invalid input is rejected before pulling; an uncertain or failed
attempt (including timeout) requires discarding the preparation VM.

Successful POST returns the fixed profile/version, UID/GID range counts
65536, vfs/graphroot verified, zero container/volume/mounted-image flags,
anonymous pull and sync flags, and fixed `images.nginx` / `images.postgres`
objects with the full sha256-prefixed manifest and config digests and exact
declared-volume counts 0 / 1. No raw image metadata, paths, auth data,
process output or arbitrary strings are returned. Authenticated prefetch
failure is 503 with the fixed error message and one closed rejection
category (namespace, ambient, storage/inventory preflight, authfile,
image-specific pull/inspect, cleanup, postflight, sync or timeout).
Only the prefetch endpoint returns these diagnostics; health/halt retain
their fixed generic failure. Unauthorized requests 401, malformed 400,
repeated/busy 409. The categories are not a retry or acceptance signal.

The fixture verifies the real outer user namespace, effective UID/GID, vfs
graphroot/runroot, volatile /run, known credential file absence, and empty
container/external-container, volume, mounted-image and image inventories
before any pull. `podman image mount --format json` with **no operand and
no --all** lists already mounted images in pinned Podman 6.2.1 (its ABI
Mount implementation sets listMountsOnly); it does not create a mount.
The only two images are exact child digests for NGINX unprivileged 1.30.9 and
PostgreSQL 17.12 Alpine. Production image metadata verification is reused;
the prefetch additionally requires the exact declared-volume set (PG's
semantic claim is passed only to metadata validation, never volume
prepare/create). Pulls use an explicit empty auth file, an exact registries
config with the built-in auth-file helper only, TLS certificate verification,
bounded subprocess deadlines, no Podman retry, and no caller arguments.
The preparation-only pull child forces `HTTPS_PROXY=http://192.0.2.1:3128`
and removes all ambient proxy variables; the guest refuses any inherited
proxy settings. The hosted harness must provide this private fixed
CONNECT proxy and restrict its allowed Docker registry/auth/CDN endpoints;
the binary itself does not establish or attest the host firewall. These two fixed
configuration files are private on volatile /run, cleaned before success.
The exact image ID set and all empty inventories are rechecked, then a
fixed sync operation completes. The guest receipt is not a proof of
host-side artifact immutability.

After an exact successful seed receipt, the host requests the authenticated
halt endpoint with empty body and no query. This one-shot action only
publishes the fixed root-owned mode0600 marker
`/run/ironcell-guest/app-prefetch-halt.ready` on volatile tmpfs, containing
exactly `paired_app_prefetch_halt_v1\n`, atomically without replacing a prior
file, and returns `{"halt_ready":true}`. It is not a guest reboot command.
The host must verify the exact halt receipt. The separate temporary
initial-namespace PID1 wrapper must independently check the marker,
allow a bounded response grace, terminate
and reap only its own guest agent child, sync, remount root readonly, verify
that mount, and emit the fixed serial marker
`IRONCELL_APP_SEED_ROOTFS_RO_V1`. Missing receipt or serial proof means
discarding the seed; a VMM shutdown alone is not a clean ext4 proof.

Before a seed can be used, the separate host harness must shut down its own
VMM, wait for exit, verify detached ext4 consistency, restore the exact
original guest init and verified ordinary guestd in that private seed disk,
then re-read their exact bytes/mode,
independently verify init, RPMs, security profile, marker exclusion and no
persistent auth material, then hash the completed immutable seed. No seed
network or credentials may persist into timed trials. The actual cache hit,
zero egress attempt and both real application workload gates remain
separate and must pass on a disposable hosted runner. No production pin,
configuration, capability exemption, identity exception or workload
placement change is made by this fixture.

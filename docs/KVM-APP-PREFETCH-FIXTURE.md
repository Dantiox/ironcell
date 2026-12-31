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
`paired_app_prefetch_v1`, no ordinary admission capability) and
`POST /guest/v1/kvm/app-prefetch` are mounted. POST has no query or body and
one attempt per disposable VM. No application deployment, container
lifecycle, arbitrary pull, registry, command, secret or volume input is
available. Invalid input is rejected before pulling; an uncertain or failed
attempt (including timeout) requires discarding the preparation VM.

Successful POST returns the fixed profile/version, UID/GID range counts
65536, vfs/graphroot verified, zero container/volume/mounted-image flags,
anonymous pull and sync flags, and fixed `images.nginx` / `images.postgres`
objects with the full sha256-prefixed manifest and config digests and exact
declared-volume counts 0 / 1. No raw image metadata, paths, auth data,
process output or arbitrary strings are returned. Failure is a fixed
503 response; unauthorized requests 401, malformed 400, repeated/busy 409.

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
bounded subprocess deadlines, and no caller arguments. These two empty
configuration files are private on volatile /run, cleaned before success.
The exact image ID set and all empty inventories are rechecked, then a
fixed sync operation completes. The guest receipt is not a proof of
host-side artifact immutability.

Before a seed can be used, the separate host harness must shut down its own
VMM, wait for exit, verify detached ext4 consistency, restore and re-read
the exact verified ordinary guestd bytes/mode in that private seed disk,
independently verify init, RPMs, security profile, marker exclusion and no
persistent auth material, then hash the completed immutable seed. No seed
network or credentials may persist into timed trials. The actual cache hit,
zero egress attempt and both real application workload gates remain
separate and must pass on a disposable hosted runner. No production pin,
configuration, capability exemption, identity exception or workload
placement change is made by this fixture.

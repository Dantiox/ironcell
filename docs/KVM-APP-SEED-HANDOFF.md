# Held actual direct application seed handoff

The seed-only guest fixture (63d55f2 and 5894c0d) and direct app probe
(668192d) are prerequisites. This is a separate hosted-only seed
orchestrator, not production admission, general image pulling, update,
or a timed application comparison. No local/user host execution is
supported. No actual hosted seed result is claimed by the offline tests.

## Fixed same-run inputs and output

Build the exact checked source's debug fixture with
cargo build --locked -p ironcell-guestd --features kvm-app-prefetch
--target-dir "$RUNNER_TEMP/ironcell-app-prefetch-build", independently
of the ordinary release guestd. The builder must verify the exact
stock kernel/rootfs/RPM evidence and CH/ch-remote pins in dist/guest
and dist/bin. The ordinary guest builder rejects the fixture markers.
The seed uses only its fixed debug binary path and verifies x86 ELF,
prefetch and halt markers; no caller binary, image or registry argument.

On a manual disposable hosted runner only, pass the exact CI identity
and IRONCELL_KVM_APP_SEED=v1 to scripts/kvm-prepare-app-seed.py as root
in the runner's original network namespace. The orchestrator creates
its own fresh disconnected network namespace for the seed VM. It
requires the exact tracked source commit, empty initial namespace
interfaces/tables, /dev/kvm, and no installed IronCell state. The
workflow must provide fixed same-run source/build inputs; no dispatch
from this document.

The final root-owned private directory is
$RUNNER_TEMP/ironcell-app-seed, with:

- prepared.ext4 (8 GiB sparse, mode 0400), exact seed disk;
- prefetch-guestd (mode 0400), the verified seed-only binary, not
  present in the disk after restoration;
- seed.json, exact existing direct driver's ironcell_app_seed_handoff_v1
  schema (CI identity, stock and seed digest, original guestd/init/seccomp
  hashes, fixed live receipt, clean/empty/auth-absence gates);
- seed-egress.json, independently validated exact
  ironcell_app_seed_egress_v1 sidecar binding the same CI identity and
  seed hash to the bounded proxy evidence and clean rootfs halt.

No partial output directory is published. Raw disk and fixture stay
private on this disposable runner for the subsequent same-run direct
probe; do not upload the disk or raw VMM logs as diagnostics. Only
sanitized evidence is suitable for artifacts. Failed uncertain scratch
remains private for disposable runner teardown, never uploaded.

## Restricted seed network

The fixed two image manifests and 18 layer descriptors were checked
through anonymous registry metadata requests; every layer redirect
observed was HTTP 307 to production.cloudfront.docker.com (no layers
downloaded, no signed URL or token printed). All 20 layer/config
descriptors are unique, total compressed bytes 145716257, largest
115342126. Only these three exact HTTPS hosts are allowed:

- auth.docker.io
- registry-1.docker.io
- production.cloudfront.docker.com

The seed fixture's fixed Podman child sets only HTTPS_PROXY to
http://192.0.2.1:3128, clears/rejects ambient proxy and credential
overrides, requires TLS verification and zero retries. The fixture
exposes only the exact pinned images and one authenticated attempt,
not a general pull endpoint. The guest has no direct Internet/DNS
route, veth uplink, NAT or forwarding. Its isolated TAP ingress is
limited to exact guest MAC/IP/ARP, TCP to the local proxy port and
guest agent replies. An independent synthetic TEST-NET packet must
increment the drop counter; actual seed direct egress attempts must
stay zero. Unknown traffic fails closed.

A local inner TCP relay in the isolated namespace connects solely to a
mode-0600 AF_UNIX socket in the outer runner's private root-owned
directory. The outer proxy verifies root peer from a separate network
namespace. It accepts only CONNECT to an exact allowlisted hostname
on port 443, no IP literal, URL path, credential header, body or
unknown headers. It resolves fixed public IPv4 addresses once, rejects
private/special answers, pins numeric peers, and checks the bounded
TLS ClientHello's visible exact SNI against the CONNECT host; ECH is
rejected. TLS remains end-to-end to the registry/CDN. There is no TLS
decryption or HTTP path observation, so the exact image/API contract
is independently enforced by the trusted fixture and exact OCI receipt.
No raw traffic, registry token, URL query, bearer token or DNS address
is recorded. Bounds include 64 tunnels, 8 active, 256 MiB total,
160 MiB per tunnel, 240-second tunnel deadline and 20-second idle.
All three hosts must have a successful tunnel, no denial/failure,
no active relay/tunnel on completion, and observed incoming encrypted
bytes at least the fixed compressed descriptor total. A new CDN
hostname or TLS protocol variation is a failure, not a reason to
expand policy automatically.

## Clean seed and exact restoration

Only a private unmounted copy of the exact stock ext4 is resized to
8 GiB and edited. Original init and release guestd bytes, root-owned
0755 mode/project 0 and the known SELinux xattr are captured and
verified. Unknown xattrs or hardlinks fail closed; no arbitrary image
mount or user file is touched. Temporary seed init preserves the exact
stock setup/map but retains the initial guest PID 1 and starts the
fixed mapped guestd as its owned child.

For the known Fedora usrmerge layout, /sbin must be the exact
single-link symlink to usr/sbin (or a real directory in the explicit
non-usrmerged fixture). Fedora's [Unify bin and sbin change](https://fedoraproject.org/wiki/Changes/Unify_bin_and_sbin)
introduced precisely one additional relative link, /usr/sbin to bin.
The checker allows only a real /usr/sbin directory or that literal
single-link symlink with a real /usr/bin directory. Every applicable
name (/sbin/init, /usr/sbin/init, /usr/bin/init) must resolve to the
same regular inode before and after each replacement. The canonical
path is used for debugfs mutations because its read-only lookup
follows intermediate symlinks but rm/write parent lookup does not;
rm through an alias can even leave a zero-link inode while returning
success. All canonical parents must be directories, the old entry
must actually disappear through each alias before writing, and any
unexpected symlink is rejected rather than followed; no generic
recursive resolution or fallback. The original metadata/link-count/
bytes checks and detached fsck remain mandatory. Real synthetic
unmounted ext4 tests both exact layouts through full prepare and
restoration offline, and separately rejects other first/second links.

The authenticated, empty prefetch POST is attempted once. HTTP failure
diagnostics are fixed codes for status 400/401/409/503/other, transport,
protocol, deadline, response bound or invalid success JSON. A prefetch
503 may supply one category only through the exact bounded fixture
error object with keys error/category, the fixed failure message and
one of the compiled category enums (namespace, environment, storage,
inventory, auth preparation, fixed image pull/inspect, cleanup, sync,
deadline). Unknown bodies, extra or duplicate keys and unknown
categories remain generic 503. Halt cannot supply a prefetch category.
No raw response, exception, credential, tool output or network
destination is emitted. Error categorization changes neither the
success receipt nor any acceptance, retry, cleanup or egress rule.

The authenticated fixed prefetch receipt must prove exact two image
identities, empty containers/external containers/volumes/mounted
images, vfs graphroot, anonymous pull and sync. The authenticated
fixed halt endpoint must return halt_ready=true after publishing its
exact root-owned mode-0600 marker on /run tmpfs. The initial PID 1
checks marker type/owner/mode/size/content, gives the response one
bounded second to flush, terminates/reaps only its own child, syncs,
remounts the ext4 root read-only, verifies one exact read-only root
mount via /proc/mounts, syncs and emits a fixed serial RO marker.
The host verifies that marker and the stock kernel release, then
requests shutdown of its own VMM and waits for exit. VMM exit or a
sync receipt alone is not a clean halt claim.

Only then does the host perform detached read-only fsck, verify fixed
persistent vfs container metadata/volume directory absence and exact
two image IDs, reject known persistent/runtime auth and shutdown-marker
paths, restore original init and release guestd bytes/mode/owner/known
SELinux xattr, re-read them, independently verify unchanged seccomp
digest, fixture marker absence, another read-only fsck and final stock
identity. This proves explicit file metadata (not inode-number or
timestamp equality) and the bounded known storage/credential checks,
not a general arbitrary storage forensic scan. Live fixture inventory
is authoritative for mounted images and external containers.

The subsequent direct driver must validate the same-run seed.json
and seed-egress.json (including exact seed hash) before cloning it
into its separate no-uplink timed namespace. A successful seed alone
does not establish application runtime, kernel policy, owner pin,
material regression, or installed ISO acceptance.

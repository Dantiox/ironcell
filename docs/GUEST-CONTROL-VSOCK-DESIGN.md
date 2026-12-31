# IC-05: isolated guest control transport (held design)

Status: proposal only, based on 8bd6948d1e0bf9bf1f4810aa82be201483fd11af.
No guest/host changes, production activation or KVM result. Keep the existing
TCP mode for existing cells until a separate reviewed migration exists. Never
fall back to TCP from a cell that declares vsock.

## Current implementation and threat boundary

- `crates/ironcelld/src/vmm.rs` generates the kernel command line containing
  the **hash** of a random per-cell token and uses HTTP to the allocated
  workload IPv4 address and configured guest agent port (9444 by default).
  Current readiness accepts any successful JSON with the expected variant
  distinction; it does not bind an exact cell or boot identity. There is no
  Cloud Hypervisor --vsock argument.
- `scripts/build-guest.sh` executes guestd in an outer user and mount namespace,
  not a new network namespace; ordinary mapping is 0:0:65536, remap variant
  0:0:131072. The init configures Ethernet and writes the token hash under
  /run before starting guestd on 0.0.0.0:$AGENT_PORT.
- `crates/ironcell-guestd/src/main.rs` uses Axum TcpListener and checks
  Authorization Bearer against this digest. A missing digest refuses requests,
  but current loader can prefer a valid hash file over cmdline. The standard
  router caps bodies at 512 KiB, remap at 4096 bytes; these limits must remain.
  Authenticated TCP is plaintext on the bridge, not a private management link.
- The host has per-cell token state, saved on reservation before spawn
  (`api.rs:ensure_cell_exists_and_start`); the current token survives ordinary
  restarts. Multiple API/recovery/admission modules independently construct
  guest TCP URLs, so converting readiness only is insufficient.
- A malicious guest kernel, guest initial-namespace root, or compromised
  guestd remains inside the cell trust boundary and may impersonate a guest
  agent. Neither a CID, boot nonce, bearer digest, nor an authenticated
  response is remote attestation. Isolation from a normal untrusted workload
  and protection across different cells are the goals. Do not claim protection
  from malicious code already controlling the VMM/host.

## Pinned device, kernel and namespace dependencies

[Cloud Hypervisor v55.0 vsock documentation](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/docs/vsock.md)
describes the userspace device: `--vsock cid=<3+>,socket=<private-path>` exposes
a per-VMM host UNIX stream listener. Host kernel AF_VSOCK is unnecessary.
For host-to-guest stream mode send exactly CONNECT 9444 followed by LF and
wait for OK <allocated-host-port> followed by LF. The implementation
[unix/muxer.rs](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/virtio-devices/src/vsock/unix/muxer.rs)
sends that acknowledgement when the connection becomes established; it
drops guest packets whose destination is not host CID 2. Guest-initiated
connections use <path>_<port> listeners; **create none**. No shared global
host VSOCK router is needed; the Unix socket selects the VMM. Require unique
durable CIDs anyway for diagnosis, exact readiness and future compatibility;
CID equality by itself is not proof of which process owns a socket.

The exact stock CH 7.2.8 source
[ch_defconfig](https://github.com/cloud-hypervisor/linux/blob/ch-release-v7.2.8-20261223/arch/x86/configs/ch_defconfig)
builds VSOCKETS, VIRTIO_VSOCKETS, VIRTIO_VSOCKETS_COMMON and VIRTIO_PCI in;
loopback is off. This is source config evidence, not an extracted stock
binary or real guest probe. The verified minimized Fedora 7.3.11 config
(SHA256 56d97edb891f2cd7facc99d766edeaf233c37fe65463e4508f35225601e8ca83)
has VSOCKETS off; Secureblue full composes that minimized policy and adds
hardening, not a vsock device. Neither candidate currently promises support.
A separate held kernel fragment must require CONFIG_VSOCKETS=y,
CONFIG_VIRTIO_VSOCKETS=y and CONFIG_VIRTIO_VSOCKETS_COMMON=y through actual
olddefconfig plus embedded-config verification, preserve PCI and all
hardening, and prove actual boot on stock and each proposed candidate.
No modules fallback, no host kernel changes.

Linux guest source [7.2.8 af_vsock.c](https://github.com/cloud-hypervisor/linux/blob/ch-release-v7.2.8-20261223/net/vmw_vsock/af_vsock.c)
and [7.3.11 af_vsock.c](https://github.com/gregkh/linux/blob/v7.3.11/net/vmw_vsock/af_vsock.c)
permit creation of a stream socket; only reserved port binding checks
CAP_NET_BIND_SERVICE. 9444 is outside that range. The trusted bit requires
CAP_NET_ADMIN in init_user_ns, which the outer user namespace does not
have. Do not assume trusted-only operations work: real held guest bind,
listen, accept and peer CID check in both mappings are mandatory.
The initial network namespace is global. Its child_ns_mode is write-once
and defaults to global; future local children cannot escalate to global.
Global namespaces share vsock accessibility, so a separate workload netns
alone is not adequate. In 7.3.11
[virtio_transport.c](https://github.com/gregkh/linux/blob/v7.3.11/net/vmw_vsock/virtio_transport.c)
the virtio stream transport requires global mode. A candidate-only guest
init can set and verify /proc/sys/net/vsock/child_ns_mode=local **before**
creating any workload netns while leaving initial namespace guestd global.
This is a defense-in-depth proposal; must verify on both exact kernels,
with Podman/pasta, not assume a namespace or late write protects old children.

The available local Fedora containers-common-0.70.0-1.fc45.noarch profile
(/usr/share/containers/seccomp.json SHA256
039d45b328c334bd5fc58f8cc5c5c6d291676982fd260307a103358d1bfc807a)
is same RPM version as previously recorded guest CI. It explicitly returns
EPERM for socket first argument masked equal to AF_VSOCK (40), unconditionally;
upstream [Podman v6.2.1 vendored profile](https://github.com/containers/podman/blob/v6.2.1/vendor/go.podman.io/common/pkg/seccomp/seccomp.json)
has the same rule. This is not a measurement of the actual guest filter.
The broad profile also enumerates socketcall and socketpair, so do not equate
a native x86_64 socket denial with complete compatibility-ABI or indirect
creation denial. The guest preflight in security.rs currently validates
general vendor profile shape, not this exact socket-family rule. Verify the
actual profile and loaded effective filter in both guest variants; test native
socket, supported compat ABI (including multiplexed socketcall if present),
and relevant alternative/inherited socket paths. If deny cannot be proved,
hold the vsock release; do not broaden network capabilities, change vendor
policy silently or allow generic guest-to-host sockets.

## Narrow first implementation (subsequent reviewed changes)

1. New-cell opt-in only, initially ordinary standard isolated cells. Add a
   durable typed control mode and verified guest bundle pin, CID and boot
   generation. Legacy schema defaults to legacy TCP; unknown/mixed metadata
   fails closed. Bump sticky schema (current maximum 8) and update all
   schema/identity/snapshot validators and bootc compatibility gates. Older
   daemon/image must not open a vsock cell as TCP. No automatic migration or
   old-rootfs relabel, no existing remap lifecycle changes. Remap support
   requires separate acceptance. KVM-only fixtures remain explicitly distinct.
2. Reserve CID 3..(u32::MAX-1), collision-free across all retained/uncertain
   cells under existing mutation lock; persist before VMM spawn. Do not
   derive from hash, IP or mutable process index. Reuse only after provable
   cell teardown, no pending operation and durable state deletion. Persist
   and check exact mode and guest asset pin when restarting. Private short
   per-cell/socket path within Linux sockaddr_un bound, root-owned mode0700
   directory, socket no group/other access. No traversal/symlink, no unlink
   stale/unknown socket based only on a name or PID. Refuse preexisting path,
   bind VMM process-start identity and socket inode/peer pid via SO_PEERCRED;
   delete only exact previously recorded socket after verified process exit
   (no recursive deletion). Do not expose private paths, boot token or nonce
   in public inventory/metrics. Ensure host systemd restrictions actually
   permit the new local Unix socket, never relax arbitrary socket families.
3. Explicit boot command-line transport/expected CID/boot generation and
   token hash: strict exact fields, reject duplicates or conflicts and
   unknown modes. Vsock init/guestd listens only on AF_VSOCK SOCK_STREAM,
   port 9444, verifies actual local CID and peer CID=2 on accept. No TCP
   listener or transparent bridge proxy. Use existing authenticated router,
   separate small async listener (nonblocking CLOEXEC FD + Tokio AsyncFd
   or reviewed vendored tokio-vsock; Axum 0.8 listener trait), never acquire
   initial-user-namespace privileges merely to make bind succeed. Preserve
   guest capability and task/volume isolation and standard/remap routings.
4. Central host guest-client factory: all lifecycle/read/metrics/quiesce/
   checked-start/volume/remap/recovery RPCs go through durable mode.
   Extend existing ironcell-client UnixStream HTTP exchange with a typed
   private vsock endpoint, no caller-supplied URL. Send one exact preamble,
   read at most 14 bytes for canonical OK plus unsigned decimal u32 and LF
   (check no sign, leading zero, reserved port or extra bytes), bounded
   incremental read, then HTTP/1.1 one request, Connection: close. No
   pipelining, no application bytes before acknowledgement. Strict total
   connect/ack/read/write deadlines, existing per-operation response caps
   mandatory including HTTP framing; bounded headers/line length and
   request body, connection concurrency, idle/header deadlines on guest.
   A timeout or interrupted mutation remains pending until proven safe;
   do not retry mutations automatically. Mock stream tests reject malformed,
   oversized, partial, missing acknowledgement and stalled peers.
5. On safe stopped-to-fresh-boot transition rotate random per-cell bearer,
   persist new hash/host secret generation atomically before launch. Never
   rotate an uncertain/live process or recover with old fallback token.
   No bearer in process arguments or serial; no token in snapshot manifest,
   diagnostic output or public response. Health authenticates it, then
   requires exact typed version, declared cell, boot nonce, actual CID,
   transport and guest variant/profile markers. Wrong/missing/unexpected
   response refuses admission/port publication and marks recovery uncertain.
   A fresh boot nonce is not secret and proves consistency, not authenticity.
   Rotate only before fresh launch, no blind recovery-retry or weakening of
   existing pending-deployment/stop/DNAT gates. The private socket plus
   host peer CID and per-boot bearer provides first-phase link and host
   authorization; it is not mutual cryptographic guest-agent identity.
   If a later session requires cryptographic server proof, separately
   design bounded authenticated key provisioning/pinned proof (not a public
   token hash used as a key or TOFU across uncertain recovery). Hold this
   part of the full authenticated-session milestone until proven.

## Acceptance and non-goals

Unit fixtures: exact config parsing, duplicate/stale CID/reservation/schema,
legacy reads and unsupported updater/rollback, symlink/foreign/overlong
socket, wrong peer process/UID/CID, bounded preamble and header/body,
timeout, malformed/oversize response and no TCP fallback. Assert every
guest-client call site uses the durable endpoint, no untyped localhost or
network fallback. Failed stop must not release CID or unlink foreign socket.

Opt-in disposable hosted KVM: first two fresh vsock ordinary isolated cells
with distinct CIDs and tokens, actual readiness and lifecycle through their
own private sockets; wrong token/cross-cell replay, stale prior boot token,
wrong boot nonce, unexpected profile or transport, wrong host peer and
guest-side connection attempts denied; workload native and supported
compat socket paths fail, no reachable guest-to-host suffix socket; actual
9444 TCP connection refused in vsock cell from host/neighbor including
published ingress while application HTTP still works. Verify no published
ports before exact authenticated readiness, no fallback after missing/malformed
socket, daemon restart with live VM, stop/start with new token/generation,
pending quarantine, normal workload start/stop/delete/log/volume/snapshot
and cleanup with secure CID reuse. Existing TCP cell continues its prior
lifecycle in the same fixture without new access. Then separately test
closed remap and the measured hardened kernels before offering either.
Keep diagnostics fixed categories; never emit guest bearer, raw socket
paths, private process IDs or raw protocol data. No production enablement
until all relevant real KVM and ISO/bootc compatibility gates.

This design is not an implemented protocol, a cryptographic remote
attestation mechanism, a hostile-guest-root sandbox, proof of no VMM
vulnerabilities, or a recommendation to weaken any existing policy.

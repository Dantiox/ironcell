# Held test-only Memos object identity model

The model in `ironcell-guestd/src/memos_object_binding_model.rs` is compiled
only under `cfg(test)`. It does not expose a route, capability, feature,
subprocess invocation, production state, host target or app account. Its
synthetic tests cover **parser and transition invariants**, not actual Podman
or process evidence. It must not be used to approve an operator action.

The fixed descriptor comes from the existing Memos private catalog and
source-reviewed 26.11.3 OCI metadata: Docker Hub child manifest
sha256:5466b9cc0b652b7f93bba3a3e5f4d77fd8552420c6e98ea07508a04d4bcef86a,
config sha256:a950c1e80f4f9df9baf7f65a21590b076bab594045b588e2b92aea8e155a3eb3.
See [private catalog bootstrap review](PRIVATE-CATALOG-BOOTSTRAP-DESIGN.md).
This model fixes a disposable owner, no caller-selected arguments, no env
override, UID/GID10001, 1 CPU/512 MiB, guest-only TCP5230 and one owner-scoped
local data claim. It is not a new remap or rootless feature.

## Required actual fixture before use

The ordinary run currently discards the successful Podman stdout and
verifies by name. Do not recover a lost successful create by name.
For a separate debug-only fixture, reuse the validated exact fixed Podman
launch and immutable image selection, verify selected config+manifest and
owner-scoped volume metadata before mutation, verify entire inventory empty,
and persist one-shot intent before any acquisition/volume/create side effect.
Require an exact bounded successful detached-run stdout (64 lowercase
nonzero hex bytes plus LF), no mixed output, no stderr or raw object ID logged.
Use absolute local Podman, bounded owned process/deadline/kill-on-drop and
no fallback. Under the exclusive mutation lock, project only fixed selected
metadata by the captured full object ID, not arbitrary name or caller ID.
Check exact identity, pinned image/config, fixed launch argv/resources,
expected single volume/port and absence of unexpected objects; validate
volume labels/driver/options separately using the existing volume helpers.
Never project Config.Env, data paths, arbitrary labels or secret values.
The typed synthetic ObjectSample is a narrow receipt schema, not a proof
that Podman v6.2.1 emits that shape; independently review exact Go inspect
fields/nulls/devices/mounts and actual KVM outputs before wiring.

For process proof, factor existing ordinary selected-init observation
primitives to inspect the exact captured object ID and pin proc/cgroup2 FDs;
require stable PID start ticks, exact cgroupfs parent/leaf full ID and
selected PID membership, UID/GID and root supplementary group checks,
all five capability masks zero, NNP, seccomp filter and pids512. Obtain
two exact samples around an independent second fixed-ID inspect and verify
stable process/cgroup identity; no PID/name adoption. The synthetic
KernelSample models these projected facts but they are not user inputs to
a production proof. Independently validate the seccomp launch metadata and
root mapping too. A private hashed object ID receipt may then be proposed;
do not expose raw IDs, app payload, credentials, paths or account data.

The one-shot state model represents Fresh, Posting, Unknown and Bound:
cancellation or invalid/failed completion cannot grant another attempt.
A real fixture must durably persist Posting before side effects, bind
completion to the single owned command/session, fsync a verified result
before publication, and never reissue or clear the intent after timeout,
cancellation, crash or reboot. The model performs no persistence and does
not prove crash consistency. Even a valid receipt does not open a setup
transport. Host durable binding, exclusive VMM/owner/IP reproof,
snapshot-generation fencing, authorization, real isolated KVM positive and
negative cases, and release binary route/marker exclusion remain separate
gates. Existing normal guest handlers are unchanged.


The test-only subprocess follow-up runs fixed synthetic snippets in
`/usr/bin/python3 -I -S -c` (no shell, inherited environment, Podman, network,
or guest state). At most 66 stdout bytes are read: the 66th rejects overflow;
a 65-byte exact LF ID is accepted only after successful exit. Stderr is
redirected to the null device and never buffered, logged or inspected (this
does not impose a byte-count restriction on the child's writes). Actual tests
cover valid output, excessive stderr, nonzero exit even with valid output,
overflow, invalid UTF-8, short output, stderr-only, deadline and explicit
cancellation. On a failed/uncertain result the owned child alone is killed
and a bounded reap attempted; tests require that this synthetic direct child
is reaped. Dropping the child enables kill-on-drop, not a proven timely reap.
This does not prove cleanup of Podman/conmon, descendants, or any object
created before timeout. ID syntax alone cannot distinguish image IDs from
container IDs; only trusted command provenance and independent inspection
of the exact object can establish that distinction.


A subsequent synthetic full-ID inspect fixture uses only projected Podman
v6.2.1 fields already used in IronCell: `checked_start.rs::FORMAT` and
`init_security_observation.rs::FORMAT` for the object ID, name, image digest,
image ID, process status/PID, user and argv; `volumes.rs::verify_mounts_policy`
for Type/Name/Destination/RW; and the checked-start HostIp/HostPort mapping.
Its planned fixed argv is `podman --remote=false container inspect --format
<fixed projection> <captured full ID>`. It merely tests construction and
strict decoding of synthetic bytes, not Go-template execution or an actual
Podman object. Only the exact single owner-derived named mount and guest
5230/TCP binding are accepted, using the existing volume name helper.
Unknown or duplicate JSON fields and malformed, mismatched, oversized, or
unstable outputs fail closed, including alternate port/mount metadata.
The mount projection does NOT prove owner label/driver/options, actual
write access, complete inventory, host firewall/no DNAT, or application
identity. Those require separate observations. The source of exact Go
template semantics and any different real guest response still needs
review or actual disposable KVM verification; no parser loosening based
on this synthetic test. Nothing invokes Podman or inspects a live process.

## Test-only durable attempt fence

The separate journal primitive is tested on real private temporary filesystem
directories, without Podman or VM operations. It borrows the existing numeric
Echo journal's exclusive mkdir, fixed nofollow relative open and fsync
pattern, not its production schema. Only a **fresh process-local permit
issued by the owning disposable fixture launch** may attempt the single
claim. That permit is burned before any operation, including failure.
Exclusive fixed private directory creation is synced to its parent, then
a fixed private O_EXCL Posting record (owner, exact pinned digests and
fixed descriptor hash) is synced as both file and directory. No overwrite,
repair or unlink on failure. The exact owned directory/record descriptors,
inode, mode, owner, link count, bounded bytes and readback are verified.

Reopening an existing journal yields only Posting or Unknown. Empty,
missing, corrupt, unsafe or uncertain records are Unknown; neither state
grants any mutation, including when a whole directory disappeared. A new
permit must NEVER be recreated from missing journal state, process reboot,
guest restart or a reused disk. The pure model cannot independently
establish a fresh disposable disk or detect root-controlled journal removal,
disk rollback or replacement; host-side launch generation and disposal
proof are required. No crash-power-loss simulation, storage-device durability
attestation, success/Bound record or production recovery is claimed.

The next hosted fixture must issue its only permit after independently
verified fresh private cloned disk and authenticated isolated guest startup;
require complete empty inventory, fixed exact storage and security
prerequisites. Hold the exclusive mutation guard and persist this intent
before acquisition or container/volume creation, then use fixed exact
image/config selection, owner-labeled local-driver/options volume metadata,
bounded full-ID capture and two independently obtained ID inspections.
Require complete inventory with exactly the captured ID, same mount/port
metadata and separate pinned procfd/cgroup2 selected-init proof. Only a
confirmed, bounded authenticated receipt could be reported to the host;
unknown failure requires disposal of the owned fixture, never reattempt
or adoption by name. Host privacy, no public DNAT, current VMM and host
generation evidence need independent acceptance. No route is enabled here.

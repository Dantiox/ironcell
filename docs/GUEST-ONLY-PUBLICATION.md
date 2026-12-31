# Guest-only publication scope (held)

The optional standard workload field `publication_scope: "guest_only"`
requires explicit `placement: "isolated"` and exactly one TCP port
mapping. It cannot be combined with a typed runtime profile in this
slice. Omission retains byte-for-byte historical request serialization
and existing node publication semantics (including auto_port_forward).
No catalog card, app login or setup proxy/tunnel is added.

Example: reviewed JSON/TOML checked stack or direct CLI:
```sh
ironcellctl container deploy --name private-app --image <reviewed-reference> \
  --user 101:101 --placement isolated --port 18080:8080 --guest-only
```
The address is just a listener in the dedicated microVM. No host DNAT
or reply exception is created; a trusted local host administrator can
still reach the guest. The app does not inherit API authentication,
HTTPS, source CIDR restrictions or a private user session. Guest-to-
host/cross-cell and InternetOnly policy are unchanged. This is not a
claim that external packet paths are independently accepted yet.

The owner ledger key must equal the exact canonical isolated placement
helper (including long-name hashing and repeated-hyphen handling), and
match the embedded cell name. Noncanonical retained records or stale
legacy public intents by that owner/target fail before allocation.
The exact parsed IPv4 target is checked separately from cell/workload
labels, including pending rules and both actual nft publication
boundaries. Retained guest-only cells require a known canonical IPv4.
The durable schema v9 and exact cell-owner ledger are committed before
the guest POST with a scope-bound pending reservation; an interrupted
or failed deployment retains that owner. It remains through container
deletion/recreation; only confirmed cell deletion removes the ledger
entry, and the schema fence remains sticky. Another owner or an
ordinary/public redeployment of the same name is refused while the
cell survives. No promotion API exists. Old binaries refuse v9
rather than interpreting the new scope as public. Existing updater
schema guard blocks boot-changing operations after v9 until separately
verified compatibility. Snapshot identity binds the private owner,
preventing a pre-scope/other-owner snapshot crossing the boundary.
Guest-only host-local port reservations do not conflict with unrelated
node DNAT tuples; one workload and one port per isolated cell initially.

Inspect the returned `publication_scope` field or the CLI/UI label.
`/v1/ports` continues to mean actual managed DNAT intents only.
Do not infer reachability from the guest listener or lack of external
publication. A future authenticated app setup transport and Memos
first-admin/registration/volume acceptance remain separate work.

Offline mock router, state/schema, checked-plan and snapshot tests
are the first gate. Dedicated disposable real packet-path and KVM
acceptance is still required: actual guest TCP listener, verified
host direct path, denied routed LAN/WAN host and direct guest ingress,
no managed DNAT/published_reply rule, stop/restart/recovery/delete,
legacy unrelated public mapping intact and zero cross-cell/host
control-plane bypass. No live host/KVM testing was done here.

## Dedicated hosted KVM candidate

The exclusive manual `guest_only_candidate=true` mode (all other flags
false) requires successful ordinary KVM and independently verified timing
first. It runs only in the disposable hosted runner's fixture network,
after the ordinary daemon has stopped. No local host execution, new
proxy, app-level access control or default-publication change is intended.

The fixture uses the same fixed immutable unprivileged NGINX image for
two separate isolated guests. The guest-only mapping is VM port 23031
to container 8080, not a node publication. The trusted local host must
get real NGINX HTTP directly from the private guest. Before any public
workload is deployed, the isolated peer with an RFC1918 source address
and explicit route through the node must fail to reach the node tuple or
the guest address. Counter-only rules before managed DNAT and before/
after the managed forward filter match the actual peer interface,
source IP, destination IP, TCP destination port and initial SYN. An
observed SYN before and no new matching SYN after the filter confirms
that direct routed ingress reached the node and was not forwarded.
HTTP error responses are not counted as transport denial.

An unrelated public workload then reserves the same node tuple, must
actually serve HTTP through the isolated peer, and remain healthy when
the direct private path is denied again. Structured nft JSON and the
public API/durable owner inventory must agree: no private DNAT intent,
no private publication/reply rule, exactly two ordinary public
prerouting/admission rules targeting the independently observed public
cell IP. Both host-private and peer-public HTTP are positive controls
around each routed private denial.

The dedicated temporary daemon listens on the protected Unix socket
only. A daemon restart and a private cell stop, snapshot/restore and
start must keep the private scope and reestablish the same guest
listener; the unrelated public mapping survives private-cell operations.
Deleting the private workload retains its owner ledger, while attempting
public promotion using a different unused node port returns the
specific owner-fence error without state change. A fresh reviewed
private deployment reuses the cell and remains guest-only. Final
confirmed cell deletion removes its owner marker and disk/socket, both
workloads and all managed publications are gone, and schema v9 remains
sticky. The fixture removes only its own passive table and peer alias/
routes, uses bounded requests, and prints only fixed stage labels.
Failure cleanup is best effort before the disposable runner is discarded;
no live-host or universal external ingress claim follows from this gate.

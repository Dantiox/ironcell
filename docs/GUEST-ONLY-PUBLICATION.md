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

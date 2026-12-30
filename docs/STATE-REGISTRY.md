# Private registry state read boundary (IC-01)

The daemon publishes state.json as a private atomic JSON file under the
configured state_dir (installed default /var/lib/ironcell). Reads and
writes have the same finite 64 MiB limit. Existing files must be regular,
singly linked, owned by the daemon's effective UID (root in the appliance)
and private; the final file and state directory are not followed through
symbolic links. Existing safe owner-only permissions (such as 0600 or
0400) are accepted. Unsafe permissions are refused, not silently changed.

The reader checks the opened descriptor and its identity/size/timestamps
before and after a bounded read. It refuses malformed or unsupported
state. It is not a full ancestor path binding or a cross-process lease.

A missing state.json is allowed for initial startup if no concrete
retained-storage evidence is found. Empty pre-created vms and snapshots
directories are compatible with fresh initialization. Non-empty,
uninspectable or symlinked storage directories require local operator
recovery instead. The directory is inspected for the exact canonical
temporary-name format of the private atomic writer:
`.ironcell-<lowercase-hyphenated-UUIDv4>.tmp`. A bounded name-only scan
refuses startup when a matching entry exists, because the generic writer
could have interrupted a state, maintenance or credential update. The
entry is never read, deleted or promoted by that check. Existing valid
state.json is still authoritative; this check is specific to missing state.

**Scope:** this detects concrete retained disks/snapshots and ambiguous
interrupted writes, not whether the node has ever been commissioned.
It cannot distinguish a deleted empty or registry-only never-started
cell registry when no evidence remains, or a reverted /etc configuration
that selects a different state_dir. No fixed established-node marker,
state-dir migration or database migration is implemented. Do not recover
by deleting temporary files or booting into an empty registry: preserve
evidence and independently reconcile state, storage and configuration
before starting the daemon. A future fixed shared /var identity/path
binding remains required for stronger guarantees.

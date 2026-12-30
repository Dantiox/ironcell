# Declarative stack preflight (IC-09)

Check a manifest without contacting a daemon or requiring a management token:

```sh
ironcellctl stack config/stack.example.toml --check
ironcellctl stack config/stack.example.toml --check --policy-config /path/to/node-config.toml
```

The first command validates against compiled defaults. The second reads an
explicit local copy of the target node's policy, including its reserved API
and guest-agent ports. Both print a JSON preview with requested placement,
risk score, isolation requirement, resource requests and published ports.
Environment values and command arguments are intentionally omitted.

Unknown fields, missing or invalid field types, duplicate workload names and
duplicate published port/protocol pairs fail before contacting the API.
Unknown security-related fields are not silently ignored. The check additionally
applies the core workload admission policy, including unsupported
privileged/device/host-network/volume requests and incompatible placement.
Manifest parse errors report a location or entry, not manifest values.

The preflight is **offline**: no cells, containers, port reservations or state
changes are made, no bootstrap-token file is opened, and no credentials are transmitted. It does not predict current
node capacity, running processes, existing published ports or actual placement.
Only the authenticated server can make those decisions.

The existing apply command is unchanged:

```sh
ironcellctl stack config/stack.example.toml
```

It also performs strict structural and duplicate validation before sending the
batch. Server-side admission remains authoritative; a live batch can have
partial success. Versioned manifests, live guest drift detection and transactional rollout
are not yet implemented.


## Live registered-state plan

```sh
ironcellctl --api-url unix:///run/ironcell/api.sock stack config/stack.example.toml --plan
```

This opt-in preview sends the typed manifest (including its environment and
command values) to the authenticated management endpoint over the existing
trusted Unix socket or verified HTTPS connection; it requires Operator or
Admin authorization, unlike offline check. The response and diagnostic
messages never include environment or command values, their digest, or
guest credentials. No guest contact or deployment occurs. Use offline
`--check` when you do not want the manifest to leave the machine.

The JSON response lists each manifest entry in order with its name,
action, reason, registered cell/state, pending cell, and projected target
cell (if calculated). Actions are:

- `create`: the new workload fits the current policy and projected logical
  cell and node allocations, IP pool, and recorded port reservations.
- `match`: the saved typed request digest matches; this is **not** a
  comparison of the running guest image, environment, filesystem or
  runtime configuration.
- `conflict`: policy, changed recorded request, pending admission, port
  reservation, or logical capacity would prevent apply.
- `unknown`: e.g. a legacy registered workload lacks a request digest or
  persisted inventory cannot be accounted for. Existing data is preserved.

Earlier entries marked create are assumed successful for later allocation
and placement decisions; a failing entry is not projected into capacity.
Top-level maintenance and persistence health flags warn of globally blocked
admission. Exit status is nonzero for conflicts, unknowns, or global
admission blockers; JSON is still printed for a successful preview request.

The route is `POST /v1/containers/plan`: despite POST (used to keep the
manifest out of URLs), it is a read-only authenticated operation. It does
not hold the mutation lock, save state, start cells, contact guests,
install host firewall rules, reserve any resources, or alter desired state.
It accepts 1–128 entries and at most 2 MiB (or the configured smaller API
body cap); duplicate names/ports are rejected. The preview refuses
inventory over 4096 combined recorded cells, containers, digests, port rules
and pending records/port intents. CLI network wait is bounded to 30 seconds.

Results are advisory snapshots and may change before apply. Host physical
capacity, guest inventory/capabilities, guest workloads, image availability,
and actual port binds are not checked. No live guest drift detection or
transactional rollout guarantee is implied.

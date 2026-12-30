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
partial success. Versioned manifests, live diff/plan, drift detection and
transactional rollout are not yet implemented.

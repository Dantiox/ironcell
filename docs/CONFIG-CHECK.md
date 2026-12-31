# Offline node configuration check

Validate a **local copy** of a proposed IronCell node configuration without
an API endpoint, token, TLS credentials, root privileges or an installed
daemon:

```sh
ironcellctl config check ./candidate-config.toml
ironcellctl config check ./candidate-config.toml > review.json
```

The check reads only the named input, up to 256 KiB. It rejects a final
symlink, FIFO, nonregular input, invalid UTF-8, malformed TOML, duplicated
fields, unknown keys (including an unsupported config schema version) and
incorrect field types. Missing fields use the same defaults as the current
core configuration model. Empty TOML therefore means all defaults. The
command does not modify any file or construct an API client.

A successful check emits JSON schema 1 with a fixed set of fields:
management/authentication mode, network address-pool size, configured egress policy and auto-forwarding,
logical allocation budgets, default placement sizes and whether they fit an
**empty** logical budget, snapshot limits, audit retention and stable advisory
warning codes. Paths, node name, interface names, actual addresses, ports,
tokens and certificate/key contents are never printed. Errors are fixed
diagnostic text, without input values or unrecognized key names; invalid
input yields a nonzero exit status and no report.

## What is checked

- The current declarative core schema, with stricter rejection of unknown
  fields than the live parser. Use the config check from the same IronCell
  version that will consume the proposed config.
- The API address is a literal numeric socket address even when disabled;
  management and guest control ports are nonzero and do not overlap.
  Disabled HTTPS is not opened by enabling its web UI or client CA.
- Network names, the matching IPv4 /24, guest address-pool range and
  gateway exclusion mirror the daemon's current pure network checks.
- Shared and isolated default allocations use the core admission validators.
  Allocations are checked against logical capacity; insufficient or zero
  budgets are warnings, as zero may be intentional. The address pool may
  independently limit how many cells can have IP addresses.
- Audit retention bounds, path syntax and direct duplicate configured
  paths. The checker deliberately rejects parent directory traversal and
  duplicate paths without resolving them. Relative paths are a warning.
- TCP connection clamps, zero API limits, inactive HTTPS settings and local
  Unix bearer bypass are surfaced as advisory warnings.

This is not a full startup validation or an apply operation. It does not
read any path specified by the configuration; ownership, permissions,
symlink aliases, file contents, key/certificate validity, network conflicts,
free host resources, guest assets and actual daemon state are **not**
checked. It never asserts that a config is safe to deploy. On the target
node, use the authenticated diagnostics and normal deployment process after
review. Logical limits are not physical capacity measurements.

The daemon's parser, startup and configuration application behavior are
unchanged. This is a separate strict operator preflight.

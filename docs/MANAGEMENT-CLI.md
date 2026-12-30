# Management CLI

## Scoped credentials

Run as a node administrator using the bootstrap/rotated token or an
administrator-scoped credential. The CLI uses the same authenticated API as the
TUI and supports Unix or pinned/CA-verified HTTPS management endpoints.

```sh
# Issue a viewer valid for one day; save stdout in a protected file.
umask 077
ironcellctl --json token issue --label inventory --role viewer --ttl-seconds 86400 > viewer-credential.json

ironcellctl --json token list
ironcellctl token revoke <credential-uuid>
```

The issue response contains the plaintext bearer **once**; do not capture it
in shared terminal logs, transcripts or shell history. The list returns metadata
only. A viewer cannot mutate workloads, an operator can deploy/start/stop, and
an admin can additionally perform destructive operations and credential
administration. Roles are node-wide, not tenant-scoped. Revocation applies to
that exact UUID; rotate the legacy administrator credential separately.

Use a protected secret source for `IRONCELL_TOKEN` rather than putting the
token in process arguments. API credentials are described in [API.md](API.md).

## Maintenance

```sh
ironcellctl maintenance status
ironcellctl maintenance enable
# Existing guests stay running; new create/deploy/start operations are frozen.
ironcellctl cell stop my-cell
ironcellctl maintenance disable
```

Status is available to viewers; enabling/disabling requires an administrator.
The freeze is durable across daemon restart, and explicit disable allows the
daemon to reconcile deferred desired state. Stopping workloads remains
available during maintenance. Inspect the returned state and errors after
changing mode; a recovery error after disabling does not imply the freeze is
still enabled. This is not a coordinated fleet drain or maintenance scheduler.

## Local stopped-cell snapshots

```sh
ironcellctl cell stop my-cell
ironcellctl snapshot create my-cell before-update
ironcellctl snapshot list my-cell
ironcellctl snapshot restore my-cell before-update --confirm
# Later, explicitly remove only the named snapshot.
ironcellctl snapshot delete my-cell before-update --confirm
```

These administrator-only operations use the existing cell's private local
storage. A snapshot is not a backup on a separate machine, and its disk may
contain all application data and secrets. Keep independent encrypted backups.
The restore command deliberately requires `--confirm` because it replaces the
stopped cell's current disk; the previous disk is retained as a recovery copy.
The server verifies the snapshot and same-cell metadata before replacing it.
Do not start a cell until you have checked the restore result and retained
recovery information.

For an independent locally staged copy, use an existing private root-owned
directory on trusted local storage. Both export and verification are offline
and do not use API credentials:

```sh
sudo ironcellctl snapshot export my-cell before-update --destination /mnt/backup/ironcell --confirm
sudo ironcellctl snapshot verify /mnt/backup/ironcell/my-cell__before-update
```

Save the reported SHA-256 in separate trusted storage, and encrypt the data
before transferring it off-node. This is export preparation, not cross-node
import or automated disaster recovery. See [snapshot export requirements](SNAPSHOTS.md).



## Node metrics and diagnostics

These read-only commands accept viewer, operator, or administrator credentials
and use the same local Unix socket or verified HTTPS connection as other commands.

```sh
ironcellctl metrics
ironcellctl --json metrics
ironcellctl diagnostics
ironcellctl --json diagnostics
```

Metrics distinguish logical allocation reservations (including failed and stopped
cells) from measured Linux load averages, host memory availability and state
filesystem space. Missing measurements are unknown, not zero; these do not
measure per-cell resource use. Diagnostics perform
bounded read-only preflight checks; a passing result is not proof of upgrade
safety, verified boot, or successful workload startup.


### Terminal management panel

The TUI refreshes the current view every five seconds; use Tab/Left/Right
to switch and `r` for a manual refresh. A denied or failed API request is
shown explicitly, never as an apparently empty authorized list. The API
tab shows aggregate request counts and latency bounds. On the Containers
tab, `d` proposes a demo nginx deployment; only a separate `y` confirms it,
and any other key cancels. Use the CLI or HTTPS web panel for explicit
real workload configuration.

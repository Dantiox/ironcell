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

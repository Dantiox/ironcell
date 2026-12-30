# Local audit retention

The daemon writes structured JSONL security and lifecycle events. The default
active file is `/var/log/ironcell/audit.jsonl`, followed by numbered archives
`audit.jsonl.1` (newest archive) through `audit.jsonl.4` (oldest archive).
The active file and each archive are limited to 8 MiB by default, for up to
40 MiB of managed audit files. Retention is size-based, not time-based.

Top-level host configuration options:

```toml
audit_log_path = "/var/log/ironcell/audit.jsonl"
audit_max_file_bytes = 8388608  # per file, 256 bytes through 64 MiB
audit_rotated_files = 4         # archived files, 1 through 16
```

Choose a file size large enough for each structured record; a record larger
than the configured size is refused rather than silently exceeding it. New
files are created with owner-only permissions (0600 subject to a stricter
umask); directories created by the daemon use 0700. The final directory must
be owned by the daemon's effective UID and cannot be writable by other users.
Symlinked directory components, symlinked files, hardlinked files, nonregular
files, and existing audit files with group or world permissions are rejected.

The daemon validates the audit path and applies retention before accepting API
work. When upgrading an earlier unbounded log or reducing the configured file
size, it atomically keeps the newest bounded complete-line window. When
reducing the archive count, it removes archives outside the configured count
from the daemon's numbered rotation namespace. Back up any historical audit
records that must be retained **before** changing the retention configuration
or upgrading. Do not configure another daemon or external logrotate process
to write the same audit file.

Each append is serialized and fsynced. Rotation uses same-directory atomic
renames and directory fsyncs, shifting archives from oldest to newest; a
power loss during rotation may create gaps, but surviving files preserve
their relative append order. Invalid UTF-8/JSON, oversized lines, and torn
trailing records are skipped by the reader. A torn active file is separated
from the next complete record. An unsafe or unreadable file is not accessed;
the daemon logs an error without including event payloads.

## Bounded operation-history pages and private export

The Admin-only paged endpoint is separate from the compatible legacy
`GET /v1/audit?limit=50` array:

- `GET /v1/audit/page?limit=100` starts with the newest appended events.
- `GET /v1/audit/page?limit=100&before=<next_cursor>` continues strictly
  older than that anchor.
- Each response has the shape `{"events":[...],"next_cursor":"..."}`.
  `next_cursor` is null when no older valid retained record exists. The
  default HTTP limit is 100; allowed limits are 1 through 200.
- Append order, not sorting by wall-clock time, defines the sequence across
  retained rotations. New writes do not shift an existing cursor. Cursors
  survive ordinary rotation and daemon restart while the anchored record
  remains retained. Compaction, expiry of the anchor, or a mismatch in its
  minimized content returns **410 Gone**. Start from the newest page again
  and do not assume there were no intervening events.
- Invalid queries, limits, and malformed cursors return **400**. Unsafe or
  unreadable audit storage, or exhaustion of the fixed 8 MiB reverse-scan
  budget (for example, a very large corrupt gap), returns **503**, not a
  misleading successful empty page. The reader skips malformed, oversized
  and torn records, and bounds per-page storage work and output. A small
  bounded anchor validation and cached block reads accompany the scan.
- Authenticated responses have `Cache-Control: no-store`. Viewer and
  Operator credentials cannot access audit history or export. Cursors are
  opaque pagination positions, not secrets or access credentials; they
  never select arbitrary files or reveal raw legacy log details. Do not edit
  or synthesize them.

For a **private** bounded JSON export, use the existing authenticated CLI. It
prints one envelope containing a page, not an unbounded copy of the raw
journal. Keep exported files protected, since minimized event records still
contain resource names, operation times and source addresses.

```sh
umask 077
ironcellctl audit --export --limit 100 > audit-page-1.json
# Read next_cursor from the downloaded private file; if non-null:
ironcellctl audit --page --limit 100 --before '<next_cursor>' > audit-page-2.json
```

The `--page` and `--export` forms are equivalent; they always emit JSON even
without the global `--json` flag. The CLI's existing default of 30 records
is unchanged; set `--limit` explicitly when exporting. The normal
`ironcellctl audit [--limit N]` command and existing audit API remain
compatible. A cursor can expire between pages because this is live, bounded
history, not a frozen export snapshot. Do not automatically retry expired
cursors as though they belonged to one complete export.

Request IDs allow operators to correlate retained operation outcomes. This
is a durable **audit operation history**, not a new long-running task
orchestrator: it does not report queued job progress or cancellation, and
not all API operations currently emit a successful outcome. Failed audit
writes retain the limitations below. Successful read/export queries do not
append to the same journal so browsing cannot rotate away records merely
by reading them. Authentication/authorization denials are audited as before.

## Administrator view and privacy

`GET /v1/audit?limit=50` remains administrator-only and returns a JSON array
of up to 500 records (newest appended first), including events in retained
archives. It keeps stable request IDs, actor identity, source IP or transport,
operation, validated resource names and outcome. For denied HTTP requests,
known route templates replace raw path parameters; unknown routes are
represented by a generic path. Free-form error details are omitted rather
than persisting error output that could contain secrets; a few fixed
categories (for example, rate-limit and insufficient-role denial) remain.
Existing legacy events are minimized on read as well, but their raw bytes are
not rewritten solely for redaction. Securely dispose of old archives if they
are no longer needed.

If the audit filesystem becomes unavailable after startup, failures appear as
an explicit daemon log error, and failed reads return an empty array for API
compatibility. Runtime audit write failure does not yet globally freeze
mutation admission; a future operation journal/fail-closed policy is needed
for that guarantee. An empty audit response is not proof no events occurred.
Check the service journal for audit write/read failures and monitor remaining
disk availability. Audit data (even the minimized view) remains private
operational data, including resource names and addresses; do not treat it as
a public support bundle.

This is durable bounded local operational logging, **not tamper-proof
auditing**. Privileged local actors can still alter the files, retention
expires historical events, and a crash or full filesystem can lose writes.
A protected remote append-only collector, authenticated export, and
end-to-end failure policy are still open roadmap work.

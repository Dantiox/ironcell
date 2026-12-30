# Maintenance mode (IC-11)

Maintenance is a **durable workload admission freeze**, not a drain or a reboot action. It lets an administrator prepare a single-node appliance for work without accepting new workloads or automatically starting them across a daemon/host restart.

## Management API

- `GET /v1/maintenance`: Viewer, Operator or Admin may inspect.
- `POST /v1/maintenance`: Admin only; JSON `{"enabled":true}` enters or `{"enabled":false}` exits maintenance. Repeating the current mode normally changes nothing.
- Both successful responses use this schema:

  ```json
  {
    "enabled": true,
    "changed_at": "2026-01-01T00:00:00Z",
    "changed_by": "bearer-admin",
    "recovery_deferred": false,
    "persistence_healthy": true
  }
  ```

  `changed_at` and `changed_by` are null until the first change. `changed_by` identifies the authenticated administrator (scoped credential UUID, legacy administrator or explicitly trusted local Unix identity). `recovery_deferred` indicates that startup recovery was skipped and has not yet been attempted on exit. `persistence_healthy` reflects the daemon's durable-state mutation guard.

With the administrator token in a trusted local shell, pass the header on stdin:

```bash
printf 'Authorization: Bearer %s\n' "$IRONCELL_TOKEN" |
  curl --unix-socket /run/ironcell/api.sock --header @- \
    -H 'Content-Type: application/json' --data '{"enabled":true}' \
    http://localhost/v1/maintenance
```

Use a GET (omit the body and content-type) to inspect, or change the boolean to false to exit.

## While enabled

- Create/start cell, deploy container or batch (including reapplication of an existing deployment) is rejected with HTTP 503 before workload effects. New mutating routes are frozen unless explicitly reviewed.
- Existing workloads and publications are not automatically stopped or withdrawn on entry. Read-only inspection, authorized stop operations, Admin deletion, offline snapshots/restores and credential management remain available. No role is allowed to bypass the admission freeze. Normal role permissions still apply.
- In-flight mutations finish before the freeze can commit; a queued mutation rechecks the flag after acquiring the mutation lock.
- For a stopped cell whose VMM runtime resources are verified absent, stopping a deferred container can clear that container's startup intent without booting the cell. Explicit stops and deletes update desired state as usual. A stopped cell retains individual workload intents for a future deliberate cell start.

A daemon restart while maintenance is enabled withdraws stale published ports, verifies existing VMM process identity, restores only the verified surviving VMM's network identity needed for inspection/stop, and does not boot any cell or start/resume any container. Container state may be `unknown` for a surviving VM until it can be inspected; it is not proof of a stopped workload. The daemon preserves desired cell and container records even if a cell cannot be reconciled. The freeze is not proof that all VMMs or workloads have stopped.

## Exit and recovery

Exiting maintenance durably disables the flag. If startup recovery was deferred, the same authorized request attempts recovery of the retained desired workloads, including republishing authorized ports. Explicit stop/delete operations made during maintenance continue to take precedence. No extra recovery is triggered by normal entry/exit in a process which has not deferred startup.

Recovery may take as long as existing cell startup or guest operations. If it fails, HTTP 503 reports the incomplete recovery; **the marker remains disabled**. Inspect `GET /v1/maintenance`, cell status and audit records rather than assuming an error means the freeze remains enabled. The daemon does not automatically retry already-attempted recovery solely because a client repeats the same exit request. Unresolved cells require explicit reconciliation; inspect their process ownership before retrying.

The marker is versioned and atomically stored at `state_dir/maintenance.json` (default `/var/lib/ironcell/maintenance.json`, mode 0600). Corrupt, unsupported or non-private markers block daemon startup rather than silently thawing admission. A failed durable write blocks all further mutating requests (including otherwise-authorized stops); inspect persistence status and perform operator recovery. Do not remove the marker to work around that guard.

This feature does not yet implement coordinated guest drain, automated maintenance reboot, remote break-glass shell, or an installed-appliance acceptance test. Do not reboot a production node solely because the mode is enabled. Stop and verify workloads as needed before servicing the appliance.

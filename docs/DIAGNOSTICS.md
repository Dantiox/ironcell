# Node readiness preflight

`GET /v1/diagnostics` is a read-only endpoint for Viewer, Operator and Admin credentials. It is served over the existing authenticated Unix or HTTPS API (including any configured mTLS requirements). It returns HTTP 200 with a machine-readable point-in-time report even when checks fail or are inconclusive; missing/invalid credentials still return 401. The response is not cacheable.

Example shape (illustrative, not evidence about the running node):

```json
{
  "ready_for_workloads": false,
  "checks": [
    {
      "id": "kvm",
      "status": "pass",
      "summary": "KVM device opened and API version 12 confirmed; no VM was created"
    },
    {
      "id": "selinux",
      "status": "unknown",
      "summary": "SELinux enforcement could not be confirmed"
    }
  ]
}
```

Status values are `pass` (the stated limited observation was confirmed), `warn` (known caution), `fail` (known failed prerequisite), and `unknown` (observation incomplete or unavailable). **The readiness boolean is a conservative preflight indicator, not an admission decision, guarantee that a VM starts, security certification, or authorization to upgrade/reboot.** Existing API admission policy and lifecycle checks remain authoritative.

| ID | Observation and readiness rule |
|---|---|
| `kvm` | Opens the Linux KVM character device using daemon permissions and queries KVM API version 12. Does not create a VM or VCPU. Required. |
| `cloud_hypervisor` | Configured VMM is a nonempty regular file accessible for execution. Does not execute it. Required. |
| `guest_kernel`, `guest_rootfs` | Configured guest artifacts are nonempty regular files readable by the daemon. Does not read image contents or verify signatures. Required. |
| `guest_asset_policy` | Checks the canonical bundle, evidence, pinned kernel and file SHA-256 integrity with the same bounded verifier used for VM start. A first diagnostics request may verify the full bundle; matching current stamps reuse the result. Invalid/rejected evidence fails, verification busy/timed out is unknown. This is not a signature check. Required. |
| `firmware` | Optional readable firmware file. Advisory only; direct kernel boot does not require firmware. |
| `nftables` | Executable `nft` found in the daemon's bounded absolute PATH. Does not execute it or inspect live firewall rules. Required. |
| `qemu_absence` | None of `qemu-system-x86_64`, `qemu-system-aarch64`, `qemu-kvm`, `qemu-img` were found in the inspected PATH. An inaccessible or incomplete scan is unknown. This is not a full package or filesystem audit. Required. |
| `default_disk` | Configured default logical disk allocation is representable, at least 2 GiB and no smaller than the base filesystem image's logical size. Required. |
| `state_filesystem` | `statvfs` available bytes at the existing state directory (`f_bavail × f_frsize`), not filesystem size or logical allocations. Read-only storage fails. Conservative minimum is one full default logical disk plus **1 GiB** headroom; overflow or an unavailable measurement is unknown. This is not a reservation or test write, quotas/reflinks/concurrent allocation can change available space. Required. |
| `selinux` | Reads the Linux SELinux enforcing indicator. Permissive fails, absent/unreadable/malformed is unknown rather than assuming enforced or disabled. Does not audit policy rules. Required. |
| `bootc` | Executable presence only, never runs bootc or checks update availability/rollback. Advisory only. |
| `artifact_signature` | Always unknown: no signed image, secure-boot or independent guest signature verification is performed by this endpoint. Advisory only. |
| `logical_capacity` | Aggregate logical allocations of persisted cells, including stopped/failed cells. Invalid or over-limit allocations fail; exact limit warns (new-cell admission may be denied), potentially incomplete scan is unknown. This is separate from physical storage and does not determine placement for a particular request. Required. |
| `persistence` | In-memory durable-state failure latch not set. A pass is not proof future writes will succeed. Required. |
| `maintenance` | Admission freeze disabled. If maintenance state is busy, the check is unknown; otherwise enabled fails. Required. |

All required checks must report pass for `ready_for_workloads=true`; advisory firmware, bootc and artifact-signature observations do not gate it. Missing optional features never imply they are supported. The endpoint does not expose raw configured paths, file contents, logs, bearer tokens or operating system error strings; summaries contain only fixed descriptions and aggregate numeric capacity/space observations.

No subprocesses are started. The guest integrity check may use a single shared blocking hash worker for up to 90 seconds; concurrent diagnostics do not queue, and unchanged successful or rejected stamps are reused. The hash does not write or start a VM. Other host probes run in a blocking task with at most two concurrent tasks and a two-second caller-visible deadline. Timed-out work continues to occupy its permit until it exits; if no permit is available subsequent requests return unknown host checks immediately. PATH scans inspect at most 64 absolute entries; logical accounting holds no long-running lock, checks at most 4096 cells and reports unknown when state is busy or exceeds the diagnostic bound. Do not equate any single preflight result with production acceptance, and use the explicit maintenance/recovery procedures before servicing the appliance.

# Workload environment handling

Environment values supplied to a workload are no longer included in the guest
agent's Podman command arguments or passed through the Podman process
environment. The agent serializes validated entries to a mode-0600 sealed
anonymous Linux memory file, supplies its temporary procfd path with
`podman run --env-file`, and closes the file immediately when Podman returns.
There is no named secret file on disk to clean up after a crash. Failure to
create, seal or read that file fails deployment; there is no fallback to argv.

The supported environment format is one KEY=VALUE entry per line. Both host and
guest reject NUL, carriage return and newline in values and entries over 32 KiB.
Spaces, equal signs, Unicode and empty values are supported. These restrictions
prevent loss or reinterpretation of values and injection of extra records.
Routine Podman subprocess failures expose the operation and exit status, not
raw stderr/stdout that may include secrets. Startup state strings are restricted
to known values. Explicit authenticated container log retrieval still returns
workload output.

This is protection against inadvertent exposure in management command lines,
temporary files and failure messages, not a fully encrypted secret store.
Podman/container inspection, the workload's own environment, guest root and
workload-generated logs can still expose credentials; protect guest storage and
access accordingly. CLI arguments and plaintext stack files on the management
machine are outside this guest-side protection. Avoid putting credentials
directly into command arguments, image URLs, logs or exported stack files. Dedicated secret references,
encrypted-at-rest workload volumes, and a guest-control transport isolated from
workload networking remain roadmap work.

Acceptance: the Rust tests verify sealed mode-0600 anonymous file transport
readable by an actual subprocess; the guest HTTP smoke fixture verifies the
child sees exact values, the values and keys are absent from its arguments,
invalid multiline values do not invoke Podman, and failing subprocess output
does not reach HTTP callers. Full real-Podman microVM acceptance remains required.

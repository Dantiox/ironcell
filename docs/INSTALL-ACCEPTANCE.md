# Installed-host acceptance protocol

**Do not run the mutating test on a production or personal node.** Use a
fresh IronCell installation on an isolated disposable bare-metal target or
nested-KVM test VM. The outer VM harness may use a hypervisor such as QEMU;
the installed IronCell host and its guest artifacts must pass the QEMU-free
gates.

The current automated KVM workflow runs workloads on a disposable Ubuntu
runner. It does **not** install the IronCell ISO. The installed-target
acceptance script is a separate operator-driven test, not a claim that an
installation has already passed.

## 1. Prepare and identify the target

1. Obtain the intended installer bundle and verify its integrity against
   `SHA256SUMS.txt`, including the combined ISO digest if the file is split.
   Prefer `python3 scripts/verify-release-assets.py /path/to/installer-bundle`
   before reassembly where that verifier is available. If an independently
   trusted manifest digest or signed provenance is available, check it
   separately; local checksums do not establish publisher authenticity.
2. Record the expected bootc OCI image **manifest digest** from the build
   evidence or trusted release metadata. Do not copy the installed node's
   observed digest and pass it back as the expected value: that would not
   independently identify the tested build. Optionally record the expected
   source commit as well.
3. Install on the disposable target using [INSTALL.md](INSTALL.md). Remove
   installation media and reboot into the installed deployment. Do not
   disable SELinux. Follow [Secure Boot enrollment](SECUREBOOT.md) when
   required by the target.
4. Copy the exact tested source revision's
   `scripts/installed-host-acceptance.py` and
   `scripts/verify-guest-assets.py` to an operator-controlled local directory
   on the target (keep them adjacent). Python 3.11+ and the installed host
   tools are required. The script expects the standard installed file paths
   and authenticated local Unix API. It uses the private local bootstrap
   credential by default. If that token was rotated, supply a valid
   `IRONCELL_TOKEN` through the environment of a trusted root shell; never
   put bearer values on the command line or in an evidence file.

## 2. Read-only preflight (default)

On the installed test node, substitute the actual digest and source revision:

```sh
run0 python3 ./installed-host-acceptance.py \
  --target-kind nested-kvm \
  --expected-booted-digest 'sha256:<expected-64-lowerhex>' \
  --expected-source-commit '<expected-40-lowerhex>' \
  --iso-sha256 '<verified-ISO-64-lowerhex>' > installed-preflight.json
```

`--target-kind` is an operator declaration, not automatic hardware
attestation. The expected source commit and ISO checksum are optional for
preflight. The script fails closed on wrong system identity, mismatched
booted digest, required failed services, SELinux not confirmed enforcing,
KVM API unavailable, forbidden QEMU packages/binaries, corrupted guest
assets, a broken authenticated CLI/API or failed workload diagnostics.
The default preflight does not create a VM, network namespace, workload,
published port, or persistent host changes. It never runs an upgrade, reboot,
installer, setup wizard or external firewall mutation.

A successful preflight is **not** installed workload acceptance: the report
explicitly sets `installed_workload_verified: false`.

## 3. Explicit disposable workload acceptance

This is optional, **mutates the dedicated test node**, and must be run only
after the preflight is green. Do not expose the test peer network. On this
disposable target, apply a reviewed local configuration through the setup
tool with:

```toml
[api]
listen_tcp = false
[auth]
trust_unix_socket = false
[network]
auto_port_forward = true
external_interface = "icaccept"
```

Keep other supported settings and canonical storage/guest paths unchanged.
The reserved `icaccept` interface and `192.0.2.0/30` route must not already
exist. Apply configuration and restart via the supported setup procedure
**before** running the test. The acceptance script never edits configuration
or changes host firewall policy manually. It refuses to run the mutating
scenario unless the management API inventory is empty, the restricted
publication interface is configured, HTTPS is disabled and the selected
test port is free. Do not concurrently administer this test node.

Use a separately reviewed, immutable BusyBox image reference. The digest is
deliberately not guessed or replaced by a floating tag. The container runs a
minimal BusyBox HTTP server that serves only a random acceptance marker.

```sh
run0 python3 ./installed-host-acceptance.py \
  --target-kind nested-kvm \
  --expected-booted-digest 'sha256:<expected-64-lowerhex>' \
  --expected-source-commit '<expected-40-lowerhex>' \
  --iso-sha256 '<verified-ISO-64-lowerhex>' \
  --disposable-workload-check \
  --workload-image 'docker.io/library/busybox@sha256:<reviewed-64-lowerhex>' \
  --host-port 18080 > installed-workload.json
```

The runtime test:

- Creates and immediately closes an actual KVM VM descriptor, then creates a
  uniquely named dedicated acceptance cell/container using the authenticated API.
- Creates only a temporary dedicated peer veth/network namespace, deploys the
  digest-pinned harmless container with a published port, and verifies the
  exact HTTP response marker through the peer's DNAT path. No global firewall
  rules are weakened to force a successful result.
- Checks running state and recorded VMM identity, stops the workload, confirms
  the publication is inactive and unreachable, removes the workload, then
  stops the cell and checks its actual offline ext4 executable directories
  for forbidden QEMU binaries without mounting or modifying the image.
- Deletes the test cell with the API, verifies empty inventory, unreachable
  service and absent generated disk directory, socket, TAP and recorded VMM
  identity. Removes only its own test veth and namespace, including on error.
  A failed or interrupted cleanup is reported as a failure and includes only
  the generated resource names for operator recovery. It never force-kills
  a VMM, deletes unrecognized resource names, or removes unrelated workloads.

The host QEMU gate checks installed RPM names and standard executable
directories. The guest gate verifies packaged guest checksums, the recorded
guest RPM package set and standard directories inside the base and stopped
test-cell ext4 images. These are bounded package/binary observations, not a
full malware scan of every path or signed runtime attestation.

## 4. Retain the evidence and remaining manual gates

The JSON stdout contains expected/observed digests, the declared target
kind, fixed check summaries, success/failure, and generated fixture names
only. It does not emit credentials, raw node status, environment values or
journal contents. Exit is nonzero on any failed required check or attempted
cleanup failure. Treat a missing report after a forced kill or power loss as
unverified; inspect the disposable node before reusing it. Never assume
cleanup succeeded from an absent report.

A successful `installed_workload_verified: true` means this particular
invocation completed the installed workload and cleanup checks, not that
the installation process, Secure Boot, storage recovery, update and rollback,
remote TLS/mTLS, or TUI/browser interaction have all been automatically
certified. Record the installation/reboot/setup steps, actual hardware or
nested-KVM configuration, and an authenticated TUI/browser check separately.
The IC-00 gate still requires three consecutive clean installs and runtime
runs on supported targets. Re-run after upgrades and rollbacks before
claiming those paths are verified.

## Developer regression tests

```sh
python3 -B scripts/test-installed-acceptance.py
```

The tests exercise the real acceptance entry point through mocked target
operations, including failed/missing prerequisites, nonempty inventory,
unrestricted publication, partial deploy, cleanup and unrelated-workload
protection. The ext4 fixture uses real unprivileged `mkfs.ext4` and read-only
`debugfs` to prove the guest executable gate rejects a forbidden binary.
These are automated safety and behavior tests, **not an installed-host run**.

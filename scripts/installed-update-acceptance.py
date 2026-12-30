#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only evidence for explicitly performed installed bootc transitions.

Never stages, rolls back, reboots, changes policy or contacts the registry.
Use only against the declared disposable installed acceptance target.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import uuid

DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
MARKER = re.compile(r"[0-9a-f]{64}")
CHANNELS = ("home-beta", "latest")
PHASES = ("baseline", "update-staged", "updated", "rollback-queued", "rolled-back")
UNITS = (
    "bootc-fetch-apply-updates.timer", "bootc-fetch-apply-updates.service",
    "bootc-upgrade.timer", "bootc-upgrade.service",
    "rpm-ostreed-automatic.timer", "rpm-ostreed-automatic.service", "upgrade-on-boot.service",
)
MAX_STATUS = 1024 * 1024
SAFE_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"}


class EvidenceError(Exception):
    """Fixed redacted reason, not raw system output."""


def need(condition, reason):
    if not condition:
        raise EvidenceError(reason)


def digest(value):
    return isinstance(value, str) and DIGEST.fullmatch(value) is not None


def channel_reference(channel):
    return "ghcr.io/dantiox/ironcell:" + channel


def signed_ref(reference, channel):
    return isinstance(reference, dict) and (
        reference.get("image") == channel_reference(channel)
        and reference.get("transport") == "registry"
        and reference.get("signature") == "containerPolicy"
    )


def observed_entry(entry, channel, expected, label):
    need(isinstance(entry, dict) and entry.get("incompatible") is False
         and entry.get("store", "ostreeContainer") == "ostreeContainer",
         label + " deployment is missing or incompatible.")
    need(entry.get("downloadOnly", False) is False,
         label + " deployment is download-only, not queued for a normal reboot.")
    image = entry.get("image")
    need(isinstance(image, dict) and signed_ref(image.get("image"), channel),
         label + " deployment does not preserve the expected signed channel.")
    value = image.get("imageDigest")
    need(digest(value) and value == expected, label + " deployment digest differs from the independent expectation.")
    return value


def verify_transition(status, phase, channel, old, new):
    need(isinstance(status, dict) and status.get("kind") == "BootcHost"
         and status.get("apiVersion") == "org.containers.bootc/v1",
         "bootc did not return a supported host status.")
    spec = status.get("spec")
    state = status.get("status")
    need(isinstance(spec, dict) and isinstance(state, dict) and signed_ref(spec.get("image"), channel),
         "Configured bootc source does not preserve the expected signed registry channel.")
    queued = phase == "rollback-queued"
    need(spec.get("bootOrder") == ("rollback" if queued else "default")
         and state.get("rollbackQueued") is queued, "Unexpected boot order or rollback queue state.")
    booted = observed_entry(state.get("booted"), channel, new if phase in ("updated", "rollback-queued") else old, "Booted")
    staged = None
    rollback = None
    if phase == "update-staged":
        staged = observed_entry(state.get("staged"), channel, new, "Staged")
    else:
        need("staged" in state and state["staged"] is None, "Unexpected staged deployment.")
    if phase in ("updated", "rollback-queued", "rolled-back"):
        rollback = observed_entry(state.get("rollback"), channel, new if phase == "rolled-back" else old, "Rollback")
    return {"booted_digest": booted, "staged_digest": staged, "verified_rollback_digest": rollback,
            "rollback_queued": queued, "signed_channel": channel_reference(channel),
            "signature_mode": "containerPolicy"}


def boot_marker(raw):
    try:
        boot_id = str(uuid.UUID(raw.decode("ascii").strip()))
    except (ValueError, UnicodeError):
        raise EvidenceError("The kernel boot instance could not be verified.") from None
    return hashlib.sha256(boot_id.encode("ascii")).hexdigest()


def verify_boot_marker(phase, current, previous):
    if phase == "baseline":
        need(previous is None, "Baseline must not specify a previous boot marker.")
    else:
        need(isinstance(previous, str) and MARKER.fullmatch(previous), "Previous phase boot marker is required.")
        should_reboot = phase in ("updated", "rolled-back")
        need((current != previous) is should_reboot, "The observed boot instance does not match the expected phase transition.")


def command(*argv):
    try:
        result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=30, env=SAFE_ENV, check=False)
    except (OSError, subprocess.SubprocessError):
        raise EvidenceError("A required local observation failed or timed out.") from None
    need(result.returncode == 0 and len(result.stdout) <= MAX_STATUS, "A required local observation failed or exceeded its output bound.")
    return result.stdout


def read_limited(path, limit):
    with open(path, "rb") as stream:
        raw = stream.read(limit + 1)
    need(len(raw) <= limit, "A local identity file exceeded its bound.")
    return raw


def verify_os():
    need(os.geteuid() == 0, "Run this read-only check as root on the chosen installed test target.")
    raw = read_limited("/usr/lib/os-release", 16384)
    need(b'NAME="IronCell OS"' in raw.splitlines() and b"VARIANT_ID=ironcell" in raw.splitlines(),
         "The target is not a recognized installed IronCell host.")


def verify_native_updaters():
    for unit in UNITS:
        # Fixed names only. systemctl show returns state without invoking units.
        raw = command("systemctl", "show", unit, "-p", "LoadState", "-p", "UnitFileState", "-p", "ActiveState")
        try:
            values = dict(line.split("=", 1) for line in raw.decode("ascii").splitlines() if "=" in line)
        except (ValueError, UnicodeError):
            raise EvidenceError("Could not verify local OS updater exclusion.") from None
        need(values.get("LoadState") == "masked" and values.get("UnitFileState") == "masked"
             and values.get("ActiveState") == "inactive", "A competing OS updater is not persistently masked and inactive.")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", choices=PHASES, required=True)
    parser.add_argument("--channel", choices=CHANNELS, required=True)
    parser.add_argument("--old-digest", required=True)
    parser.add_argument("--new-digest", required=True)
    parser.add_argument("--previous-boot-marker")
    args = parser.parse_args(argv)
    report = {"schema": 1, "scope": "installed-bootc-transition-observation", "phase": args.phase,
              "started_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
              "passed": False, "registry_signature_verified_here": False, "workload_verified_here": False}
    try:
        need(digest(args.old_digest) and digest(args.new_digest) and args.old_digest != args.new_digest,
             "Two distinct independently expected OCI manifest digests are required.")
        verify_os()
        verify_native_updaters()
        try:
            status = json.loads(command("bootc", "status", "--json"))
        except (ValueError, UnicodeError):
            raise EvidenceError("bootc returned invalid status JSON.") from None
        marker = boot_marker(read_limited("/proc/sys/kernel/random/boot_id", 128))
        verify_boot_marker(args.phase, marker, args.previous_boot_marker)
        report.update(verify_transition(status, args.phase, args.channel, args.old_digest, args.new_digest))
        report.update({"boot_instance_sha256": marker, "native_os_updaters_masked": True, "passed": True})
    except EvidenceError as error:
        report["failure"] = str(error)
    except Exception:
        report["failure"] = "A required local observation could not complete."
    report["completed_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())

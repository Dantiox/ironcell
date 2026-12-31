#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Capture version-only direct-boot evidence, never serial logs or workload data."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

ROOT = Path("/var/lib/ironcell/vms")
STOCK_RELEASE = "ch-release-v7.2.8-20261223"
STOCK_SHA = "e9ddc7a90e57e9b193b8b00c9ab2d4df979f161277db9a912104f2e4c6330cdf"
CANDIDATE_RELEASE = "7.3.11-ironcell-hardened-min-v1"
STAGES = {
    "ordinary": ("stack-frontend", Path("dist/guest")),
    "readonly": ("iso-readonly-demo", Path("dist/guest-readonly-fixture")),
    "remap": ("iso-remap-production", Path("dist/guest-remap-v1")),
}
MAX_LOG = 512 * 1024
MAX_KERNEL = 128 * 1024 * 1024
VERSION = re.compile(rb"(?m)^(?:\[\s*[0-9]+\.[0-9]+\]\s*)?Linux version ([A-Za-z0-9._+~-]{1,128}) ")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def open_regular(path):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_size > 0, "expected a regular input")
        return os.fdopen(fd, "rb"), info.st_size
    except BaseException:
        os.close(fd)
        raise


def observed_version(raw, mode):
    versions = {match.decode("ascii") for match in VERSION.findall(raw)}
    require(len(versions) == 1, "missing or ambiguous guest boot version")
    version = next(iter(versions))
    if mode == "stock":
        require(re.fullmatch(r"7\.2\.8(?:[-+._][A-Za-z0-9._+~-]{0,100})?", version),
                "stock guest kernel version mismatch")
    else:
        require(mode == "hardened" and version == CANDIDATE_RELEASE, "candidate guest kernel version mismatch")
    return version


def kernel_identity(directory, mode, commit):
    stream, size = open_regular(directory / "GUEST-BUILD.txt")
    with stream:
        require(size <= 16384, "guest metadata too large")
        raw = stream.read(size + 1)
    require(len(raw) == size and raw.endswith(b"\n"), "invalid guest metadata framing")
    fields = {}
    for line in raw.decode("ascii").splitlines():
        key, sep, value = line.partition("=")
        require(sep and key and value and key not in fields, "invalid guest metadata")
        fields[key] = value
    expected = STOCK_RELEASE if mode == "stock" else CANDIDATE_RELEASE
    require(fields.get("kernel_release") == expected and fields.get("source_commit") == commit
            and re.fullmatch(r"[0-9a-f]{64}", fields.get("kernel_sha256", "")), "guest kernel evidence mismatch")
    stream, size = open_regular(directory / "vmlinux")
    with stream:
        require(size <= MAX_KERNEL, "kernel size exceeds bound")
        hasher = hashlib.sha256()
        observed = 0
        while chunk := stream.read(1024 * 1024):
            observed += len(chunk)
            require(observed <= size, "guest kernel changed while reading")
            hasher.update(chunk)
    sha = hasher.hexdigest()
    require(observed == size and sha == fields["kernel_sha256"], "guest kernel digest mismatch")
    require((mode == "stock" and sha == STOCK_SHA) or (mode == "hardened" and sha != STOCK_SHA),
            "guest kernel mode mismatch")
    return expected, sha, size


def context(mode):
    require(os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and os.environ.get("IRONCELL_KVM_KERNEL_TRIAL") == mode, "requires matching hosted manual CI")
    commit = os.environ.get("GITHUB_SHA", "")
    run = os.environ.get("GITHUB_RUN_ID", "")
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "")
    require(re.fullmatch(r"[0-9a-f]{40}", commit) and re.fullmatch(r"[1-9][0-9]{0,19}", run)
            and re.fullmatch(r"[1-9][0-9]{0,19}", attempt), "invalid run identity")
    output = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True) / "ironcell-kernel-evidence"
    require(output.is_dir() and not output.is_symlink() and output.resolve(strict=True) == output,
            "invalid evidence directory")
    return output, {"source_commit": commit, "run_id": run, "run_attempt": attempt, "mode": mode}


def record(mode, stage):
    output, ci = context(mode)
    cell, directory = STAGES[stage]
    stream, _ = open_regular(ROOT / cell / "serial.log")
    with stream:
        raw = stream.read(MAX_LOG)
    version = observed_version(raw, mode)
    release, sha, size = kernel_identity(directory, mode, ci["source_commit"])
    item = {"schema": 1, "ci": ci, "stage": stage, "observed_linux_release": version,
            "build_release": release, "guest_kernel_sha256": sha, "guest_kernel_bytes": size}
    path = output / f"{stage}.json"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "w", encoding="ascii") as file:
        json.dump(item, file, sort_keys=True)
        file.write("\n")
        file.flush()
        os.fchmod(file.fileno(), 0o644)
        os.fsync(file.fileno())


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate kernel evidence key")
        result[key] = value
    return result


def verify(mode, fixture):
    output, ci = context(mode)
    identities = []
    for stage in ("ordinary", fixture):
        _, directory = STAGES[stage]
        expected = kernel_identity(directory, mode, ci["source_commit"])
        stream, size = open_regular(output / f"{stage}.json")
        with stream:
            require(size <= 4096, "kernel evidence size exceeds bound")
            raw = stream.read(size + 1)
        require(len(raw) == size, "kernel evidence changed")
        item = json.loads(raw, object_pairs_hook=unique_object)
        require(set(item) == {"schema", "ci", "stage", "observed_linux_release", "build_release",
                             "guest_kernel_sha256", "guest_kernel_bytes"} and type(item["schema"]) is int
                and item["schema"] == 1 and item["ci"] == ci and item["stage"] == stage
                and type(item["guest_kernel_bytes"]) is int
                and (item["build_release"], item["guest_kernel_sha256"], item["guest_kernel_bytes"]) == expected,
                "kernel runtime evidence mismatch")
        version = item["observed_linux_release"]
        require(isinstance(version, str) and observed_version(f"Linux version {version} x".encode("ascii"), mode) == version,
                "invalid recorded guest kernel version")
        identities.append((version, *expected))
    require(identities[0] == identities[1], "ordinary and profile kernel identities differ")
    print("Verified matching bounded direct-boot kernel identity for ordinary and dedicated fixture")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    sub = parser.add_subparsers(dest="command", required=True)
    capture = sub.add_parser("record")
    capture.add_argument("--stage", choices=STAGES, required=True)
    check = sub.add_parser("verify")
    check.add_argument("--fixture", choices=("readonly", "remap"), required=True)
    for command in (capture, check):
        command.add_argument("--mode", choices=("stock", "hardened"), required=True)
    args = parser.parse_args()
    try:
        if args.command == "record":
            record(args.mode, args.stage)
        else:
            verify(args.mode, args.fixture)
    except (OSError, KeyError, TypeError, ValueError, UnicodeError):
        print("kernel live evidence: fixed version or build identity not verified", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

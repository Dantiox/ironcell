#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Capture bounded same-run numeric guest build-only evidence, not authenticity."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat

BUNDLE = Path("dist/guest-remap-numeric-v1")
SOURCE_REF = "refs/heads/feat/ironcell-roadmap"
ARTIFACTS = {"vmlinux", "rootfs.ext4", "GUEST-BUILD.txt", "GUEST-RPMS.txt"}


def bounded(path, limit):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= limit:
        raise ValueError("unexpected evidence file")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) != info.st_size:
        raise ValueError("evidence changed")
    return data


def capture(directory, source, ref, run_id, attempt):
    # The preceding CLI has already verified the full schema3 ext4/kernel
    # evidence. This receipt binds only that same-run manifest and small
    # evidence files; it is not an independent rootfs rehash or signature.
    if (directory.name != BUNDLE.name or directory.is_symlink() or ref != SOURCE_REF
        or not re.fullmatch(r"[0-9a-f]{40}", source)
        or not re.fullmatch(r"[1-9][0-9]{0,19}", run_id)
        or not re.fullmatch(r"[1-9][0-9]{0,9}", attempt)):
        raise ValueError("invalid numeric build CI identity")
    manifest = bounded(directory / "SHA256SUMS.txt", 4096)
    if not manifest.endswith(b"\n"):
        raise ValueError("invalid manifest framing")
    assets = {}
    for line in manifest.decode("ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9.-]+)", line)
        if not match or match[2] not in ARTIFACTS or match[2] in assets:
            raise ValueError("invalid numeric guest manifest")
        assets[match[2]] = match[1]
    if set(assets) != ARTIFACTS:
        raise ValueError("incomplete numeric guest manifest")
    build = bounded(directory / "GUEST-BUILD.txt", 16384)
    rpms = bounded(directory / "GUEST-RPMS.txt", 8388608)
    for name, value in (("GUEST-BUILD.txt", build), ("GUEST-RPMS.txt", rpms)):
        if hashlib.sha256(value).hexdigest() != assets[name]:
            raise ValueError("small evidence digest mismatch")
    lines = build.decode("ascii").splitlines()
    for line in ("schema=3", f"source_commit={source}", "guest_variant=disjoint_numeric_v1",
                 "outer_uid_count=131072", "outer_gid_count=131072"):
        if lines.count(line) != 1:
            raise ValueError("numeric build identity mismatch")
    return {"schema": 1, "source_commit": source, "source_ref": ref,
            "run_id": run_id, "run_attempt": attempt, "guest_variant": "disjoint_numeric_v1",
            "asset_directory": str(BUNDLE), "manifest_sha256": hashlib.sha256(manifest).hexdigest(),
            "assets": assets}


def main():
    if (os.environ.get("GITHUB_ACTIONS"), os.environ.get("RUNNER_ENVIRONMENT"), os.environ.get("GITHUB_EVENT_NAME")) != (
        "true", "github-hosted", "workflow_dispatch"
    ):
        raise SystemExit("Numeric guest CI evidence refused")
    try:
        evidence = capture(BUNDLE, os.environ["GITHUB_SHA"], os.environ["GITHUB_REF"],
                           os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"])
        raw = json.dumps(evidence, sort_keys=True, indent=2) + "\n"
        if len(raw.encode("ascii")) > 4096:
            raise ValueError("oversized CI evidence")
        with (BUNDLE / "NUMERIC-BUILD-CI.json").open("x", encoding="ascii") as output:
            output.write(raw)
    except (OSError, ValueError, KeyError):
        raise SystemExit("Numeric guest CI evidence refused") from None
    print("Verified bounded numeric guest build-only CI evidence")


if __name__ == "__main__":
    main()

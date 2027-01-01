#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Capture bounded same-run schema4 release build evidence; no runtime claim."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re

BUNDLE = Path("dist/guest-remap-numeric-echo-v1")
SOURCE_REF = "refs/heads/feat/ironcell-roadmap"
VARIANT = "disjoint_numeric_echo_release_v1"
KERNEL = "e9ddc7a90e57e9b193b8b00c9ab2d4df979f161277db9a912104f2e4c6330cdf"
ARTIFACTS = {"vmlinux", "rootfs.ext4", "GUEST-BUILD.txt", "GUEST-RPMS.txt"}
FIELDS = {"schema", "source_commit", "guest_base", "guest_base_original_tag", "guest_arch",
          "kernel_release", "kernel_sha256", "guestd_sha256", "rootfs_size_mib",
          "guest_variant", "outer_uid_count", "outer_gid_count", "init_sha256"}
spec = importlib.util.spec_from_file_location("bounded_guest_evidence", Path(__file__).with_name("numeric-guest-ci-evidence.py"))
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)


def capture(directory, source, ref, run_id, attempt):
    # The preceding CLI has already verified the full schema4 ext4/kernel
    # bytes. This receipt binds only that same-run manifest and small evidence.
    if (directory.name != BUNDLE.name or directory.is_symlink() or ref != SOURCE_REF
        or not re.fullmatch(r"[0-9a-f]{40}", source)
        or not re.fullmatch(r"[1-9][0-9]{0,19}", run_id)
        or not re.fullmatch(r"[1-9][0-9]{0,9}", attempt)):
        raise ValueError("invalid numeric Echo release build CI identity")
    manifest = helper.bounded(directory / "SHA256SUMS.txt", 4096)
    if not manifest.endswith(b"\n"):
        raise ValueError("manifest framing")
    assets = {}
    for line in manifest.decode("ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9.-]+)", line)
        if not match or match[2] not in ARTIFACTS or match[2] in assets:
            raise ValueError("invalid schema4 manifest")
        assets[match[2]] = match[1]
    if set(assets) != ARTIFACTS or assets["vmlinux"] != KERNEL:
        raise ValueError("incomplete schema4 manifest or kernel")
    build = helper.bounded(directory / "GUEST-BUILD.txt", 16384)
    rpms = helper.bounded(directory / "GUEST-RPMS.txt", 8388608)
    for name,value in (("GUEST-BUILD.txt", build), ("GUEST-RPMS.txt", rpms)):
        if hashlib.sha256(value).hexdigest() != assets[name]:
            raise ValueError("small evidence digest mismatch")
    if not build.endswith(b"\n") or any(line.startswith(b"skopeo\t") for line in rpms.splitlines()):
        raise ValueError("schema4 evidence framing or fixture RPM")
    fields={}
    for line in build.decode("ascii").splitlines():
        name, sep, value=line.partition("=")
        if not sep or not value or name in fields:
            raise ValueError("closed schema4 build field mismatch")
        fields[name]=value
    if set(fields)!=FIELDS or (
        fields["schema"], fields["source_commit"], fields["guest_variant"],
        fields["outer_uid_count"], fields["outer_gid_count"], fields["guest_arch"],
        fields["guest_base_original_tag"], fields["kernel_release"], fields["kernel_sha256"],
    )!=("4",source,VARIANT,"131072","131072","amd64","quay.io/fedora/fedora-minimal:45",
        "ch-release-v7.2.8-20261223",KERNEL) or not (
        re.fullmatch(r"quay.io/fedora/fedora-minimal@sha256:[0-9a-f]{64}",fields["guest_base"])
        and re.fullmatch(r"[1-9][0-9]{0,4}", fields["rootfs_size_mib"])
        and re.fullmatch(r"[0-9a-f]{64}",fields["guestd_sha256"])
        and re.fullmatch(r"[0-9a-f]{64}",fields["init_sha256"])
    ):
        raise ValueError("schema4 build identity mismatch")
    return {"schema":1,"guest_build_schema":4,"source_commit":source,"source_ref":ref,
            "run_id":run_id,"run_attempt":attempt,"guest_variant":VARIANT,"asset_directory":str(BUNDLE),
            "manifest_sha256":hashlib.sha256(manifest).hexdigest(),"assets":assets}


def main():
    if (os.environ.get("GITHUB_ACTIONS"),os.environ.get("RUNNER_ENVIRONMENT"),os.environ.get("GITHUB_EVENT_NAME"),
        os.environ.get("GITHUB_REPOSITORY"),os.environ.get("NUMERIC_ECHO_RELEASE_BUILD_ONLY")) != (
        "true","github-hosted","workflow_dispatch","Dantiox/ironcell","true"
    ) or os.environ.get("EXPECTED_NUMERIC_SOURCE") != os.environ.get("GITHUB_SHA"):
        raise SystemExit("Numeric Echo release build CI evidence refused")
    try:
        evidence=capture(BUNDLE,os.environ["GITHUB_SHA"],os.environ["GITHUB_REF"],
                         os.environ["GITHUB_RUN_ID"],os.environ["GITHUB_RUN_ATTEMPT"])
        raw=json.dumps(evidence,sort_keys=True,indent=2)+"\n"
        if len(raw.encode("ascii"))>4096:
            raise ValueError("oversized schema4 CI evidence")
        with (BUNDLE/"NUMERIC-ECHO-RELEASE-BUILD-CI.json").open("x",encoding="ascii") as output:
            output.write(raw)
    except (OSError,ValueError,KeyError):
        raise SystemExit("Numeric Echo release build CI evidence refused") from None
    print("Verified bounded numeric Echo release build-only CI evidence")


if __name__=="__main__":
    main()

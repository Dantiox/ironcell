#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Capture bounded same-run schema5 release build evidence; no runtime claim."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess

BUNDLE = Path("dist/guest-remap-numeric-echo-sealed-v1")
SOURCE_REF = "refs/heads/feat/ironcell-roadmap"
VARIANT = "disjoint_numeric_echo_sealed_v1"
KERNEL = "e9ddc7a90e57e9b193b8b00c9ab2d4df979f161277db9a912104f2e4c6330cdf"
INIT = "49147ec58b244b29c2aa00509035a9d2f3bd2a973b947210546f1c3f90696685"
OUTPUT = "NUMERIC-ECHO-SEALED-BUILD-CI.json"
ARTIFACTS = {"vmlinux", "rootfs.ext4", "GUEST-BUILD.txt", "GUEST-RPMS.txt"}
FIELDS = {"schema", "source_commit", "guest_base", "guest_base_original_tag", "guest_arch",
          "kernel_release", "kernel_sha256", "guestd_sha256", "rootfs_size_mib",
          "guest_variant", "outer_uid_count", "outer_gid_count", "init_sha256"}
spec = importlib.util.spec_from_file_location("bounded_guest_evidence", Path(__file__).with_name("numeric-guest-ci-evidence.py"))
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)


def capture(directory, source, ref, run_id, attempt):
    # Metadata-only reader: this binds the same-run manifest and small
    # evidence, which by themselves cannot re-extract full ext4/kernel bytes.
    # Only capture_verified is appropriate for the hosted receipt writer.
    if (directory.name != BUNDLE.name or directory.is_symlink() or ref != SOURCE_REF
        or not re.fullmatch(r"[0-9a-f]{40}", source) or source == "0" * 40
        or not re.fullmatch(r"[1-9][0-9]{0,19}", run_id)
        or not re.fullmatch(r"[1-9][0-9]{0,9}", attempt)):
        raise ValueError("invalid numeric Echo sealed build CI identity")
    manifest = helper.bounded(directory / "SHA256SUMS.txt", 4096)
    if not manifest.endswith(b"\n"):
        raise ValueError("manifest framing")
    assets = {}
    for line in manifest.decode("ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9.-]+)", line)
        if not match or match[2] not in ARTIFACTS or match[2] in assets:
            raise ValueError("invalid schema5 manifest")
        assets[match[2]] = match[1]
    if set(assets) != ARTIFACTS or assets["vmlinux"] != KERNEL or any(v == "0" * 64 for v in assets.values()):
        raise ValueError("incomplete schema5 manifest or kernel")
    build = helper.bounded(directory / "GUEST-BUILD.txt", 16384)
    rpms = helper.bounded(directory / "GUEST-RPMS.txt", 2 << 20)
    for name,value in (("GUEST-BUILD.txt", build), ("GUEST-RPMS.txt", rpms)):
        if hashlib.sha256(value).hexdigest() != assets[name]:
            raise ValueError("small evidence digest mismatch")
    rows = rpms.decode("ascii").splitlines()
    if (not build.endswith(b"\n") or not rpms.endswith(b"\n") or rows != sorted(set(rows))
        or not any(row.startswith("podman\t") for row in rows)
        or any(not (re.fullmatch(r"gpg-pubkey\t0:[0-9a-f]{40}-[0-9a-f]{8}\.\(none\)", row)
                        if row.startswith("gpg-pubkey\t") else
                        re.fullmatch(r"[A-Za-z0-9+._-]+\t[A-Za-z0-9+.:_~^-]+", row))
               or re.match(r"(?i)^(skopeo(?:-|\t)|qemu|libvirt-daemon-driver-qemu)", row) for row in rows)):
        raise ValueError("schema5 evidence framing or fixture RPM")
    fields={}
    for line in build.decode("ascii").splitlines():
        name, sep, value=line.partition("=")
        if not sep or not value or name in fields:
            raise ValueError("closed schema5 build field mismatch")
        fields[name]=value
    if set(fields)!=FIELDS or (
        fields["schema"], fields["source_commit"], fields["guest_variant"],
        fields["outer_uid_count"], fields["outer_gid_count"], fields["guest_arch"],
        fields["guest_base_original_tag"], fields["kernel_release"], fields["kernel_sha256"],
    )!=("5",source,VARIANT,"131072","131072","amd64","quay.io/fedora/fedora-minimal:45",
        "ch-release-v7.2.8-20261223",KERNEL) or not (
        re.fullmatch(r"quay.io/fedora/fedora-minimal@sha256:[0-9a-f]{64}",fields["guest_base"])
        and not fields["guest_base"].endswith("0" * 64)
        and re.fullmatch(r"[1-9][0-9]{0,3}", fields["rootfs_size_mib"]) and int(fields["rootfs_size_mib"]) <= 8192
        and re.fullmatch(r"[0-9a-f]{64}",fields["guestd_sha256"]) and fields["guestd_sha256"] != "0" * 64
        and fields["init_sha256"] == INIT
    ):
        raise ValueError("schema5 build identity mismatch")
    return {"schema":1,"guest_build_schema":5,"source_commit":source,"source_ref":ref,
            "run_id":run_id,"run_attempt":attempt,"guest_variant":VARIANT,"asset_directory":str(BUNDLE),
            "manifest_sha256":hashlib.sha256(manifest).hexdigest(),"assets":assets}


def capture_verified(directory, source, ref, run_id, attempt):
    """Hosted writer independently reruns full schema5 verification before capture."""
    if directory != BUNDLE or directory.parent.is_symlink() or directory.is_symlink():
        raise ValueError("fixed sealed guest bundle required")
    before = capture(directory, source, ref, run_id, attempt)
    result = subprocess.run(
        ["python3", "-B", str(Path(__file__).with_name("verify-guest-assets.py")), str(BUNDLE),
         "--production-variant", VARIANT, "--expected-source", source],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=180, check=False,
    )
    if result.returncode:
        raise ValueError("schema5 payload verification failed")
    after = capture(directory, source, ref, run_id, attempt)
    if before != after:
        raise ValueError("schema5 evidence changed during verification")
    return after


def main():
    if (os.environ.get("GITHUB_ACTIONS"),os.environ.get("RUNNER_ENVIRONMENT"),os.environ.get("GITHUB_EVENT_NAME"),
        os.environ.get("GITHUB_REPOSITORY"),os.environ.get("NUMERIC_ECHO_SEALED_BUILD_ONLY")) != (
        "true","github-hosted","workflow_dispatch","Dantiox/ironcell","true"
    ) or os.environ.get("EXPECTED_NUMERIC_SOURCE") != os.environ.get("GITHUB_SHA"):
        raise SystemExit("Numeric Echo sealed build CI evidence refused")
    try:
        source=os.environ["GITHUB_SHA"]
        head=subprocess.run(["git","rev-parse","HEAD"],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=10,check=True).stdout
        if head != (source+"\n").encode("ascii"):
            raise ValueError("sealed guest checkout source mismatch")
        evidence=capture_verified(BUNDLE,source,os.environ["GITHUB_REF"],
                         os.environ["GITHUB_RUN_ID"],os.environ["GITHUB_RUN_ATTEMPT"])
        raw=json.dumps(evidence,sort_keys=True,indent=2)+"\n"
        if len(raw.encode("ascii"))>4096:
            raise ValueError("oversized schema5 CI evidence")
        with (BUNDLE/OUTPUT).open("x",encoding="ascii") as output:
            output.write(raw)
    except (OSError,ValueError,KeyError,subprocess.SubprocessError):
        raise SystemExit("Numeric Echo sealed build CI evidence refused") from None
    print("Verified bounded numeric Echo sealed build-only CI evidence")


if __name__=="__main__":
    main()

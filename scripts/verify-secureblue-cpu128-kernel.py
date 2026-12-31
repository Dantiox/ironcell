#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Verify the separate same-source Secureblue CPU128-only hosted artifact."""
import argparse
import importlib.util
from pathlib import Path
import re
import stat
import struct
import zlib

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("secureblue_full", ROOT / "scripts/verify-secureblue-kernel.py")
full = importlib.util.module_from_spec(spec)
spec.loader.exec_module(full)
base = full.base
POLICY = full.POLICY
diffspec = importlib.util.spec_from_file_location("cpu128_diff", POLICY / "verify-secureblue-cpu128-diff.py")
diff = importlib.util.module_from_spec(diffspec)
diffspec.loader.exec_module(diff)
KERNEL_DIR = ROOT / "dist/guest-kernel-secureblue-cpu128"
KERNEL_RELEASE = "7.3.11-ironcell-secureblue-cpu128-v1"
PINS = dict(full.PINS, patch_policy="fedora-srpm-plus-secureblue-full-pinned-cpu128-only",
            kernel_release=KERNEL_RELEASE)
DYNAMIC = full.DYNAMIC | {"cpu128_fragment_sha256", "full_baseline_config_sha256", "cpu128_config_diff_sha256"}
ARTIFACTS = dict(base.ARTIFACTS, **{"FULL-BASELINE-CONFIG.txt": 2 << 20, "CPU128-CONFIG-DIFF.txt": 4096})


def manifest(directory):
    if not stat.S_ISDIR(directory.lstat().st_mode):
        raise ValueError("CPU128 kernel artifact directory invalid")
    if {path.name for path in directory.iterdir()} != set(ARTIFACTS) | {"SHA256SUMS.txt"}:
        raise ValueError("unexpected CPU128 kernel artifact set")
    path = directory / "SHA256SUMS.txt"
    base.require(path, 4096)
    raw = path.read_bytes()
    if not raw.endswith(b"\n") or b"\r" in raw:
        raise ValueError("CPU128 manifest framing")
    entries = {}
    for line in raw.decode("ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9.-]+)", line)
        if not match or match[2] not in ARTIFACTS or match[2] in entries:
            raise ValueError("invalid or duplicate CPU128 kernel manifest entry")
        entries[match[2]] = match[1]
    if set(entries) != set(ARTIFACTS) or any(
        base.digest(directory / file, limit) != entries[file] for file, limit in ARTIFACTS.items()
    ):
        raise ValueError("CPU128 kernel artifact manifest mismatch")
    return entries


def embedded_release(image):
    # x86 boot protocol kernel_version field at 0x20e is a 16-bit
    # pointer relative to 0x200. Read bounded NUL-terminated release
    # metadata from the actual image, not only build text.
    if len(image) < 4096 or image[0x1FE:0x200] != b"\x55\xaa" or image[0x202:0x206] != b"HdrS":
        raise ValueError("not a Linux x86 bzImage")
    pointer = struct.unpack_from("<H", image, 0x20E)[0]
    offset = 0x200 + pointer
    if pointer == 0 or offset >= len(image):
        raise ValueError("kernel release pointer invalid")
    value, sep, _ = image[offset:offset+1024].partition(b"\x00")
    if not sep or not value:
        raise ValueError("kernel release framing invalid")
    release = value.split(b" ", 1)[0].decode("ascii")
    if release != KERNEL_RELEASE:
        raise ValueError("embedded CPU128 kernel release mismatch")
    return release


def verify(directory, source_commit):
    if not re.fullmatch(r"[0-9a-f]{40}", source_commit):
        raise ValueError("invalid expected source commit")
    hashes = manifest(directory)
    evidence = base.fields(directory / "KERNEL-BUILD.txt")
    if set(evidence) != set(PINS) | DYNAMIC or any(evidence[k] != v for k,v in PINS.items()):
        raise ValueError("CPU128 hosted kernel provenance pins mismatch")
    if (evidence["schema"] != "1" or evidence["ironcell_source_commit"] != source_commit
        or evidence["fragment_sha256"] != base.digest(POLICY / "ironcell.fragment", 65536)
        or evidence["secureblue_fragment_sha256"] != base.digest(POLICY / "secureblue-full.fragment", 65536)
        or evidence["cpu128_fragment_sha256"] != base.digest(POLICY / "secureblue-cpu128.fragment", 65536)
        or evidence["full_baseline_config_sha256"] != hashes["FULL-BASELINE-CONFIG.txt"]
        or evidence["cpu128_config_diff_sha256"] != hashes["CPU128-CONFIG-DIFF.txt"]
        or evidence["final_config_sha256"] != hashes["KERNEL-CONFIG.txt"]
        or evidence["kernel_sha256"] != hashes["bzImage"]
        or evidence["builder_rpms_sha256"] != hashes["KERNEL-BUILDER-RPMS.txt"]
        or evidence["secureblue_patch_check_sha256"] != hashes["SECUREBLUE-PATCH-CHECK.txt"]
        or evidence["kernel_size_bytes"] != str((directory / "bzImage").stat().st_size)):
        raise ValueError("CPU128 kernel computed evidence mismatch")
    full.patch_report(directory / "SECUREBLUE-PATCH-CHECK.txt")
    image = (directory / "bzImage").read_bytes()
    embedded_release(image)
    config = diff.cpu.full.base.read_bounded(directory / "KERNEL-CONFIG.txt")
    if base.embedded_config(image) != config:
        raise ValueError("CPU128 kernel embedded config differs from reported config")
    baseline = diff.cpu.full.base.read_bounded(directory / "FULL-BASELINE-CONFIG.txt")
    if diff.render(diff.verify(baseline, config)) != (directory / "CPU128-CONFIG-DIFF.txt").read_bytes():
        raise ValueError("CPU128 resolved config diff evidence mismatch")
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=("verify",))
    parser.add_argument("--source-commit", required=True)
    args = parser.parse_args()
    try:
        verify(KERNEL_DIR, args.source_commit)
        print("Verified hosted CPU128-only Secureblue ordered patches, exact embedded release and strict eight-symbol diff")
    except (OSError, ValueError, UnicodeError, zlib.error, KeyError) as err:
        parser.exit(1, f"held CPU128-only Secureblue kernel: {err}\n")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Verify the separate full five-patch Secureblue guest-kernel trial artifact."""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("min_kernel", ROOT / "scripts/verify-hardened-kernel.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
POLICY = ROOT / "scripts/guest-kernel"
DIST = ROOT / "dist"
KERNEL_DIR = DIST / "guest-kernel-secureblue"
KERNEL_RELEASE = "7.3.11-ironcell-secureblue-full-v1"
PINS = dict(base.PINS, patch_policy="fedora-srpm-plus-secureblue-full-pinned", kernel_release=KERNEL_RELEASE)
DYNAMIC = base.DYNAMIC | {"secureblue_fragment_sha256"}
ORDER = ("correct-spectre-flag-behavior.patch", "openpax.patch", "perf-events-restrict.patch",
         "sysctl-modes.patch", "userns-restricted.patch")
GUEST_VARIANTS = {
    "standard": ("guest", "guest-secureblue-kernel"),
    "remap": ("guest-remap-v1", "guest-remap-v1-secureblue-kernel"),
    "readonly": ("guest-readonly-fixture", "guest-readonly-fixture-secureblue-kernel"),
}

def patch_report(path):
    base.require(path, 4096)
    pins = json.loads((POLICY / "secureblue-reference-patches.json").read_text(encoding="ascii"))
    if set(pins) != set(ORDER):
        raise ValueError("unexpected full Secureblue patch pins")
    expected = "".join(f"{name} {pins[name]} applied\n" for name in ORDER)
    if path.read_text(encoding="ascii") != expected:
        raise ValueError("full ordered Secureblue patch evidence absent or mismatched")

def verify(directory, source_commit):
    if not re.fullmatch(r"[0-9a-f]{40}", source_commit):
        raise ValueError("invalid expected source commit")
    if not stat.S_ISDIR(directory.lstat().st_mode):
        raise ValueError("kernel artifact directory invalid")
    hashes = base.manifest(directory)
    evidence = base.fields(directory / "KERNEL-BUILD.txt")
    if set(evidence) != set(PINS) | DYNAMIC or any(evidence[k] != v for k,v in PINS.items()):
        raise ValueError("full Secureblue kernel provenance pins mismatch")
    if (evidence["schema"] != "1" or evidence["ironcell_source_commit"] != source_commit
        or evidence["fragment_sha256"] != base.digest(POLICY / "ironcell.fragment", 65536)
        or evidence["secureblue_fragment_sha256"] != base.digest(POLICY / "secureblue-full.fragment", 65536)
        or evidence["final_config_sha256"] != hashes["KERNEL-CONFIG.txt"]
        or evidence["kernel_sha256"] != hashes["bzImage"]
        or evidence["builder_rpms_sha256"] != hashes["KERNEL-BUILDER-RPMS.txt"]
        or evidence["secureblue_patch_check_sha256"] != hashes["SECUREBLUE-PATCH-CHECK.txt"]
        or evidence["kernel_size_bytes"] != str((directory / "bzImage").stat().st_size)):
        raise ValueError("full Secureblue kernel computed evidence mismatch")
    patch_report(directory / "SECUREBLUE-PATCH-CHECK.txt")
    config = directory / "KERNEL-CONFIG.txt"
    if base.embedded_config((directory / "bzImage").read_bytes()) != config.read_bytes():
        raise ValueError("kernel embedded config differs from reported config")
    subprocess.run(["python3", str(POLICY / "verify-secureblue-config.py"), str(config)],
                   check=True, timeout=30, stdin=subprocess.DEVNULL)
    return evidence

def package(variant, source_commit):
    evidence = verify(KERNEL_DIR, source_commit)
    original, candidate = GUEST_VARIANTS[variant]
    original, candidate = DIST / original, DIST / candidate
    if not stat.S_ISDIR(original.lstat().st_mode) or candidate.exists() or candidate.is_symlink():
        raise ValueError("stock/target guest directory invalid or output already exists")
    stock = base.load_stock_verifier()
    stock.verify(original)
    if variant in ("standard", "remap"):
        stock.production_evidence(original, "standard" if variant=="standard" else "workload_root_remap_v1", source_commit)
    build = base.fields(original / "GUEST-BUILD.txt")
    if (build["source_commit"] != source_commit or build["kernel_release"] != base.STOCK_RELEASE
        or build["kernel_sha256"] != base.STOCK_SHA or base.digest(original/"vmlinux", 128<<20) != base.STOCK_SHA
        or set(build) != stock.ORDINARY_FIELDS | (stock.REMAP_FIELDS if variant=="remap" else set())):
        raise ValueError("stock bundle identity mismatch")
    build["kernel_release"] = evidence["kernel_release"]
    build["kernel_sha256"] = evidence["kernel_sha256"]
    # Preserve stock rootfs/RPM evidence in this compile-only staging step.
    # Runtime Secureblue activation must be explicit in the disposable trial;
    # no production initialization or automatic security-policy fallback.
    with tempfile.TemporaryDirectory(prefix="guest-secureblue-package-", dir=DIST) as temp:
        dest=Path(temp) / "bundle"
        dest.mkdir(mode=0o755)
        shutil.copyfile(KERNEL_DIR/"bzImage", dest/"vmlinux")
        shutil.copyfile(original/"rootfs.ext4", dest/"rootfs.ext4")
        shutil.copyfile(original/"GUEST-RPMS.txt", dest/"GUEST-RPMS.txt")
        (dest/"GUEST-BUILD.txt").write_text("".join(f"{key}={value}\n" for key,value in build.items()),encoding="ascii")
        stock.write_manifest(dest)
        stock.verify(dest)
        for file in ("rootfs.ext4","GUEST-RPMS.txt"):
            if stock.digest(dest/file) != stock.digest(original/file):
                raise ValueError("stock payload changed")
        if stock.digest(dest/"vmlinux") != evidence["kernel_sha256"]:
            raise ValueError("candidate kernel copy changed")
        dest.rename(candidate)
    print(f"Verified distinct {variant} full Secureblue kernel candidate bundle; runtime activation remains separate")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("verify","package"))
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--variant", choices=GUEST_VARIANTS)
    args=parser.parse_args()
    try:
        if args.action=="verify" and args.variant is None:
            verify(KERNEL_DIR,args.source_commit)
            print("Verified full Secureblue ordered patch evidence and embedded strict Kconfig")
        elif args.action=="package" and args.variant:
            package(args.variant,args.source_commit)
        else:
            raise ValueError("invalid action/variant")
    except (OSError,ValueError,zlib.error,subprocess.SubprocessError,KeyError) as err:
        parser.exit(1,f"held full Secureblue kernel: {err}\n")
if __name__=="__main__":
    main()

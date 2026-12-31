#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Verify the held Fedora/Kconfig guest kernel and stage a separate CI bundle."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "scripts/guest-kernel"
DIST = ROOT / "dist"
KERNEL_DIR = DIST / "guest-kernel-hardened"
STOCK_RELEASE = "ch-release-v7.2.8-20261223"
STOCK_SHA = "e9ddc7a90e57e9b193b8b00c9ab2d4df979f161277db9a912104f2e4c6330cdf"
ARTIFACTS = {"bzImage": 128 << 20, "KERNEL-BUILD.txt": 16384,
             "KERNEL-CONFIG.txt": 2 << 20, "KERNEL-BUILDER-RPMS.txt": 2 << 20,
             "SECUREBLUE-PATCH-CHECK.txt": 4096}
GUEST_VARIANTS = {
    "standard": ("guest", "guest-hardened-kernel"),
    "remap": ("guest-remap-v1", "guest-remap-v1-hardened-kernel"),
    "readonly": ("guest-readonly-fixture", "guest-readonly-fixture-hardened-kernel"),
}
PINS = json.loads((POLICY / "source-pins.json").read_text(encoding="ascii"))
DYNAMIC = {"ironcell_source_commit", "fragment_sha256", "final_config_sha256",
           "kernel_sha256", "builder_rpms_sha256", "kernel_size_bytes", "schema", "secureblue_patch_check_sha256"}

def require(path, limit):
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= limit:
        raise ValueError(f"{path.name}: expected bounded regular file")
    return st.st_size

def digest(path, limit):
    require(path, limit)
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1048576), b""):
            h.update(chunk)
    return h.hexdigest()

def fields(path, limit=16384):
    require(path, limit)
    raw = path.read_bytes()
    if not raw.endswith(b"\n"):
        raise ValueError("evidence framing")
    result = {}
    for line in raw.decode("ascii").splitlines():
        key, sep, value = line.partition("=")
        if not sep or not value or key in result or not re.fullmatch(r"[a-z0-9_]+", key):
            raise ValueError("duplicate or invalid evidence")
        result[key] = value
    return result

def manifest(directory):
    require(directory / "SHA256SUMS.txt", 4096)
    entries = {}
    for line in (directory / "SHA256SUMS.txt").read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9.-]+)", line)
        if not match or match[2] not in ARTIFACTS or match[2] in entries:
            raise ValueError("invalid or duplicate kernel manifest entry")
        entries[match[2]] = match[1]
    if set(entries) != set(ARTIFACTS) or any(
        digest(directory / file, limit) != entries[file] for file, limit in ARTIFACTS.items()
    ):
        raise ValueError("kernel artifact manifest mismatch")
    return entries

def bounded_gzip(data, limit):
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    output = d.decompress(data, limit + 1)
    if len(output) > limit or d.unconsumed_tail or not d.eof:
        raise ValueError("bad or oversized gzip payload")
    return output, d.unused_data

def embedded_config(image):
    if len(image) < 4096 or image[0x1FE:0x200] != b"\x55\xaa" or image[0x202:0x206] != b"HdrS":
        raise ValueError("not a Linux x86 bzImage")
    if struct.unpack_from("<H", image, 0x206)[0] < 0x208:
        raise ValueError("unsupported x86 boot protocol")
    start = ((image[0x1F1] or 4) + 1) * 512
    offset, length = struct.unpack_from("<II", image, 0x248)
    start += offset
    end = start + length
    if not 4096 <= start < end <= len(image):
        raise ValueError("invalid bzImage payload bounds")
    vmlinux, tail = bounded_gzip(image[start:end], 256 << 20)
    if tail not in (b"", struct.pack("<I", len(vmlinux))) or not vmlinux.startswith(b"\x7fELF"):
        raise ValueError("unexpected kernel gzip trailer or ELF")
    marker = b"IKCFG_ST\x1f\x8b\x08"
    at = vmlinux.find(marker)
    if at < 0 or vmlinux.find(marker, at+1) >= 0:
        raise ValueError("embedded Kconfig absent or ambiguous")
    data, tail = bounded_gzip(vmlinux[at+8:], 2 << 20)
    if not tail.startswith(b"IKCFG_ED"):
        raise ValueError("embedded Kconfig framing mismatch")
    return data

def verify(directory, source_commit):
    if not re.fullmatch(r"[0-9a-f]{40}", source_commit):
        raise ValueError("invalid expected source commit")
    if not stat.S_ISDIR(directory.lstat().st_mode):
        raise ValueError("kernel artifact directory invalid")
    hashes = manifest(directory)
    evidence = fields(directory / "KERNEL-BUILD.txt")
    if set(evidence) != set(PINS) | DYNAMIC or any(evidence[k] != v for k,v in PINS.items()):
        raise ValueError("kernel provenance pins mismatch")
    if (evidence["schema"] != "1" or evidence["ironcell_source_commit"] != source_commit
        or evidence["fragment_sha256"] != digest(POLICY / "ironcell.fragment", 65536)
        or evidence["final_config_sha256"] != hashes["KERNEL-CONFIG.txt"]
        or evidence["kernel_sha256"] != hashes["bzImage"]
        or evidence["builder_rpms_sha256"] != hashes["KERNEL-BUILDER-RPMS.txt"]
        or evidence["secureblue_patch_check_sha256"] != hashes["SECUREBLUE-PATCH-CHECK.txt"]
        or evidence["kernel_size_bytes"] != str((directory / "bzImage").stat().st_size)):
        raise ValueError("kernel computed evidence mismatch")
    expected_patches=json.loads((POLICY/"secureblue-reference-patches.json").read_text(encoding="ascii"))
    observed={}
    for line in (directory/"SECUREBLUE-PATCH-CHECK.txt").read_text(encoding="ascii").splitlines():
        match=re.fullmatch(r"([a-z-]+\.patch) ([0-9a-f]{64}) (applies|check_failed)",line)
        if not match or match[1] in observed:
            raise ValueError("invalid Secureblue reference check")
        observed[match[1]]=match[2]
    if observed!=expected_patches:
        raise ValueError("incomplete or mismatched Secureblue reference check")
    config = directory / "KERNEL-CONFIG.txt"
    # Independently inspect exact compressed Kconfig, not a reported config.
    if embedded_config((directory / "bzImage").read_bytes()) != config.read_bytes():
        raise ValueError("kernel embedded config differs from reported config")
    subprocess.run(["python3", str(POLICY / "verify-config.py"), str(config)],
                   check=True, timeout=30, stdin=subprocess.DEVNULL)
    return evidence

def load_stock_verifier():
    spec = importlib.util.spec_from_file_location("stock_guest", ROOT / "scripts/verify-guest-assets.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def package(variant, source_commit):
    evidence = verify(KERNEL_DIR, source_commit)
    original, candidate = GUEST_VARIANTS[variant]
    original, candidate = DIST / original, DIST / candidate
    if not stat.S_ISDIR(original.lstat().st_mode) or candidate.exists() or candidate.is_symlink():
        raise ValueError("stock/target guest directory invalid or output already exists")
    stock = load_stock_verifier()
    stock.verify(original)
    if variant in ("standard", "remap"):
        stock.production_evidence(original, "standard" if variant=="standard" else "workload_root_remap_v1", source_commit)
    build = fields(original / "GUEST-BUILD.txt")
    if (build["source_commit"] != source_commit or build["kernel_release"] != STOCK_RELEASE
        or build["kernel_sha256"] != STOCK_SHA or digest(original/"vmlinux", 128<<20) != STOCK_SHA
        or set(build) != stock.ORDINARY_FIELDS | (stock.REMAP_FIELDS if variant=="remap" else set())):
        raise ValueError("stock bundle identity mismatch")
    build["kernel_release"] = evidence["kernel_release"]
    build["kernel_sha256"] = evidence["kernel_sha256"]
    # Preserve exact stock rootfs and agent evidence; no mutation or hard links.
    with tempfile.TemporaryDirectory(prefix="guest-kernel-package-", dir=DIST) as temp:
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
    print(f"Verified distinct {variant} candidate guest bundle; no production installation")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("verify","package"))
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--variant", choices=GUEST_VARIANTS)
    args=parser.parse_args()
    try:
        if args.action=="verify" and args.variant is None:
            verify(KERNEL_DIR,args.source_commit)
            print("Verified held Fedora guest kernel, provenance pins, image header and embedded strict Kconfig")
        elif args.action=="package" and args.variant:
            package(args.variant,args.source_commit)
        else:
            raise ValueError("invalid action/variant")
    except (OSError,ValueError,zlib.error,subprocess.SubprocessError,KeyError) as err:
        parser.exit(1,f"held kernel: {err}\n")
if __name__=="__main__":
    main()

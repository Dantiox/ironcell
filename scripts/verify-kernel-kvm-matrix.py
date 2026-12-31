#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Correlate four completed independent KVM lanes to one exact kernel build."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import subprocess
import zlib
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / filename)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


bench = module("kernel_matrix_bench", "kvm-benchmark.py")
live = module("kernel_matrix_live", "kvm-kernel-live-evidence.py")
builder = module("kernel_matrix_builder", "verify-hardened-kernel.py")
META = {"GUEST-BUILD.txt": 16384, "GUEST-RPMS.txt": 2 << 20, "SHA256SUMS.txt": 4096}
KERNEL_META = {name: limit for name, limit in builder.ARTIFACTS.items() if name != "bzImage"}
KERNEL_META["SHA256SUMS.txt"] = 4096
LANES = (("stock", "readonly"), ("stock", "remap"), ("hardened", "readonly"), ("hardened", "remap"))


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def manifest(raw):
    entries = {}
    require(raw.endswith(b"\n"), "invalid guest manifest framing")
    for line in raw.decode("ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (vmlinux|rootfs\.ext4|GUEST-BUILD\.txt|GUEST-RPMS\.txt)", line)
        require(match and match[2] not in entries, "invalid guest manifest entry")
        entries[match[2]] = match[1]
    require(set(entries) == {"vmlinux", "rootfs.ext4", "GUEST-BUILD.txt", "GUEST-RPMS.txt"},
            "incomplete guest manifest")
    return entries


def load_metadata(directory, prefix, source, mode, fixture, expected_kernel):
    data = {name: bench.read_bounded(directory / f"{prefix}-{name}", limit) for name, limit in META.items()}
    fields = bench.key_values(data["GUEST-BUILD.txt"], "=")
    entries = manifest(data["SHA256SUMS.txt"])
    remap = prefix.endswith("profile") and fixture == "remap"
    ordinary_fields = {"schema", "source_commit", "guest_base", "guest_base_original_tag", "guest_arch",
                       "kernel_release", "kernel_sha256", "guestd_sha256", "rootfs_size_mib"}
    require(data["GUEST-BUILD.txt"].endswith(b"\n")
            and set(fields) == ordinary_fields | ({"guest_variant","outer_uid_count","outer_gid_count","init_sha256"} if remap else set())
            and fields["schema"] == ("2" if remap else "1") and fields["source_commit"] == source
            and fields["guest_arch"] == "amd64" and fields["kernel_sha256"] == expected_kernel
            and fields["kernel_release"] == (live.STOCK_RELEASE if mode == "stock" else live.CANDIDATE_RELEASE)
            and re.fullmatch(r"quay\.io/fedora/fedora-minimal@sha256:[0-9a-f]{64}", fields["guest_base"])
            and fields["guest_base_original_tag"] == "quay.io/fedora/fedora-minimal:45"
            and re.fullmatch(r"[0-9a-f]{64}", fields["guestd_sha256"])
            and re.fullmatch(r"[1-9][0-9]{0,4}", fields["rootfs_size_mib"])
            and entries["vmlinux"] == expected_kernel and entries["GUEST-BUILD.txt"] == sha(data["GUEST-BUILD.txt"])
            and entries["GUEST-RPMS.txt"] == sha(data["GUEST-RPMS.txt"]), "guest metadata does not bind this kernel")
    if remap:
        require(fields["guest_variant"] == "workload_root_remap_v1"
                and fields["outer_uid_count"] == "131072" and fields["outer_gid_count"] == "131072"
                and re.fullmatch(r"[0-9a-f]{64}", fields["init_sha256"]), "remap metadata mismatch")
    return data, fields, entries


def load_live(directory, stage, ci, mode, expected_kernel, expected_size):
    item = bench.load_report(directory / f"{stage}.json")
    wanted_ci = {"source_commit":ci["source_commit"],"run_id":ci["run_id"],
                 "run_attempt":ci["run_attempt"],"mode":mode}
    require(type(item) is dict and set(item) == {"schema","ci","stage","observed_linux_release","build_release",
                                                "guest_kernel_sha256","guest_kernel_bytes"}
            and type(item["schema"]) is int and item["schema"] == 1 and item["ci"] == wanted_ci
            and item["stage"] == stage and item["guest_kernel_sha256"] == expected_kernel
            and item["build_release"] == (live.STOCK_RELEASE if mode == "stock" else live.CANDIDATE_RELEASE)
            and type(item["guest_kernel_bytes"]) is int and 0 < item["guest_kernel_bytes"] <= live.MAX_KERNEL
            and (expected_size is None or item["guest_kernel_bytes"] == expected_size),
            "runtime kernel evidence mismatch")
    version = item["observed_linux_release"]
    require(isinstance(version,str)
            and live.observed_version(f"Linux version {version} x".encode("ascii"),mode) == version,
            "runtime kernel release mismatch")
    return item


def load_lane(root, ci, mode, fixture, verified_build, kernel_dir):
    directory = root / f"guest-kernel-{mode}-{fixture}-attempt-{ci['run_attempt']}"
    require(directory.is_dir() and not directory.is_symlink(), "missing exact matrix artifact")
    expected_names = {"report.json","ordinary.json",f"{fixture}.json"} | {
        f"{prefix}-{name}" for prefix in ("ordinary","profile") for name in META}
    if mode == "hardened":
        expected_names |= {f"kernel-{name}" for name in KERNEL_META} | {f"stock-source-{prefix}-{name}" for prefix in ("ordinary","profile") for name in META}
    require({path.name for path in directory.iterdir()} == expected_names, "unexpected matrix artifact files")
    digest = live.STOCK_SHA if mode == "stock" else verified_build["kernel_sha256"]
    size = None if mode == "stock" else int(verified_build["kernel_size_bytes"])
    if mode == "hardened":
        for name, limit in KERNEL_META.items():
            require(bench.read_bounded(directory / f"kernel-{name}", limit)
                    == bench.read_bounded(kernel_dir / name, limit), "hardened lane used another build")
    data, fields, entries = load_metadata(directory,"ordinary",ci["source_commit"],mode,fixture,digest)
    profile_data, profile, profile_entries = load_metadata(directory,"profile",ci["source_commit"],mode,fixture,digest)
    require(profile["guestd_sha256"] != fields["guestd_sha256"], "dedicated guest identity not distinct")
    if mode == "hardened":
        for prefix,candidate,metadata,hashes in (("ordinary",fields,data,entries),("profile",profile,profile_data,profile_entries)):
            stock_data,stock,stock_entries = load_metadata(directory,f"stock-source-{prefix}",ci["source_commit"],
                                                           "stock",fixture,live.STOCK_SHA)
            changed = {"kernel_release","kernel_sha256"}
            require({key:value for key,value in stock.items() if key not in changed}
                    == {key:value for key,value in candidate.items() if key not in changed}
                    and stock_data["GUEST-RPMS.txt"] == metadata["GUEST-RPMS.txt"]
                    and stock_entries["rootfs.ext4"] == hashes["rootfs.ext4"],
                    "candidate changed the stock guest rootfs/RPM/agent identity")
    with tempfile.TemporaryDirectory() as work:
        metadata = Path(work)
        for name, raw in data.items():
            (metadata / name).write_bytes(raw)
        expected_guest = bench.guest_artifacts(metadata, ROOT / "Containerfile", ci["source_commit"])
    report = bench.load_report(directory / "report.json")
    bench.validate_report(report,ci,expected_guest)
    ordinary = load_live(directory,"ordinary",ci,mode,digest,size)
    dedicated = load_live(directory,fixture,ci,mode,digest,size)
    require(ordinary["observed_linux_release"] == dedicated["observed_linux_release"]
            and ordinary["guest_kernel_bytes"] == dedicated["guest_kernel_bytes"], "lane kernel identity differs")
    return {"mode":mode,"dedicated_fixture":fixture,"kernel_sha256":digest,
            "kernel_bytes":ordinary["guest_kernel_bytes"],"linux_release":ordinary["observed_linux_release"],
            "normal_rootfs_sha256":entries["rootfs.ext4"],"normal_guest_rpms_sha256":entries["GUEST-RPMS.txt"],
            "normal_timing_report_sha256":sha(bench.read_bounded(directory/"report.json",bench.REPORT_LIMIT)),
            "normal_observations_ns":{item["case"]:item["duration_ns"] for item in report["observations"]}}


def summary(root, ci, verified_build, kernel_dir):
    require(root.is_dir() and not root.is_symlink(), "invalid matrix artifact root")
    names = {f"guest-kernel-{mode}-{fixture}-attempt-{ci['run_attempt']}" for mode,fixture in LANES}
    require({path.name for path in root.iterdir()} == names, "incomplete or unexpected matrix lanes")
    require(verified_build["kernel_sha256"] != live.STOCK_SHA
            and verified_build["ironcell_source_commit"] == ci["source_commit"], "invalid single candidate identity")
    lanes = [load_lane(root,ci,*lane,verified_build,kernel_dir) for lane in LANES]
    for mode in ("stock","hardened"):
        group = [lane for lane in lanes if lane["mode"] == mode]
        require(len({(lane["kernel_sha256"],lane["kernel_bytes"],lane["linux_release"]) for lane in group}) == 1,
                "same-kernel lanes disagree")
    return {"schema":1,"kind":"ironcell_guest_kernel_kvm_matrix","complete":True,"ci":ci,
            "candidate_kernel_sha256":verified_build["kernel_sha256"],
            "candidate_config_sha256":verified_build["final_config_sha256"],
            "lanes":lanes,"normal_observations_per_kernel_case":2,
            "installed_node":False,"overlay_runtime_proven":False,"speedup":None,"latency_percentiles":None,
            "interpretation":"Independent hosted runners; CPU, RPM, cache and registry conditions uncontrolled. No speed or capacity claim."}


def main():
    parser = argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument("--source-commit",required=True)
    parser.add_argument("--run-id",required=True)
    parser.add_argument("--run-attempt",required=True)
    parser.add_argument("--artifacts",required=True,type=Path)
    parser.add_argument("--output",required=True,type=Path)
    args = parser.parse_args()
    try:
        ci = bench.expected_ci(args.source_commit,args.run_id,args.run_attempt)
        kernel_dir = ROOT / "dist/guest-kernel-hardened"
        evidence = builder.verify(kernel_dir,args.source_commit)
        result = summary(args.artifacts,ci,evidence,kernel_dir)
        bench.write_report(args.output,result)
        print("Verified four complete KVM lanes against one exact candidate build; no speed claim")
    except (OSError,ValueError,TypeError,KeyError,UnicodeError,RecursionError,RuntimeError,subprocess.SubprocessError,zlib.error):
        print("kernel matrix: build or lane evidence incomplete/mismatched",file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

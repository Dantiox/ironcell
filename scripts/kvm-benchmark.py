#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Produce/validate bounded timing evidence from the disposable KVM CI workload test.

The writer is called only after kvm-test.sh's real workload and cleanup gates
pass. Validation checks the artifact contract, not physical execution or
cryptographic provenance. No credentials, source manifest bodies, runtime
addresses, raw output, or absolute monotonic timestamps are exported.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import tempfile


REPORT_LIMIT = 32 * 1024
TIMING_LIMIT = 4096
MAX_NS = 900 * 1_000_000_000
SHA = r"[0-9a-f]{64}"
COMMIT = r"[0-9a-f]{40}"
RUN_NUMBER = r"[1-9][0-9]{0,19}"
SAFE_VERSION = r"[A-Za-z0-9._+~-]{1,128}"
CPU_MODEL = r"[A-Za-z0-9 .()+@_/-]{1,120}"
KIND = "ironcell_kvm_ci_acceptance_timings"

# Ordered observations. A paired observation shares its preceding API
# observation's start; it ends after real verification, not at VM boot.
CASES = (
    ("stack_fresh_apply", "fresh_inventory_new_cells",
     "CLI stack apply from empty inventory through API response", None),
    ("stack_fresh_verified", "fresh_inventory_new_cells",
     "Same start through guest inventory, deliberate pause, HTTP/Redis/PostgreSQL probes and ingress rejection check",
     "stack_fresh_apply"),
    ("db_existing_disk_start", "existing_stopped_disk",
     "CLI start of stopped PostgreSQL cell after local snapshot/export through API response", None),
    ("db_existing_disk_verified", "existing_stopped_disk",
     "Same start through PostgreSQL readiness and SELECT of retained value 42", "db_existing_disk_start"),
    ("snapshot_restore", "stopped_cell_offline_snapshot",
     "Confirmed snapshot restore CLI and restored checksum response; includes disk I/O", None),
    ("db_restored_disk_start", "restored_stopped_disk",
     "CLI start after offline snapshot restore through API response", None),
    ("db_restored_disk_verified", "restored_stopped_disk",
     "Same start through PostgreSQL readiness and SELECT of restored value 42", "db_restored_disk_start"),
    ("stack_live_replay_apply", "running_stack_same_manifest",
     "Same-manifest stack CLI replay against existing running cells through API response", None),
    ("stack_live_replay_verified", "running_stack_same_manifest",
     "Same start through existing inventory, active publications and retained database value checks", "stack_live_replay_apply"),
    ("store_empty_plan_verified", "empty_inventory_read_only",
     "Authenticated store plan and unchanged state/inventory checks, without deployment", None),
    ("store_fresh_apply", "fresh_store_cell",
     "Authenticated isolated NGINX preset deployment through validated API response", None),
    ("store_fresh_verified", "fresh_store_cell",
     "Same start through publication check and actual NGINX default page via isolated peer DNAT", "store_fresh_apply"),
    ("store_cleanup_verified", "running_store_cleanup",
     "Container/cell deletion through empty inventory and no stale DNAT rule", None),
)

CONDITIONS = {
    "stack": {
        "workload_count": 4,
        "expected_cell_count": 3,
        "requested_images": [
            "docker.io/nginx/nginx-unprivileged@sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8",
            "docker.io/nginx/nginx-unprivileged@sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8",
            "docker.io/library/redis:7-alpine",
            "docker.io/library/postgres:17-alpine",
        ],
        "requested_workload_memory_mib": [128, 128, 128, 512],
        "requested_workload_placement": ["auto", "auto", "isolated", "isolated"],
        "requested_workload_user": ["101:101", "101:101", None, "postgres"],
        "requested_identity_policy": [None, None, "image_user_acknowledged", "explicit_user_acknowledged"],
        "requested_workload_volume_claims": [[], [], ["data:/data"], ["data:/var/lib/postgresql/data"]],
        "requested_workload_vcpus": "unset/default",
        "shared_cell_vcpus": 3,
        "shared_cell_memory_mib": 1024,
        "default_isolated_cell_vcpus": 2,
        "default_isolated_cell_memory_mib": 1024,
        "default_logical_disk_gib": 8,
        "published_protocol": "tcp",
    },
    "store": {
        "requested_image": "docker.io/nginx/nginx-unprivileged:stable-alpine",
        "identity_policy": "image_user_acknowledged",
        "placement": "isolated",
        "requested_vcpus": 1,
        "requested_memory_mib": 128,
        "published_host_port": 18080,
        "guest_container_port": 8080,
        "added_capabilities": 0,
        "prepull": False,
    },
    "build": "GitHub Ubuntu runner; built guest assets and pinned Cloud Hypervisor; not installed IronCell ISO",
    "cache": "Registry/network/pull and host page-cache conditions uncontrolled; resolved workload tag digests not captured; frontend uses fixed requested digest",
    "readiness": "API return is not external readiness; verified windows include CLI/HTTP client, retries and assertions",
    "timing": "Python monotonic_ns sampled at shell boundaries; includes small sampling/process overhead, not VMM-only timing",
    "interpretation": "One observation per fixed case; no distribution, SLO, capacity, throughput or cross-hardware claim",
}

ACCEPTANCE = {
    "existing_kvm_workload_assertions": "passed",
    "existing_teardown_assertions": "passed",
    "installed_node": False,
    "observations_per_case": 1,
    "latency_percentiles": None,
}


class InvalidReport(ValueError):
    """Fixed diagnostic only; never interpolates untrusted input."""


def require(condition, message):
    if not condition:
        raise InvalidReport(message)


def matches(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def integer(value, low, high):
    return type(value) is int and low <= value <= high


def read_bounded(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        require(stat.S_ISREG(metadata.st_mode) and 0 < metadata.st_size <= limit,
                "expected bounded regular input file")
        data = stream.read(limit + 1)
        require(len(data) == metadata.st_size, "input changed while reading or exceeds size bound")
        return data


def expected_ci(commit, run_id, attempt):
    require(matches(COMMIT, commit) and matches(RUN_NUMBER, run_id)
            and matches(RUN_NUMBER, attempt), "invalid CI run or source identity")
    return {
        "provider": "github_actions",
        "source_commit": commit,
        "run_id": run_id,
        "run_attempt": attempt,
        "runner_image": "ubuntu-24.04",
    }


def key_values(raw, separator):
    result = {}
    for line in raw.decode("ascii").splitlines():
        key, sep, value = line.partition(separator)
        require(bool(key and sep and value) and key not in result, "malformed or duplicate evidence field")
        result[key] = value
    return result


def guest_artifacts(guest_dir, containerfile, commit):
    evidence_bytes = read_bounded(guest_dir / "GUEST-BUILD.txt", 4096)
    evidence = key_values(evidence_bytes, "=")
    expected_keys = {
        "schema", "source_commit", "guest_base", "guest_base_original_tag", "guest_arch",
        "kernel_release", "kernel_sha256", "guestd_sha256", "rootfs_size_mib",
    }
    require(evidence.keys() == expected_keys and evidence["schema"] == "1"
            and evidence["source_commit"] == commit and evidence["guest_arch"] == "amd64",
            "guest build evidence does not match expected source and schema")
    require(matches(r"quay[.]io/fedora/fedora-minimal@sha256:" + SHA, evidence["guest_base"])
            and matches(r"quay[.]io/fedora/fedora-minimal:[A-Za-z0-9._-]{1,50}", evidence["guest_base_original_tag"])
            and matches(SAFE_VERSION, evidence["kernel_release"])
            and matches(SHA, evidence["kernel_sha256"])
            and matches(SHA, evidence["guestd_sha256"])
            and matches(r"[1-9][0-9]{0,6}", evidence["rootfs_size_mib"]),
            "invalid guest build evidence values")
    rootfs_size_mib = int(evidence["rootfs_size_mib"])
    require(integer(rootfs_size_mib, 1, 1_048_576), "invalid guest rootfs size")

    manifest_bytes = read_bounded(guest_dir / "SHA256SUMS.txt", 4096)
    manifest = {}
    for line in manifest_bytes.decode("ascii").splitlines():
        entry = re.fullmatch(r"([0-9a-f]{64})  (vmlinux|rootfs[.]ext4|GUEST-BUILD[.]txt|GUEST-RPMS[.]txt)", line)
        require(entry is not None and entry[2] not in manifest, "invalid or duplicate guest SHA-256 entry")
        manifest[entry[2]] = entry[1]
    require(manifest.keys() == {"vmlinux", "rootfs.ext4", "GUEST-BUILD.txt", "GUEST-RPMS.txt"}
            and manifest["vmlinux"] == evidence["kernel_sha256"]
            and manifest["GUEST-BUILD.txt"] == hashlib.sha256(evidence_bytes).hexdigest(),
            "guest checksum manifest does not match build evidence")

    source = read_bounded(containerfile, 128 * 1024).decode("utf-8")
    pins = {}
    for key, pattern in (("CH_VERSION", r"v[0-9]+[.][0-9]+(?:[.][0-9]+)?"),
                         ("CH_SHA256", SHA), ("CH_REMOTE_SHA256", SHA)):
        found = re.findall(r"^ARG " + key + r"=(" + pattern + r")$", source, flags=re.MULTILINE)
        require(len(found) == 1, "missing or ambiguous pinned Cloud Hypervisor build input")
        pins[key] = found[0]
    # The CI prepares and verifies these artifacts before KVM execution.
    # Record their verified manifest/pins, not a new attestation or signature.
    return {
        "guest_base": evidence["guest_base"],
        "guest_base_original_tag": evidence["guest_base_original_tag"],
        "guest_kernel_release": evidence["kernel_release"],
        "guest_kernel_sha256": evidence["kernel_sha256"],
        "guest_agent_sha256": evidence["guestd_sha256"],
        "guest_rootfs_size_mib": rootfs_size_mib,
        "guest_rootfs_sha256": manifest["rootfs.ext4"],
        "guest_rpms_sha256": manifest["GUEST-RPMS.txt"],
        "guest_asset_manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "cloud_hypervisor_version": pins["CH_VERSION"],
        "cloud_hypervisor_expected_sha256": pins["CH_SHA256"],
        "ch_remote_expected_sha256": pins["CH_REMOTE_SHA256"],
    }


def proc_prefix(path):
    try:
        with path.open("rb") as stream:
            return stream.read(64 * 1024).decode("ascii", errors="replace")
    except OSError:
        return ""


def host_environment():
    release = platform.freedesktop_os_release()
    info = platform.uname()
    model = re.search(r"^model name\s*:\s*([^\n]+)", proc_prefix(Path("/proc/cpuinfo")), re.MULTILINE)
    model = model[1].strip() if model else None
    if not matches(CPU_MODEL, model):
        model = None
    memory = re.search(r"^MemTotal:\s+([0-9]{1,12})\s+kB", proc_prefix(Path("/proc/meminfo")), re.MULTILINE)
    memory = int(memory[1]) * 1024 if memory else None
    try:
        affinity = len(os.sched_getaffinity(0))
    except OSError:
        affinity = None
    return {
        "os_id": release.get("ID"),
        "os_version": release.get("VERSION_ID"),
        "architecture": info.machine,
        "kernel_release": info.release,
        "logical_cpu_count": os.cpu_count(),
        "available_cpu_count": affinity,
        "memory_total_bytes": memory,
        "cpu_model": model,
        "virtualization": "workflow KVM device probe; bare-metal versus nested depth not measured",
    }


def validate_environment(environment):
    require(isinstance(environment, dict) and environment.keys() == {
        "os_id", "os_version", "architecture", "kernel_release", "logical_cpu_count",
        "available_cpu_count", "memory_total_bytes", "cpu_model", "virtualization",
    }, "unexpected host metadata schema")
    require(environment["os_id"] == "ubuntu" and environment["os_version"] == "24.04"
            and environment["architecture"] == "x86_64"
            and matches(SAFE_VERSION, environment["kernel_release"])
            and environment["virtualization"] == "workflow KVM device probe; bare-metal versus nested depth not measured",
            "not the declared amd64 Ubuntu CI environment")
    require(environment["logical_cpu_count"] is None or integer(environment["logical_cpu_count"], 1, 65536),
            "invalid logical CPU count")
    require(environment["available_cpu_count"] is None or integer(environment["available_cpu_count"], 1, 65536),
            "invalid available CPU count")
    require(environment["memory_total_bytes"] is None or integer(environment["memory_total_bytes"], 1, 1 << 60),
            "invalid host memory size")
    require(environment["cpu_model"] is None or matches(CPU_MODEL, environment["cpu_model"]), "invalid CPU model")


def read_observations(path):
    lines = read_bounded(path, TIMING_LIMIT).decode("ascii").splitlines()
    require(len(lines) == len(CASES), "incomplete or excess KVM observations")
    origin = None
    result = []
    for line, (case, condition, window, paired) in zip(lines, CASES):
        match = re.fullmatch(r"([a-z0-9_]{1,64})\t([0-9]{1,20})\t([0-9]{1,20})", line)
        require(match is not None and match[1] == case, "unexpected or malformed KVM observation")
        start, end = int(match[2]), int(match[3])
        require(0 < start < end, "nonpositive or reversed timing interval")
        if origin is None:
            origin = start
        result.append({
            "case": case,
            "condition": condition,
            "window": window,
            "start_offset_ns": start - origin,
            "duration_ns": end - start,
        })
    validate_observations(result)
    return result


def validate_observations(observations):
    require(isinstance(observations, list) and len(observations) == len(CASES),
            "incomplete or excess KVM measurements")
    last_start = last_end = None
    for item, (case, condition, window, paired) in zip(observations, CASES):
        require(isinstance(item, dict) and item.keys() == {
            "case", "condition", "window", "start_offset_ns", "duration_ns",
        } and item["case"] == case and item["condition"] == condition and item["window"] == window,
                "invalid KVM case, condition or scope")
        start, duration = item["start_offset_ns"], item["duration_ns"]
        require(integer(start, 0, MAX_NS) and integer(duration, 1, MAX_NS)
                and start + duration <= MAX_NS, "timing exceeds disposable CI wall budget")
        end = start + duration
        if last_end is None:
            require(start == 0, "initial observation offset must be zero")
        elif paired is not None:
            require(start == last_start and end >= last_end, "paired verified window must contain its API interval")
        else:
            require(start >= last_end, "independent case intervals overlap or are out of order")
        last_start, last_end = start, end


def make_report(ci, guest, environment, observations):
    report = {
        "schema_version": 1,
        "kind": KIND,
        "complete": True,
        "ci": ci,
        "host_environment": environment,
        "guest_build_evidence": guest,
        "fixture_conditions": CONDITIONS,
        "acceptance_scope": ACCEPTANCE,
        "observations": observations,
    }
    validate_report(report, ci, guest)
    return report


def exact_equal(left, right):
    # JSON booleans and numbers are distinct schema types, even where
    # Python's ordinary equality considers True == 1.
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(exact_equal(left[key], right[key]) for key in left)
    if isinstance(left, list):
        return len(left) == len(right) and all(exact_equal(a, b) for a, b in zip(left, right))
    return left == right


def validate_report(report, ci, guest):
    require(isinstance(report, dict) and report.keys() == {
        "schema_version", "kind", "complete", "ci", "host_environment",
        "guest_build_evidence", "fixture_conditions", "acceptance_scope", "observations",
    } and type(report["schema_version"]) is int and report["schema_version"] == 1
        and report["kind"] == KIND and report["complete"] is True, "unknown or incomplete KVM report schema")
    require(exact_equal(report["ci"], ci) and exact_equal(report["guest_build_evidence"], guest),
            "CI source/run or verified guest evidence mismatch")
    require(exact_equal(report["fixture_conditions"], CONDITIONS) and exact_equal(report["acceptance_scope"], ACCEPTANCE),
            "unexpected fixture conditions or unsupported acceptance claim")
    validate_environment(report["host_environment"])
    validate_observations(report["observations"])


def duplicate_free_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def reject_constant(_value):
    raise InvalidReport("invalid JSON numeric constant")


def load_report(path):
    return json.loads(read_bounded(path, REPORT_LIMIT).decode("utf-8"),
                      object_pairs_hook=duplicate_free_object, parse_constant=reject_constant)


def write_report(output, report):
    require(output.is_absolute() and output.name == "report.json"
            and output.parent.is_dir() and not output.parent.is_symlink(),
            "expected absolute report.json in a real staging directory")
    data = (json.dumps(report, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    require(len(data) <= REPORT_LIMIT, "report exceeds artifact size limit")
    # Write only a new file in the CI directory; never replace an existing
    # final report. The temporary file is not selected by artifact upload.
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=output.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(), 0o644)
            os.fsync(stream.fileno())
        os.link(temporary, output, follow_symlinks=False)
        directory = os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    subcommands = parser.add_subparsers(dest="command", required=True)
    for command in ("write", "verify"):
        sub = subcommands.add_parser(command, allow_abbrev=False)
        sub.add_argument("--source-commit", required=True)
        sub.add_argument("--run-id", required=True)
        sub.add_argument("--run-attempt", required=True)
        sub.add_argument("--guest-dir", type=Path, required=True)
        sub.add_argument("--containerfile", type=Path, required=True)
        sub.add_argument("--report", type=Path, required=True)
        if command == "write":
            sub.add_argument("--timings", type=Path, required=True)
            sub.add_argument("--acceptance-passed", action="store_true", required=True)
    args = parser.parse_args(argv)
    try:
        ci = expected_ci(args.source_commit, args.run_id, args.run_attempt)
        guest = guest_artifacts(args.guest_dir, args.containerfile, args.source_commit)
        if args.command == "write":
            require(os.environ.get("GITHUB_ACTIONS") == "true", "writer requires disposable GitHub Actions context")
            report = make_report(ci, guest, host_environment(), read_observations(args.timings))
            write_report(args.report, report)
            print("Wrote complete KVM CI timing report")
        else:
            validate_report(load_report(args.report), ci, guest)
            print(f"Verified complete KVM CI timing report ({len(CASES)} fixed observations)")
    except InvalidReport as error:
        parser.exit(1, f"kvm benchmark: {error}\n")
    except (OSError, ValueError, UnicodeError, RecursionError):
        parser.exit(1, "kvm benchmark: invalid or unavailable report/evidence\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

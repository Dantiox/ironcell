#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Held real-app paired experiment: strict evidence contract, NOT a VM runner.

Only an independently reviewed hosted executor may create observations.
This verifier does not run commands, contact registries, create evidence
from synthetic inputs, prove physical execution, or authorize deployment.
"""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import statistics
import sys

KIND = "ironcell_stock_min_real_app_paired_v1"
STOCK_SHA = "e9ddc7a90e57e9b193b8b00c9ab2d4df979f161277db9a912104f2e4c6330cdf"
MIN_RELEASE = "7.3.11-ironcell-hardened-min-v1"
ORDERS = (("stock", "min"), ("min", "stock")) * 3
MODES = ("stock", "min")
LIMIT = 128 * 1024
NS = 1_000_000_000
HTTP_COUNT = 128
IMAGES = {
    "nginx": {
        "reference": "docker.io/nginx/nginx-unprivileged@sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8",
        "manifest_sha256": "eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8",
        "config_sha256": "005e8888e201134b2cc14026d226638eb1ff8e3f011360b3cdd707c4c66cf4f1",
        "uid_gid": [101, 101], "volumes": [], "target_tcp": 8080,
        "workload_vcpus": 1, "workload_memory_mib": 128,
    },
    "postgres": {
        "reference": "docker.io/library/postgres@sha256:a14efa697bb582f59212a4f2005ba9429e8d5d1211c0473420c5355b81413006",
        "manifest_sha256": "a14efa697bb582f59212a4f2005ba9429e8d5d1211c0473420c5355b81413006",
        "config_sha256": "14ade0acda6af2a51c3d6710bc2b8a16f12e58eb147907ec754ae7c332cb8178",
        "uid_gid": [70, 70], "volumes": ["data:/var/lib/postgresql/data"], "target_tcp": 5432,
        "workload_vcpus": 1, "workload_memory_mib": 512,
    },
}
# No measured timing may include disk cloning or registry access. A full
# app trial has sequential NGINX and PG fresh clones, and only PG reboots
# its same retained disk. Two fresh clones are never one co-located VM.
CONDITIONS = {
    "vm_vcpus": 2, "vm_memory_mib": 1024, "vm_disk_gib": 8,
    "affinity_logical_cpu_count": 2, "rest_seconds": 1,
    "warmup_order": list(MODES), "pairs": 6, "http_count": HTTP_COUNT,
    "fresh_clones_per_trial": 2, "retained_db_reboots": 1,
    "podman_storage_driver": "vfs", "fixed_workload_pids": 512,
    "mode": "stock_vs_min_normal_guest_applications",
    "registry_access_during_trial": "none_and_no_blocked_attempts",
    "timing_scope": "host_monotonic_api_guest_health_http_sql",
    "retention_scope": "same_cell_disk_stop_start_not_snapshot_or_migration",
    "host_cache": "uncontrolled_no_drop_caches",
}
METRICS = {
    "nginx_boot_ready_ns": 60*NS, "nginx_create_running_ns": 120*NS,
    "nginx_create_first_http_ns": 180*NS, "nginx_http_128_ns": 120*NS,
    "db_boot_ready_ns": 60*NS, "db_create_running_ns": 120*NS,
    "db_create_verified_sql_ns": 180*NS, "db_retained_start_ready_ns": 60*NS,
    "db_retained_start_verified_sql_ns": 180*NS,
    "nginx_vmm_hwm_bytes": 1<<34, "db_vmm_hwm_bytes": 1<<34,
    "db_retained_vmm_hwm_bytes": 1<<34,
}
# Every gate is an explicit observed fixed property, never a freeform log.
TRIAL_GATES = (
    "seed_image_inventory_exact", "guest_health_authenticated",
    "nginx_no_added_caps_nnp_seccomp_pids_observed",
    "db_no_added_caps_nnp_seccomp_pids_observed",
    "db_retained_no_added_caps_nnp_seccomp_pids_observed",
    "nginx_exact_peer_only_publication", "db_exact_peer_only_publication",
    "db_named_volume_owner_and_rw_verified",
    "db_retained_named_volume_owner_and_rw_verified",
    "db_fresh_empty_owner_inventory", "db_retained_not_recreated",
    "same_vmm_affinity_resources", "no_host_settings_changed",
    "nginx_clean_stop_delete", "db_clean_stop_reboot_delete",
    "all_vm_processes_reaped", "all_trial_devices_and_rules_removed",
    "all_trial_cells_and_publications_removed",
)
PREFLIGHT_GATES = (
    "stock_bundle_verified", "min_source_config_manifest_verified",
    "same_init_guestd_rpms_seccomp", "seeded_once_using_guest_storage_namespace",
    "seed_has_two_exact_images_only", "seed_has_no_containers_or_volumes",
    "seed_shutdown_reaped_ext4_consistent", "seed_no_credentials_or_live_guest_token",
    "seed_private_disk_immutable", "seed_provenance_matches_bundle_rootfs",
    "egress_denial_and_counting_verified", "private_peer_path_verified",
)
SHA_RE = re.compile(r"[0-9a-f]{64}\Z")
COMMIT_RE = re.compile(r"[0-9a-f]{40}\Z")
RUN_RE = re.compile(r"[1-9][0-9]{0,19}\Z")
STOCK_RELEASE_RE = re.compile(r"7\.2\.8(?:[-+._][A-Za-z0-9._+~-]{0,100})?\Z")


def require(ok, category):
    if not ok:
        raise ValueError(category)


def keys(value, expected, category):
    require(type(value) is dict and set(value) == set(expected), category)


def canonical_equal(left,right):
    return json.dumps(left,sort_keys=True,allow_nan=False)==json.dumps(right,sort_keys=True,allow_nan=False)


def sha(value):
    return type(value) is str and SHA_RE.fullmatch(value) is not None


def number(value, lower, upper):
    return type(value) is int and lower <= value <= upper


def all_gates(value, expected, category):
    keys(value, expected, category)
    require(all(v is True for v in value.values()), category)


def unique_pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "duplicate-json-key")
        result[key] = value
    return result


def read_json(path):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= LIMIT, "input-size")
        raw = f.read(info.st_size + 1)
        require(len(raw) == info.st_size, "input-changed")
    return json.loads(raw, object_pairs_hook=unique_pairs,
                      parse_constant=lambda _: require(False, "nonfinite-json"))


def validate_ci(ci):
    keys(ci, ("source_commit", "run_id", "run_attempt"), "ci-schema")
    require(type(ci["source_commit"]) is str and COMMIT_RE.fullmatch(ci["source_commit"]), "ci-commit")
    for field in ("run_id", "run_attempt"):
        require(type(ci[field]) is str and RUN_RE.fullmatch(ci[field]), "ci-run")


def validate_preflight(pre, ci):
    keys(pre, ("schema", "kind", "ci", "base_rootfs_sha256", "prepared_rootfs_sha256",
               "prepared_rootfs_bytes", "stock_kernel_sha256", "min_kernel_sha256",
               "min_config_sha256", "min_evidence_sha256", "min_manifest_sha256",
               "guestd_sha256", "guest_init_sha256", "guest_rpms_sha256", "seccomp_sha256",
               "vmm_sha256", "host", "images", "nginx_body_sha256", "nginx_body_bytes",
               "gates"), "preflight-schema")
    require(type(pre["schema"]) is int and pre["schema"] == 1 and pre["kind"] == KIND+"-preflight", "preflight-kind")
    validate_ci(pre["ci"])
    require(pre["ci"] == ci, "preflight-run-mismatch")
    for field in pre:
        if field.endswith("_sha256"):
            require(sha(pre[field]), "preflight-digest")
    require(pre["stock_kernel_sha256"] == STOCK_SHA and pre["min_kernel_sha256"] != STOCK_SHA,
            "kernel-pin")
    require(pre["base_rootfs_sha256"] != pre["prepared_rootfs_sha256"], "seed-not-distinct")
    require(number(pre["prepared_rootfs_bytes"], 1<<20, 8<<30)
            and pre["prepared_rootfs_bytes"] % (1<<20) == 0, "seed-size")
    require(number(pre["nginx_body_bytes"], 1, 64*1024), "nginx-body-size")
    keys(pre["host"], ("cpu_model", "logical_cpus", "memory_mib", "affinity_cpus"), "host-schema")
    host = pre["host"]
    require(type(host["cpu_model"]) is str and re.fullmatch(r"[A-Za-z0-9 .()+@_/-]{1,120}",host["cpu_model"]), "host-model")
    require(number(host["logical_cpus"], 2, 1024) and number(host["memory_mib"], 1024, 1<<30), "host-size")
    cpus = host["affinity_cpus"]
    require(type(cpus) is list and len(cpus) == 2 and all(number(v,0,65535) for v in cpus) and cpus[0] < cpus[1], "host-affinity")
    require(canonical_equal(pre["images"],IMAGES), "image-pins")
    all_gates(pre["gates"], PREFLIGHT_GATES, "preflight-gate")


def validate_trial(sample, mode, pre):
    keys(sample, ("metrics", "kernel_sha256", "linux_releases", "fresh_clone_sha256",
                  "prepared_rootfs_after_sha256", "image_ids", "nginx_http", "db",
                  "registry_packets", "blocked_egress_attempts", "gates"), "trial-schema")
    require(sample["kernel_sha256"] == pre[mode+"_kernel_sha256"], "trial-kernel-pin")
    releases = sample["linux_releases"]
    require(type(releases) is list and len(releases) == 3 and all(type(v) is str for v in releases)
            and len(set(releases)) == 1, "trial-linux-releases")
    require((mode == "stock" and STOCK_RELEASE_RE.fullmatch(releases[0])) or
            (mode == "min" and releases[0] == MIN_RELEASE), "trial-linux-release")
    seed = pre["prepared_rootfs_sha256"]
    require(sample["fresh_clone_sha256"] == [seed, seed]
            and sample["prepared_rootfs_after_sha256"] == seed, "trial-seed-drift")
    keys(sample["metrics"], METRICS, "metric-schema")
    for metric, maximum in METRICS.items():
        require(number(sample["metrics"][metric],1,maximum), "metric-bound")
    m=sample["metrics"]
    require(m["nginx_create_running_ns"] <= m["nginx_create_first_http_ns"]
            and m["db_create_running_ns"] <= m["db_create_verified_sql_ns"]
            and m["db_retained_start_ready_ns"] <= m["db_retained_start_verified_sql_ns"], "metric-order")
    require(sample["image_ids"] == {name: image["config_sha256"] for name,image in IMAGES.items()}, "trial-image-id")
    http = sample["nginx_http"]
    keys(http, ("first_status", "first_body_sha256", "all_verified_body_sha256", "all_verified_count", "body_bytes"), "http-schema")
    require(type(http["first_status"]) is int and http["first_status"]==200
            and http["first_body_sha256"] == http["all_verified_body_sha256"] == pre["nginx_body_sha256"]
            and type(http["all_verified_count"]) is int and http["all_verified_count"] == HTTP_COUNT
            and type(http["body_bytes"]) is int and http["body_bytes"]==pre["nginx_body_bytes"], "http-proof")
    db=sample["db"]
    keys(db, ("fresh_cluster_sha256", "retained_cluster_sha256", "fresh_rows", "fresh_sum",
              "retained_rows", "retained_sum", "retained_disk_before_sha256", "retained_disk_restart_sha256"),
         "db-schema")
    require(sha(db["fresh_cluster_sha256"]) and db["fresh_cluster_sha256"]==db["retained_cluster_sha256"], "db-cluster")
    require(sha(db["retained_disk_before_sha256"]) and db["retained_disk_before_sha256"] == db["retained_disk_restart_sha256"]
            and db["retained_disk_before_sha256"] != seed, "db-retained-disk")
    for stage in ("fresh","retained"):
        require(type(db[stage+"_rows"]) is int and db[stage+"_rows"]==256
                and type(db[stage+"_sum"]) is int and db[stage+"_sum"]==32896, "db-data-proof")
    for field in ("registry_packets","blocked_egress_attempts"):
        require(type(sample[field]) is int and sample[field]==0, "network-egress")
    all_gates(sample["gates"], TRIAL_GATES, "trial-gate")
    return db["fresh_cluster_sha256"]


def summarize(pairs):
    metrics={}
    for metric in METRICS:
        a=[p["stock"]["metrics"][metric] for p in pairs]
        b=[p["min"]["metrics"][metric] for p in pairs]
        effects=[100*(y/x-1) for x,y in zip(a,b)]
        med=statistics.median(effects)
        mad=statistics.median(abs(x-med) for x in effects)
        worse=sum(x>0 for x in effects)
        better=sum(x<0 for x in effects)
        if med>10 and worse>=5 and med-mad>10: verdict="material_regression_observed"
        elif med< -10 and better>=5 and med+mad< -10: verdict="material_improvement_observed"
        elif abs(med)>10 or mad>10: verdict="noise_dependent_or_inconclusive"
        else: verdict="no_clear_material_regression_observed"
        metrics[metric]={"stock_median":round(statistics.median(a)), "min_median":round(statistics.median(b)),
                        "paired_effect_percent":[round(x,1) for x in effects],
                        "median_effect_percent":round(med,1), "mad_percentage_points":round(mad,1),
                        "worse_pairs":worse, "better_pairs":better, "classification":verdict}
        if metric=="nginx_http_128_ns":
            metrics[metric].update(stock_median_requests_per_second=round(statistics.median(HTTP_COUNT*NS/x for x in a),1),
                                   min_median_requests_per_second=round(statistics.median(HTTP_COUNT*NS/x for x in b),1))
    return metrics


def validate_report(report, pre, ci):
    validate_ci(ci)
    validate_preflight(pre,ci)
    keys(report, ("schema","kind","complete","ci","conditions","preflight","warmups","pairs","comparison"), "report-schema")
    require(type(report["schema"]) is int and report["schema"]==1 and report["kind"]==KIND and report["complete"] is True,
            "report-kind")
    require(report["ci"]==ci and canonical_equal(report["preflight"],pre) and canonical_equal(report["conditions"],CONDITIONS), "report-context")
    keys(report["warmups"], MODES, "warmup-missing")
    clusters=[validate_trial(report["warmups"][mode],mode,pre) for mode in MODES]
    pairs=report["pairs"]
    require(type(pairs) is list and len(pairs)==6,"pair-count")
    for i, pair in enumerate(pairs):
        keys(pair, ("pair","order",*MODES), "pair-schema")
        require(type(pair["pair"]) is int and pair["pair"]==i+1 and pair["order"]==list(ORDERS[i]), "pair-order")
        clusters.extend(validate_trial(pair[mode],mode,pre) for mode in MODES)
    require(len(set(clusters))==14,"db-fresh-cluster-reused")
    for mode in MODES:
        baseline=report["warmups"][mode]["linux_releases"]
        require(all(p[mode]["linux_releases"]==baseline for p in pairs),"run-linux-release-drift")
    expected=summarize(pairs)
    # Canonical serialization catches numeric/bool type substitutions too.
    require(canonical_equal(report["comparison"],expected),
            "summary-mismatch")
    return expected


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("preflight",type=Path)
    parser.add_argument("report",type=Path)
    parser.add_argument("--source-commit",required=True)
    parser.add_argument("--run-id",required=True)
    parser.add_argument("--run-attempt",required=True)
    args=parser.parse_args()
    ci={"source_commit":args.source_commit,"run_id":args.run_id,"run_attempt":args.run_attempt}
    try:
        validate_report(read_json(args.report),read_json(args.preflight),ci)
    except (OSError,ValueError,TypeError,KeyError,UnicodeError,RecursionError,OverflowError):
        print("held app evidence: validation failed",file=sys.stderr)
        return 1
    print("Validated six paired app evidence records structurally; execution/provenance must be established separately")
    return 0


if __name__=="__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure synthetic contract tests: never create or claim real KVM evidence."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

SPEC=importlib.util.spec_from_file_location("evidence",Path(__file__).with_name("kvm-paired-app-evidence.py"))
ev=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(ev)
CI={"source_commit":"a"*40,"run_id":"100","run_attempt":"1"}


def h(n):
    return hashlib.sha256(str(n).encode()).hexdigest()


def fixture():
    pre={"schema":1,"kind":ev.KIND+"-preflight","ci":dict(CI),
         "base_rootfs_sha256":h(1),"prepared_rootfs_sha256":h(2),"prepared_rootfs_bytes":8<<30,
         "stock_kernel_sha256":ev.STOCK_SHA,"min_kernel_sha256":h(3),"min_config_sha256":h(4),
         "min_evidence_sha256":h(5),"min_manifest_sha256":h(6),"guestd_sha256":h(7),"guest_init_sha256":h(8),
         "guest_rpms_sha256":h(9),"seccomp_sha256":h(10),"vmm_sha256":h(11),
         "host":{"cpu_model":"Synthetic CPU","logical_cpus":2,"memory_mib":1024,"affinity_cpus":[0,1]},
         "images":copy.deepcopy(ev.IMAGES),"nginx_body_sha256":h(12),"nginx_body_bytes":512,
         "gates":dict.fromkeys(ev.PREFLIGHT_GATES,True)}
    n=100
    def trial(mode):
        nonlocal n
        n+=1
        factor=2 if mode=="min" else 1
        m={k:factor*ev.NS for k in ev.METRICS}
        m["nginx_create_first_http_ns"]*=2
        m["db_create_verified_sql_ns"]*=2
        m["db_retained_start_verified_sql_ns"]*=2
        release=ev.MIN_RELEASE if mode=="min" else "7.2.8+"
        return {"metrics":m,"kernel_sha256":pre[mode+"_kernel_sha256"],"linux_releases":[release]*3,
                "fresh_clone_sha256":[pre["prepared_rootfs_sha256"]]*2,
                "prepared_rootfs_after_sha256":pre["prepared_rootfs_sha256"],
                "image_ids":{k:x["config_sha256"] for k,x in ev.IMAGES.items()},
                "nginx_http":{"first_status":200,"first_body_sha256":pre["nginx_body_sha256"],"all_verified_body_sha256":pre["nginx_body_sha256"],
                              "all_verified_count":128,"body_bytes":512},
                "db":{"fresh_cluster_sha256":h(n),"retained_cluster_sha256":h(n),"fresh_rows":256,"fresh_sum":32896,
                      "retained_rows":256,"retained_sum":32896,"retained_disk_before_sha256":h(n+100),
                      "retained_disk_restart_sha256":h(n+100)},
                "registry_packets":0,"blocked_egress_attempts":0,
                "gates":dict.fromkeys(ev.TRIAL_GATES,True)}
    warmups={mode:trial(mode) for mode in ev.MODES}
    # Huge distinct warmup times must not affect summary.
    warmups["min"]["metrics"]["nginx_boot_ready_ns"]=59*ev.NS
    pairs=[{"pair":i+1,"order":list(order),**{mode:trial(mode) for mode in order}} for i,order in enumerate(ev.ORDERS)]
    report={"schema":1,"kind":ev.KIND,"complete":True,"ci":dict(CI),"conditions":copy.deepcopy(ev.CONDITIONS),
            "preflight":copy.deepcopy(pre),"warmups":warmups,"pairs":pairs,"comparison":ev.summarize(pairs)}
    return pre,report


class Contract(unittest.TestCase):
    def test_six_balanced_pairs_and_warmups_excluded(self):
        pre,r=fixture()
        m=ev.validate_report(r,pre,CI)
        self.assertEqual(m["nginx_boot_ready_ns"]["median_effect_percent"],100.0)
        self.assertEqual(m["nginx_boot_ready_ns"]["worse_pairs"],6)
        self.assertEqual(m["nginx_boot_ready_ns"]["classification"],"material_regression_observed")
        self.assertEqual(m["nginx_boot_ready_ns"]["min_median"],2*ev.NS)
        self.assertEqual(m["nginx_http_128_ns"]["stock_median_requests_per_second"],128.0)

    def test_fail_closed_trial_mutations(self):
        for label,mutate in (
            ("registry",lambda t:t.update(registry_packets=1)),
            ("attempt",lambda t:t.update(blocked_egress_attempts=1)),
            ("false-number",lambda t:t.update(registry_packets=False)),
            ("clone drift",lambda t:t["fresh_clone_sha256"].__setitem__(1,h(99))),
            ("base drift",lambda t:t.update(prepared_rootfs_after_sha256=h(99))),
            ("wrong kernel",lambda t:t.update(kernel_sha256=ev.STOCK_SHA)),
            ("wrong guest release",lambda t:t["linux_releases"].__setitem__(2,"7.2.8+")),
            ("wrong image",lambda t:t["image_ids"].update(nginx=h(99))),
            ("http body",lambda t:t["nginx_http"].update(all_verified_body_sha256=h(99))),
            ("http count",lambda t:t["nginx_http"].update(all_verified_count=127)),
            ("pg lost rows",lambda t:t["db"].update(retained_rows=0)),
            ("pg changed id",lambda t:t["db"].update(retained_cluster_sha256=h(99))),
            ("pg changed disk",lambda t:t["db"].update(retained_disk_restart_sha256=h(99))),
            ("wrong owner",lambda t:t["gates"].update(db_named_volume_owner_and_rw_verified=False)),
            ("weak policy",lambda t:t["gates"].update(nginx_no_added_caps_nnp_seccomp_pids_observed=False)),
            ("cleanup",lambda t:t["gates"].update(all_vm_processes_reaped=False)),
            ("negative duration",lambda t:t["metrics"].update(nginx_boot_ready_ns=-1)),
            ("time order",lambda t:t["metrics"].update(db_create_verified_sql_ns=1)),
            ("extra secret",lambda t:t.update(raw_output="PRIVATE")),
        ):
            with self.subTest(label=label):
                pre,r=fixture();mutate(r["pairs"][1]["min"])
                with self.assertRaises(ValueError):ev.validate_report(r,pre,CI)

    def test_reject_cross_run_summary_missing_pair_duplicate_cluster(self):
        for mutate in (
            lambda p,r:r.update(ci={**CI,"run_attempt":"2"}),
            lambda p,r:r["pairs"].pop(),
            lambda p,r:r["pairs"][0].update(order=["min","stock"]),
            lambda p,r:r["comparison"]["nginx_boot_ready_ns"].update(worse_pairs=0),
            lambda p,r:r["conditions"].update(rest_seconds=True),
            lambda p,r:r["warmups"]["stock"]["gates"].update(all_vm_processes_reaped=False),
            lambda p,r:r["pairs"][0]["stock"]["db"].update(
                fresh_cluster_sha256=r["warmups"]["stock"]["db"]["fresh_cluster_sha256"],
                retained_cluster_sha256=r["warmups"]["stock"]["db"]["fresh_cluster_sha256"]),
            lambda p,r:p["gates"].update(seed_has_no_containers_or_volumes=False),
            lambda p,r:p["images"]["nginx"].update(workload_vcpus=True),
        ):
            pre,r=fixture();mutate(pre,r)
            with self.assertRaises(ValueError):ev.validate_report(r,pre,CI)

    def test_not_enough_direction_and_noise_threshold(self):
        _,r=fixture()
        metric="nginx_boot_ready_ns"
        for p,multiple in zip(r["pairs"],[2,2,2,2,0.25,0.25]):
            p["min"]["metrics"][metric]=int(ev.NS*multiple)
        self.assertEqual(ev.summarize(r["pairs"])[metric]["classification"],"noise_dependent_or_inconclusive")

    def test_reader_rejects_duplicate_oversize_symlink_nonfinite(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d)/"input"
            for data in (b'{"x":1,"x":2}',b'{"x":NaN}',b"x"*(ev.LIMIT+1)):
                base.write_bytes(data)
                with self.assertRaises(ValueError):ev.read_json(base)
            base.write_bytes(b"{}")
            alias=Path(d)/"alias";alias.symlink_to(base)
            with self.assertRaises(OSError):ev.read_json(alias)


if __name__=="__main__":
    unittest.main()

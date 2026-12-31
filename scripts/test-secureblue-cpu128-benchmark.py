#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure offline closed CPU128 paired artifact, config correlation and memory scalars."""
import hashlib
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("cpu128",ROOT/"scripts/kvm-secureblue-cpu128-benchmark.py")
cpu=importlib.util.module_from_spec(spec);spec.loader.exec_module(cpu)
paired=cpu.paired

AUTO=b"[    0.000000] mem auto-init: stack:all(zero), heap alloc:on, heap free:on"
MEM=b"[    0.000000] Memory: 407000K/524288K available (10000K kernel code, 3000K rwdata, 4000K rodata, 2000K init, 1000K bss, 40000K reserved, 0K cma-reserved)"
class CPU128Benchmark(unittest.TestCase):
    def sample(self,mode,duration=100000000):
        projection=cpu.BootProjection();projection.observe(AUTO);projection.observe(MEM)
        return {**{key:duration for key in paired.METRICS},"linux_release":cpu.FULL["kernel_release"] if mode=="full" else cpu.RELEASE,
                "boot_projection":projection.finish(duration//2,duration)}
    def pairs(self):
        return [{"pair":i+1,"order":list(order),"full":self.sample("full"),"cpu128":self.sample("cpu128",120000000)}
                for i,order in enumerate(cpu.ORDERS)]
    def report(self):
        ci=cpu.bench.expected_ci("a"*40,"42","1")
        expected={"stock_rootfs":{"bytes":100,"sha256":"a"*64},"full_kernel":cpu.FULL,"cpu128_kernel":{"kernel_release":cpu.RELEASE}}
        host={"os_id":"ubuntu","os_version":"24.04","architecture":"x86_64","kernel_release":"6.8.0",
              "logical_cpu_count":4,"available_cpu_count":4,"memory_total_bytes":4<<30,
              "cpu_model":"synthetic CPU","virtualization":"workflow KVM device probe; bare-metal versus nested depth not measured"}
        pairs=self.pairs()
        result={"schema":1,"kind":"ironcell_secureblue_cpu128_paired","complete":True,"ci":ci,
                "inputs":expected,"host_environment":host,
                "instrumented_rootfs":{"sha256":"b"*64,"bytes":100},"init_binary_sha256":"c"*64,
                "conditions":cpu.CONDITIONS,"warmups":{mode:self.sample(mode) for mode in cpu.MODES},
                "pairs":pairs,"comparison":cpu.summarize(pairs)}
        return result,ci,expected

    def test_exact_paired_metrics_and_closed_projection(self):
        self.assertEqual(cpu.ORDERS,(("full","cpu128"),("cpu128","full"))*3)
        report,ci,expected=self.report()
        self.assertEqual(report["comparison"]["reference_mode"],"full")
        self.assertEqual(report["comparison"]["trial_mode"],"cpu128")
        self.assertEqual(report["comparison"]["metrics"]["cpu_ns"]["classification"],"material_regression_observed")
        self.assertEqual(report["comparison"]["metrics"]["cpu_ns"]["median_effect_percent"],20.0)
        cpu.validate_report(report,ci,expected)
        with tempfile.TemporaryDirectory() as work:
            path=Path(work)/"report.json";cpu.bench.write_report(path,report)
            self.assertLessEqual(path.stat().st_size,cpu.bench.REPORT_LIMIT)
            cpu.validate_report(cpu.bench.load_report(path),ci,expected)
        for key,bad in (("kind","wrong"),("pairs",report["pairs"][:5]),("conditions",paired.CONDITIONS),
                        ("warmups",dict(report["warmups"],stock=self.sample("full")))):
            with self.assertRaises(ValueError):cpu.validate_report(dict(report,**{key:bad}),ci,expected)
        bad=self.pairs();bad[0]["cpu128"]["linux_release"]=cpu.FULL["kernel_release"]
        with self.assertRaises(ValueError):cpu.summarize(bad)
        bad=self.pairs();bad[0]["full"]["boot_projection"]["auto_init"]["raw"]="not permitted"
        with self.assertRaises(ValueError):cpu.summarize(bad)

    def test_memory_projection_optional_unique_bounded(self):
        p=cpu.BootProjection();p.observe(AUTO);p.observe(MEM)
        good=p.finish(1000,2000)
        self.assertEqual(good["auto_init"],{"status":"observed","stack":"all_zero","heap_alloc":True,"heap_free":True})
        self.assertEqual(good["memory_layout_kib"]["total"],524288)
        cpu.validate_projection(good,2000)
        p.observe(AUTO);p.observe(MEM)
        duplicate=p.finish(None,2000)
        self.assertEqual(duplicate["auto_init"],{"status":"unavailable"})
        self.assertEqual(duplicate["memory_layout_kib"],{"status":"unavailable"})
        cpu.validate_projection(duplicate,2000)
        for malformed in (MEM.replace(b"524288K",b"9999999K"),MEM+b" arbitrary",b"Memory: "+b"1"*600):
            p=cpu.BootProjection();p.observe(malformed);p.observe(MEM)
            self.assertEqual(p.finish(None,2000)["memory_layout_kib"],{"status":"unavailable"})
        for bad in (dict(good,vmm_hwm_at_ready_bytes=3000),dict(good,vmm_hwm_through_result_bytes=4000)):
            with self.assertRaises(ValueError):cpu.validate_projection(bad,2000)
        p=cpu.BootProjection();p.observe(b"unrelated secret")
        self.assertEqual(p.finish(None,2000)["auto_init"],{"status":"unavailable"})

    def test_historical_verifier_exact_source_and_closed_archive_contract(self):
        self.assertEqual(cpu.FULL["artifact_id"],18340249678)
        self.assertEqual(cpu.FULL["run_id"],52989458481)
        with tempfile.TemporaryDirectory() as work:
            verifier=cpu.historical_verifier(Path(work)/"historic")
            self.assertEqual(verifier.PINS["kernel_release"],cpu.FULL["kernel_release"])
            self.assertNotEqual(verifier.POLICY,ROOT/"scripts/guest-kernel")
        with self.assertRaises(ValueError):
            cpu.reuse.download_zip(dict(cpu.FULL,artifact_id=42),"synthetic-token",secureblue_full=True)

    def test_exact_baseline_bytes_toolchain_and_release_required(self):
        with tempfile.TemporaryDirectory() as work:
            path=Path(work);full=path/"full";full.mkdir();candidate=path/"cpu";candidate.mkdir()
            full_config=b"exact generated historical config";candidate_config=b"exact candidate config"
            (full/"KERNEL-CONFIG.txt").write_bytes(full_config)
            raw={"bzImage":b"pinned candidate","KERNEL-CONFIG.txt":candidate_config,
                 "SECUREBLUE-PATCH-CHECK.txt":b"five applied","SHA256SUMS.txt":b"manifest",
                 "KERNEL-BUILD.txt":b"build","FULL-BASELINE-CONFIG.txt":full_config,"CPU128-CONFIG-DIFF.txt":b"diff"}
            for file,data in raw.items():(candidate/file).write_bytes(data)
            digest=lambda name:hashlib.sha256(raw[name]).hexdigest()
            reference={"ironcell_source_commit":cpu.FULL["source_commit"],"kernel_release":cpu.FULL["kernel_release"],
                       "kernel_sha256":cpu.FULL["kernel_sha256"],"kernel_size_bytes":str(cpu.FULL["kernel_bytes"]),
                       "final_config_sha256":hashlib.sha256(full_config).hexdigest(),"patch_policy":cpu.FULL_PATCH_POLICY,
                       "builder_rpms_sha256":"a"*64,"secureblue_patch_check_sha256":digest("SECUREBLUE-PATCH-CHECK.txt")}
            evidence=dict(reference,ironcell_source_commit="b"*40,kernel_release=cpu.RELEASE,
                          kernel_sha256=digest("bzImage"),kernel_size_bytes=str(len(raw["bzImage"])),
                          final_config_sha256=digest("KERNEL-CONFIG.txt"),patch_policy=cpu.PATCH_POLICY,
                          full_baseline_config_sha256=digest("FULL-BASELINE-CONFIG.txt"),
                          cpu128_config_diff_sha256=digest("CPU128-CONFIG-DIFF.txt"),cpu128_fragment_sha256="b"*64)
            verify=types.SimpleNamespace(verify=lambda directory,commit:evidence)
            diff=types.SimpleNamespace(verify=lambda baseline,new:{"CONFIG_NR_CPUS":("8192","128")},render=lambda changes:raw["CPU128-CONFIG-DIFF.txt"])
            with patch.object(cpu,"CANDIDATE",candidate),patch.dict(cpu.FULL,{"config_sha256":reference["final_config_sha256"],
                     "patch_report_sha256":digest("SECUREBLUE-PATCH-CHECK.txt")}), \
                 patch.object(cpu,"module",side_effect=[verify,diff,verify,diff,verify,diff,verify,diff,verify,diff]), \
                 patch.object(paired,"stock_inputs",side_effect=lambda _:{"stock_kernel":{"sha256":"c"*64}}):
                result=cpu.inputs("b"*40,full,reference)["cpu128_kernel"]
                self.assertEqual(result["resolved_config_changes"],{"CONFIG_NR_CPUS":["8192","128"]})
                self.assertEqual(result["baseline_config_sha256"],reference["final_config_sha256"])
                (candidate/"FULL-BASELINE-CONFIG.txt").write_bytes(b"not exact")
                with self.assertRaises(paired.PhaseFailure):cpu.inputs("b"*40,full,reference)
                (candidate/"FULL-BASELINE-CONFIG.txt").write_bytes(full_config)
                # Reuse module loader by function instead of a call-order
                # mock, since intentional failures occur before diff load.
            with patch.object(cpu,"CANDIDATE",candidate),patch.dict(cpu.FULL,{"config_sha256":reference["final_config_sha256"],
                     "patch_report_sha256":digest("SECUREBLUE-PATCH-CHECK.txt")}), \
                 patch.object(cpu,"module",side_effect=lambda name,path:verify if "candidate_verify" in name else diff), \
                 patch.object(paired,"stock_inputs",side_effect=lambda _:{"stock_kernel":{"sha256":"c"*64}}):
                for key,wrong in (("builder_rpms_sha256","d"*64),("patch_policy","fedora-srpm-only"),
                                  ("kernel_release",cpu.FULL["kernel_release"]),("ironcell_source_commit","e"*40)):
                    with patch.dict(evidence,{key:wrong}):
                        with self.assertRaises(paired.PhaseFailure):cpu.inputs("b"*40,full,reference)

    def test_actual_cpu128_strict_artifact_and_comparator_diff(self):
        # Actual release verifier and canonical diff, synthetic image only.
        artifact=cpu.module("actual_cpu128_artifact_fixture",ROOT/"scripts/test-secureblue-cpu128-kernel.py")
        fixture=artifact.Candidate();fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        evidence=fixture.renew()
        reference={key:value for key,value in evidence.items()
                   if key not in ("cpu128_fragment_sha256","full_baseline_config_sha256","cpu128_config_diff_sha256")}
        reference.update(ironcell_source_commit=cpu.FULL["source_commit"],kernel_release=cpu.FULL["kernel_release"],
                         kernel_sha256=cpu.FULL["kernel_sha256"],kernel_size_bytes=str(cpu.FULL["kernel_bytes"]),
                         final_config_sha256=hashlib.sha256(fixture.full).hexdigest(),patch_policy=cpu.FULL_PATCH_POLICY)
        with tempfile.TemporaryDirectory() as work:
            full=Path(work);(full/"KERNEL-CONFIG.txt").write_bytes(fixture.full)
            with patch.object(cpu,"CANDIDATE",fixture.root),patch.dict(cpu.FULL,{"config_sha256":reference["final_config_sha256"],
                     "patch_report_sha256":reference["secureblue_patch_check_sha256"]}), \
                 patch.object(paired,"stock_inputs",side_effect=lambda _:{"stock_kernel":{"sha256":"c"*64}}):
                result=cpu.inputs(fixture.commit,full,reference)["cpu128_kernel"]
                self.assertEqual(result["resolved_config_changes"],{key:list(value) for key,value in artifact.cpu.diff.EXACT.items()})
                self.assertEqual(result["cpu128_fragment_sha256"],evidence["cpu128_fragment_sha256"])
                self.assertEqual(result["resolved_diff_sha256"],evidence["cpu128_config_diff_sha256"])
                # A valid CPU128 artifact cannot substitute a different
                # reference baseline, even if both are plausible configs.
                (full/"KERNEL-CONFIG.txt").write_bytes(fixture.full+b"\\n")
                with self.assertRaises(paired.PhaseFailure):cpu.inputs(fixture.commit,full,reference)
                (full/"KERNEL-CONFIG.txt").write_bytes(fixture.full)
                # Rehash a changed toolchain inventory. Candidate verifier
                # itself accepts its internally correlated build evidence;
                # the historical same-toolchain comparison must reject it.
                (fixture.root/"KERNEL-BUILDER-RPMS.txt").write_text("different synthetic builder\\n")
                fixture.renew()
                artifact.cpu.verify(fixture.root,fixture.commit)
                with self.assertRaises(paired.PhaseFailure):cpu.inputs(fixture.commit,full,reference)

    def test_run_calls_only_exact_fourteen_full_cpu128_trials(self):
        report,ci,expected=self.report()
        expected["cpu128_kernel"].update(sha256="e"*64,bytes=43)
        sequence=[]
        def trial(work,image,identity,mode,kernel,affinity,kernel_path,release,projection):
            self.assertEqual(mode,"hardened");self.assertEqual(affinity,[0,1])
            self.assertIsInstance(projection,cpu.BootProjection)
            if release==cpu.FULL["kernel_release"]:
                self.assertEqual(kernel,{"sha256":cpu.FULL["kernel_sha256"],"bytes":cpu.FULL["kernel_bytes"]})
                self.assertEqual(kernel_path,full/"bzImage")
                label="full"
            else:
                self.assertEqual(release,cpu.RELEASE)
                self.assertEqual(kernel,expected["cpu128_kernel"])
                self.assertEqual(kernel_path,cpu.CANDIDATE/"bzImage")
                label="cpu128"
            sequence.append(label)
            return self.sample(label)
        with tempfile.TemporaryDirectory() as work:
            full=Path(work)/"full"
            output=Path(work)/"report.json"
            with patch.object(cpu,"hosted",return_value=True),patch.object(cpu.os,"geteuid",return_value=0), \
                 patch.object(cpu.os,"sched_getaffinity",return_value={0,1,2}),patch.object(Path,"is_char_device",return_value=True), \
                 patch.object(paired,"prepare",return_value=(Path(work)/"image",("b"*64,100),"c"*64)), \
                 patch.object(paired,"digest",return_value=("b"*64,100)),patch.object(paired,"_run_verified_trial",side_effect=trial), \
                 patch.object(cpu.time,"sleep"),patch.object(cpu.bench,"host_environment",return_value=report["host_environment"]), \
                 patch.object(Path,"exists",return_value=False),patch.object(cpu.bench,"write_report") as writer:
                cpu.run(ci,expected,full,output)
                cpu.validate_report(writer.call_args.args[1],ci,expected)
        self.assertEqual(sequence,list(cpu.MODES)+[mode for pair in cpu.ORDERS for mode in pair])

    def test_cli_no_arbitrary_selector_or_local_execution(self):
        env={**os.environ,"GITHUB_ACTIONS":"false"}
        command=[sys.executable,"-B",str(ROOT/"scripts/kvm-secureblue-cpu128-benchmark.py"),"run",
                 "--source-commit","a"*40,"--run-id","42","--run-attempt","1","--report","/tmp/not-created.json"]
        for extra,code in (([],1),(["--kernel-path","/tmp/fake"],2),(["--artifact-id","42"],2)):
            result=subprocess.run(command+extra,env=env,capture_output=True,timeout=5)
            self.assertEqual(result.returncode,code)

    def test_independent_gated_build_and_closed_historical_download(self):
        workflow=(ROOT/".github/workflows/kvm.yml").read_text()
        build,perf=workflow.split("  kernel-secureblue-cpu128-build:\n",1)[1].split("  kernel-secureblue-cpu128-performance:\n",1)
        # Later independent lanes must not contaminate the CPU job assertions.
        perf=perf.split("  # Single physical direct guest-runtime feasibility pair.",1)[0]
        for block in (build,perf):
            self.assertIn("inputs.guest_kernel_secureblue_cpu128_performance",block)
            self.assertIn("inputs.guest_kernel_secureblue_performance",block)
            self.assertIn('test -z "$OTHER_CANDIDATE"',block)
            self.assertIn("guest-secureblue-cpu128-kernel-build-attempt-",block)
            self.assertIn("verify-secureblue-cpu128-kernel.py verify",block)
            self.assertNotIn("guest-secureblue-kernel-build-attempt-",block)
            self.assertNotIn("diagnostics/",block)
        self.assertIn("FULL-BASELINE-CONFIG.txt",build);self.assertIn("CPU128-CONFIG-DIFF.txt",build)
        self.assertIn("build-secureblue-cpu128-guest-kernel.sh",build)
        self.assertIn("needs: kernel-secureblue-cpu128-build",perf)
        self.assertIn("guest-secureblue-cpu128-paired-performance-attempt-",perf)
        self.assertIn("download-full",perf);self.assertIn("actions: read",perf)
        # Both jobs run the historical-source benchmark prerequisite. A
        # depth-one build checkout cannot resolve the fixed full commit.
        for block in (build,perf):
            checkout=block.split("      - uses: actions/checkout@",1)[1].split("      - name:",1)[0]
            self.assertIn("fetch-depth: 0",checkout)
            self.assertIn("persist-credentials: false",checkout)
        self.assertNotIn("build-secureblue-cpu128-guest-kernel.sh",perf)
        self.assertEqual((build+perf).count("GITHUB_TOKEN:"),1)

if __name__=="__main__":unittest.main()

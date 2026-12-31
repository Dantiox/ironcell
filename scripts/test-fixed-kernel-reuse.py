#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Closed artifact reuse and balanced report fixtures; no real KVM."""
import hashlib
import contextlib
import importlib.util
import io
import itertools
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import urllib.error
import zipfile

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("reuse",ROOT/"scripts/kvm-fixed-kernel-reuse.py")
reuse=importlib.util.module_from_spec(spec);spec.loader.exec_module(reuse)
paired=reuse.paired


class FixedReuse(unittest.TestCase):
    def sample(self,mode,value=100000000):
        version="7.2.8+" if mode=="stock" else reuse.PINNED[mode]["kernel_release"]
        return {**{metric:value for metric in paired.METRICS},"linux_release":version}

    def blocks(self):
        return [{"block":i+1,"order":list(order),"stock":self.sample("stock"),
                 "broad":self.sample("broad",120000000),"min":self.sample("min",105000000)}
                for i,order in enumerate(reuse.ORDERS)]

    def archive(self,extra=None):
        output=io.BytesIO()
        with zipfile.ZipFile(output,"w") as archive:
            for name in reuse.ARTIFACT_LIMITS:
                archive.writestr(name,b"synthetic")
            if extra is not None:archive.writestr(extra,b"extra")
        raw=output.getvalue()
        pin={"zip_bytes":len(raw),"zip_sha256":hashlib.sha256(raw).hexdigest(),"kernel_bytes":len(b"synthetic")}
        return raw,pin

    def test_exact_pins_and_balanced_orders(self):
        reuse.validate_pins()
        self.assertEqual(reuse.PINNED["broad"]["artifact_id"],18335831660)
        self.assertEqual(reuse.PINNED["min"]["artifact_id"],18335965769)
        self.assertEqual(set(reuse.ORDERS),set(itertools.permutations(reuse.WARMUP)))
        for position in range(3):
            self.assertEqual({mode:sum(order[position]==mode for order in reuse.ORDERS) for mode in reuse.WARMUP},
                             {"stock":2,"broad":2,"min":2})

    def test_root_git_exact_command_local_owned_workspace_only(self):
        env={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted",
             "GITHUB_EVENT_NAME":"workflow_dispatch","IRONCELL_KVM_FIXED_REUSE":"v1",
             "GITHUB_WORKSPACE":str(ROOT),"GITHUB_SHA":"a"*40}
        with patch.object(reuse.os,"geteuid",return_value=0),patch.dict(reuse.os.environ,env,clear=True):
            self.assertEqual(reuse.git_command("rev-parse","HEAD"),
                             ["git","-c","safe.directory="+str(ROOT),"rev-parse","HEAD"])
            with patch.object(reuse.subprocess,"check_output",side_effect=["a"*40,str(ROOT)]) as call:
                reuse.current_source("a"*40)
                self.assertEqual(call.call_count,2)
                for invocation in call.call_args_list:
                    self.assertEqual(invocation.args[0][:3],["git","-c","safe.directory="+str(ROOT)])
                with self.assertRaises(ValueError):reuse.current_source("b"*40)
            with patch.dict(reuse.os.environ,{"GITHUB_WORKSPACE":"/tmp"}):
                with self.assertRaises(ValueError):reuse.git_command("rev-parse","HEAD")
            with patch.dict(reuse.os.environ,{"GITHUB_EVENT_NAME":"push"}):
                with self.assertRaises(ValueError):reuse.git_command("rev-parse","HEAD")
        with patch.object(reuse.os,"geteuid",return_value=1001):
            self.assertEqual(reuse.git_command("rev-parse","HEAD"),["git","rev-parse","HEAD"])

    def test_exact_historical_verifiers_are_independent(self):
        with tempfile.TemporaryDirectory() as work:
            for mode,pin in reuse.PINNED.items():
                verifier=reuse.historical_verifier(pin,Path(work)/mode)
                self.assertEqual(verifier.PINS["kernel_release"],pin["kernel_release"])
                self.assertNotEqual(verifier.POLICY,ROOT/"scripts/guest-kernel")
        with self.assertRaises((ValueError,subprocess.CalledProcessError)):
            with tempfile.TemporaryDirectory() as work:
                reuse.historical_verifier({**reuse.PINNED["min"],"source_commit":"0"*40},Path(work)/"bad")

    def test_bounded_archive_exact_members_digest_and_size(self):
        raw,pin=self.archive()
        with tempfile.TemporaryDirectory() as work:
            root=Path(work)
            reuse.extract_archive(raw,pin,root/"good")
            self.assertEqual(set(p.name for p in (root/"good").iterdir()),set(reuse.ARTIFACT_LIMITS))
            self.assertEqual((root/"good/bzImage").read_bytes(),b"synthetic")
            for bad,key in (({**pin,"zip_sha256":"a"*64},"digest"),({**pin,"kernel_bytes":1},"size")):
                with self.assertRaises(ValueError):reuse.extract_archive(raw,bad,root/key)
            extra,extra_pin=self.archive("../outside")
            with self.assertRaises(ValueError):reuse.extract_archive(extra,extra_pin,root/"extra")
            self.assertFalse((root/"outside").exists())

    def test_fixed_download_never_forwards_bearer_and_wrong_metadata_denied(self):
        raw,pin0=self.archive()
        pin={**reuse.PINNED["min"],**pin0}
        class Response:
            def __init__(self,data):self.data=data
            def __enter__(self):return self
            def __exit__(self,*args):pass
            def read(self,limit):return self.data[:limit]
        class Opener:
            def __init__(self,bad=False):self.bad=bad;self.storage=False
            def open(self,request,timeout):
                url=request.full_url
                if url.startswith(reuse.API):
                    if request.get_header("Authorization")!="Bearer synthetic-token":
                        raise AssertionError("missing exact API auth")
                    if url.endswith("/zip"):
                        raise urllib.error.HTTPError(url,302,"redirect",{"Location":"https://storage.example/fixed"},None)
                    if "/jobs?" in url:
                        result={"jobs":[{"name":"kernel-build","conclusion":"success","steps":[{"name":"Build exact verified hardened guest kernel once","conclusion":"success"}]}]}
                    elif "/runs/" in url:
                        result={"id":pin["run_id"],"head_sha":pin["source_commit"],"run_attempt":1,
                                "event":"workflow_dispatch","head_branch":"feat/ironcell-roadmap"}
                    else:
                        result={"id":pin["artifact_id"],"name":"guest-hardened-kernel-build-attempt-1","expired":False,
                                "size_in_bytes":pin["zip_bytes"],"digest":"sha256:"+("0"*64 if self.bad else pin["zip_sha256"]),
                                "workflow_run":{"id":pin["run_id"],"head_sha":pin["source_commit"]}}
                    return Response(json.dumps(result).encode())
                self.storage=True
                if url!="https://storage.example/fixed" or request.get_header("Authorization") is not None:
                    raise AssertionError("cross-origin bearer or arbitrary URL")
                return Response(raw)
        opener=Opener()
        with patch.object(reuse.urllib.request,"build_opener",return_value=opener):
            self.assertEqual(reuse.download_zip(pin,"synthetic-token"),raw)
        self.assertTrue(opener.storage)
        bad=Opener(True)
        with patch.object(reuse.urllib.request,"build_opener",return_value=bad):
            with self.assertRaises(ValueError):reuse.download_zip(pin,"synthetic-token")
        self.assertFalse(bad.storage)

    def test_triple_statistics_direction_and_exact_release(self):
        result=reuse.summarize(self.blocks())
        self.assertEqual(result["broad_vs_stock"]["reference_mode"],"stock")
        self.assertEqual(result["broad_vs_stock"]["metrics"]["cpu_ns"]["classification"],"material_regression_observed")
        self.assertEqual(result["broad_vs_stock"]["metrics"]["cpu_ns"]["median_effect_percent"],20.0)
        self.assertEqual(result["min_vs_stock"]["metrics"]["cpu_ns"]["classification"],"no_clear_material_regression_observed")
        self.assertEqual(result["min_vs_broad"]["reference_mode"],"broad")
        self.assertEqual(result["min_vs_broad"]["metrics"]["cpu_ns"]["median_effect_percent"],-12.5)
        self.assertEqual(result["min_vs_broad"]["metrics"]["cpu_ns"]["classification"],"material_improvement_observed")
        self.assertIn("reference_median_throughput",result["min_vs_broad"]["metrics"]["disk_read_ns"])
        bad=self.blocks();bad[0]["broad"]=self.sample("min")
        with self.assertRaises(ValueError):reuse.summarize(bad)
        bad=self.blocks();bad[0]["order"]=list(reuse.ORDERS[1])
        with self.assertRaises(ValueError):reuse.summarize(bad)
        with self.assertRaises(ValueError):reuse.summarize(self.blocks()[:5])
        line=f"IRONCELL_BENCH_READY v1 {reuse.PINNED['broad']['kernel_release']}".encode()
        with self.assertRaises(ValueError):paired.parse_serial(line,"hardened")
        self.assertEqual(paired.parse_serial(line,"hardened",reuse.PINNED["broad"]["kernel_release"])[0],"ready")

    def test_complete_report_bounded_and_recomputed(self):
        ci=reuse.bench.expected_ci("a"*40,"42","1")
        expected={"stock_rootfs":{"bytes":100,"sha256":"a"*64},"inventory":"synthetic"}
        environment={"os_id":"ubuntu","os_version":"24.04","architecture":"x86_64","kernel_release":"6.8.0",
                     "logical_cpu_count":4,"available_cpu_count":4,"memory_total_bytes":4<<30,
                     "cpu_model":"synthetic CPU","virtualization":"workflow KVM device probe; bare-metal versus nested depth not measured"}
        blocks=self.blocks()
        report={"schema":1,"kind":"ironcell_fixed_historical_kernel_triple","complete":True,"ci":ci,
                "inputs":expected,"historical_artifacts":reuse.PINNED,"host_environment":environment,
                "instrumented_rootfs":{"sha256":"b"*64,"bytes":100},"init_binary_sha256":"c"*64,
                "conditions":reuse.CONDITIONS,"warmups":{mode:self.sample(mode) for mode in reuse.WARMUP},
                "blocks":blocks,"metrics":reuse.summarize(blocks)}
        reuse.validate_report(report,ci,expected)
        with tempfile.TemporaryDirectory() as work:
            path=Path(work)/"report.json"
            reuse.bench.write_report(path,report)
            self.assertLessEqual(path.stat().st_size,reuse.bench.REPORT_LIMIT)
            reuse.validate_report(reuse.bench.load_report(path),ci,expected)
        report["historical_artifacts"]={**reuse.PINNED,"broad":{**reuse.PINNED["broad"],"source_commit":"b"*40}}
        with self.assertRaises(ValueError):reuse.validate_report(report,ci,expected)
        report["historical_artifacts"]=reuse.PINNED
        report["metrics"]["min_vs_broad"]["metrics"]["cpu_ns"]["median_effect_percent"]=0
        with self.assertRaises(ValueError):reuse.validate_report(report,ci,expected)

    def test_min_only_exact_pairs_and_archive_exclusion(self):
        self.assertEqual(reuse.MIN_ORDERS,(("stock","min"),("min","stock"))*3)
        self.assertEqual(reuse.MIN_WARMUP,("stock","min"))
        self.assertEqual(reuse.experiment_pins(True),{"min":reuse.PINNED["min"]})
        blocks=[{"block":i+1,"order":list(order),"stock":self.sample("stock"),
                 "min":self.sample("min",120000000)} for i,order in enumerate(reuse.MIN_ORDERS)]
        metrics=reuse.summarize(blocks,True)
        self.assertEqual(set(metrics),{"min_vs_stock"})
        self.assertEqual(metrics["min_vs_stock"]["metrics"]["cpu_ns"]["classification"],"material_regression_observed")
        ci=reuse.bench.expected_ci("a"*40,"42","1")
        expected={"stock_rootfs":{"bytes":100,"sha256":"a"*64},"inventory":"synthetic"}
        environment={"os_id":"ubuntu","os_version":"24.04","architecture":"x86_64","kernel_release":"6.8.0",
                     "logical_cpu_count":4,"available_cpu_count":4,"memory_total_bytes":4<<30,
                     "cpu_model":"synthetic CPU","virtualization":"workflow KVM device probe; bare-metal versus nested depth not measured"}
        report={"schema":1,"kind":"ironcell_fixed_historical_kernel_min_pair","complete":True,"ci":ci,
                "inputs":expected,"historical_artifacts":reuse.experiment_pins(True),"host_environment":environment,
                "instrumented_rootfs":{"sha256":"b"*64,"bytes":100},"init_binary_sha256":"c"*64,
                "conditions":reuse.MIN_CONDITIONS,"warmups":{mode:self.sample(mode) for mode in reuse.MIN_WARMUP},
                "blocks":blocks,"metrics":metrics}
        reuse.validate_report(report,ci,expected,True)
        with self.assertRaises(ValueError):reuse.validate_report(report,ci,expected)
        for key,bad in (("historical_artifacts",reuse.PINNED),("blocks",blocks[:5]),
                        ("conditions",reuse.CONDITIONS),("warmups",dict(report["warmups"],broad=self.sample("broad")))):
            with self.assertRaises(ValueError):reuse.validate_report(dict(report,**{key:bad}),ci,expected,True)
        bad=[dict(blocks[0],min=self.sample("broad"))]+blocks[1:]
        with self.assertRaises(ValueError):reuse.summarize(bad,True)
        with tempfile.TemporaryDirectory() as work:
            archives=Path(work)/"archives";archives.mkdir();(archives/"min.zip").write_bytes(b"fixture")
            with patch.object(reuse,"ARCHIVES",archives),patch.object(reuse,"read_archive",return_value=b"fixture"),patch.object(reuse,"verify_archive",return_value=Path(work)/"verified") as verify:
                self.assertEqual(set(reuse.local_archives(Path(work),True)),{"min"})
                self.assertEqual(verify.call_args.args[1],"min")
                (archives/"broad.zip").write_bytes(b"unexpected")
                with self.assertRaises(ValueError):reuse.local_archives(Path(work),True)
        workflow=(ROOT/".github/workflows/kvm.yml").read_text().split("  kernel-fixed-min-performance:",1)[1].split("  # Separate full Secureblue",1)[0]
        for marker in ("download-min","run-min ","verify-min ","guest-fixed-min-performance-attempt-","inputs.guest_kernel_pinned_reuse"):
            self.assertIn(marker,workflow)
        self.assertNotIn("build-hardened-guest-kernel.sh",workflow)
        self.assertNotIn("needs: kernel-build",workflow)
        self.assertEqual(workflow.count("GITHUB_TOKEN:"),1)

    def test_run_outer_phase_emits_fixed_category_only(self):
        argv=["kvm-fixed-kernel-reuse.py","run","--source-commit","a"*40,"--run-id","42",
              "--run-attempt","1","--report","/tmp/private-not-created.json"]
        output=io.StringIO()
        with patch.object(reuse.sys,"argv",argv),patch.object(reuse,"hosted",return_value=True),              patch.object(reuse.signal,"signal"),patch.object(reuse,"current_source",side_effect=ValueError("root Git source commit mismatch")),              contextlib.redirect_stderr(output):
            self.assertEqual(reuse.main(),1)
        self.assertEqual(output.getvalue(),"fixed historical kernel reuse: phase=root-source cause=source-commit-mismatch\n")

    def test_offline_guard_and_no_arbitrary_selector_or_build(self):
        env={**os.environ,"GITHUB_ACTIONS":"false"}
        script=ROOT/"scripts/kvm-fixed-kernel-reuse.py"
        self.assertEqual(subprocess.run([sys.executable,"-B",script,"download"],env=env,capture_output=True,timeout=5).returncode,1)
        self.assertEqual(subprocess.run([sys.executable,"-B",script,"download","--artifact-id","42"],env=env,capture_output=True,timeout=5).returncode,2)
        workflow=(ROOT/".github/workflows/kvm.yml").read_text()
        block=workflow.split("  kernel-pinned-reuse-performance:",1)[1].split("  # Independent min-only comparison",1)[0]
        self.assertIn("inputs.guest_kernel_pinned_reuse",block)
        self.assertIn("actions: read",block)
        self.assertIn("fetch-depth: 0",block)
        self.assertIn("GITHUB_TOKEN:",block)
        self.assertIn('GITHUB_WORKSPACE="$GITHUB_WORKSPACE" GITHUB_SHA="$GITHUB_SHA"',block)
        self.assertEqual(block.count("GITHUB_TOKEN:"),1)
        self.assertIn("guest-fixed-kernel-reuse-performance-attempt-",block)
        self.assertNotIn("needs: kernel-build",block)
        self.assertNotIn("build-hardened-guest-kernel.sh",block)
        self.assertNotIn("actions/download-artifact",block)
        self.assertNotIn("diagnostics/",block)
        self.assertIn("no kernel rebuild",workflow)
        self.assertIn("test -z \"$OTHER_CANDIDATE\"",block)

if __name__=="__main__":unittest.main()

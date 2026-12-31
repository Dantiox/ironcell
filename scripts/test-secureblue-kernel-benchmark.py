#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Offline exact alternative fixture, pairing and workflow contract tests."""
import contextlib
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("secureblue",ROOT/"scripts/kvm-secureblue-kernel-benchmark.py")
secure=importlib.util.module_from_spec(spec);spec.loader.exec_module(secure)
paired=secure.paired

class SecureblueBenchmark(unittest.TestCase):
    def sample(self,mode,duration=100000000):
        return {**{key:duration for key in paired.METRICS},"linux_release":"7.2.8+" if mode=="stock" else secure.RELEASE}

    def pairs(self):
        return [{"pair":i+1,"order":list(order),"stock":self.sample("stock"),"secureblue":self.sample("secureblue",120000000)}
                for i,order in enumerate(secure.ORDERS)]

    def report(self):
        ci=secure.bench.expected_ci("a"*40,"42","1")
        expected={"stock_rootfs":{"bytes":100,"sha256":"a"*64},"secureblue_kernel":{"kernel_release":secure.RELEASE}}
        host={"os_id":"ubuntu","os_version":"24.04","architecture":"x86_64","kernel_release":"6.8.0",
              "logical_cpu_count":4,"available_cpu_count":4,"memory_total_bytes":4<<30,
              "cpu_model":"synthetic CPU","virtualization":"workflow KVM device probe; bare-metal versus nested depth not measured"}
        pairs=self.pairs()
        result={"schema":1,"kind":"ironcell_secureblue_full_kernel_paired","complete":True,"ci":ci,
                "inputs":expected,"host_environment":host,
                "instrumented_rootfs":{"sha256":"b"*64,"bytes":100},"init_binary_sha256":"c"*64,
                "conditions":secure.CONDITIONS,"warmups":{mode:self.sample(mode) for mode in secure.MODES},
                "pairs":pairs,"comparison":secure.summarize(pairs)}
        return result,ci,expected

    def test_exact_pairs_regression_and_scope(self):
        self.assertEqual(secure.ORDERS,(("stock","secureblue"),("secureblue","stock"))*3)
        result=secure.summarize(self.pairs())
        self.assertEqual(result["reference_mode"],"stock")
        self.assertEqual(result["trial_mode"],"secureblue")
        self.assertEqual(result["metrics"]["cpu_ns"]["classification"],"material_regression_observed")
        self.assertEqual(result["metrics"]["cpu_ns"]["median_effect_percent"],20.0)
        self.assertIn("reference_median_throughput",result["metrics"]["http_ns"])
        report,ci,expected=self.report()
        secure.validate_report(report,ci,expected)
        with tempfile.TemporaryDirectory() as work:
            path=Path(work)/"report.json";secure.bench.write_report(path,report)
            secure.validate_report(secure.bench.load_report(path),ci,expected)
        for key,bad in (("kind","ironcell_paired_guest_kernel_microbenchmark"),("pairs",report["pairs"][:5]),
                        ("conditions",paired.CONDITIONS),("warmups",dict(report["warmups"],min=self.sample("secureblue")))):
            with self.assertRaises(ValueError):secure.validate_report(dict(report,**{key:bad}),ci,expected)
        bad=self.pairs();bad[0]["secureblue"]["linux_release"]="7.3.11-ironcell-hardened-min-v1"
        with self.assertRaises(ValueError):secure.summarize(bad)
        bad=self.pairs();bad[0]["order"]=list(secure.ORDERS[1])
        with self.assertRaises(ValueError):secure.summarize(bad)

    def test_current_source_requires_exact_host_and_identity(self):
        env={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","GITHUB_EVENT_NAME":"workflow_dispatch",
             "IRONCELL_KVM_SECUREBLUE_PERFORMANCE":"v1","GITHUB_WORKSPACE":str(ROOT),"GITHUB_SHA":"a"*40,
             "GITHUB_RUN_ID":"42","GITHUB_RUN_ATTEMPT":"1"}
        ci=secure.bench.expected_ci("a"*40,"42","1")
        with patch.dict(os.environ,env,clear=True):
            with patch.object(secure.subprocess,"check_output",side_effect=["a"*40,str(ROOT)]) as call:
                secure.current_source(ci)
                for invocation in call.call_args_list:
                    self.assertEqual(invocation.args[0][:3],["git","-c","safe.directory="+str(ROOT)])
                self.assertEqual(call.call_count,2)
            for key,wrong in (("GITHUB_WORKSPACE",""),("GITHUB_SHA","b"*40),("GITHUB_RUN_ID","43"),
                              ("GITHUB_RUN_ATTEMPT","2"),("GITHUB_EVENT_NAME","push")):
                with patch.dict(os.environ,{key:wrong}):
                    with self.assertRaises(ValueError):secure.current_source(ci)

    def test_only_exact_candidate_evidence_and_binary(self):
        with tempfile.TemporaryDirectory() as work:
            path=Path(work)
            data={"bzImage":b"pinned candidate","KERNEL-CONFIG.txt":b"resolved","SECUREBLUE-PATCH-CHECK.txt":b"five applied",
                  "SHA256SUMS.txt":b"manifest","KERNEL-BUILD.txt":b"build"}
            for file,raw in data.items():(path/file).write_bytes(raw)
            sha=lambda file:hashlib.sha256(data[file]).hexdigest()
            evidence={"ironcell_source_commit":"a"*40,"kernel_release":secure.RELEASE,
                      "patch_policy":secure.PATCH_POLICY,"kernel_sha256":sha("bzImage"),"kernel_size_bytes":str(len(data["bzImage"])),
                      "final_config_sha256":sha("KERNEL-CONFIG.txt"),"secureblue_patch_check_sha256":sha("SECUREBLUE-PATCH-CHECK.txt"),
                      "secureblue_fragment_sha256":"b"*64}
            verifier=types.SimpleNamespace(verify=lambda directory,commit:evidence)
            with patch.object(secure,"CANDIDATE",path),patch.object(secure,"module",return_value=verifier) as load, \
                 patch.object(paired,"stock_inputs",return_value={"stock_kernel":{"sha256":"c"*64}}):
                result=secure.inputs("a"*40)["secureblue_kernel"]
                self.assertEqual(result["manifest_sha256"],sha("SHA256SUMS.txt"))
                self.assertEqual(result["kernel_release"],secure.RELEASE)
                self.assertEqual(load.call_args.args[1],ROOT/"scripts/verify-secureblue-kernel.py")
                for key,wrong in (("kernel_release","7.3.11-ironcell-hardened-min-v1"),
                                  ("patch_policy","fedora-srpm-only"),("ironcell_source_commit","d"*40),
                                  ("kernel_sha256","0"*64),("final_config_sha256","0"*64),("secureblue_patch_check_sha256","0"*64)):
                    with patch.dict(evidence,{key:wrong}):
                        with self.assertRaises(paired.PhaseFailure):secure.inputs("a"*40)

    def test_actual_release_verifier_integrates_synthetic_embedded_config(self):
        # Synthetic bzImage framing and exact generated-policy text only;
        # use the real verifier, including its subprocess config check.
        fixture=secure.module("release_fixture",ROOT/"scripts/test-secureblue-kernel.py")
        configtest=secure.module("release_config_fixture",ROOT/"scripts/guest-kernel/test-verify-secureblue-config.py")
        verifier=fixture.secureblue
        config=configtest.generated(configtest.SecureblueConfig().config())
        with tempfile.TemporaryDirectory() as work:
            path=Path(work)
            (path/"bzImage").write_bytes(fixture.fixture(config))
            (path/"KERNEL-CONFIG.txt").write_bytes(config)
            (path/"KERNEL-BUILDER-RPMS.txt").write_text("gcc\t0:1-1.fc45.x86_64\n")
            (path/"SECUREBLUE-PATCH-CHECK.txt").write_text("".join(fixture.FullSecureblue().report()))
            sha=lambda name:hashlib.sha256((path/name).read_bytes()).hexdigest()
            commit="1"*40
            evidence=dict(verifier.PINS,schema="1",ironcell_source_commit=commit,
                          fragment_sha256=verifier.base.digest(verifier.POLICY/"ironcell.fragment",65536),
                          secureblue_fragment_sha256=verifier.base.digest(verifier.POLICY/"secureblue-full.fragment",65536),
                          final_config_sha256=sha("KERNEL-CONFIG.txt"),kernel_sha256=sha("bzImage"),
                          builder_rpms_sha256=sha("KERNEL-BUILDER-RPMS.txt"),
                          secureblue_patch_check_sha256=sha("SECUREBLUE-PATCH-CHECK.txt"),
                          kernel_size_bytes=str((path/"bzImage").stat().st_size))
            def write():
                (path/"KERNEL-BUILD.txt").write_text("".join(f"{key}={value}\n" for key,value in evidence.items()))
                (path/"SHA256SUMS.txt").write_text("".join(f"{sha(name)}  {name}\n" for name in verifier.base.ARTIFACTS))
            write()
            with patch.object(secure,"CANDIDATE",path),patch.object(paired,"stock_inputs",side_effect=lambda _:{"stock_kernel":{"sha256":"c"*64}}):
                result=secure.inputs(commit)["secureblue_kernel"]
                self.assertEqual(result["source_commit"],commit)
                self.assertEqual(result["patch_report_sha256"],evidence["secureblue_patch_check_sha256"])
                self.assertEqual(result["config_sha256"],evidence["final_config_sha256"])
                self.assertEqual(result["manifest_sha256"],sha("SHA256SUMS.txt"))
                # Rehash a substituted config and synthetic image: the
                # actual config policy must still deny a missing feature.
                bad=config.replace(b"CONFIG_OPENPAX=y",b"CONFIG_OPENPAX=n")
                (path/"bzImage").write_bytes(fixture.fixture(bad))
                (path/"KERNEL-CONFIG.txt").write_bytes(bad)
                evidence.update(final_config_sha256=sha("KERNEL-CONFIG.txt"),kernel_sha256=sha("bzImage"),
                                kernel_size_bytes=str((path/"bzImage").stat().st_size));write()
                with self.assertRaises(paired.PhaseFailure):secure.inputs(commit)

    def test_run_calls_only_exact_fourteen_trials_and_report(self):
        report,ci,expected=self.report()
        expected["stock_kernel"]={"sha256":"d"*64,"bytes":42}
        expected["secureblue_kernel"].update(sha256="e"*64,bytes=43)
        sequence=[]
        def stock(work,image,identity,mode,kernel,affinity):
            self.assertEqual(mode,"stock")
            self.assertEqual(kernel,expected["stock_kernel"])
            self.assertEqual(affinity,[0,1]);sequence.append("stock")
            return self.sample("stock")
        def candidate(work,image,identity,mode,kernel,affinity,kernel_path,release):
            self.assertEqual(mode,"hardened")
            self.assertEqual(kernel,expected["secureblue_kernel"])
            self.assertEqual(kernel_path,secure.CANDIDATE/"bzImage")
            self.assertEqual(release,secure.RELEASE)
            self.assertEqual(affinity,[0,1]);sequence.append("secureblue")
            return self.sample("secureblue",120000000)
        with tempfile.TemporaryDirectory() as work:
            output=Path(work)/"report.json"
            with patch.object(secure,"hosted",return_value=True),patch.object(secure.os,"geteuid",return_value=0), \
                 patch.object(secure.os,"sched_getaffinity",return_value={0,1,2}),patch.object(Path,"is_char_device",return_value=True), \
                 patch.object(paired,"prepare",return_value=(Path(work)/"image",("b"*64,100),"c"*64)), \
                 patch.object(paired,"digest",return_value=("b"*64,100)),patch.object(paired,"run_trial",side_effect=stock), \
                 patch.object(paired,"_run_verified_trial",side_effect=candidate),patch.object(secure.time,"sleep"), \
                 patch.object(secure.bench,"host_environment",return_value=report["host_environment"]), \
                 patch.object(Path,"exists",return_value=False),patch.object(secure.bench,"write_report") as writer:
                secure.run(ci,expected,output)
                result=writer.call_args.args[1]
                secure.validate_report(result,ci,expected)
        self.assertEqual(sequence,list(secure.MODES)+[mode for pair in secure.ORDERS for mode in pair])

    def test_cli_no_arbitrary_selector_or_local_execution(self):
        env={**os.environ,"GITHUB_ACTIONS":"false"}
        command=[sys.executable,"-B",str(ROOT/"scripts/kvm-secureblue-kernel-benchmark.py"),"run",
                 "--source-commit","a"*40,"--run-id","42","--run-attempt","1","--report","/tmp/not-created.json"]
        for extra,code in (([],1),(["--kernel-path","/tmp/fake"],2),(["--artifact-id","42"],2)):
            result=subprocess.run(command+extra,env=env,capture_output=True,timeout=5)
            self.assertEqual(result.returncode,code)

    def test_separate_same_run_artifact_and_no_other_kernel_path(self):
        workflow=(ROOT/".github/workflows/kvm.yml").read_text()
        build,perf=workflow.split("  kernel-secureblue-build:\n",1)[1].split("  # Independent CPU128-only",1)[0].split("  kernel-secureblue-performance:\n",1)
        for block in (build,perf):
            self.assertIn("inputs.guest_kernel_secureblue_performance",block)
            self.assertIn('test -z "$OTHER_CANDIDATE"',block)
            self.assertIn("guest-secureblue-kernel-build-attempt-",block)
            self.assertIn("verify-secureblue-kernel.py verify",block)
            self.assertNotIn("guest-hardened-kernel-build-attempt-",block)
            self.assertNotIn("diagnostics/",block)
        self.assertIn("build-secureblue-guest-kernel.sh",build)
        self.assertIn("needs: kernel-secureblue-build",perf)
        self.assertIn("guest-secureblue-paired-performance-attempt-",perf)
        self.assertNotIn("build-secureblue-guest-kernel.sh",perf)
        self.assertNotIn("GITHUB_TOKEN:",build+perf)
        self.assertNotIn("kernel-build",perf.replace("guest-secureblue-kernel-build-attempt-",""))

if __name__=="__main__":unittest.main()

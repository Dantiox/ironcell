#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure synthetic cross-lane evidence fixtures; no actual guest or kernel build."""
import hashlib
import importlib.util
import json
import subprocess
from pathlib import Path
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("matrix",ROOT/"scripts/verify-kernel-kvm-matrix.py")
matrix=importlib.util.module_from_spec(spec)
spec.loader.exec_module(matrix)
bench=matrix.bench


class MatrixEvidence(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base=Path(self.temp.name)
        self.root=base/"lanes"; self.root.mkdir()
        self.kernel=base/"kernel"; self.kernel.mkdir()
        self.ci=bench.expected_ci("a"*40,"12345","2")
        self.builder={"kernel_sha256":"b"*64,"kernel_size_bytes":"12345678",
                      "ironcell_source_commit":self.ci["source_commit"],"final_config_sha256":"c"*64}
        for name in matrix.KERNEL_META:
            (self.kernel/name).write_bytes((name+"\n").encode())
        for mode,fixture in matrix.LANES:
            self.lane(mode,fixture)

    def metadata(self,directory,prefix,mode,fixture,digest):
        remap=prefix.endswith("profile") and fixture=="remap"
        rows={"schema":"2" if remap else "1","source_commit":self.ci["source_commit"],
              "guest_base":"quay.io/fedora/fedora-minimal@sha256:"+"d"*64,
              "guest_base_original_tag":"quay.io/fedora/fedora-minimal:45","guest_arch":"amd64",
              "kernel_release":matrix.live.STOCK_RELEASE if mode=="stock" else matrix.live.CANDIDATE_RELEASE,
              "kernel_sha256":digest,"guestd_sha256":("e" if prefix.endswith("ordinary") else "f")*64,
              "rootfs_size_mib":"768"}
        if remap:
            rows.update(guest_variant="workload_root_remap_v1",outer_uid_count="131072",outer_gid_count="131072",init_sha256="1"*64)
        build="".join(f"{key}={value}\n" for key,value in rows.items()).encode()
        rpms=b"synthetic-rpm\t0:1-1.x86_64\n"
        manifest=(f"{digest}  vmlinux\n{'2'*64}  rootfs.ext4\n"
                  f"{hashlib.sha256(build).hexdigest()}  GUEST-BUILD.txt\n"
                  f"{hashlib.sha256(rpms).hexdigest()}  GUEST-RPMS.txt\n").encode()
        values={"GUEST-BUILD.txt":build,"GUEST-RPMS.txt":rpms,"SHA256SUMS.txt":manifest}
        for name,raw in values.items():
            (directory/f"{prefix}-{name}").write_bytes(raw)
        return values

    def lane(self,mode,fixture):
        directory=self.root/f"guest-kernel-{mode}-{fixture}-attempt-2"
        directory.mkdir()
        digest=matrix.live.STOCK_SHA if mode=="stock" else self.builder["kernel_sha256"]
        size=7654321 if mode=="stock" else int(self.builder["kernel_size_bytes"])
        if mode=="hardened":
            for name in matrix.KERNEL_META:
                (directory/f"kernel-{name}").write_bytes((self.kernel/name).read_bytes())
        ordinary=self.metadata(directory,"ordinary",mode,fixture,digest)
        self.metadata(directory,"profile",mode,fixture,digest)
        if mode=="hardened":
            self.metadata(directory,"stock-source-ordinary","stock",fixture,matrix.live.STOCK_SHA)
            self.metadata(directory,"stock-source-profile","stock",fixture,matrix.live.STOCK_SHA)
        for stage in ("ordinary",fixture):
            item={"schema":1,"ci":{"source_commit":self.ci["source_commit"],"run_id":self.ci["run_id"],
                                   "run_attempt":self.ci["run_attempt"],"mode":mode},
                  "stage":stage,"guest_kernel_sha256":digest,"guest_kernel_bytes":size,
                  "build_release":matrix.live.STOCK_RELEASE if mode=="stock" else matrix.live.CANDIDATE_RELEASE,
                  "observed_linux_release":"7.2.8+" if mode=="stock" else matrix.live.CANDIDATE_RELEASE}
            (directory/f"{stage}.json").write_text(json.dumps(item))
        with tempfile.TemporaryDirectory() as work:
            folder=Path(work)
            for name,raw in ordinary.items(): (folder/name).write_bytes(raw)
            guest=bench.guest_artifacts(folder,ROOT/"Containerfile",self.ci["source_commit"])
        environment={"os_id":"ubuntu","os_version":"24.04","architecture":"x86_64","kernel_release":"6.8.0",
                     "logical_cpu_count":4,"available_cpu_count":4,"memory_total_bytes":4<<30,
                     "cpu_model":"synthetic CPU","virtualization":"workflow KVM device probe; bare-metal versus nested depth not measured"}
        observations=[]
        start=end=0
        for case,condition,window,paired in bench.CASES:
            if paired is None: start=end
            end+=1000000
            observations.append(dict(case=case,condition=condition,window=window,start_offset_ns=start,duration_ns=end-start))
        report=bench.make_report(self.ci,guest,environment,observations)
        (directory/"report.json").write_text(json.dumps(report))
        return directory

    def verify(self):
        return matrix.summary(self.root,self.ci,self.builder,self.kernel)

    def test_builder_trial_and_workflow_contracts_are_exact(self):
        trial=matrix.module("matrix_trial", "prepare-kernel-kvm-trial.py")
        self.assertEqual(matrix.builder.PINS["kernel_release"],matrix.live.CANDIDATE_RELEASE)
        self.assertEqual(trial.CANDIDATE_RELEASE,matrix.live.CANDIDATE_RELEASE)
        self.assertEqual(trial.STOCK_SHA,matrix.builder.STOCK_SHA)
        self.assertEqual(matrix.live.STOCK_SHA,matrix.builder.STOCK_SHA)
        self.assertEqual(matrix.builder.GUEST_VARIANTS, {
            "standard":("guest","guest-hardened-kernel"),
            "readonly":("guest-readonly-fixture","guest-readonly-fixture-hardened-kernel"),
            "remap":("guest-remap-v1","guest-remap-v1-hardened-kernel"),
        })
        workflow=(ROOT/".github/workflows/kvm.yml").read_text()
        self.assertEqual(workflow.count("bash scripts/build-hardened-guest-kernel.sh"),1)
        self.assertIn("needs: kernel-build",workflow)
        self.assertIn("needs: kernel-comparison",workflow)
        self.assertIn("SECUREBLUE-PATCH-CHECK.txt",workflow)
        self.assertIn("guest-hardened-kernel-build-attempt-${{ github.run_attempt }}",workflow)
        self.assertIn("scripts/verify-kernel-kvm-matrix.py",workflow)
        self.assertIn("2097152",workflow)
        script=(ROOT/"scripts/kvm-test.sh").read_text()
        self.assertIn("zcat /proc/config.gz | head -c 2097153 | sha256sum",script)
        self.assertIn("timeout 5 head -c 16 /proc/sys/kernel/ostype",script)

    def test_readonly_diagnostics_distinguish_all_initial_gates(self):
        script=(ROOT/"scripts/kvm-readonly-candidate.sh").read_text()
        start=script.index("stage='initial HTTP response'")
        end=script.index("stage='real cell restart and repeated observation'",start)
        fixture=script[start:end]
        cleanup=script[script.index("cleanup() {"):script.index("ctl() {")]
        workflow=(ROOT/".github/workflows/kvm.yml").read_text()
        patterns=[line.split("grep -Ex '",1)[1].split("'; then",1)[0]
                  for line in workflow.splitlines()
                  if "Readonly profile KVM acceptance failed at (" in line]
        self.assertEqual(len(patterns),3)
        cases={"http":"initial HTTP response","observer":"initial authenticated observer response contract",
               "evidence":"live kernel boot identity evidence"}
        for fail,stage in cases.items():
            body=("set -euo pipefail\ndaemon=''\nreceipt_tmp=''\n" + cleanup +
                  'http_probe() { [[ "$FAIL" != http ]]; }\n' +
                  'guest_observe() { stage="initial authenticated observer response contract"; [[ "$FAIL" != observer ]]; }\n' +
                  'python3() { [[ "$FAIL" != evidence ]]; }\n' +
                  "IRONCELL_KVM_KERNEL_TRIAL=stock\nFAIL="+fail+"\n"+fixture)
            proc=subprocess.run(["bash","-c",body],capture_output=True,text=True,check=False)
            self.assertNotEqual(proc.returncode,0)
            expected="Readonly profile KVM acceptance failed at "+stage+"\n"
            self.assertEqual(proc.stdout,expected)
            for pattern in patterns:
                matched=subprocess.run(["grep","-Ex",pattern],
                                       input=expected+"not a fixed diagnostic\n",capture_output=True,text=True)
                self.assertEqual(matched.returncode,0)
                self.assertEqual(matched.stdout,expected)

    def test_exact_four_lanes_two_samples_no_performance_claim(self):
        result=self.verify()
        self.assertTrue(result["complete"])
        self.assertEqual(len(result["lanes"]),4)
        self.assertEqual(result["normal_observations_per_kernel_case"],2)
        self.assertTrue(all(len(item["normal_observations_ns"])==13 for item in result["lanes"]))
        self.assertIsNone(result["speedup"])
        self.assertIsNone(result["latency_percentiles"])
        self.assertFalse(result["overlay_runtime_proven"])
        self.assertFalse(result["installed_node"])

    def test_missing_extra_or_other_attempt_rejected(self):
        path=self.root/"guest-kernel-stock-readonly-attempt-2"
        path.rename(self.root/"guest-kernel-stock-readonly-attempt-1")
        with self.assertRaises(ValueError): self.verify()
        (self.root/"guest-kernel-stock-readonly-attempt-1").rename(path)
        (path/"raw.log").write_text("never upload this")
        with self.assertRaises(ValueError): self.verify()

    def test_different_candidate_config_or_runtime_digest_rejected(self):
        path=self.root/"guest-kernel-hardened-remap-attempt-2"
        file=path/"kernel-KERNEL-CONFIG.txt"
        before=file.read_bytes()
        file.write_bytes(b"other config")
        with self.assertRaises(ValueError): self.verify()
        file.write_bytes(before)
        live=path/"remap.json"
        item=json.loads(live.read_text())
        item["guest_kernel_sha256"]="9"*64
        live.write_text(json.dumps(item))
        with self.assertRaises(ValueError): self.verify()

    def test_same_stock_digest_must_report_same_size_and_release(self):
        path=self.root/"guest-kernel-stock-remap-attempt-2"
        for stage in ("ordinary","remap"):
            live=path/f"{stage}.json"
            item=json.loads(live.read_text())
            item["guest_kernel_bytes"]+=1
            live.write_text(json.dumps(item))
        with self.assertRaises(ValueError): self.verify()

    def test_candidate_stock_source_must_be_same_rootfs(self):
        path=self.root/"guest-kernel-hardened-readonly-attempt-2"/"stock-source-ordinary-SHA256SUMS.txt"
        path.write_text(path.read_text().replace("2"*64+"  rootfs.ext4","3"*64+"  rootfs.ext4"))
        with self.assertRaises(ValueError): self.verify()

    def test_normal_report_exact_run_and_manifest_bound(self):
        path=self.root/"guest-kernel-hardened-readonly-attempt-2"
        report=path/"report.json"
        item=json.loads(report.read_text())
        item["ci"]["run_attempt"]="1"
        report.write_text(json.dumps(item))
        with self.assertRaises(bench.InvalidReport): self.verify()


if __name__=="__main__":
    unittest.main()

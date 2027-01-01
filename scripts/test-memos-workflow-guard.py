#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure inert Memos workflow routing/preflight, no checkout action or runner effects."""
import importlib.util
import itertools
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("spent", ROOT/"scripts/kvm-memos-spent.py")
spent=importlib.util.module_from_spec(spec);spec.loader.exec_module(spent)
BUILD=yaml.load((ROOT/".github/workflows/build.yml").read_text(),Loader=yaml.BaseLoader)
NAME="memos-object-binding-only"
FLAG="memos_object_binding_only"
GUARD="(github.event_name != 'workflow_dispatch' || (inputs.memos_object_binding_only != true && inputs.memos_seed_prerequisite_only != true && inputs.memos_runtime_only != true)) && "
MAPPING={"NUMERIC_BUILD_ONLY":"numeric_guest_build_only","NUMERIC_HEALTH_ONLY":"numeric_guest_health_only",
         "NUMERIC_ECHO_PROOF_ONLY":"numeric_echo_proof_only","NUMERIC_ECHO_RELEASE_BUILD_ONLY":"numeric_echo_release_build_only",
         "NUMERIC_ECHO_RELEASE_ONLY":"numeric_echo_release_runtime_only","REGISTRY_PACKET_ONLY":"registry_packet_fixture_only",
         "NUMERIC_ECHO_SEALED_BUILD_ONLY":"numeric_echo_sealed_build_only","NUMERIC_ECHO_SEALED_RUNTIME_ONLY":"numeric_echo_sealed_runtime_only",
         "NUMERIC_ECHO_SEALED_PINNED_HOSTS_ONLY":"numeric_echo_sealed_pinned_hosts_only","VIKUNJA_ONLY":"vikunja_private_candidate"}
JOB=BUILD["jobs"][NAME]
STEPS=JOB["steps"]

def run(script,env,cwd=ROOT):
    return subprocess.run(["bash","-euo","pipefail","-c",script],env=env,cwd=cwd,
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)


class Guard(unittest.TestCase):
    def test_exact_schema_permissions_and_inert_payload(self):
        dispatch=BUILD["on"]["workflow_dispatch"]["inputs"]
        self.assertEqual(len(dispatch),14)
        self.assertEqual({k for k,v in dispatch.items() if v["type"]=="boolean"},set(MAPPING.values())|{FLAG,"memos_seed_prerequisite_only","memos_runtime_only"})
        self.assertEqual(dispatch[FLAG],{"description":"Select exclusive Memos fixture parent (one explicit submode required)",
                                         "type":"boolean","required":"false","default":"false"})
        self.assertEqual(set(MAPPING),set(spent.COMPETITORS))
        self.assertEqual(JOB["if"],"github.event_name == 'workflow_dispatch' && (inputs.memos_object_binding_only == true || inputs.memos_seed_prerequisite_only == true || inputs.memos_runtime_only == true)")
        self.assertEqual(dispatch["memos_seed_prerequisite_only"]["default"],"false")
        self.assertEqual(dispatch["memos_runtime_only"]["default"],"false")
        self.assertEqual(len(BUILD["jobs"]),15)
        for key,job in BUILD["jobs"].items():
            if key!=NAME:
                self.assertTrue(job["if"].startswith(GUARD+"("))
                self.assertTrue(job["if"].endswith(")"))
        self.assertEqual(JOB["env"],{k:"$"+"{{ inputs."+v+" }}" for k,v in MAPPING.items()}|{
            "MEMOS_OBJECT_BINDING_ONLY":"$"+"{{ inputs."+FLAG+" }}",
            "MEMOS_SEED_PREREQUISITE_ONLY":"$"+"{{ inputs.memos_seed_prerequisite_only }}",
            "MEMOS_RUNTIME_ONLY":"$"+"{{ inputs.memos_runtime_only }}",
            "EXPECTED_MEMOS_SOURCE":"$"+"{{ inputs.expected_numeric_source }}"})
        self.assertEqual(JOB["permissions"],{"contents":"read"})
        self.assertEqual(JOB["runs-on"],"ubuntu-24.04")
        self.assertEqual(JOB["timeout-minutes"],"$"+"{{ inputs.memos_runtime_only && 70 || 45 }}")
        self.assertNotIn("needs",JOB)
        self.assertNotIn("secrets",JOB)
        self.assertEqual(len(STEPS),16)
        self.assertEqual(STEPS[1],{"uses":"actions/checkout@11d5960a326750d5838078e36cf38b85af677262",
                                  "with":{"ref":"$"+"{{ github.sha }}","persist-credentials":"false"}})
        for index in (0,2):
            script=STEPS[index]["run"]
            self.assertNotIn("$"+"{{",script)
            for forbidden in ("sudo","apt","curl","podman","cargo build","build-guest","/dev/kvm","ci-acquire","upload-artifact"):
                self.assertNotIn(forbidden,script)
            subprocess.run(["bash","-n"],input=script,text=True,check=True)
        self.assertIn("exit 1",STEPS[2]["run"])
        for step in STEPS[3:10]:
            self.assertEqual(step["if"],"inputs.memos_seed_prerequisite_only == true || inputs.memos_runtime_only == true")
            script=step["run"]
            subprocess.run(["bash","-n"],input=script,text=True,check=True)
            for forbidden in ("upload-artifact","/dev/kvm","cloud-hypervisor","podman push","podman login","repair-ci-podman-storage","chown -R","--features kvm-memos","kvm-memos-runtime","bootc-image-builder","/etc/containers/storage.conf"):
                self.assertNotIn(forbidden,script)
        self.assertIn("scripts/ci-acquire-memos-seed.py",STEPS[4]["run"])
        self.assertIn("scripts/build-guest.sh dist/guest",STEPS[7]["run"])
        self.assertIn("standard",STEPS[7]["run"])
        self.assertIn("scripts/memos-prerequisite-evidence.py capture-stock",STEPS[7]["run"])
        self.assertIn("scripts/memos-prerequisite-evidence.py verify-stock",STEPS[8]["run"])
        self.assertIn("scripts/ci-prepare-memos-skopeo.sh",STEPS[8]["run"])
        self.assertEqual(STEPS[8]["env"],{"MEMOS_EXPECTED_BUILDER_ID":"$"+"{{ steps.stock.outputs.builder_id }}",
                                         "MEMOS_EXPECTED_STOCK_RECEIPT_SHA":"$"+"{{ steps.stock.outputs.stock_receipt_sha }}"})
        self.assertEqual(STEPS[9]["env"],STEPS[8]["env"]|{
            "MEMOS_EXPECTED_SKOPEO_RECEIPT_SHA":"$"+"{{ steps.signed.outputs.skopeo_receipt_sha }}",
            "MEMOS_EXPECTED_SEED_RECEIPT_SHA":"$"+"{{ steps.seed.outputs.seed_receipt_sha }}"})
        self.assertIn("scripts/memos-prerequisite-evidence.py capture",STEPS[9]["run"])
        self.assertIn("scripts/memos-prerequisite-evidence.py verify",STEPS[9]["run"])
        for step in STEPS[10:]:
            self.assertEqual(step["if"],"inputs.memos_runtime_only == true")
            self.assertNotIn("continue-on-error",step)
            script=step["run"]
            subprocess.run(["bash","-n"],input=script,text=True,check=True)
            for forbidden in ("upload-artifact","podman push","podman login","repair-ci-podman-storage",
                              "bootc-image-builder","/etc/containers/storage.conf","secrets.","retry"):
                self.assertNotIn(forbidden,script)
        self.assertEqual(STEPS[11]["id"],"runtime_receipt")
        self.assertEqual(STEPS[11]["env"],STEPS[9]["env"])
        self.assertIn("scripts/memos-prerequisite-evidence.py verify",STEPS[11]["run"])
        self.assertIn("PREREQUISITES.json",STEPS[11]["run"])
        self.assertIn("prerequisites_sha=",STEPS[11]["run"])
        self.assertEqual(STEPS[13]["id"],"runtime_fixture")
        self.assertIn("cargo build --locked -p ironcell-guestd --features kvm-memos-object-binding --target-dir target/memos-object-binding-fixture",STEPS[13]["run"])
        self.assertNotIn("--release",STEPS[13]["run"])
        self.assertIn("scripts/ci-memos-runtime-stage.py --stage-fixture",STEPS[13]["run"])
        self.assertEqual(STEPS[14]["run"],"python3 -B scripts/ci-memos-runtime-stage.py --stage-vmm")
        self.assertEqual(STEPS[15]["env"],STEPS[9]["env"]|{
            "MEMOS_EXPECTED_PREREQUISITES_SHA":"$"+"{{ steps.runtime_receipt.outputs.prerequisites_sha }}",
            "MEMOS_EXPECTED_FIXTURE_SHA":"$"+"{{ steps.runtime_fixture.outputs.fixture_sha }}"})
        self.assertEqual(STEPS[15]["run"].strip().splitlines(),[
            "set -euo pipefail","ulimit -c 0","python3 -B scripts/ci-memos-runtime-stage.py --launch"])
        self.assertEqual(sum(" --launch" in step.get("run","") for step in STEPS),1)

    def test_stock_directory_ownership_boundary_without_builder_or_sudo(self):
        script=STEPS[7]["run"]
        setup=script.split("# The fixed builder must be fresh",1)[0]
        check=script.split("bash scripts/build-guest.sh dist/guest target/memos-prerequisite-stock/release/ironcell-guestd standard\n",1)[1].split("# Transfer ownership only",1)[0]
        self.assertNotIn("sudo",setup)
        self.assertNotIn("sudo",check)
        transfer=script.split("# Transfer ownership only",1)[1].split("python3 -B scripts/verify-guest-assets.py",1)[0]
        self.assertIn('sudo -n chown --no-dereference "$(id -u):$(id -g)" '+chr(92),transfer.splitlines())
        self.assertNotIn('chown --no-dereference "$(id -u):$(id -g)" dist/guest ',transfer)
        self.assertEqual(transfer.count('pin_stock_directory'),2)
        names=("GUEST-BUILD.txt","GUEST-RPMS.txt","SHA256SUMS.txt","rootfs.ext4","vmlinux")
        outputs='\n'.join('printf x >dist/guest/'+name for name in names)+'\n'
        mutations={
            "unchanged":"",
            "guest-mode":"chmod 0755 dist/guest",
            "parent-mode":"chmod 0755 dist",
            "guest-replaced":"mv dist/guest dist/old; mkdir -m700 dist/guest; cp dist/old/* dist/guest/",
            "parent-replaced":"mv dist old-dist; mkdir -m700 dist; mv old-dist/guest dist/guest",
            "guest-symlink":"mv dist/guest dist/old; ln -s old dist/guest",
            "wrong-owner-or-group":'id() { printf 4294967294; }',
            "extra":"touch dist/guest/extra",
            "missing":"rm dist/guest/GUEST-RPMS.txt",
            "hardlink":"ln dist/guest/GUEST-RPMS.txt linked",
            "symlink":"mv dist/guest/GUEST-RPMS.txt original; ln -s ../../original dist/guest/GUEST-RPMS.txt",
            "fifo":"rm dist/guest/GUEST-RPMS.txt; mkfifo dist/guest/GUEST-RPMS.txt",
        }
        for label,mutation in mutations.items():
            with self.subTest(label=label),tempfile.TemporaryDirectory() as work:
                folder=Path(work).resolve()
                temp=folder/"runner";temp.mkdir(mode=0o700)
                env=dict(os.environ,RUNNER_TEMP=str(temp))
                result=run(setup+outputs+mutation+"\n"+check,env,folder)
                self.assertEqual(result.returncode==0,label=="unchanged",result.stderr)
                if label=="unchanged":
                    for directory in (folder/"dist",folder/"dist/guest"):
                        info=directory.stat()
                        self.assertEqual(info.st_mode&0o777,0o700)
                        self.assertEqual(info.st_uid,os.geteuid())

    def test_precheckout_exclusivity_and_hosted_identity(self):
        sha="a"*40
        valid={"PATH":"/usr/bin:/bin",**spent.HOSTED,**dict.fromkeys(spent.COMPETITORS,"false"),"MEMOS_SEED_PREREQUISITE_ONLY":"true","MEMOS_RUNTIME_ONLY":"false",
               "GITHUB_SHA":sha,"EXPECTED_MEMOS_SOURCE":sha,"GITHUB_WORKFLOW_SHA":sha,"GITHUB_RUN_ID":"12"}
        # Every set of existing flags is represented; only all false permits
        # checkout. The new job remains intentionally unable to succeed.
        for flags in itertools.product(("false","true"),repeat=len(spent.COMPETITORS)):
            env=valid|dict(zip(spent.COMPETITORS,flags))
            self.assertEqual(run(STEPS[0]["run"],env).returncode==0,all(x=="false" for x in flags))
        for name in set(spent.HOSTED)|set(spent.COMPETITORS)|{"MEMOS_SEED_PREREQUISITE_ONLY","MEMOS_RUNTIME_ONLY","GITHUB_SHA","EXPECTED_MEMOS_SOURCE","GITHUB_WORKFLOW_SHA","GITHUB_RUN_ID"}:
            for value in ("invalid","",None):
                env=dict(valid)
                if value is None:
                    del env[name]
                else:
                    env[name]=value
                self.assertNotEqual(run(STEPS[0]["run"],env).returncode,0)
        self.assertNotEqual(run(STEPS[0]["run"],valid|{"GITHUB_SHA":"0"*40,"EXPECTED_MEMOS_SOURCE":"0"*40,"GITHUB_WORKFLOW_SHA":"0"*40}).returncode,0)
        self.assertNotEqual(run(STEPS[0]["run"],valid|{"GITHUB_RUN_ATTEMPT":"2"}).returncode,0)
        self.assertNotEqual(run(STEPS[0]["run"],valid|{"MEMOS_OBJECT_BINDING_ONLY":"false"}).returncode,0)
        self.assertEqual(run(STEPS[0]["run"],valid|{"MEMOS_SEED_PREREQUISITE_ONLY":"false"}).returncode,0)
        self.assertNotEqual(run(STEPS[0]["run"],valid|{"MEMOS_RUNTIME_ONLY":"true"}).returncode,0)
        self.assertEqual(run(STEPS[0]["run"],valid|{"MEMOS_RUNTIME_ONLY":"true","MEMOS_SEED_PREREQUISITE_ONLY":"false"}).returncode,0)
        self.assertNotEqual(run(STEPS[0]["run"],valid|{"MEMOS_RUNTIME_ONLY":"true","MEMOS_SEED_PREREQUISITE_ONLY":"false","MEMOS_OBJECT_BINDING_ONLY":"false"}).returncode,0)

    def test_clean_source_parent_only_disabled_but_exact_submodes_pass(self):
        with tempfile.TemporaryDirectory() as work:
            folder=Path(work).resolve()
            def git(*args):
                return subprocess.check_output(["git","-C",str(folder),*args],stderr=subprocess.DEVNULL).decode().strip()
            git("init","-q")
            (folder/"Cargo.lock").write_text("fixture lock\n")
            git("add","Cargo.lock");git("-c","user.name=fixture","-c","user.email=fixture@localhost",
                "-c","commit.gpgsign=false","commit","-qm","fixture")
            sha=git("rev-parse","HEAD")
            env=dict(os.environ,GITHUB_WORKSPACE=str(folder),GITHUB_SHA=sha,MEMOS_SEED_PREREQUISITE_ONLY="false",MEMOS_RUNTIME_ONLY="false")
            result=run(STEPS[2]["run"],env,folder)
            self.assertEqual(result.returncode,1)
            marker=b"Memos object binding fixture runtime disabled; no acquisition or KVM\n"
            self.assertEqual(result.stdout,marker)
            runtime=run(STEPS[2]["run"],env|{"MEMOS_RUNTIME_ONLY":"true"},folder)
            self.assertEqual(runtime.returncode,0)
            self.assertEqual(runtime.stdout,b"")
            permitted=run(STEPS[2]["run"],env|{"MEMOS_SEED_PREREQUISITE_ONLY":"true"},folder)
            self.assertEqual(permitted.returncode,0)
            self.assertNotIn(marker,permitted.stdout)
            (folder/"untracked").write_text("drift")
            result=run(STEPS[2]["run"],env,folder)
            self.assertNotEqual(result.returncode,0);self.assertNotIn(marker,result.stdout)
            (folder/"untracked").unlink()
            (folder/"Cargo.lock").write_text("changed")
            result=run(STEPS[2]["run"],env,folder)
            self.assertNotEqual(result.returncode,0);self.assertNotIn(marker,result.stdout)
            result=run(STEPS[2]["run"],env|{"GITHUB_SHA":"b"*40},folder)
            self.assertNotEqual(result.returncode,0);self.assertNotIn(marker,result.stdout)


if __name__=="__main__":
    unittest.main()

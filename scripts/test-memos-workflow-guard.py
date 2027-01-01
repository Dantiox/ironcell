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
GUARD="(github.event_name != 'workflow_dispatch' || inputs.memos_object_binding_only != true) && "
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
        self.assertEqual(len(dispatch),12)
        self.assertEqual({k for k,v in dispatch.items() if v["type"]=="boolean"},set(MAPPING.values())|{FLAG})
        self.assertEqual(dispatch[FLAG],{"description":"Reserved exclusive Memos object binding preflight (disabled; no acquisition or KVM)",
                                         "type":"boolean","required":"false","default":"false"})
        self.assertEqual(set(MAPPING),set(spent.COMPETITORS))
        self.assertEqual(JOB["if"],"github.event_name == 'workflow_dispatch' && inputs.memos_object_binding_only == true")
        self.assertEqual(len(BUILD["jobs"]),15)
        for key,job in BUILD["jobs"].items():
            if key!=NAME:
                self.assertTrue(job["if"].startswith(GUARD+"("))
                self.assertTrue(job["if"].endswith(")"))
        self.assertEqual(JOB["env"],{k:"$"+"{{ inputs."+v+" }}" for k,v in MAPPING.items()}|{
            "MEMOS_OBJECT_BINDING_ONLY":"$"+"{{ inputs."+FLAG+" }}",
            "EXPECTED_MEMOS_SOURCE":"$"+"{{ inputs.expected_numeric_source }}"})
        self.assertEqual(JOB["permissions"],{"contents":"read"})
        self.assertEqual(JOB["runs-on"],"ubuntu-24.04")
        self.assertEqual(JOB["timeout-minutes"],"5")
        self.assertNotIn("needs",JOB)
        self.assertNotIn("secrets",JOB)
        self.assertEqual(len(STEPS),3)
        self.assertEqual(STEPS[1],{"uses":"actions/checkout@11d5960a326750d5838078e36cf38b85af677262",
                                  "with":{"ref":"$"+"{{ github.sha }}","persist-credentials":"false"}})
        for index in (0,2):
            script=STEPS[index]["run"]
            self.assertNotIn("$"+"{{",script)
            for forbidden in ("sudo","apt","curl","podman","cargo build","build-guest","/dev/kvm","ci-acquire","upload-artifact"):
                self.assertNotIn(forbidden,script)
            subprocess.run(["bash","-n"],input=script,text=True,check=True)
        self.assertTrue(STEPS[2]["run"].strip().endswith("exit 1"))

    def test_precheckout_exclusivity_and_hosted_identity(self):
        sha="a"*40
        valid={"PATH":"/usr/bin:/bin",**spent.HOSTED,**dict.fromkeys(spent.COMPETITORS,"false"),
               "GITHUB_SHA":sha,"EXPECTED_MEMOS_SOURCE":sha,"GITHUB_WORKFLOW_SHA":sha,"GITHUB_RUN_ID":"12"}
        # Every set of existing flags is represented; only all false permits
        # checkout. The new job remains intentionally unable to succeed.
        for flags in itertools.product(("false","true"),repeat=len(spent.COMPETITORS)):
            env=valid|dict(zip(spent.COMPETITORS,flags))
            self.assertEqual(run(STEPS[0]["run"],env).returncode==0,all(x=="false" for x in flags))
        for name in set(spent.HOSTED)|set(spent.COMPETITORS)|{"GITHUB_SHA","EXPECTED_MEMOS_SOURCE","GITHUB_WORKFLOW_SHA","GITHUB_RUN_ID"}:
            for value in ("invalid","",None):
                env=dict(valid)
                if value is None:
                    del env[name]
                else:
                    env[name]=value
                self.assertNotEqual(run(STEPS[0]["run"],env).returncode,0)
        self.assertNotEqual(run(STEPS[0]["run"],valid|{"GITHUB_SHA":"0"*40,"EXPECTED_MEMOS_SOURCE":"0"*40,"GITHUB_WORKFLOW_SHA":"0"*40}).returncode,0)
        self.assertNotEqual(run(STEPS[0]["run"],valid|{"GITHUB_RUN_ATTEMPT":"2"}).returncode,0)

    def test_clean_source_still_refuses_runtime(self):
        with tempfile.TemporaryDirectory() as work:
            folder=Path(work).resolve()
            def git(*args):
                return subprocess.check_output(["git","-C",str(folder),*args],stderr=subprocess.DEVNULL).decode().strip()
            git("init","-q")
            (folder/"Cargo.lock").write_text("fixture lock\n")
            git("add","Cargo.lock");git("-c","user.name=fixture","-c","user.email=fixture@localhost",
                "-c","commit.gpgsign=false","commit","-qm","fixture")
            sha=git("rev-parse","HEAD")
            env=dict(os.environ,GITHUB_WORKSPACE=str(folder),GITHUB_SHA=sha)
            result=run(STEPS[2]["run"],env,folder)
            self.assertEqual(result.returncode,1)
            marker=b"Memos object binding fixture runtime disabled; no acquisition or KVM\n"
            self.assertEqual(result.stdout,marker)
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

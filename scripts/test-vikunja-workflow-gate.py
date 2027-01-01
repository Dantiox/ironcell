#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure registered caller/reusable KVM routing and closed marker checks."""
import itertools
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

import yaml

ROOT=Path(__file__).resolve().parents[1]
BUILD=yaml.load((ROOT/".github/workflows/build.yml").read_text(),Loader=yaml.BaseLoader)
KVM=yaml.load((ROOT/".github/workflows/kvm.yml").read_text(),Loader=yaml.BaseLoader)
FLAG="vikunja_private_candidate"
CALLER="Dantiox/ironcell/.github/workflows/build.yml@refs/heads/feat/ironcell-roadmap"
DIRECT="Dantiox/ironcell/.github/workflows/kvm.yml@refs/heads/feat/ironcell-roadmap"

def shell(script, env, cwd=ROOT):
    return subprocess.run(["bash","-euo","pipefail","-c",script],env=env,cwd=cwd,
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10).returncode

def context(sha):
    return dict(os.environ,GITHUB_ACTIONS="true",RUNNER_ENVIRONMENT="github-hosted",
                GITHUB_EVENT_NAME="workflow_dispatch",GITHUB_REPOSITORY="Dantiox/ironcell",
                GITHUB_REF="refs/heads/feat/ironcell-roadmap",GITHUB_REF_TYPE="branch",
                GITHUB_WORKFLOW_REF=CALLER,GITHUB_SHA=sha)

class TestVikunjaGate(unittest.TestCase):
    def test_registered_caller_exact_match_and_reciprocal_jobs(self):
        dispatch=BUILD["on"]["workflow_dispatch"]["inputs"]
        self.assertEqual(dispatch[FLAG],{"description":"Run only disposable private Vikunja first-user, project, attachment and persistence feasibility",
                                        "type":"boolean","required":"false","default":"false"})
        jobs=BUILD["jobs"];pre=jobs["vikunja-private-preflight"];call=jobs["vikunja-private-candidate"]
        selected="(github.event_name != 'workflow_dispatch' || (inputs.memos_object_binding_only != true && inputs.memos_seed_prerequisite_only != true && inputs.memos_runtime_only != true)) && (github.event_name == 'workflow_dispatch' && inputs.vikunja_private_candidate == true)"
        self.assertEqual(pre["if"],selected);self.assertEqual(call["if"],selected)
        self.assertEqual(call["uses"],"./.github/workflows/kvm.yml")
        self.assertEqual(call["needs"],"vikunja-private-preflight")
        self.assertEqual(call["with"],{FLAG:"true","expected_vikunja_source":"$"+"{{ inputs.expected_numeric_source }}"})
        self.assertEqual(pre["permissions"],{"contents":"read"})
        # GitHub statically validates the full called workflow, including
        # conditional jobs that cannot run under the two typed call inputs.
        # Grant only the exact read-only union on this single invocation,
        # not globally or on the independent caller preflight.
        self.assertEqual(BUILD["permissions"],{"contents":"read"})
        self.assertEqual(KVM["permissions"],{"contents":"read"})
        required=dict(KVM["permissions"])
        for job in KVM["jobs"].values():
            for key,level in job.get("permissions",{}).items():
                self.assertEqual(level,"read")
                required[key]=level
        self.assertEqual(required,{"contents":"read","actions":"read"})
        self.assertEqual(call["permissions"],required)
        self.assertNotIn("permissions",KVM["jobs"]["integration"])
        self.assertNotIn("secrets",call);self.assertEqual(len(pre["steps"]),1)
        for key,job in jobs.items():
            if key not in ("vikunja-private-preflight","vikunja-private-candidate","memos-object-binding-only"):
                self.assertIn("inputs.vikunja_private_candidate != true",job["if"])
        self.assertEqual(len(KVM["on"]["workflow_dispatch"]["inputs"]),25)
        self.assertNotIn(FLAG,KVM["on"]["workflow_dispatch"]["inputs"])
        self.assertEqual(KVM["on"]["workflow_call"]["inputs"],{
            FLAG:{"required":"true","type":"boolean"},
            "expected_vikunja_source":{"required":"true","type":"string"}})

    def test_caller_preflight_all_flag_combinations_and_context(self):
        step=BUILD["jobs"]["vikunja-private-preflight"]["steps"][0]
        old=tuple(k for k in step["env"] if k.startswith("OLD_MODE_"))
        expected={k for k,v in BUILD["on"]["workflow_dispatch"]["inputs"].items()
                  if k not in (FLAG,"memos_object_binding_only","memos_seed_prerequisite_only","memos_runtime_only") and v["type"]=="boolean"}
        self.assertEqual({step["env"][k].split("inputs.",1)[1].split()[0] for k in old},expected)
        self.assertEqual(len(old),9)
        sha="a"*40;env=context(sha)|{"EXPECTED_VIKUNJA_SOURCE":sha,"VIKUNJA_ONLY":"true"}
        for values in itertools.product(("false","true"),repeat=len(old)+1):
            attempt=env|dict(zip((*old,"VIKUNJA_ONLY"),values))
            self.assertEqual(shell(step["run"],attempt)==0,values==("false",)*len(old)+("true",))
        valid=env|dict.fromkeys(old,"false")
        for key,bad in (("GITHUB_REF","refs/heads/main"),("GITHUB_EVENT_NAME","push"),
                        ("GITHUB_REPOSITORY","fork/ironcell"),("GITHUB_WORKFLOW_REF",DIRECT),
                        ("RUNNER_ENVIRONMENT","self-hosted"),("GITHUB_REF_TYPE","tag"),
                        ("EXPECTED_VIKUNJA_SOURCE","b"*40),("EXPECTED_VIKUNJA_SOURCE",""),("GITHUB_SHA","0"*40)):
            self.assertNotEqual(shell(step["run"],valid|{key:bad}),0)

    def test_reusable_checked_source_and_no_other_mode(self):
        integration=KVM["jobs"]["integration"]
        step=next(x for x in integration["steps"] if x.get("name")=="Require independent candidate dispatch")
        self.assertIn("github.workflow_ref",step["if"])
        self.assertIn("github.event_name == 'workflow_dispatch'",step["if"])
        envkeys=[k for k in integration["env"] if k.endswith("_ACCEPTANCE")]
        with tempfile.TemporaryDirectory() as work:
            folder=Path(work)
            def git(*args):
                return subprocess.check_output(["git","-C",str(folder),*args],stderr=subprocess.DEVNULL).decode().strip()
            git("init","-q");(folder/"Cargo.lock").write_text("fixture lock\n")
            git("add","Cargo.lock");git("-c","user.name=fixture","-c","user.email=fixture@localhost",
                                       "-c","commit.gpgsign=false","commit","-qm","fixture")
            sha=git("rev-parse","HEAD")
            valid=context(sha)|dict.fromkeys(envkeys,"")|{"EXPECTED_VIKUNJA_SOURCE":sha,
                   "IRONCELL_KVM_VIKUNJA_ACCEPTANCE":"vikunja-private-v1"}
            self.assertEqual(shell(step["run"],valid,folder),0)
            for key in envkeys:
                if key!="IRONCELL_KVM_VIKUNJA_ACCEPTANCE":
                    self.assertNotEqual(shell(step["run"],valid|{key:"other"},folder),0)
            for key,bad in (("GITHUB_WORKFLOW_REF",DIRECT),("GITHUB_REF","refs/heads/main"),
                            ("GITHUB_ACTIONS","false"),("EXPECTED_VIKUNJA_SOURCE",""),("GITHUB_EVENT_NAME","push"),
                            ("IRONCELL_KVM_VIKUNJA_ACCEPTANCE",""),("GITHUB_SHA","b"*40)):
                self.assertNotEqual(shell(step["run"],valid|{key:bad},folder),0)
            ordinary=valid|{"GITHUB_WORKFLOW_REF":DIRECT,"EXPECTED_VIKUNJA_SOURCE":"","IRONCELL_KVM_VIKUNJA_ACCEPTANCE":""}
            self.assertEqual(shell(step["run"],ordinary,folder),0)
            (folder/"Cargo.lock").write_text("drift\n")
            self.assertNotEqual(shell(step["run"],valid,folder),0)

    def test_ordinary_timing_then_exact_candidate_and_no_raw_artifacts(self):
        steps=KVM["jobs"]["integration"]["steps"]
        ids={x.get("id"):i for i,x in enumerate(steps) if "id" in x}
        self.assertLess(ids["kvm"],ids["timing_evidence"])
        self.assertLess(ids["timing_evidence"],ids["vikunja_fixture"])
        candidate=steps[ids["vikunja_fixture"]]
        for literal in ("inputs.vikunja_private_candidate","steps.kvm.outcome == 'success'",
                        "steps.timing_evidence.outcome == 'success'"):
            self.assertIn(literal,candidate["if"])
        for literal in ("scripts/kvm-candidate-output.py vikunja-private --","sudo -n env -i",
                        'GITHUB_SHA="$GITHUB_SHA"','IRONCELL_BUILD_COMMIT="$GITHUB_SHA"',
                        "timeout --foreground --kill-after=90 1500 bash scripts/kvm-vikunja-private-candidate.sh","2>/dev/null"):
            self.assertIn(literal,candidate["run"])
        for forbidden in ("GITHUB_TOKEN","secrets.","podman push","tee"):
            self.assertNotIn(forbidden,candidate["run"])
        for step in steps:
            if step.get("name")=="Collect diagnostic logs" or step.get("with",{}).get("name")=="kvm-diagnostics":
                self.assertIn("inputs.vikunja_private_candidate",step["if"])
                self.assertIn("github.workflow_ref",step["if"])
        normal=steps[ids["kvm"]]["run"]
        self.assertIn('IRONCELL_KVM_VIKUNJA_ACCEPTANCE="$IRONCELL_KVM_VIKUNJA_ACCEPTANCE"',normal)
        normal_shell=(ROOT/"scripts/kvm-test.sh").read_text()
        self.assertIn('|| "$vikunja_candidate" == vikunja-private-v1 ]]; then',normal_shell)
        script=(ROOT/"scripts/kvm-vikunja-private-candidate.sh").read_text()
        gate=(ROOT/"scripts/kvm-candidate-output.py").read_text()
        label=re.search(r"'vikunja-private': \('[^']+', '([^']+)'\)",gate).group(1)
        stages=["preflight",*re.findall(r"^stage='([^']+)'",script,re.M)]
        for stage in stages:
            self.assertIsNotNone(re.fullmatch(label,"Vikunja private catalog KVM acceptance failed at "+stage))
        self.assertIsNone(re.fullmatch(label,"Vikunja private catalog KVM acceptance failed at raw data"))
        for file in ("kvm-test.sh","kvm-vikunja-private-candidate.sh"):
            subprocess.run(["bash","-n",str(ROOT/"scripts"/file)],check=True)

if __name__=="__main__":unittest.main()

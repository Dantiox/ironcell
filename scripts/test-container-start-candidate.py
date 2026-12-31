#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure isolated contract tests, never run KVM, Podman, nft or daemon."""
import itertools
import json
import os
from pathlib import Path
import re
import subprocess
import unittest

ROOT=Path(__file__).resolve().parents[1]
SCRIPT=ROOT/"scripts/kvm-container-start-candidate.sh"
FLAGS={"STATEFUL":"uptime-kuma","PUBLIC":"http-echo","PROVIDER":"nginx-dual",
       "READONLY":"nginx-readonly","REMAP":"fixture-v1","WHOAMI_READONLY":"whoami-readonly",
       "PRODUCTION_REMAP":"production-v1","CYBERCHEF_READONLY":"cyberchef-readonly",
       "CONTAINER_START":"typed-start-v1"}
class Contract(unittest.TestCase):
    def test_preflight_is_fail_closed(self):
        result=subprocess.run(["bash",str(SCRIPT)],env={"PATH":os.environ["PATH"]},capture_output=True,text=True)
        self.assertNotEqual(result.returncode,0)
        self.assertEqual(result.stdout.strip(),"Typed container start KVM acceptance failed at preflight")
    def test_all_36_pairs_and_hosted_gate(self):
        script=(ROOT/"scripts/kvm-test.sh").read_text()
        guards=script[script.index("stateful_candidate="):script.index("# Timing is optional")]
        env={"PATH":os.environ["PATH"],"RUNNER_ENVIRONMENT":"github-hosted","GITHUB_EVENT_NAME":"workflow_dispatch"}
        pairs=list(itertools.combinations(FLAGS,2))
        self.assertEqual(len(pairs),36)
        for a,b in pairs:
            supplied=dict(env,**{f"IRONCELL_KVM_{key}_ACCEPTANCE":FLAGS[key] for key in (a,b)})
            self.assertNotEqual(subprocess.run(["bash","-ec",guards],env=supplied,capture_output=True).returncode,0,(a,b))
        supplied=dict(env,IRONCELL_KVM_CONTAINER_START_ACCEPTANCE="typed-start-v1")
        self.assertEqual(subprocess.run(["bash","-ec",guards],env=supplied).returncode,0)
        for key in ("RUNNER_ENVIRONMENT","GITHUB_EVENT_NAME","IRONCELL_KVM_CONTAINER_START_ACCEPTANCE"):
            self.assertNotEqual(subprocess.run(["bash","-ec",guards],env=dict(supplied,**{key:"invalid"}),capture_output=True).returncode,0)
    def test_registry_predicate(self):
        script=SCRIPT.read_text()
        expression=re.search(r"jq -e --arg name .*?--argjson active.*? '\n(.*?)\n  '",script,re.S).group(1)
        def run(state,active):
            return subprocess.run(["jq","-e","--arg","name","app","--arg","cell","iso-app",
                                   "--arg","expected","running" if active else "stopped",
                                   "--argjson","port","23014","--argjson","target","8080",
                                   "--argjson","active",json.dumps(active),expression],
                                  input=json.dumps(state),text=True,capture_output=True).returncode
        for active in (True,False):
            rule=dict(host_port=23014,container_port=8080,protocol="tcp",cell_name="iso-app",
                      target_ip="10.77.0.2",container_name="app",active=active)
            state=dict(containers={"app":{"state":"running" if active else "stopped"}},
                       pending_deployments={},desired_containers=["app"] if active else [],
                       port_forwards=[rule],cells={"iso-app":{"ip_address":"10.77.0.2"}})
            self.assertEqual(run(state,active),0)
            for key,wrong in (("active",not active),("protocol","udp"),("target_ip","10.77.0.9")):
                self.assertNotEqual(run(dict(state,port_forwards=[dict(rule,**{key:wrong})]),active),0)
            self.assertNotEqual(run(dict(state,pending_deployments={"app":{}}),active),0)
            self.assertNotEqual(run(dict(state,desired_containers=[] if active else ["app"]),active),0)
    def test_production_assets_and_log_guard(self):
        text=(ROOT/".github/workflows/kvm.yml").read_text()
        block=text[text.index("      - name: Build separate production release guest bundles for typed start"):
                   text.index("      - name: Summarize opted-in candidate acceptance")]
        for marker in ("steps.kvm.outcome == 'success' && steps.timing_evidence.outcome == 'success'",
                       "--production-variant standard","--production-variant workload_root_remap_v1",
                       "cargo build --locked --release","2>/dev/null | grep -Ex",
                       "steps.container_start_fixture.outcome != 'success'"):
            self.assertIn(marker,block)
        self.assertNotIn("observer --target-dir",block)
        self.assertEqual(sum("always()" in line and "inputs.container_start_candidate" in line for line in text.splitlines()),2)
if __name__=="__main__":
    unittest.main()

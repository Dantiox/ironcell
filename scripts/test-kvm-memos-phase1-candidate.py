#!/usr/bin/env python3
"""Offline exact Memos feasibility payload, health, snapshot and guard tests."""
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import subprocess
import sys
import unittest

ROOT=pathlib.Path(__file__).resolve().parents[1]
SCRIPT=ROOT/"scripts/kvm-memos-phase1-candidate.sh"
SOURCE=SCRIPT.read_text()
WORKFLOW=(ROOT/".github/workflows/kvm.yml").read_text()
VERIFY=ROOT/"scripts/verify-memos-db-stat.py"
spec=importlib.util.spec_from_file_location("metadata",VERIFY)
metadata=importlib.util.module_from_spec(spec);spec.loader.exec_module(metadata)

class Fixture(unittest.TestCase):
    def test_denies_nonhosted_before_mutations(self):
        for env in ({},{"GITHUB_ACTIONS":"true"},{"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","GITHUB_EVENT_NAME":"push"}):
            result=subprocess.run(["bash",str(SCRIPT)],env={"PATH":os.environ["PATH"],**env},capture_output=True,timeout=5,text=True)
            self.assertNotEqual(result.returncode,0)
            self.assertEqual(result.stdout.strip(),"Memos private phase-one KVM acceptance failed at preflight")
    def test_exact_fixed_payload(self):
        image=re.search(r"^image='([^']+)'$",SOURCE,re.M).group(1)
        self.assertEqual(image,"docker.io/neosmemo/memos@sha256:5466b9cc0b652b7f93bba3a3e5f4d77fd8552420c6e98ea07508a04d4bcef86a")
        self.assertIn("sha256:a950c1e80f4f9df9baf7f65a21590b076bab594045b588e2b92aea8e155a3eb3",SOURCE)
        expression=SOURCE.split("request=$(jq -cn --arg image \"$image\" --argjson port \"$port\" '\n",1)[1].split("')",1)[0]
        body=json.loads(subprocess.check_output(["jq","-cn","--arg","image",image,"--argjson","port","5230",expression]))
        self.assertEqual(body,dict(name="memos-phase1",image=image,user="10001:10001",identity_policy="non_root_numeric",placement="isolated",
            publication_scope="guest_only",sensitive=True,privileged=False,cap_add=[],vcpus=1,memory_mib=512,
            command=["--data=/var/opt/memos","--driver=sqlite","--port=5230","--trusted-proxies=none","--config-apply=off"],
            volumes=["data:/var/opt/memos"],ports=[dict(host_port=5230,container_port=5230,protocol="tcp")]))
        self.assertNotIn("signup",SOURCE.lower())
        self.assertNotRegex(SOURCE,r"(?m)^\s*(?:sudo )?chown\s")
    def test_exact_health_and_profile_predicate(self):
        self.assertIn('test "$status" = 200',SOURCE)
        self.assertIn('cmp -s "$work/health" <(printf \'Service ready.\')',SOURCE)
        expression=SOURCE.split("jq -e '.version",1)[1].split("' \"$work/profile\"",1)[0]
        expression=".version"+expression
        good=dict(version="26.11.3",needsSetup=True,demo=False,accessMode="INSTANCE_ACCESS_MODE_PRIVATE")
        def verify(value):
            return subprocess.run(["jq","-e",expression],input=json.dumps(value),text=True,capture_output=True,timeout=5).returncode
        self.assertEqual(verify(good),0)
        for key,bad in (("version","latest"),("needsSetup",False),("demo",True),("accessMode","INSTANCE_ACCESS_MODE_PUBLIC")):
            wrong=good.copy();wrong[key]=bad
            self.assertNotEqual(verify(wrong),0)
            wrong=good.copy();wrong.pop(key)
            self.assertNotEqual(verify(wrong),0)
    def test_snapshot_only_exact_regular_db_owner(self):
        good=b"Inode: 123  Type: regular  Mode:  0644  Flags: 0x80000\nUser: 10001 Group: 10001 Project: 0 Size: 4096\n"
        self.assertTrue(metadata.verified(good))
        self.assertTrue(metadata.verified(good.replace(b" Project: 0",b"")))
        for wrong in (good.replace(b"regular",b"directory"),good.replace(b"User: 10001",b"User: 0"),
                      good.replace(b"Group: 10001",b"Group: 0"),good.replace(b"Size: 4096",b"Size: 0"),
                      good+good,b"x"*4097,b"raw path",good.replace(b"Inode: 123",b"Inode: 0")):
            self.assertFalse(metadata.verified(wrong))
        self.assertLess(SOURCE.index('ctl cell stop "$private_cell"'),SOURCE.index('ctl snapshot create "$private_cell"'))
        self.assertLess(SOURCE.index('test "$(timeout 120 sha256sum "$disk"'),SOURCE.index("debugfs -R"))
        self.assertIn('memos-phase1\\0data',SOURCE)
        self.assertIn('/_data/memos_prod.db',SOURCE)
        self.assertNotIn('debugfs -w',SOURCE)
        self.assertEqual(subprocess.check_output(["bash","-c","printf 'ironcell-workload-volume-v1\\0memos-phase1\\0data' | sha256sum"]).decode().split()[0],
                         hashlib.sha256(b"ironcell-workload-volume-v1\0memos-phase1\0data").hexdigest())
    def test_routed_witness_and_no_dnat(self):
        self.assertIn('hook forward priority -1; policy accept;',SOURCE)
        self.assertIn('hook forward priority 1; policy accept;',SOURCE)
        self.assertIn('hook prerouting priority -101; policy accept;',SOURCE)
        self.assertEqual(SOURCE.count('ip saddr 10.66.0.2 ip daddr $private_ip tcp dport $port tcp flags & (syn | ack) == syn'),2)
        self.assertIn('(( $(counter direct_before) > before ))',SOURCE)
        self.assertIn('test "$(counter direct_after)" = "$after"',SOURCE)
        self.assertIn('(.port_forwards|length==0)',SOURCE)
        self.assertIn('(.pending_deployments|length==0)',SOURCE)
        self.assertIn('verified_metadata',SOURCE)
        self.assertIn('.cells[$cell].volume_owner=="memos-phase1"',SOURCE)
        self.assertLess(SOURCE.index("stage='private network before deployment'"),SOURCE.index("stage='checked explicit nonroot volume deployment'"))
        self.assertIn("Memos private phase-one KVM acceptance completed",SOURCE)
    def test_exclusive_fixed_gated_workflow(self):
        flag="inputs.memos_phase1_candidate"
        self.assertTrue(all(flag in line for line in WORKFLOW.splitlines() if "OTHER_CANDIDATE:" in line))
        self.assertTrue(all(flag in line for line in WORKFLOW.splitlines() if "always() && !(" in line))
        step=WORKFLOW.split("      - name: Run dedicated held Memos private phase-one feasibility",1)[1].split("      - name:",1)[0]
        self.assertIn("steps.kvm.outcome == 'success' && steps.timing_evidence.outcome == 'success'",step)
        self.assertIn("python3 -B scripts/kvm-candidate-output.py memos-phase1 --",step)
        self.assertIn("timeout --foreground --kill-after=90 1200",step)
        subprocess.run(["bash","-n",str(SCRIPT)],check=True)

if __name__=="__main__": unittest.main()

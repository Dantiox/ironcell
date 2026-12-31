#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Actual synthetic producer exit/marker gates, never KVM or network."""
import importlib.util
import pathlib
import subprocess
import sys
import unittest

ROOT=pathlib.Path(__file__).resolve().parents[1]
GATE=ROOT/"scripts/kvm-candidate-output.py"
spec=importlib.util.spec_from_file_location("gate",GATE)
gate=importlib.util.module_from_spec(spec);spec.loader.exec_module(gate)

class Gate(unittest.TestCase):
    def execute(self,mode,text,status):
        return subprocess.run([sys.executable,"-B",str(GATE),mode,"--",sys.executable,"-c","import sys; sys.stdout.write(sys.argv[1]);sys.stderr.write('private stderr');sys.exit(int(sys.argv[2]))",text,str(status)],capture_output=True,text=True,timeout=10)
    def test_exact_singleton_each_mode_and_failure_conditions(self):
        for mode,(success,_) in gate.SPECS.items():
            other=next(mark for key,(mark,_) in gate.SPECS.items() if key!=mode)
            for text,status,ok in ((success+"\n",0,True),(success+"\n",1,False),("",0,False),
                    (success+"\n"+success+"\n",0,False),(other+"\n",0,False),
                    (success+"\n"+other+"\n",0,False),(success+"\nprivate raw\n",0,False),
                    (success,0,False)):
                with self.subTest(mode=mode,status=status,text=text[:80]):
                    result=self.execute(mode,text,status)
                    self.assertEqual(result.returncode==0,ok)
                    self.assertEqual(result.stderr,"")
                    if ok: self.assertEqual(result.stdout,success+"\n")
                    else:
                        self.assertNotIn(success,result.stdout)
                        self.assertNotIn(other,result.stdout)
                        self.assertNotIn("private",result.stdout)
    def test_failure_markers_never_pass_even_if_producer_exit_zero(self):
        examples={"readonly":"Readonly profile KVM acceptance failed at preflight",
                  "remap":"Remap KVM fixture failed at preflight",
                  "whoami":"Whoami readonly KVM acceptance failed at preflight",
                  "production-remap":"Production remap KVM acceptance failed at preflight",
                  "cyberchef":"CyberChef readonly KVM acceptance failed at preflight",
                  "typed-start":"Typed container start KVM acceptance failed at preflight",
                  "internet-only":"InternetOnly KVM acceptance failed at preflight",
                  "interrupted-launch":"Interrupted launch KVM acceptance failed at preflight",
                  "guest-only":"Guest-only KVM acceptance failed at preflight",
                  "kuma":"HOLD: Uptime Kuma acceptance failed at preflight",
                  "public-catalog":"Public catalog KVM acceptance failed at preflight",
                  "provider-catalog":"Provider catalog dual KVM acceptance failed at preflight"}
        self.assertEqual(set(examples),set(gate.SPECS))
        for mode,marker in examples.items():
            for status in (0,1):
                p=self.execute(mode,marker+"\n",status)
                self.assertNotEqual(p.returncode,0)
                self.assertIn(marker+"\n",p.stdout)
                self.assertNotIn(gate.SPECS[mode][0],p.stdout)
    def test_mixed_success_failure_never_prints_success(self):
        success=gate.SPECS["guest-only"][0]
        fail="Guest-only KVM acceptance failed at preflight"
        p=self.execute("guest-only",success+"\n"+fail+"\n",0)
        self.assertNotEqual(p.returncode,0);self.assertNotIn(success,p.stdout);self.assertIn(fail,p.stdout)
    def test_oversized_raw_output_fails_without_exposing_raw_bytes(self):
        p=subprocess.run([sys.executable,"-B",str(GATE),"guest-only","--",sys.executable,"-c","print('x'*200000)"],capture_output=True,text=True,timeout=10)
        self.assertNotEqual(p.returncode,0);self.assertNotIn("xxxx",p.stdout)
        self.assertEqual(p.stderr,"")
    def test_every_workflow_and_ordinary_opt_in_routes_to_gate(self):
        wf=(ROOT/".github/workflows/kvm.yml").read_text()
        sh=(ROOT/"scripts/kvm-test.sh").read_text()
        self.assertNotIn("grep -Ex",wf+sh)
        self.assertEqual(wf.count("scripts/kvm-candidate-output.py "),12)
        self.assertEqual(sh.count("scripts/kvm-candidate-output.py "),3)
        self.assertIn("set -euo pipefail",sh)
        # Each standalone hosted workflow run block that invokes the gate
        # explicitly has pipefail, even though no pipeline determines success.
        for block in wf.split("        run: |")[1:]:
            run=block.split("\n      - ",1)[0].split("\n  ",1)[0]
            if "scripts/kvm-candidate-output.py" in run:
                self.assertIn("pipefail",run)

if __name__=="__main__": unittest.main()

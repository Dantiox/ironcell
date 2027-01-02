#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Actual synthetic producer exit/marker gates, never KVM or network."""
import importlib.util
import pathlib
import re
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
    def test_sealed_pull_network_bits_are_exact_failure_only(self):
        _,failure=gate.SPECS["numeric-echo-sealed"]
        pattern=re.compile(failure,re.ASCII)
        heading="Numeric Echo sealed KVM acceptance failed at acquire-guest-pull-"
        for subtype in ("command","timeout","spawn","io","output-limit","exit-nonzero","signaled"):
            prefix=heading+subtype+"-net-"
            for bits in [f"{n:04b}" for n in range(16)]+["unknown"]:
                for closed in ("verified","unknown"):
                    self.assertIsNotNone(pattern.fullmatch(prefix+bits+"-close-"+closed))
        self.assertIsNone(pattern.fullmatch(heading+"raw-private-net-1111-close-verified"))
        prefix=heading+"exit-nonzero-net-"
        for suffix in ("11111-close-verified","01-close-verified","raw-close-verified","1111-close-true",
                       "1111-close-verified RAW_PRIVATE"):
            self.assertIsNone(pattern.fullmatch(prefix+suffix))
        marker=prefix+"1001-close-verified"
        result=self.execute("numeric-echo-sealed",marker+"\n",0)
        self.assertNotEqual(result.returncode,0)
        self.assertIn(marker,result.stdout)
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
                  "numeric-health":"Numeric guest health-only KVM acceptance failed at preflight",
                  "numeric-echo":"Numeric Echo selected-init KVM acceptance failed at selected-init-proof",
                  "numeric-echo-release":"Numeric Echo release KVM acceptance failed at egress-revoke",
                  "numeric-echo-sealed":"Numeric Echo sealed KVM acceptance failed at lease-revoke",
                  "numeric-echo-sealed-pinned-hosts":"Numeric Echo sealed pinned-hosts KVM acceptance failed at dns-refresh",
                  "memos-phase2":"Memos private phase-two KVM acceptance failed at preflight",
                  "vikunja-private":"Vikunja private catalog KVM acceptance failed at preflight",
                  "memos-object-binding":"Memos object-binding fixture failed at preflight",
                  "memos-phase1":"Memos private phase-one KVM acceptance failed at preflight",
                  "public-catalog":"Public catalog KVM acceptance failed at preflight",
                  "provider-catalog":"Provider catalog dual KVM acceptance failed at preflight"}
        self.assertEqual(set(examples),set(gate.SPECS))
        for mode,marker in examples.items():
            for status in (0,1):
                p=self.execute(mode,marker+"\n",status)
                self.assertNotEqual(p.returncode,0)
                self.assertIn(marker+"\n",p.stdout)
                self.assertNotIn(gate.SPECS[mode][0],p.stdout)
    def test_memos_object_binding_closed_exact_driver_stage_gate(self):
        import ast
        tree=ast.parse((ROOT/"scripts/kvm-memos-object-binding.py").read_text())
        def constant(name):
            return next(ast.literal_eval(n.value) for n in tree.body if isinstance(n,ast.Assign)
                        and any(isinstance(t,ast.Name) and t.id==name for t in n.targets))
        success,allowed=gate.SPECS["memos-object-binding"]
        self.assertEqual(success,constant("SUCCESS"))
        prefix="Memos object-binding fixture failed at "
        self.assertEqual(allowed,prefix+"("+"|".join(constant("STAGES"))+")")
        for stage in constant("STAGES"):
            for status,body in ((1,prefix+stage+"\n"),(0,prefix+stage+"\n"+success+"\n")):
                result=self.execute("memos-object-binding",body,status)
                self.assertNotEqual(result.returncode,0)
                self.assertNotIn(success,result.stdout)
                self.assertIn(prefix+stage+"\n",result.stdout)
        result=self.execute("memos-object-binding",success+"\n",0)
        self.assertEqual((result.returncode,result.stdout),(0,success+"\n"))
        for unknown in ("unknown","proof raw-private","binding-token"):
            result=self.execute("memos-object-binding",prefix+unknown+"\n",1)
            self.assertNotEqual(result.returncode,0)
            self.assertNotIn(unknown,result.stdout)

    def test_numeric_health_closed_stage_and_exact_success(self):
        mode = "numeric-health"
        success, allowed = gate.SPECS[mode]
        prefix = "Numeric guest health-only KVM acceptance failed at "
        stages = {"preflight", "bundle", "vmm-pins", "disk-clone", "network-guard", "boot",
                  "authenticated-health", "authentication-denial", "route-denial", "shutdown", "cleanup", "receipt"}
        for stage in stages:
            label = prefix + stage
            self.assertIsNotNone(re.fullmatch(allowed, label))
            for status, output in ((1, label+"\n"), (0, label+"\n"+success+"\n")):
                result = self.execute(mode, output, status)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, label+"\nDedicated KVM acceptance did not produce one verified success marker\n")
                self.assertEqual(result.stderr, "")
        for raw in ("unknown", "route-denial token", "boot raw-secret"):
            label = prefix + raw
            result = self.execute(mode, label+"\n", 1)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(label, result.stdout)
            self.assertEqual(result.stderr, "")

    def test_numeric_release_closed_stage_and_exact_success(self):
        import ast
        tree=ast.parse((ROOT/"scripts/kvm-numeric-echo-release.py").read_text())
        declared=next(ast.literal_eval(n.value) for n in tree.body if isinstance(n,ast.Assign)
                      and any(isinstance(t,ast.Name) and t.id=="STAGES" for t in n.targets))
        mode="numeric-echo-release"
        success,allowed=gate.SPECS[mode]
        prefix="Numeric Echo release KVM acceptance failed at "
        self.assertEqual(allowed,prefix+"("+"|".join(declared)+")")
        for stage in declared:
            label=prefix+stage
            for status,body in ((1,label+"\n"),(0,label+"\n"+success+"\n")):
                result=self.execute(mode,body,status)
                self.assertNotEqual(result.returncode,0)
                self.assertEqual(result.stdout,label+"\nDedicated KVM acceptance did not produce one verified success marker\n")
                self.assertEqual(result.stderr,"")
        for status,output in ((0,success+"\n"),(1,success+"\n"),(0,success+"\n"+success+"\n")):
            result=self.execute(mode,output,status)
            self.assertEqual(result.returncode==0,status==0 and output==success+"\n")
        for raw in ("unknown","network-guard token","boot raw-secret"):
            result=self.execute(mode,prefix+raw+"\n",1)
            self.assertNotEqual(result.returncode,0);self.assertNotIn(raw,result.stdout)

    def test_numeric_sealed_closed_stage_and_exact_success(self):
        import ast
        tree=ast.parse((ROOT/"scripts/kvm-numeric-echo-sealed.py").read_text())
        declared=next(ast.literal_eval(n.value) for n in tree.body if isinstance(n,ast.Assign)
                      and any(isinstance(t,ast.Name) and t.id=="STAGES" for t in n.targets))
        mode="numeric-echo-sealed"
        success,allowed=gate.SPECS[mode]
        prefix="Numeric Echo sealed KVM acceptance failed at "
        diagnostic="acquire-guest-pull-(?:command|timeout|spawn|io|output-limit|exit-nonzero|signaled)-net-(?:[01]{4}|unknown)-close-(?:verified|unknown)"
        self.assertEqual(allowed,prefix+"("+"|".join((*declared,diagnostic))+")")
        for stage in declared:
            label=prefix+stage
            for status,body in ((1,label+"\n"),(0,label+"\n"+success+"\n")):
                result=self.execute(mode,body,status)
                self.assertNotEqual(result.returncode,0)
                self.assertEqual(result.stdout,label+"\nDedicated KVM acceptance did not produce one verified success marker\n")
                self.assertEqual(result.stderr,"")
        for status,output in ((0,success+"\n"),(1,success+"\n"),(0,success+"\n"+success+"\n")):
            result=self.execute(mode,output,status)
            self.assertEqual(result.returncode==0,status==0 and output==success+"\n")
        for raw in ("unknown","lease-revoke token","acquire raw-secret"):
            result=self.execute(mode,prefix+raw+"\n",1)
            self.assertNotEqual(result.returncode,0);self.assertNotIn(raw,result.stdout)

    def test_numeric_sealed_pinned_hosts_closed_stage_and_exact_success(self):
        import ast
        tree=ast.parse((ROOT/"scripts/kvm-numeric-echo-sealed-pinned-hosts.py").read_text())
        declared=next(ast.literal_eval(n.value) for n in tree.body if isinstance(n,ast.Assign)
                      and any(isinstance(t,ast.Name) and t.id=="STAGES" for t in n.targets))
        mode="numeric-echo-sealed-pinned-hosts"
        success,allowed=gate.SPECS[mode]
        prefix="Numeric Echo sealed pinned-hosts KVM acceptance failed at "
        diagnostic="acquire-guest-pull-(?:command|timeout|spawn|io|output-limit|exit-nonzero|signaled)-net-(?:[01]{4}|unknown)-close-(?:verified|unknown)"
        self.assertEqual(allowed,prefix+"("+"|".join((*declared,diagnostic))+")")
        pattern=re.compile(allowed,re.ASCII)
        for subtype in ("command","timeout","spawn","io","output-limit","exit-nonzero","signaled"):
            for bits in [f"{n:04b}" for n in range(16)]+["unknown"]:
                for closed in ("verified","unknown"):
                    self.assertIsNotNone(pattern.fullmatch(prefix+"acquire-guest-pull-"+subtype+"-net-"+bits+"-close-"+closed))
        for raw in ("acquire-guest-pull-command-net-00000-close-verified","acquire-guest-pull-command-net-raw-close-verified"):
            self.assertIsNone(pattern.fullmatch(prefix+raw))
        for stage in declared:
            label=prefix+stage
            for status,body in ((1,label+"\n"),(0,label+"\n"+success+"\n")):
                result=self.execute(mode,body,status)
                self.assertNotEqual(result.returncode,0)
                self.assertEqual(result.stdout,label+"\nDedicated KVM acceptance did not produce one verified success marker\n")
                self.assertEqual(result.stderr,"")
        for status,output in ((0,success+"\n"),(1,success+"\n"),(0,success+"\n"+success+"\n")):
            result=self.execute(mode,output,status)
            self.assertEqual(result.returncode==0,status==0 and output==success+"\n")
        for raw in ("unknown","lease-revoke token","acquire raw-secret"):
            result=self.execute(mode,prefix+raw+"\n",1)
            self.assertNotEqual(result.returncode,0);self.assertNotIn(raw,result.stdout)

    def test_typed_start_closed_stage_markers_linked_to_fixture(self):
        fixture=(ROOT/"scripts/kvm-container-start-candidate.sh").read_text()
        # Explicit expectations are independent of the gate regex. Derive the
        # producer's actual literals as a second check so an unlisted stage
        # cannot disappear into the generic withheld-diagnostics message.
        profiles={"nginx","whoami","cyberchef","remap"}
        phases={"deploy","initial identity","initial state and HTTP","running denial",
                "explicit stop","authentication denial","maintenance denial",
                "maintenance recovery","checked start","same object and VMM",
                "restarted state and HTTP","restarted inventory and sibling",
                "cell stop and denial","cell restart keeps workload stopped","profile teardown"}
        special={"cyberchef restarted asset","remap initial proof","remap initial durable pin",
                 "remap restarted proof","remap restarted durable pin"}
        expected={"preflight","generic denial","cleanup"} | special | {
            f"{profile} {phase}" for profile in profiles for phase in phases | {"request"}}
        actual_profiles=set(re.findall(r"^    [a-z0-9_]+\) profile_stage=([a-z]+) ;;$",fixture,re.M))
        actual_phases=set(re.findall(r'^  stage="\$profile_stage ([a-zA-Z ]+)"$',fixture,re.M))
        literal=set()
        for value in re.findall(r"^ *stage=(.*)$",fixture,re.M):
            if not value.startswith('"$profile_stage '):
                literal.add(value.strip("'"+'"'))
        self.assertEqual(actual_profiles,profiles)
        self.assertEqual(actual_phases,phases)
        self.assertEqual(literal,special | {"preflight","generic denial","cleanup"} | {
            f"{profile} request" for profile in profiles})
        success,allowed=gate.SPECS["typed-start"]
        prefix="Typed container start KVM acceptance failed at "
        for phase in sorted(expected):
            marker=prefix+phase
            self.assertIsNotNone(re.fullmatch(allowed,marker))
            # Failure label even with zero exit and a forged success is never
            # enough; a nonzero producer status cannot be hidden either.
            for status,body in ((0,marker+"\n"+success+"\n"),(1,marker+"\n")):
                with self.subTest(phase=phase,status=status):
                    result=self.execute("typed-start",body,status)
                    self.assertNotEqual(result.returncode,0)
                    self.assertEqual(result.stderr,"")
                    self.assertEqual(result.stdout,marker+"\nDedicated KVM acceptance did not produce one verified success marker\n")
        for forged in ("nginx restarted proof","whoami restarted asset","remap restarted asset",
                       "unknown deploy","nginx checked start secret-token","standard profiles","remap profile"):
            marker=prefix+forged
            self.assertIsNone(re.fullmatch(allowed,marker))
            result=self.execute("typed-start",marker+"\n",0)
            self.assertNotEqual(result.returncode,0)
            self.assertNotIn(marker,result.stdout)
            self.assertEqual(result.stderr,"")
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
        self.assertEqual(wf.count("scripts/kvm-candidate-output.py "),15)
        self.assertIn("scripts/kvm-candidate-output.py vikunja-private --",wf)
        self.assertEqual(sh.count("scripts/kvm-candidate-output.py "),3)
        self.assertIn("set -euo pipefail",sh)
        # Each standalone hosted workflow run block that invokes the gate
        # explicitly has pipefail, even though no pipeline determines success.
        for block in wf.split("        run: |")[1:]:
            run=block.split("\n      - ",1)[0].split("\n  ",1)[0]
            if "scripts/kvm-candidate-output.py" in run:
                self.assertIn("pipefail",run)

if __name__=="__main__": unittest.main()

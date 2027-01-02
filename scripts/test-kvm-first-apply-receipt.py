#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure synthetic receipt and fixed source marker contracts; no KVM."""
import copy
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("receipt",ROOT/"scripts/kvm-first-apply-receipt.py")
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)


def complete():
    return {"mode":"checked_registered_apply","complete":True,"live_guest_checked":False,
            "entries":[{"entry":i,"name":name,"action":"created","reason":"registered_deployment_created",
                        "registered_cell":"cell","registered_state":"running","pending_cell":None,"failure_status":None}
                       for i,name in enumerate(r.NAMES,1)]}


def incomplete(at=0):
    value=complete();value["complete"]=False
    e=value["entries"][at]
    e.update(action="failed",reason="deployment_failed_or_uncertain",registered_cell=None,
             registered_state=None,pending_cell="cell",failure_status=502)
    for e in value["entries"][at+1:]:
        e.update(action="skipped",reason="earlier_entry_not_completed",registered_cell=None,
                 registered_state=None,pending_cell=None)
    return value


def raw(value):return json.dumps(value).encode()


class Receipt(unittest.TestCase):
    def test_exact_complete_and_command_failure(self):
        self.assertIsNone(r.classify(raw(complete()),0))
        self.assertEqual(r.classify(raw(complete()),1),"command")
        for index in range(4):
            expected=f"entry-{index+1}-failed-status-502-pending-1-registered-0"
            for status in (0,1):
                self.assertEqual(r.classify(raw(incomplete(index)),status),expected)

    def test_fail_closed_and_no_raw(self):
        bad=[]
        for key,value in (("complete",1),("live_guest_checked",0),("mode","other"),("entries",[])):
            fixture=complete();fixture[key]=value;bad.append(raw(fixture))
        for key,value in (("entry",True),("name","private"),("action","unknown"),("reason","raw-private"),
                          ("registered_cell","../private"),("registered_state","unknown"),("pending_cell","pending"),
                          ("failure_status",502)):
            fixture=complete();fixture["entries"][0][key]=value;bad.append(raw(fixture))
        for key,value in (("failure_status",True),("failure_status",600),("name","private")):
            fixture=incomplete();fixture["entries"][0][key]=value;bad.append(raw(fixture))
        fixture=incomplete();fixture["entries"][1]["action"]="created";bad.append(raw(fixture))
        bad.extend((b"",b"{}",b"{"*1000,b"x"*(r.CAP+1),raw(complete()).replace(b'"complete": true',b'"complete": true, "complete": false')))
        for value in bad:self.assertEqual(r.classify(value,0),"invalid-receipt")

    def test_real_cli_synthetic_and_failfast_order(self):
        with tempfile.TemporaryDirectory() as work:
            p=Path(work)/"receipt";p.write_bytes(raw(incomplete()))
            res=subprocess.run([sys.executable,"-B",r.__file__,str(p),"1"],capture_output=True,timeout=10)
            self.assertEqual(res.returncode,1)
            self.assertEqual(res.stdout,b"Ordinary first checked apply failed at entry-1-failed-status-502-pending-1-registered-0\n")
            self.assertEqual(res.stderr,b"")
            p.write_bytes(raw(complete()))
            res=subprocess.run([sys.executable,"-B",r.__file__,str(p),"0"],capture_output=True,timeout=10)
            self.assertEqual((res.returncode,res.stdout,res.stderr),(0,b"",b""))
        script=(ROOT/"scripts/kvm-test.sh").read_text()
        start=script.index("stack_fresh_started=$(benchmark_now)")
        guard=script.index("python3 -B scripts/kvm-first-apply-receipt.py",start)
        timing=script.index("benchmark_finish stack_fresh_apply",guard)
        probe=script.index("curl -fsS --max-time 5",timing)
        self.assertLess(start,guard);self.assertLess(guard,timing);self.assertLess(timing,probe)
        self.assertIn("2>/dev/null || apply_status=$?",script[start:guard])

    def test_fixed_debug_marker_sources_and_serial_path(self):
        files=("crates/ironcell-guestd/src/image_policy.rs","crates/ironcell-guestd/src/main.rs",
               "crates/ironcelld/src/api/workload_admission.rs","crates/ironcelld/src/api.rs")
        markers=[]
        for path in files:
            text=(ROOT/path).read_text()
            for match in re.finditer(r'b"IronCell (?:guest|host) admission failed at [a-z-]+\\n"',text):
                self.assertIn("#[cfg(debug_assertions)]",text[max(0,match.start()-1200):match.start()])
                markers.append(match[0])
        self.assertEqual(len(markers),17)
        self.assertEqual(len(set(markers)),17)
        vmm=(ROOT/"crates/ironcelld/src/vmm.rs").read_text()
        self.assertIn("console=ttyS0",vmm);self.assertIn('vm_dir.join("serial.log")',vmm)
        init=(ROOT/"scripts/build-guest.sh").read_text()
        self.assertIn("exec unshare --user",init)
        workflow=(ROOT/".github/workflows/kvm.yml").read_text()
        self.assertIn("/var/lib/ironcell/vms/*/*.log",workflow)

if __name__=="__main__":unittest.main()

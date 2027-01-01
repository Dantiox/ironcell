#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure fixture checks; no local kernel networking or KVM."""
import hashlib
import importlib.util
import io
from pathlib import Path
import struct
import subprocess
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("fixture",ROOT/"scripts/registry-acquisition-packet-fixture.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class PacketFixtureTest(unittest.TestCase):
    def test_exact_canonical_names_and_distinct_phases(self):
        for owner in ("echo","sibling"):
            tap,mac=m.identities(owner)
            digest=hashlib.sha256(("iso-"+owner).encode()).hexdigest()
            self.assertEqual(tap,"irtap-"+digest[:8])
            self.assertEqual(mac,"02:49:43:"+":".join(digest[i:i+2] for i in range(0,6,2)))
        self.assertNotEqual(m.TAP,m.SIBTAP)
        self.assertNotEqual(m.MAC,m.SIBMAC)
        self.assertFalse(m.BRIDGE_MAC.startswith("02:49:43:"))
        self.assertEqual(m.TAG,"ra_"+hashlib.sha256(b"iso-echo").hexdigest()[:16])
        self.assertEqual(m.FILES,("base.nft","identities.nft","closed.nft","physical.nft","open.nft","revoke.nft"))
    def test_exact_ipv4_and_ipv6_raw_frames(self):
        ipv4=m.raw_frame("ipv4");ipv6=m.raw_frame("ipv6")
        self.assertEqual(ipv4[:14],bytes.fromhex(m.BRIDGE_MAC.replace(":","")+m.MAC.replace(":","")+"0800"))
        self.assertEqual(ipv6[:14],ipv4[:12]+b"\x86\xdd")
        self.assertEqual(len(ipv4),54);self.assertEqual(len(ipv6),54)
        self.assertEqual(ipv4[23],6);self.assertEqual(ipv6[14]>>4,6)
        self.assertEqual(m.checksum(ipv4[14:34]),0)
        self.assertEqual(m.checksum(ipv4[26:34]+b"\x00\x06\x00\x14"+ipv4[34:]),0)
        self.assertEqual(struct.unpack("!H",ipv4[36:38])[0],443)
        wrong_mac=m.raw_frame("wrong-mac");wrong_source=m.raw_frame("wrong-source")
        self.assertNotEqual(wrong_mac[6:12],ipv4[6:12]);self.assertEqual(wrong_mac[14:],ipv4[14:])
        self.assertEqual(wrong_source[6:12],ipv4[6:12]);self.assertNotEqual(wrong_source[26:30],ipv4[26:30])
        self.assertEqual(m.checksum(wrong_source[14:34]),0)
        self.assertEqual(m.checksum(wrong_source[26:34]+b"\x00\x06\x00\x14"+wrong_source[34:]),0)
        with self.assertRaises(ValueError):m.raw_frame("arbitrary")
    def test_exact_physical_rule_counter_selector(self):
        def row(left,n):
            return {"rule":{"expr":[{"match":{"left":{"meta":{"key":"iifname"}},"op":"==","right":m.TAP}},
                                    {"match":{"left":left,"op":"!=","right":1}},{"counter":{"packets":n}},{"drop":None}]}}
        rows=[row({"meta":{"key":"iif"}},1),row({"payload":{"protocol":"ether","field":"saddr"}},2),
              row({"payload":{"protocol":"ip","field":"saddr"}},3),row({"payload":{"protocol":"ether","field":"type"}},4)]
        self.assertEqual(m.parse_physical_counts(rows),{"index":1,"mac":2,"source":3,"family":4})
        with self.assertRaises(ValueError):m.parse_physical_counts(rows[:-1])
        with self.assertRaises(ValueError):m.parse_physical_counts(rows+[rows[0]])

    def test_witness_rules_no_policy_widening(self):
        for mark in (91,92):
            raw=m.witness(mark).decode()
            self.assertIn("priority -1; policy accept",raw)
            self.assertIn("priority 1; policy accept",raw)
            self.assertEqual(raw.count(f"ct mark {mark} "),2)
            self.assertIn("ct mark set 99 counter name stale",raw)
            self.assertIn("ct direction original",raw)
            self.assertIn("ct direction reply",raw)
            self.assertIn("tcp sport 34343 tcp dport 443",raw)
            self.assertNotIn("counter accept",raw)
            self.assertNotIn("masquerade",raw)
            self.assertNotIn("dnat ip to",raw)
            self.assertIn("add chain inet acq_witness acq_nat_probe { type nat hook prerouting priority dstnat - 5; policy accept; }",raw)
            self.assertNotIn("add chain inet acq_witness dnat ",raw)
            dnat=m.dnat_witness_rules().decode().splitlines()
            self.assertEqual(len(dnat),2)
            self.assertTrue(all(x.startswith("add rule inet acq_witness acq_nat_probe ") for x in dnat))
            self.assertIn("counter name dnat_out dnat ip to "+m.ALLOWED+":443",dnat[0])
            self.assertIn("counter name dnat_in dnat ip to "+m.TARGET+":9000",dnat[1])
    def test_closed_stages_match_both_filters(self):
        pattern="|".join(m.STAGES)
        for path in (ROOT/"scripts/test-registry-acquisition-namespace.sh",ROOT/".github/workflows/build.yml"):
            self.assertIn("Registry acquisition packet fixture failed at ("+pattern+")",path.read_text())
        self.assertIn("renderer-invoke",m.STAGES)
        self.assertIn("renderer-output",m.STAGES)
        for name in ("base","identities","closed","physical"):
            self.assertIn("render-"+name,m.STAGES)
        for name in ("network-setup","witness","service-ready"):
            self.assertIn(name,m.STAGES)
        with self.assertRaises(ValueError):m.stage("raw-secret arbitrary")
    def test_partial_positive_receipt_is_not_denial(self):
        class Fake:
            def __init__(self,steps):self.steps=iter(steps)
            def recv(self,n):
                value=next(self.steps)
                if isinstance(value,Exception):raise value
                return value
        self.assertEqual(m.receive_exact(Fake([b"P",b"ONG"]),4),b"PONG")
        with self.assertRaises(ValueError):m.receive_exact(Fake([b"P",TimeoutError()]),4)
        with self.assertRaises(TimeoutError):m.receive_exact(Fake([TimeoutError()]),4)
        with self.assertRaises(ValueError):m.receive_exact(Fake([b""]),4)
    def test_hosted_only_wrapper_and_local_refusal(self):
        wrapper=ROOT/"scripts/test-registry-acquisition-namespace.sh"
        subprocess.run(["bash","-n",str(wrapper)],check=True)
        text=wrapper.read_text()
        self.assertIn("for phase in revoke expiry",text)
        self.assertIn("sudo -n unshare -n env -i",text)
        self.assertIn("cargo test -p ironcelld --locked --no-run",text)
        self.assertIn("GITHUB_EVENT_NAME:-",text)
        self.assertNotIn("sudo cargo",text)
        self.assertIn('wc -l < "$work/$phase.log"',text)
        for args in (["bash",str(wrapper)],["python3","-B",str(ROOT/"scripts/registry-acquisition-packet-fixture.py"),"/missing","revoke"],
                     ["python3","-B",str(ROOT/"scripts/registry-acquisition-packet-fixture.py"),"--probe","allowed"]):
            result=subprocess.run(args,env={"PATH":"/usr/bin:/bin"},capture_output=True,timeout=5)
            self.assertNotEqual(result.returncode,0)
            self.assertEqual(result.stdout,b"Registry acquisition packet fixture failed at preflight\n")
    def test_no_actual_network_or_manager_in_pure_test(self):
        src=(ROOT/"scripts/registry-acquisition-packet-fixture.py").read_text()
        self.assertIn('if phase=="revoke":\n            stage("revoke");apply(directory,"revoke.nft")',src)
        self.assertIn("time.sleep(9)",src)
        self.assertIn("final[2:]==baseline[2:]",src)
        self.assertIn("snapshots()==before_unrelated",src)
        self.assertIn("replacement index",src)

if __name__=="__main__":unittest.main()

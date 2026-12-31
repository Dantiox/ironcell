#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure local candidate contract tests. No browser, live network, guest or VMM."""
import importlib.util
import copy
import json
import re
from pathlib import Path
import os
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/kvm-cyberchef-readonly-candidate.sh"
spec = importlib.util.spec_from_file_location("cyberchef_http", ROOT / "scripts/kvm-cyberchef-http.py")
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)

class CyberChefCandidate(unittest.TestCase):
    def index(self, body):
        return b"<html><head><title>CyberChef</title>" + body + b"</head></html>"

    def test_exact_index_and_safe_referenced_assets(self):
        self.assertEqual(probe.index_asset(self.index(b'<script src="assets/chunk.js"></script><script defer src="main.js"></script>')), "/main.js")
        self.assertEqual(probe.index_asset(self.index(b'<script src="/assets/main-1234.js"></script>')), "/assets/main-1234.js")
        for path in ("https://evil.invalid/a.js","//evil.invalid/a.js","../x.js","assets/../../x.js",
                     "assets/%2e%2e/x.js","assets\\main.js","javascript:evil.js","x.js?q=1","x.js#part"):
            with self.assertRaises(ValueError,msg=path):
                probe.index_asset(self.index(f'<script src="{path}"></script>'.encode()))
        for body in (b"<title>Other</title><script src='main.js'></script>",
                     self.index(b"<base href='https://evil.invalid'><script src='main.js'></script>"),
                     b"a"*(probe.HTML_LIMIT+1)):
            with self.assertRaises(ValueError):
                probe.index_asset(body)

    def test_asset_content_and_bounds(self):
        probe.validate_asset("application/javascript", b"const x=1;"*120)
        for mime, data in [("text/html",b"x"*4096),("application/javascript",b"<html>"+b"x"*4096),
                           ("text/javascript",b" "*4096),("text/javascript",b"too short")]:
            with self.assertRaises(ValueError):
                probe.validate_asset(mime,data)

    def test_fixed_peer_no_redirect_proxy_or_unbounded_read(self):
        class Response:
            def __init__(self,status,ctype,body,length=None):
                self.status=status
                self.body=body
                self.values={"Content-Type":[ctype]}
                if length is not None:self.values["Content-Length"]=[str(length)]
                self.headers=self
            def get_all(self,k):return self.values.get(k)
            def getheader(self,k):return None
            def read(self,n):return self.body[:n]
        class Connection:
            def __init__(self,host,port,timeout):
                self.host=host;self.port=port
                self.owner.assertEqual((host,port),(probe.HOST,probe.PORT))
            def request(self,method,path,headers):
                self.owner.assertEqual((method,path),("GET","/main.js"))
                self.owner.assertEqual(headers["Accept-Encoding"],"identity")
            def getresponse(self):return self.response
            def close(self):pass
        Connection.owner=self
        with patch.object(probe.http.client,"HTTPConnection",Connection):
            Connection.response=Response(200,"application/javascript",b"x"*12,12)
            self.assertEqual(probe.get("/main.js",16),("application/javascript",b"x"*12))
            for response in (Response(302,"text/html",b""),
                             Response(200,"application/javascript",b"x"*17),
                             Response(200,"application/javascript",b"x"*12,17),
                             Response(200,"application/javascript",b"x"*4,12)):
                Connection.response=response
                with self.assertRaises(ValueError):probe.get("/main.js",16)

    def test_disposable_preflight_and_production_exclusion(self):
        result=subprocess.run(["bash",str(SCRIPT)],env={"PATH":os.environ["PATH"]},capture_output=True,text=True)
        self.assertNotEqual(result.returncode,0)
        self.assertEqual(result.stdout.strip(),"CyberChef readonly KVM acceptance failed at preflight")
        markers=("/guest/v1/debug/cyberchef-readonly","io.ironcell.kvm.cyberchef-readonly")
        verifier=(ROOT/"scripts/verify-guest-assets.py").read_text()
        for marker in markers:
            self.assertIn(marker,verifier)
            with tempfile.TemporaryDirectory() as work:
                temp=Path(work)
                binary=temp/"fixture"
                binary.write_text(marker)
                for out, extra in [("dist/guest",{}),("dist/guest-cyberchef-readonly-fixture",{"IRONCELL_KVM_CYBERCHEF_READONLY_BUILD":"fixture-v1"})]:
                    result=subprocess.run(["bash",str(ROOT/"scripts/build-guest.sh"),out,str(binary)],cwd=temp,
                        env=dict({"PATH":os.environ["PATH"]},**extra),capture_output=True)
                    self.assertNotEqual(result.returncode,0)
                    self.assertFalse((temp/"dist").exists())

    def test_registry_and_observer_predicates_fail_closed(self):
        text = SCRIPT.read_text()
        filters = re.findall(r"jq -e '(\.schema_version==8 and \(\.cells\|length==[13]\).*?)' \"\$state_file\"", text, re.S)
        self.assertEqual(len(filters),2)
        def run(predicate,value):
            return subprocess.run(["jq","-e",predicate],input=json.dumps(value),text=True,capture_output=True,timeout=5).returncode
        def forward(name,port,ip):
            return dict(host_port=port,container_port=8080,protocol="tcp",cell_name="iso-"+name,target_ip=ip,container_name=name,active=True)
        state=dict(schema_version=8,cells={"iso-cyberchef-ro":{"ip_address":"10.77.0.10"}},
                   containers={"cyberchef-ro":{"runtime_profile":"cyberchef_readonly_v1"}},
                   pending_deployments={},port_forwards=[forward("cyberchef-ro",23011,"10.77.0.10")])
        self.assertEqual(run(filters[0],state),0)
        mixed=copy.deepcopy(state)
        mixed["cells"].update({"iso-cyberchef-mixed-whoami":{"ip_address":"10.77.0.11"},
                              "iso-cyberchef-schema-volume":{"volume_owner":"cyberchef-schema-volume"}})
        mixed["containers"].update({"cyberchef-mixed-whoami":{"runtime_profile":"whoami_readonly_v1"},
                                   "cyberchef-schema-volume":{"runtime_profile":None}})
        mixed["port_forwards"].append(forward("cyberchef-mixed-whoami",23012,"10.77.0.11"))
        self.assertEqual(run(filters[1],mixed),0)
        for predicate, original in zip(filters,[state,mixed]):
            for changes in ({"container_name":"other"},{"target_ip":"10.77.0.99"},{"host_port":80},
                            {"protocol":"udp"},{"active":False}):
                wrong=copy.deepcopy(original);wrong["port_forwards"][0].update(changes)
                self.assertNotEqual(run(predicate,wrong),0,changes)
            wrong=copy.deepcopy(original);wrong["schema_version"]=7
            self.assertNotEqual(run(predicate,wrong),0)
        parser=ROOT/"scripts/verify-readonly-observer-receipt.py"
        self.assertIn('verify-readonly-observer-receipt.py "$status" cyberchef',text)
        proof=dict(verified=True,root_readonly=True,tmpfs_rw_nosuid_nodev_noexec=True,tmpfs_bytes=16777216,
                   tmpfs_mode="1777",no_unapproved_writable_mounts=True,uid_gid_101=True,zero_capabilities=True,
                   no_new_privileges=True,seccomp_filter=True,cgroup_readonly=True,pids_limit=512,write_probe_performed=False)
        def verify(value):
            return subprocess.run(["python3","-B",str(parser),"200","cyberchef"],input=json.dumps(value),text=True,capture_output=True,timeout=5).returncode
        self.assertEqual(verify(proof),0)
        for key in proof:
            bad=dict(proof);bad.pop(key)
            self.assertNotEqual(verify(bad),0,key)
        self.assertNotEqual(verify(dict(proof,tmpfs_bytes=1)),0)
        self.assertNotEqual(verify(dict(proof,write_probe_performed=True)),0)

    def test_eighth_candidate_workflow_independent_and_redacted(self):
        workflow=(ROOT/".github/workflows/kvm.yml").read_text()
        start=workflow.index("      - name: Build separate opt-in CyberChef")
        end=workflow.index("      - name: Summarize opted-in candidate acceptance",start)
        block=workflow[start:end]
        for marker in ("steps.kvm.outcome == 'success' && steps.timing_evidence.outcome == 'success'",
                       "kvm-cyberchef-readonly-observer", "python3 -B scripts/kvm-candidate-output.py cyberchef --",
                       "steps.cyberchef_fixture.outcome != 'success'"):
            self.assertIn(marker,block)
        self.assertEqual(sum("always()" in line and "inputs.cyberchef_readonly_candidate" in line for line in workflow.splitlines()),2)

if __name__=="__main__":
    unittest.main()

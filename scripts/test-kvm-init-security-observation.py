#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure offline contracts for hosted selected-init receipt client."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
SCRIPT=ROOT/"scripts/kvm-init-security-observation.py"
spec=importlib.util.spec_from_file_location("observation",SCRIPT)
fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)
TOKEN="ic_"+"a"*64
CREDENTIAL="12345678-1234-4234-8123-123456789abc"


def observation(name="cap-zero", nonroot=True):
    return {"name": name, "status": "observed", "reason": "init_process_observed",
            "observation": {"version":1,"configured_numeric_identity":"matches",
                            "guest_uid_nonzero":nonroot,"guest_gid_nonzero":nonroot,
                            "root_supplementary_group":False,"all_capability_sets_zero":nonroot,
                            "no_new_privileges":True,"seccomp_filter":True,"pids_limit_512":True}}


def raw(value):
    return json.dumps(value).encode()


class Contract(unittest.TestCase):
    def test_exact_positive_and_negative_facts(self):
        for mode, value in (("zero",observation()),("zero-restarted",observation()),("bind",observation("cap-bind",False))):
            fixture.verify_receipt(mode,200,raw(value))
            value["observation"]["root_supplementary_group"]=True
            fixture.verify_receipt(mode,200,raw(value))
            for key in fixture.FIELDS:
                wrong=copy.deepcopy(value);wrong["observation"].pop(key)
                with self.assertRaises(fixture.FixtureError):fixture.verify_receipt(mode,200,raw(wrong))
            for key,bad in (("version",True),("configured_numeric_identity","not_numeric"),
                            ("guest_uid_nonzero",1),("guest_gid_nonzero","true"),("root_supplementary_group",0),
                            ("all_capability_sets_zero",mode=="bind"),("no_new_privileges",False),
                            ("seccomp_filter",False),("pids_limit_512",False)):
                wrong=copy.deepcopy(value);wrong["observation"][key]=bad
                with self.assertRaises(fixture.FixtureError):fixture.verify_receipt(mode,200,raw(wrong))
            wrong=copy.deepcopy(value);wrong["observation"]["pid"]=123
            with self.assertRaises(fixture.FixtureError):fixture.verify_receipt(mode,200,raw(wrong))
            wrong=copy.deepcopy(value);wrong["address"]="private"
            with self.assertRaises(fixture.FixtureError):fixture.verify_receipt(mode,200,raw(wrong))

    def test_stopped_missing_and_closed_unknown(self):
        stopped={"name":"cap-zero","status":"unknown","reason":"workload_not_running","observation":None}
        fixture.verify_receipt("zero-stopped",200,raw(stopped))
        fixture.verify_receipt("zero-missing",404,raw({"error":"container not found","request_id":"fixture"}))
        for reason in fixture.UNKNOWN_REASONS:
            unknown=dict(stopped,reason=reason)
            with self.assertRaisesRegex(fixture.FixtureError,"^unknown_"+reason+"$"):
                fixture.verify_receipt("zero",200,raw(unknown))
        for bad in (dict(stopped,observation=observation()["observation"]),
                    dict(stopped,reason="untrusted private string"),dict(stopped,name="wrong")):
            with self.assertRaises(fixture.FixtureError):fixture.verify_receipt("zero-stopped",200,raw(bad))
        with self.assertRaises(fixture.FixtureError):fixture.verify_receipt("zero-missing",200,raw(stopped))
        with self.assertRaises(fixture.FixtureError):fixture.verify_receipt("zero",200,b'{"name":"cap-zero","name":"cap-zero"}')
        with self.assertRaises(fixture.FixtureError):fixture.verify_receipt("zero",200,b"x"*(fixture.LIMIT+1))

    def test_exact_viewer_auth_state_and_revoke_on_success_and_failure(self):
        for status,body,mutate in ((200,raw(observation()),False),
                                   (200,raw(observation()),True),
                                   (403,b"private",False),(200,b"malformed secret",False)):
            calls=[]
            def cli(*args):
                calls.append(args)
                if args[:2]==("token","issue"):
                    return {"credential":{"id":CREDENTIAL,"role":"viewer"},"token":TOKEN}
                return {"id":CREDENTIAL,"revoked":True}
            def get(name,token=None):
                calls.append(("GET",name,token is not None))
                return (401,b"") if token is None else (status,body)
            digests=iter([b"unchanged",b"changed" if mutate else b"unchanged"])
            if status==200 and body.startswith(b"{") and not mutate:
                fixture.run("zero",call=cli,get=get,digest=lambda:next(digests))
            else:
                with self.assertRaises(Exception):fixture.run("zero",call=cli,get=get,digest=lambda:next(digests))
            self.assertEqual(calls,[("token","issue","--label","kvm-init-security","--role","viewer","--ttl-seconds","120"),
                                    ("GET","cap-zero",False),("GET","cap-zero",True),
                                    ("token","revoke",CREDENTIAL)])
            self.assertNotIn(TOKEN,str(calls))

    def test_bounded_transport_cache_control_and_auth_headers(self):
        class Reply:
            status=200
            body=raw(observation())
            headers=[("Cache-Control","no-store"),("Content-Type","application/json")]
            def getheaders(self): return self.headers
            def getheader(self,key,default): return dict(self.headers).get(key,default)
            def read(self,limit): return self.body[:limit]
        class Connection:
            calls=[]
            reply=Reply()
            def __init__(self,address,timeout): self.calls.append((address,timeout))
            def request(self,method,path,headers): self.calls.append((method,path,headers))
            def getresponse(self): return self.reply
            def close(self): pass
        with patch.object(fixture,"UnixConnection",Connection):
            self.assertEqual(fixture.request("cap-zero",TOKEN),(200,Reply.body))
            self.assertEqual(Connection.calls[-1][1],"/v1/containers/cap-zero/security")
            self.assertEqual(Connection.calls[-1][2]["Authorization"],"Bearer "+TOKEN)
            fixture.request("cap-zero")
            self.assertNotIn("Authorization",Connection.calls[-1][2])
            for headers in ([("Content-Type","application/json")],
                            [("Cache-Control","no-store"),("Cache-Control","public"),("Content-Type","application/json")]):
                Connection.reply.headers=headers
                with self.assertRaisesRegex(fixture.FixtureError,"headers"):
                    fixture.request("cap-zero",TOKEN)
            Connection.reply.headers=Reply.headers
            Connection.reply.body=b"x"*(fixture.LIMIT+1)
            with self.assertRaises(fixture.FixtureError):fixture.request("cap-zero",TOKEN)
            with self.assertRaises(fixture.FixtureError):fixture.request("arbitrary",TOKEN)

    def test_off_runner_no_runtime_and_lifecycle_order(self):
        result=subprocess.run(["python3","-B",str(SCRIPT),"zero"],env={"PATH":os.environ["PATH"]},
                              capture_output=True,text=True,timeout=5)
        self.assertNotEqual(result.returncode,0)
        self.assertEqual(result.stdout.strip(),"Init security KVM acceptance failed at preflight preflight")
        self.assertEqual(result.stderr,"")
        shell=(ROOT/"scripts/kvm-test.sh").read_text()
        start=shell.index("cap_probe 18100\n# The fixed command")
        end=shell.index("ctl cell delete iso-cap-zero",start)
        block=shell[start:end]
        ordered=['observation.py zero\n','ctl cell stop iso-cap-zero','observation.py zero-stopped',
                 'ctl cell start iso-cap-zero','observation.py zero-restarted','ctl container delete cap-zero',
                 'observation.py zero-missing','observation.py bind','ctl container delete cap-bind']
        positions=[block.index(marker) for marker in ordered]
        self.assertEqual(positions,sorted(positions))
        self.assertIn('exec /bin/busybox httpd -f',shell)
        self.assertGreaterEqual(block.count("cap_direct_probe iso-cap-zero 18100"),3)
        self.assertGreaterEqual(block.count("cap_direct_probe iso-cap-bind 18101"),2)
        self.assertNotIn("benchmark_",block)
        self.assertIn("scripts/test-kvm-init-security-observation.py",(ROOT/".github/workflows/kvm.yml").read_text())


if __name__=="__main__": unittest.main()

#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure mocks and temporary local bytes: never fetch, sudo, unshare or boot."""
from contextlib import ExitStack, redirect_stdout, redirect_stderr
from email.message import Message
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import urllib.error

spec=importlib.util.spec_from_file_location("stage",Path(__file__).with_name("ci-memos-runtime-stage.py"))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)


class Reply(io.BytesIO):
    def __init__(self,data,headers=None):
        super().__init__(data);self.status=200;self.headers=Message()
        for key,value in headers or [("Content-Length",str(len(data)))]:
            self.headers[key]=value


class Client:
    def __init__(self,routes):
        self.routes=routes;self.requests=[]
    def open(self,request,timeout):
        self.requests.append((request,timeout))
        result=self.routes[request.full_url]
        if isinstance(result,Exception):raise result
        return result


def redirection(url):
    headers=Message();headers["Location"]=url
    return urllib.error.HTTPError("https://github.com",302,"",headers,io.BytesIO(b""))


class Stage(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        (self.root/"dist").mkdir(mode=0o700)
        self.temp=self.root/"runner";self.temp.mkdir(mode=0o700)
        self.raws={"cloud-hypervisor":b"synthetic pinned VMM","ch-remote":b"synthetic remote"}
        self.pins={name:hashlib.sha256(raw).hexdigest() for name,raw in self.raws.items()}
        self.write_pins()

    def write_pins(self):
        (self.root/"Containerfile").write_text("ARG CH_VERSION=v55.0\n"+
            "".join("ARG "+m.FIELDS[name]+"="+digest+"\n" for name,digest in self.pins.items()))

    def env(self):
        sha="a"*40
        return {**m.P.spent.HOSTED,**dict.fromkeys(m.P.spent.COMPETITORS,"false"),
                 "MEMOS_RUNTIME_ONLY":"true","MEMOS_SEED_PREREQUISITE_ONLY":"false",
                 "MEMOS_EXPECTED_BUILDER_ID":"sha256:"+"b"*64,
                 "GITHUB_WORKSPACE":str(m.ROOT),"RUNNER_TEMP":str(self.temp),
                 "GITHUB_SHA":sha,"EXPECTED_MEMOS_SOURCE":sha,"GITHUB_WORKFLOW_SHA":sha,"GITHUB_RUN_ID":"12",
                 **dict.fromkeys(m.C.DIGEST_INPUTS,"c"*64)}

    def test_exact_published_source_pins(self):
        self.assertEqual(m.source_pins(m.ROOT),{"version":"v55.0",
            "sha256":"ce7133bf535ed5a4e2a63ea1f26025445a5b1241f73ddfb81ff2fbcb2e803a59",
            "remote_sha256":"2a77651c6a628a5a0edf9ec07b79a2996104577662489ec670ae65511f17ba69"})
        with patch.object(m,"PINS",self.pins):
            self.assertEqual(m.source_pins(self.root)["version"],"v55.0")
            for bad in ("ARG CH_VERSION=v55.0\n","ARG CH_SHA256="+"0"*64+"\n"):
                original=(self.root/"Containerfile").read_text()
                (self.root/"Containerfile").write_text(original+bad)
                with self.assertRaises(ValueError):m.source_pins(self.root)
                (self.root/"Containerfile").write_text(original)

    def test_exact_bounded_stage_fresh_single_link_readback(self):
        client=Client({m.RELEASE_URL+name+"-static":Reply(raw) for name,raw in self.raws.items()})
        with patch.object(m,"PINS",self.pins):
            result=m.stage_vmm(self.root,client)
            self.assertEqual(result["sha256"],self.pins["cloud-hypervisor"])
            self.assertEqual(len(client.requests),2)
            for request,timeout in client.requests:
                self.assertIsNone(request.get_header("Authorization"));self.assertEqual(timeout,15)
            for name,raw in self.raws.items():
                path=self.root/"dist/bin"/name
                self.assertEqual(path.read_bytes(),raw)
                self.assertEqual(path.stat().st_nlink,1)
                self.assertEqual(path.stat().st_mode&0o777,0o700)
            with self.assertRaises(FileExistsError):m.stage_vmm(self.root,client)
            self.assertEqual(len(client.requests),2)

    def test_corrupt_blob_fails_closed_without_reuse(self):
        client=Client({m.RELEASE_URL+"cloud-hypervisor-static":Reply(b"wrong")})
        with patch.object(m,"PINS",self.pins):
            with self.assertRaises(ValueError):m.stage_vmm(self.root,client)
            self.assertEqual((self.root/"dist/bin/cloud-hypervisor").stat().st_mode&0o777,0o600)
            with self.assertRaises(FileExistsError):m.stage_vmm(self.root,client)
        self.assertEqual(len(client.requests),1)

    def test_one_exact_https_redirect_and_no_auth_or_fallback(self):
        start=m.RELEASE_URL+"cloud-hypervisor-static"
        dest="https://"+m.CDN+"/fixed?mock=1"
        client=Client({start:redirection(dest),dest:Reply(b"x")})
        with m.response(client,"cloud-hypervisor") as reply:self.assertEqual(reply.read(),b"x")
        self.assertEqual([x.full_url for x,_ in client.requests],[start,dest])
        self.assertTrue(all(x.get_header("Authorization") is None for x,_ in client.requests))
        for bad in ("http://"+m.CDN+"/x","https://evil.invalid/x","https://"+m.CDN+"@evil.invalid/x",
                    "https://"+m.CDN+"/x#fragment"):
            client=Client({start:redirection(bad)})
            with self.assertRaises(ValueError):m.response(client,"cloud-hypervisor")
            self.assertEqual(len(client.requests),1)
        client=Client({start:redirection(dest),dest:redirection(dest)})
        with self.assertRaises(urllib.error.HTTPError):m.response(client,"cloud-hypervisor")
        self.assertEqual(len(client.requests),2)

    def test_hosted_exact_source_and_closed_phase_paths(self):
        env=self.env()
        for phase in (False,True):
            paths=m.STOCK_PATHS|(m.BIN_PATHS if phase else set())
            status=b"\n".join(sorted(paths))+b"\n"
            with patch.object(m.subprocess,"check_output",side_effect=[b"a"*40+b"\n",status]):
                self.assertEqual(m.hosted(env,phase),("a"*40,"12",self.temp))
            with patch.object(m.subprocess,"check_output",side_effect=[b"a"*40+b"\n",status+b"?? other\n"]):
                with self.assertRaises(ValueError):m.hosted(env,phase)
        for override in ({"MEMOS_RUNTIME_ONLY":"false"},{"MEMOS_SEED_PREREQUISITE_ONLY":"true"},
                         {"GITHUB_RUN_ATTEMPT":"2"},{"VIKUNJA_ONLY":"true"}):
            with patch.object(m.subprocess,"check_output") as git,self.assertRaises(ValueError):
                m.hosted({**env,**override},False)
            git.assert_not_called()

    def test_launch_calls_single_gate_only_after_all_checks_mocked(self):
        env=self.env()
        with patch.object(m.C,"outer_namespace",return_value="net:[12]"),patch.object(
                m.C,"runtime_command_plan",return_value=("fixed","argv")) as plan,patch.object(
                m,"runner_receipt_contract") as receipt,patch.object(m.P,"check_fixture_binary") as fixture,patch.object(
                m.D.H,"vmm_pins",return_value={"pin":1}),patch.object(m,"source_pins",return_value={"pin":1}),patch.object(
                Path,"is_char_device",return_value=True),patch.object(m.resource,"setrlimit"),patch.object(
                m.GATE,"run",return_value=0) as gate:
            self.assertEqual(m.launch("a"*40,"12",self.temp,env),0)
            receipt.assert_called_once();fixture.assert_called_once()
            self.assertEqual(plan.call_args.args[0]["MEMOS_OUTER_NETNS"],"net:[12]")
            gate.assert_called_once_with("memos-object-binding",("fixed","argv"))
            with self.assertRaises(ValueError):m.launch("a"*40,"12",self.temp,{**env,"MEMOS_OUTER_NETNS":"net:[12]"})
            self.assertEqual(gate.call_count,1)
        with patch.object(m.C,"outer_namespace",return_value="net:[12]"),patch.object(
                m,"runner_receipt_contract",side_effect=ValueError("test")),patch.object(m.GATE,"run") as gate:
            with self.assertRaises(ValueError):m.launch("a"*40,"12",self.temp,env)
            gate.assert_not_called()

    def test_closed_runner_phase_failure_diagnostics_and_gate_once(self):
        env=self.env()
        patches={
            "host-source":(m,"hosted",("a"*40,"12",self.temp)),
            "outer-namespace":(m.C,"outer_namespace","net:[12]"),
            "handoff":(m.C,"runtime_handoff",{**env,"MEMOS_OUTER_NETNS":"net:[12]"}),
            "receipts":(m,"runner_receipt_contract",None),
            "fixture":(m.P,"check_fixture_binary",None),
            "vmm":(m.D.H,"vmm_pins",{"pin":1}),
            "devices":(Path,"is_char_device",True),
            "command-boundary":(m.C,"runtime_command_plan",("fixed","argv")),
            "gate":(m.GATE,"run",0),
        }
        self.assertEqual(tuple(patches),m.LAUNCH_STAGES)
        fixed_success="Memos object-binding fixture passed"
        for failing in (*m.LAUNCH_STAGES,None):
            with self.subTest(failing=failing),ExitStack() as stack:
                stack.enter_context(patch.object(sys,"argv",[m.__file__,"--launch"]))
                stack.enter_context(patch.dict(os.environ,env,clear=True))
                stack.enter_context(patch.object(m.os,"umask"))
                stack.enter_context(patch.object(m.resource,"setrlimit"))
                stack.enter_context(patch.object(m,"source_pins",return_value={"pin":1}))
                mocks={}
                for phase,(obj,key,value) in patches.items():
                    if phase==failing:
                        # Gate refusals must fail even when the child exit
                        # marker reader returns normally with status one.
                        mock=patch.object(obj,key,return_value=1) if phase=="gate" else patch.object(
                            obj,key,side_effect=ValueError("private synthetic exception"))
                    elif phase=="gate":
                        def success(*_):print(fixed_success);return 0
                        mock=patch.object(obj,key,side_effect=success)
                    else:mock=patch.object(obj,key,return_value=value)
                    mocks[phase]=stack.enter_context(mock)
                output=io.StringIO();errors=io.StringIO()
                with redirect_stdout(output),redirect_stderr(errors):
                    self.assertEqual(m.entrypoint(),int(failing is not None))
                if failing:
                    self.assertEqual(errors.getvalue(),"Fixed Memos runtime launcher refused at "+failing+"\n")
                    self.assertEqual(output.getvalue(),"")
                    if failing!="gate":mocks["gate"].assert_not_called()
                    else:mocks["gate"].assert_called_once()
                else:
                    self.assertEqual(errors.getvalue(),"")
                    self.assertEqual(output.getvalue(),fixed_success+"\n")
                    mocks["gate"].assert_called_once()
        with patch.object(m,"LAUNCH_STAGE","unknown private"),patch.object(
                m,"main",side_effect=RuntimeError("private")),redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(m.entrypoint(),1)
            self.assertEqual(errors.getvalue(),"Fixed Memos runtime stage refused\n")

    def test_direct_local_cli_refuses_all_stages(self):
        for mode in ("--stage-fixture","--stage-vmm","--launch"):
            result=subprocess.run([sys.executable,"-B",m.__file__,mode],env={"PATH":"/usr/bin:/bin"},
                                  capture_output=True,timeout=10)
            self.assertNotEqual(result.returncode,0)
            self.assertEqual(result.stdout,b"")
            self.assertEqual(result.stderr,b"Fixed Memos runtime launcher refused at host-source\n"
                             if mode=="--launch" else b"Fixed Memos runtime stage refused\n")


if __name__=="__main__":
    unittest.main()

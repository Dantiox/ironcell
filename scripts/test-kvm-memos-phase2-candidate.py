#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Offline synthetic app and mode-closure contracts; no HTTP listener or KVM."""
import base64
import copy
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
SCRIPT=ROOT/"scripts/kvm-memos-phase2-candidate.sh"
spec=importlib.util.spec_from_file_location("app", ROOT/"scripts/kvm-memos-phase2-app.py")
app=importlib.util.module_from_spec(spec);spec.loader.exec_module(app)


class Fake:
    def __init__(self):
        self.token=None
        self.user=None
        self.password=None
        self.settings={"name":"instance/settings/GENERAL","generalSetting":{"disallowUserRegistration":False,"additionalStyle":"keep"}}
        self.memo=None
        self.attachment=None
        self.blob=None
        self.signins=0
        self.denials=0
        self.corrupt=False

    def request(self, method,path,body=None,*,auth=False,status=200,raw=False):
        if auth: assert self.token == "synthetic-token-012345"
        if path=="/api/instance/profile":
            assert method=="GET" and not auth
            return dict(version="26.11.3",needsSetup=self.user is None,demo=False,accessMode="INSTANCE_ACCESS_MODE_PRIVATE")
        if path=="/api/users" and method=="POST":
            assert not auth and set(body)=={"username","password"}
            if self.user:
                assert status==403 and self.settings["generalSetting"]["disallowUserRegistration"]
                assert body["username"]!=self.user["username"]
                self.denials+=1
                return None
            self.password=body["password"]
            self.user=dict(name="users/"+body["username"],username=body["username"],role="ADMIN")
            return copy.deepcopy(self.user)
        if path=="/api/users":
            assert auth and method=="GET"
            return {"users":[copy.deepcopy(self.user)],"nextPageToken":""}
        if path=="/api/auth/signin":
            assert self.token is None and not auth and method=="POST"
            assert body=={"passwordCredentials":{"username":self.user["username"],"password":self.password}}
            self.signins+=1
            return {"user":copy.deepcopy(self.user),"accessToken":"synthetic-token-012345"}
        if path=="/api/auth/me": return {"user":copy.deepcopy(self.user)}
        if path==app.GENERAL:
            assert auth
            if method=="PATCH":
                assert body=={"name":"instance/settings/GENERAL","generalSetting":{"disallowUserRegistration":True,"additionalStyle":"keep"}}
                self.settings=copy.deepcopy(body)
            return copy.deepcopy(self.settings)
        if path==app.STORAGE:
            return dict(name="instance/settings/STORAGE",storageSetting={"defaultStorageId":"local","storages":[{"id":"local","type":"LOCAL"}]})
        if path=="/api/memos" and method=="POST":
            assert auth and body["visibility"]=="PRIVATE" and self.memo is None
            self.memo=dict(**body,name="memos/proof",creator=self.user["name"],attachments=[])
            return copy.deepcopy(self.memo)
        if path=="/api/attachments" and method=="POST":
            assert self.attachment is None and auth
            self.blob=base64.b64decode(body["content"],validate=True)
            self.attachment=dict(name="attachments/proof",creator=self.user["name"],memo=body["memo"],
                                 filename=body["filename"],type=body["type"],size=str(len(self.blob)),externalLink="")
            self.memo["attachments"]=[self.attachment]
            receipt=copy.deepcopy(self.attachment);receipt.pop("memo");return receipt
        if path=="/api/memos/proof":
            if not auth: assert status==401;return None
            return copy.deepcopy(self.memo)
        if path=="/api/attachments/proof": return copy.deepcopy(self.attachment)
        if path=="/file/attachments/proof":
            assert raw
            if not auth: assert status==401;return b""
            return b"corrupt" if self.corrupt else self.blob
        raise AssertionError("unexpected route")


class Contract(unittest.TestCase):
    def test_exact_application_sequence_and_fresh_auth(self):
        client=Fake()
        state=app.initialize(client)
        self.assertEqual(client.signins,1)
        self.assertEqual(client.denials,1)
        for _ in range(2): app.verify(client,state)
        self.assertEqual(client.signins,3)
        self.assertEqual(client.denials,3)
        client.corrupt=True
        with self.assertRaises(ValueError): app.verify(client,state)

    def test_private_memo_metadata_and_signup_required(self):
        client=Fake();state=app.initialize(client)
        client.memo["visibility"]="PUBLIC"
        with self.assertRaises(ValueError): app.verify(client,state)
        client.memo["visibility"]="PRIVATE"
        client.settings["generalSetting"]["disallowUserRegistration"]=False
        with self.assertRaises(ValueError): app.verify(client,state)

    def test_attachment_identity_is_strict(self):
        client=Fake();state=app.initialize(client)
        for field,bad in (("memo","memos/other"),("creator","users/other"),("size",48),("externalLink","https://example.invalid"),("name","attachments/other")):
            receipt=dict(client.attachment,**{field:bad})
            with self.assertRaises(ValueError):app.attachment_receipt(receipt,state)
        absent=dict(client.attachment);absent.pop("memo")
        app.attachment_receipt(absent,state,created=True)
        with self.assertRaises(ValueError):app.attachment_receipt(absent,state)
        with self.assertRaises(ValueError):app.attachment_receipt(dict(absent,memo="memos/other"),state,created=True)

    def test_state_only_owner_private_file_no_token(self):
        state=app.initialize(Fake())
        with tempfile.TemporaryDirectory() as work:
            p=Path(work)/"state"
            app.save(p,state)
            self.assertEqual(p.stat().st_mode & 0o777,0o600)
            self.assertNotIn("accessToken",p.read_text())
            self.assertEqual(app.load(p),state)
            with self.assertRaises(FileExistsError):app.save(p,state)
            p.chmod(0o644)
            with self.assertRaises(ValueError):app.load(p)
            link=Path(work)/"link";link.symlink_to(p)
            with self.assertRaises(OSError):app.load(link)

    def test_closed_address_and_off_runner(self):
        for addr in ("127.0.0.1","10.77.0.1","10.77.0.255","10.77.0.2:1","example.com"):
            with self.assertRaises(ValueError):app.Client(addr)
        self.assertEqual(app.Client("10.77.0.2").address,"10.77.0.2")
        result=subprocess.run(["bash",str(SCRIPT)],env={"PATH":os.environ["PATH"]},capture_output=True,timeout=5,text=True)
        self.assertNotEqual(result.returncode,0)
        self.assertEqual(result.stdout.strip(),"Memos private phase-two KVM acceptance failed at preflight")
        result=subprocess.run(["python3","-B",str(ROOT/"scripts/kvm-memos-phase2-app.py"),"initialize","10.77.0.2","/tmp/not-created"],env={"PATH":os.environ["PATH"]},capture_output=True,timeout=5)
        self.assertNotEqual(result.returncode,0);self.assertEqual(result.stdout+result.stderr,b"")

    def test_transport_refuses_redirect_oversize_and_duplicate(self):
        class Reply:
            status=200
            body=b'{"ok":true}'
            def read(self,limit): return self.body[:limit]
            def getheader(self,*args): return "application/json"
        class Connection:
            calls=[]
            reply=Reply()
            def __init__(self,address,port,timeout):
                self.calls.append((address,port,timeout))
            def request(self,method,path,body,headers):
                self.calls.append((method,path,body,headers))
            def getresponse(self): return self.reply
            def close(self): pass
        client=app.Client("10.77.0.2")
        client.token="synthetic-token-012345"
        with patch.object(app.http.client,"HTTPConnection",Connection):
            self.assertEqual(client.request("GET","/api/auth/me",auth=True),{"ok":True})
            self.assertEqual(Connection.calls[-1][3]["Authorization"],"Bearer synthetic-token-012345")
            self.assertEqual(Connection.calls[0],("10.77.0.2",5230,10))
            client.request("GET","/api/instance/profile")
            self.assertNotIn("Authorization",Connection.calls[-1][3])
            self.assertNotIn("Cookie",Connection.calls[-1][3])
            for status,body in ((302,b""),(200,b"x"*(app.MAX+1)),(200,b'{"ok":true,"ok":false}')):
                Connection.reply.status=status;Connection.reply.body=body
                with self.assertRaises((ValueError,TypeError)):client.request("GET","/api/auth/me",auth=True)
            with self.assertRaises(ValueError):client.request("GET","/api/../../host?token=x",auth=True)

    def test_actual_catalog_only_fresh_deployment_and_retained_denial_oracles(self):
        import json
        source=SCRIPT.read_text()
        self.assertNotIn('plan_apply "$request" true',source)
        self.assertEqual(source.count('plan_apply "$request" false'),1)
        self.assertIn('catalog_body=\'{"name":"memos-phase2","trusted_host_access_acknowledged":true}\'',source)
        self.assertIn('catalog_unacknowledged=\'{"name":"memos-phase2","trusted_host_access_acknowledged":false}\'',source)
        self.assertEqual(source.count('api POST /v1/catalog/memos/plan '),3)
        self.assertEqual(source.count('api POST /v1/catalog/memos/apply '),4)
        self.assertEqual(source.count('= 409'),2)
        self.assertGreaterEqual(source.count('assert_fresh_catalog_state'),5)
        self.assertLess(source.index("stage='fresh catalog preview and acknowledgement'"),source.index("stage='checked catalog nonroot volume deployment'"))
        self.assertLess(source.index("stage='retained owner catalog denial'"),source.index('plan_apply "$request" false'))
        # Exercise the actual inline jq strict receipt predicates, not a
        # duplicated Python approximation. Wrong identity/port/plan must fail.
        def predicate(file, cell_arg):
            prefix = 'jq -e --arg cell "$private_cell" ' if cell_arg else 'jq -e '
            suffix = ' "$work/' + file + '" >/dev/null'
            block = source.split(suffix, 1)[0].rsplit(prefix, 1)[1]
            return block.strip("'")
        def run(file, cell_arg, value):
            args=["jq","-e"]
            if cell_arg: args.extend(["--arg","cell","iso-memos-phase2"])
            args.append(predicate(file,cell_arg))
            return subprocess.run(args,input=json.dumps(value),text=True,capture_output=True,timeout=5).returncode
        entry=dict(entry=1,name="memos-phase2",action="create",creates_cell=True,proposed_cell="iso-memos-phase2",
                   registered_cell=None,registered_state=None,pending_cell=None)
        plan=dict(mode="live_registered_preview",maintenance_enabled=False,persistence_healthy=True,live_guest_checked=False,
                  entries=[entry],plan_digest="a"*64)
        self.assertEqual(run("catalog-plan.json",True,plan),0)
        for key,bad in (("action","match"),("creates_cell",False),("proposed_cell","iso-other"),("registered_cell","other"),("name","other")):
            wrong=copy.deepcopy(plan);wrong["entries"][0][key]=bad
            self.assertNotEqual(run("catalog-plan.json",True,wrong),0)
        wrong=copy.deepcopy(plan);wrong["plan_digest"]="invalid"
        self.assertNotEqual(run("catalog-plan.json",True,wrong),0)
        apply=dict(mode="checked_registered_apply",complete=True,live_guest_checked=False,
                   entries=[dict(entry=1,name="memos-phase2",action="created",registered_cell="iso-memos-phase2",
                                 registered_state="running",pending_cell=None,failure_status=None)])
        self.assertEqual(run("catalog-apply.json",True,apply),0)
        for key,bad in (("action","matched"),("registered_cell","iso-other"),("registered_state","stopped"),("failure_status",409)):
            wrong=copy.deepcopy(apply);wrong["entries"][0][key]=bad
            self.assertNotEqual(run("catalog-apply.json",True,wrong),0)
        descriptor=dict(mode="live_registered_preview",maintenance_enabled=False,persistence_healthy=True,live_guest_checked=False,
                        entries=[dict(name="memos-phase2",action="match",registered_cell="iso-memos-phase2",registered_state="running",
                                      reason="recorded request digest matches; runtime not checked")])
        self.assertEqual(run("catalog-descriptor.json",True,descriptor),0)
        wrong=copy.deepcopy(descriptor);wrong["entries"][0]["action"]="conflict"
        self.assertNotEqual(run("catalog-descriptor.json",True,wrong),0)
        retained=dict(mode="live_registered_preview",maintenance_enabled=False,persistence_healthy=True,live_guest_checked=False,
                      entries=[dict(name="memos-phase2",action="conflict",reason="catalog requires a fresh isolated cell; retained data recovery is manual")])
        self.assertEqual(run("catalog-retained.json",False,retained),0)
        self.assertNotEqual(run("catalog-retained.json",False,dict(retained,plan_digest="a"*64)),0)
        wrong=copy.deepcopy(retained);wrong["entries"][0]["reason"]="unrelated conflict"
        self.assertNotEqual(run("catalog-retained.json",False,wrong),0)

    def test_shell_lifecycle_and_closed_workflow(self):
        s=SCRIPT.read_text()
        self.assertEqual(s.count('scripts/kvm-memos-phase2-app.py verify'),2)
        self.assertLess(s.index('scripts/kvm-memos-phase2-app.py initialize'),s.index('ctl cell stop'))
        self.assertLess(s.index('ctl cell start'),s.index('scripts/kvm-memos-phase2-app.py verify'))
        self.assertLess(s.index('plan_apply "$request" false'),s.rindex('scripts/kvm-memos-phase2-app.py verify'))
        self.assertGreaterEqual(s.count('direct_denied\n'),4)
        self.assertIn('memos-phase2\\0data',s)
        self.assertIn('no_publication',s)
        workflow=(ROOT/".github/workflows/kvm.yml").read_text()
        self.assertTrue(all('inputs.memos_phase2_candidate' in line for line in workflow.splitlines() if 'OTHER_CANDIDATE:' in line or 'always() && !(' in line))
        self.assertIn('scripts/kvm-candidate-output.py memos-phase2 --',workflow)
        ordinary=workflow.split("      - name: Boot microVMs and test workloads",1)[1].split("      - name: Validate KVM timing evidence independently",1)[0]
        self.assertIn('IRONCELL_KVM_MEMOS_PHASE_TWO_ACCEPTANCE="$IRONCELL_KVM_MEMOS_PHASE_TWO_ACCEPTANCE"',ordinary)
        normal=(ROOT/"scripts/kvm-test.sh").read_text()
        self.assertIn('memos_phase2_candidate="${IRONCELL_KVM_MEMOS_PHASE_TWO_ACCEPTANCE:-}"',normal)
        self.assertIn('if [[ "$memos_phase2_candidate" == memos-phase2-v1 ||',normal)

        gate=(ROOT/"scripts/kvm-candidate-output.py").read_text()
        label=re.search(r"'memos-phase2': \('[^']+', '([^']+)'\)",gate).group(1)
        for phase in ["preflight",*re.findall(r"^stage='([^']+)'",s,re.M)]:
            self.assertIsNotNone(re.fullmatch(label,"Memos private phase-two KVM acceptance failed at "+phase))
        subprocess.run(["bash","-n",str(SCRIPT)],check=True)

if __name__=="__main__":unittest.main()

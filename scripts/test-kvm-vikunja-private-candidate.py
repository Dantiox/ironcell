"""Pure held Vikunja candidate tests; no HTTP/network/guest."""
import copy
import importlib.util
import tempfile
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location("app",Path(__file__).with_name("kvm-vikunja-private-app.py"))
a=importlib.util.module_from_spec(spec);spec.loader.exec_module(a)
P=a.PREFIX
class Fake:
    def __init__(self):
        self.token=None;self.register=True;self.who=None;self.project=None;self.task=None;self.attach=None;self.blob=None;self.logins=0
        self.corrupt=False;self.denials=0
    def request(self,method,path,body=None,*,auth=False,status=200,raw=False,attachment=None):
        assert a.path_allowed(method,path)
        if auth:assert self.token=="synthetic-token-0123456789"
        if path=="/health":return b"OK"
        if path==P+"/info":
            return {"version":"v2.9.1","demo_mode_enabled":False,"link_sharing_enabled":False,
                    "task_attachments_enabled":True,"auth":{"local":{"enabled":True,"registration_enabled":self.register}}}
        if path==P+"/register":
            if not self.register:assert status==404;self.denials+=1;return None
            assert self.who is None and set(body)=={"username","password","email"}
            self.who={"id":1,"username":body["username"]};self.password=body["password"];return copy.deepcopy(self.who)
        if path==P+"/login":
            assert self.token is None and body=={"username":self.who["username"],"password":self.password}
            self.logins+=1;return {"token":"synthetic-token-0123456789"}
        if path==P+"/user":return copy.deepcopy(self.who)
        if path==P+"/projects" and method=="PUT":
            assert status==201 and self.project is None
            self.project={"id":2,"title":body["title"],"owner":copy.deepcopy(self.who)};return copy.deepcopy(self.project)
        if path==P+"/projects/2/tasks":
            assert status==201 and self.task is None
            self.task={"id":3,"project_id":2,"title":body["title"],"created_by":copy.deepcopy(self.who)};return copy.deepcopy(self.task)
        if path==P+"/tasks/3/attachments":
            if method=="PUT":
                assert self.attach is None and len(attachment)==48
                self.blob=attachment
                self.attach={"id":4,"task_id":3,"created_by":copy.deepcopy(self.who),"file":{"name":a.FILENAME,"size":48}}
                return {"success":[copy.deepcopy(self.attach)],"errors":[]}
            return [copy.deepcopy(self.attach)]
        if path in (P+"/projects/2",P+"/tasks/3",P+"/tasks/3/attachments/4"):
            if not auth:assert status==401;return b""
            if path==P+"/projects/2":return copy.deepcopy(self.project)
            if path==P+"/tasks/3":return copy.deepcopy(self.task)
            return b"corrupt" if self.corrupt else self.blob
        raise AssertionError("unexpected path")
class Tests(unittest.TestCase):
    def test_exact_private_setup_restart_then_registration_closed(self):
        c=Fake();s=a.initialize(c)
        self.assertEqual(c.logins,1)
        a.verify(c,s,True);self.assertEqual(c.logins,2)
        c.register=False;a.verify(c,s,False)
        self.assertEqual(c.logins,3);self.assertEqual(c.denials,1)
        c.corrupt=True
        with self.assertRaises(ValueError):a.verify(c,s,False)
    def test_private_identity_and_closed_setup_are_required(self):
        c=Fake();s=a.initialize(c)
        with self.assertRaises(ValueError):a.verify(c,s,False)
        c.project["owner"]["id"]=99
        with self.assertRaises(ValueError):a.verify(c,s,True)
        c.project["owner"]["id"]=1;c.attach["file"]["size"]=49
        with self.assertRaises(ValueError):a.verify(c,s,True)
    def test_fixed_paths_and_private_state(self):
        for method,path in (("GET",P+"/tasks/../1"),("GET",P+"/tasks/0"),("POST",P+"/admin/users"),
                            ("GET","/"),("PUT",P+"/tasks/3/attachments/4")):
            self.assertFalse(a.path_allowed(method,path))
        for ip in ("127.0.0.1","10.77.0.1","10.77.0.255","10.77.0.02"):
            with self.assertRaises(ValueError):a.Client(ip)
        s=a.initialize(Fake())
        with tempfile.TemporaryDirectory() as work:
            path=Path(work)/"state"
            a.save(path,s);self.assertEqual(path.stat().st_mode&0o777,0o600)
            self.assertEqual(a.load(path),s)
            self.assertNotIn("token",path.read_text())
            with self.assertRaises(FileExistsError):a.save(path,s)
            path.chmod(0o644)
            with self.assertRaises(ValueError):a.load(path)
if __name__=="__main__":unittest.main()

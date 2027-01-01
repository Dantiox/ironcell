"""Pure held Vikunja candidate tests; no HTTP/network/guest."""
import copy
import re
import subprocess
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
    def test_exact_catalog_transport_uses_stdin_and_no_store(self):
        root=Path(__file__).resolve().parents[1]
        source=(root/"scripts/kvm-vikunja-private-candidate.sh").read_text()
        functions=source[source.index("catalog_header() {"):source.index("issue_catalog_actor() {")]
        fake=r"""
auth_header() { printf 'Authorization: Bearer ic_%064d\n' 0; }
curl() {
  local header="" out="" arg got
  for arg in "$@"; do [[ "$arg" != *"ic_"* ]] || return 1; done
  while (($#)); do
    case "$1" in
      -D) header=$2; shift ;;
      -o) out=$2; shift ;;
    esac
    shift
  done
  got=$(cat)
  case "$ACTOR" in
    none) [[ -z "$got" ]] || return 1 ;;
    bootstrap) [[ "$got" = "Authorization: Bearer ic_$(printf '%064d' 0)" ]] || return 1 ;;
    viewer) [[ "$got" = "Authorization: Bearer ic_$(printf '%064d' 1)" ]] || return 1 ;;
    *) return 1 ;;
  esac
  printf 'HTTP/1.1 403 Forbidden\r\n' >"$header"
  case "$MODE" in
    valid) printf 'Cache-Control: no-store\r\n' >>"$header" ;;
    duplicate) printf 'cache-control: no-store\r\nCache-Control: no-store\r\n' >>"$header" ;;
    conflict) printf 'cache-control: no-store\r\nCache-Control: public\r\n' >>"$header" ;;
    missing) : ;;
  esac
  printf '\r\n' >>"$header"
  printf '{"error":"private hidden"}' >"$out"
  printf '403'
}
"""
        with tempfile.TemporaryDirectory() as work:
            folder=Path(work)
            (folder/"viewer.json").write_text('{"token":"ic_'+"0"*63+'1"}')
            for actor in ("none","bootstrap","viewer"):
                for mode in ("valid","duplicate","conflict","missing"):
                    script="set -euo pipefail\n"+functions+"\n"+fake+"""
work=$1
ACTOR=$2
MODE=$3
catalog_api "$ACTOR" /v1/catalog/vikunja/plan '{}' "$work/response" 30
"""
                    r=subprocess.run(["bash","-c",script,"fixture",str(folder),actor,mode],
                                     capture_output=True,text=True,timeout=5)
                    self.assertEqual(r.returncode==0,mode=="valid")
                    self.assertEqual(r.stdout,"403" if mode=="valid" else "")
                    self.assertNotIn("private hidden",r.stdout+r.stderr)
    def test_exact_dedicated_catalog_route_before_manual_closure(self):
        root=Path(__file__).resolve().parents[1]
        shell=(root/"scripts/kvm-vikunja-private-candidate.sh").read_text()
        gate=(root/"scripts/kvm-candidate-output.py").read_text()
        self.assertIn('catalog_plan_path=/v1/catalog/vikunja/plan',shell)
        self.assertIn('catalog_apply_path=/v1/catalog/vikunja/apply',shell)
        self.assertEqual(shell.count('plan_apply "$closed_request" false'),1)
        self.assertNotIn('plan_apply "$request" true',shell)
        # No successful-looking generic deployment substitutes for the
        # exact server-owned fresh request. The only other apply is a
        # deliberate foreign-domain 409 before the sole catalog apply.
        indices=[shell.index("stage='catalog InternetOnly policy denial'"),
                 shell.index("stage='private network before deployment'"),
                 shell.index("stage='catalog Admin acknowledgements and domain denial'"),
                 shell.index("stage='fresh private catalog checked deployment'"),
                 shell.index("stage='catalog descriptor and replay denial'"),
                 shell.index("stage='private first user project task attachment'"),
                 shell.index("stage='same cell restart health and persistence'"),
                 shell.index("stage='retained owner catalog denial'"),
                 shell.index('plan_apply "$closed_request" false'),
                 shell.index("stage='closed signup and retained app data'")]
        self.assertEqual(indices,sorted(indices))
        for text in ('for actor in none viewer operator','issue_catalog_actor other-admin admin',
                     'catalog_api other-admin "$catalog_apply_path"',
                     'private_registration_setup_acknowledged=false','trusted_host_access_acknowledged=false',
                     'test "$generic_digest" != "$catalog_digest"',
                     'api POST /v1/containers/apply "$foreign_generic"',
                     'recorded request digest matches; runtime not checked',
                     'catalog requires a fresh isolated cell; retained data recovery is manual',
                     'test "$(sha256sum "$state")" = "$catalog_before"',
                     '--header @-', "grep -ic '^cache-control: no-store$'"):
            self.assertIn(text,shell)
        self.assertNotIn('Authorization: Bearer $token"',shell)
        label=re.search(r"'vikunja-private': \('[^']+', '([^']+)'\)",gate).group(1)
        for stage in {"preflight",*re.findall(r"^stage='([^']+)'",shell,re.M)}:
            self.assertIsNotNone(re.fullmatch(label,"Vikunja private catalog KVM acceptance failed at "+stage))
        self.assertIsNone(re.fullmatch(label,"Vikunja private catalog KVM acceptance failed at raw"))
        self.assertIn("Vikunja private catalog KVM acceptance completed",gate)
        subprocess.run(["bash","-n",str(root/"scripts/kvm-vikunja-private-candidate.sh")],check=True)
if __name__=="__main__":unittest.main()

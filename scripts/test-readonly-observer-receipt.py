#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise actual readonly receipt parser and shell stages with no guest/host mutation."""
import importlib.util
import json
import os
import re
import runpy
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
PARSER=ROOT/"scripts/verify-readonly-observer-receipt.py"
spec=importlib.util.spec_from_file_location("receipt",PARSER)
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)

def raw(obj):return json.dumps(obj).encode()

class Receipt(unittest.TestCase):
    def execute(self,status,body):
        return subprocess.run([sys.executable,"-B",PARSER,status],input=body,capture_output=True,timeout=5)

    def test_exact_success_only(self):
        for body in (raw(r.SUCCESS), raw(dict(reversed(list(r.SUCCESS.items()))))):
            p=self.execute("200",body);self.assertEqual(p.returncode,0);self.assertEqual(p.stdout,b"")
        for body in (raw({**r.SUCCESS,"verified":1}),raw({**r.SUCCESS,"uid101":1}),
                     raw({**r.SUCCESS,"tmpfs_bytes":16777216.0}),
                     raw({**r.SUCCESS,"root_readonly":False}),raw({**r.SUCCESS,"extra":"private"}),
                     raw({**r.SUCCESS,"tmpfs_mode":"0777"}),raw({**r.SUCCESS,"write_probe_performed":True}),
                     raw(r.SUCCESS)+b"\x00",b'{"verified":true,"verified":true}',b"x"*4097,
                     b"["*5000,b"not JSON"):
            p=self.execute("200",body); self.assertNotEqual(p.returncode,0);self.assertEqual(p.stdout,b"")
        self.assertNotEqual(self.execute("503",raw(r.SUCCESS)).returncode,0)

    def test_fixed_error_categories_never_success_or_raw(self):
        for category in r.CATEGORIES:
            p=self.execute("503",raw({"error":"readonly fixture observation not verified","category":category}))
            self.assertNotEqual(p.returncode,0)
            self.assertEqual(p.stdout,("Readonly fixture observer rejected at "+category+"\n").encode())
        for status,body in (
            ("503",raw({"error":"readonly fixture observation not verified","category":"SECRET\ninspect_first"})),
            ("503",raw({"error":"readonly fixture observation not verified","category":"inspect_first","secret":"raw"})),
            ("503",b'{"error":"readonly fixture observation not verified","category":"inspect_first","category":"mount_contract"}'),
            ("503",raw({"error":"SECRET","category":"inspect_first"})),
            ("503",raw({"error":"readonly fixture observation not verified","category":["inspect_first"]})),
            ("500",raw({"error":"readonly fixture observation not verified","category":"inspect_first"})),
            ("200",raw({"error":"readonly fixture observation not verified","category":"inspect_first"})),
        ):
            p=self.execute(status,body);self.assertNotEqual(p.returncode,0);self.assertEqual(p.stdout,b"");self.assertEqual(p.stderr,b"")

    def test_actual_shell_stages_and_cleanup(self):
        script=(ROOT/"scripts/kvm-readonly-candidate.sh").read_text()
        workflow=(ROOT/".github/workflows/kvm.yml").read_text()
        self.assertEqual(workflow.count("scripts/kvm-candidate-output.py readonly --"),3)
        gate=ROOT/"scripts/kvm-candidate-output.py"
        injected="Readonly fixture observer rejected at mount_unexpected_writable /private\nReadonly fixture observer rejected at mount_unknown\n"
        for category in sorted(r.CATEGORIES):
            fixed="Readonly fixture observer rejected at "+category+"\n"
            accepted=subprocess.run([sys.executable,"-B",str(gate),"readonly","--",sys.executable,"-c","import sys; sys.stdout.write(sys.argv[1]); sys.exit(1)",fixed+injected],capture_output=True,text=True)
            self.assertNotEqual(accepted.returncode,0)
            self.assertIn(fixed,accepted.stdout)
            self.assertNotIn("/private",accepted.stdout)
            self.assertNotIn("mount_unknown",accepted.stdout)
        cleanup=script[script.index("cleanup() {"):script.index("ctl() {")]
        observer=script[script.index("guest_observe() {"):script.index("http_probe() {")]
        mock=r'''
ctl() { printf '%s' '[{"name":"iso-readonly-demo","state":"running","ip_address":"10.77.0.2"}]'; }
mktemp() { command mktemp "$WORK/receipt.XXXXXX"; }
curl() {
  local authenticated=false out=""
  while (($#)); do
    case "$1" in
      --header) authenticated=true; shift ;;
      -o) out=$2; shift ;;
    esac
    shift
  done
  if [[ "$authenticated" = false ]]; then printf '%s' "$UNAUTH"; return 0; fi
  IFS= read -r header
  [[ "$header" = "Authorization: Bearer $TOKEN" ]] || return 5
  if [[ "$FAIL_TRANSPORT" = true ]]; then return 7; fi
  cat "$BODY" >"$out"
  printf '%s' "$STATUS"
}
'''
        cases=[
            ("401","200",False,raw(r.SUCCESS),None,None),
            ("200","200",False,raw(r.SUCCESS),"unauthenticated observer denial",None),
            ("401","200",True,raw(r.SUCCESS),"authenticated observer transport",None),
            ("401","401",False,b"SECRET","authenticated observer HTTP status",None),
            ("401","503",False,raw({"error":"readonly fixture observation not verified","category":"mount_contract"}),"authenticated observer HTTP status","mount_contract"),
            ("401","503",False,raw({"error":"readonly fixture observation not verified","category":"mount_unexpected_writable_kernel"}),"authenticated observer HTTP status","mount_unexpected_writable_kernel"),
            ("401","503",False,raw({"error":"readonly fixture observation not verified","category":"mount_standard_device_contract"}),"authenticated observer HTTP status","mount_standard_device_contract"),
            ("401","503",False,raw({"error":"readonly fixture observation not verified","category":"mount_standard_device_contract /dev/private"}),"authenticated observer HTTP status",None),
            ("401","503",False,raw({"error":"readonly fixture observation not verified","category":"mount_unexpected_writable /private"}),"authenticated observer HTTP status",None),
            ("401","503",False,raw({"error":"readonly fixture observation not verified","category":"SECRET"}),"authenticated observer HTTP status",None),
            ("401","200",False,raw({**r.SUCCESS,"verified":1}),"authenticated observer response contract",None),
            ("401","200",False,raw(r.SUCCESS)+b"\x00","authenticated observer response contract",None),
        ]
        for phase in ("initial","restart"):
            for unauth,status,fail,body,stage,category in cases:
                with tempfile.TemporaryDirectory() as work:
                    wd=Path(work);bodyfile=wd/"body";bodyfile.write_bytes(body)
                    token="ic_"+"a"*64;state=wd/"state.json";state.write_bytes(raw({"guest_tokens":{"iso-readonly-demo":token}}))
                    env={**os.environ,"WORK":work,"BODY":str(bodyfile),"TOKEN":token,"UNAUTH":unauth,
                         "STATUS":status,"FAIL_TRANSPORT":"true" if fail else "false","STATE":str(state)}
                    shell="set -euo pipefail\ndaemon=''\nreceipt_tmp=''\nstate_file=$STATE\n"+cleanup+mock+observer+f"\nguest_observe {phase}\n"
                    p=subprocess.run(["bash","-c",shell],cwd=ROOT,env=env,capture_output=True,timeout=5)
                    self.assertEqual(p.returncode==0,stage is None)
                    expected=(f"Readonly fixture observer rejected at {category}\n" if category else "")+(
                              f"Readonly profile KVM acceptance failed at {phase} {stage}\n" if stage else "")
                    self.assertEqual(p.stdout.decode(),expected)
                    self.assertNotIn(token,p.stdout.decode()+p.stderr.decode())
                    self.assertEqual(list(wd.glob("receipt.*")),[])
                    filtered=subprocess.run([sys.executable,"-B",str(gate),"readonly","--",sys.executable,"-c","import sys; sys.stdout.write(sys.argv[1]);sys.exit(1)",expected+"SECRET\n"],capture_output=True,text=True)
                    self.assertNotEqual(filtered.returncode,0)
                    self.assertNotIn("SECRET",filtered.stdout)
                    if expected: self.assertTrue(filtered.stdout.startswith(expected))


    def test_new_profile_receipts_strict_and_closed(self):
        specs=runpy.run_path(str(ROOT/"scripts/kvm-candidate-output.py"))["SPECS"]
        for profile in ("whoami","cyberchef"):
            proof=r.PROFILE_SUCCESS[profile]
            gate_pattern=re.compile(specs[profile][1])
            def execute(status,value):
                return subprocess.run([sys.executable,"-B",str(PARSER),status,profile],input=value,capture_output=True,timeout=5)
            self.assertEqual(execute("200",raw(proof)).returncode,0)
            for key,value in proof.items():
                missing=dict(proof);missing.pop(key)
                wrong=dict(proof);wrong[key]=int(value) if type(value) is bool else False
                for bad in (missing,wrong,dict(proof,extra="private")):
                    p=execute("200",raw(bad));self.assertNotEqual(p.returncode,0);self.assertEqual(p.stdout,b"")
            self.assertNotEqual(execute("200",raw(proof)[:-1]+b',"verified":true}').returncode,0)
            self.assertNotEqual(execute("200",b"x"*4097).returncode,0)
            for category in r.PROFILE_CATEGORIES[profile]:
                self.assertIsNotNone(gate_pattern.fullmatch(r.PROFILE_PREFIX[profile]+category))
                self.assertIsNone(gate_pattern.fullmatch(r.PROFILE_PREFIX[profile]+category+" /private"))
                p=execute("503",raw({"error":"readonly fixture observation not verified","category":category}))
                self.assertNotEqual(p.returncode,0)
                self.assertEqual(p.stdout,(r.PROFILE_PREFIX[profile]+category+"\n").encode())
                for invalid in (
                    {"error":"readonly fixture observation not verified","category":category,"secret":"raw"},
                    {"error":"raw","category":category},
                    {"error":"readonly fixture observation not verified","category":category+" /private"},
                ):
                    p=execute("503",raw(invalid));self.assertNotEqual(p.returncode,0);self.assertEqual(p.stdout,b"")
            other="mount_contract" if profile=="whoami" else "observation_contract"
            body=raw({"error":"readonly fixture observation not verified","category":other})
            self.assertEqual(execute("503",body).stdout,b"")
            self.assertIsNone(gate_pattern.fullmatch(r.PROFILE_PREFIX[profile]+other))
            self.assertEqual(execute("409",body).stdout,b"")

    def test_new_profile_shell_stages_and_gate_categories(self):
        gate=ROOT/"scripts/kvm-candidate-output.py"
        mock=r'''
ctl() { printf '%s' '[{"name":"CELL","state":"running","ip_address":"10.77.0.2"}]'; }
mktemp() { command mktemp "$WORK/receipt.XXXXXX"; }
curl() {
  local authenticated=false out=""
  while (($#)); do
    case "$1" in
      --header) authenticated=true; shift ;;
      -o) out=$2; shift ;;
    esac
    shift
  done
  if ! "$authenticated"; then printf '%s' "$UNAUTH"; return 0; fi
  cat >/dev/null
  if [[ "$FAIL_TRANSPORT" == true ]]; then return 7; fi
  cat "$BODY" >"$out"
  printf '%s' "$STATUS"
}
'''
        for profile,label in (("whoami","Whoami"),("cyberchef","CyberChef")):
            script=(ROOT/f"scripts/kvm-{profile}-readonly-candidate.sh").read_text()
            cleanup=script[script.index("cleanup() {"):script.index("trap cleanup EXIT")]
            observer=script[script.index("guest_observe() {"):script.index("http_probe() {")]
            self.assertTrue(all(f"guest_observe {phase}" in script for phase in ("initial","restart","mixed")))
            body=raw(r.PROFILE_SUCCESS[profile])
            category="mount_standard_device_contract"
            failure=raw({"error":"readonly fixture observation not verified","category":category})
            cases=[("401","200",False,body,None,None),
                   ("200","200",False,body,"unauthenticated observer denial",None),
                   ("401","200",True,body,"authenticated observer transport",None),
                   ("401","503",False,failure,"authenticated observer HTTP status",category),
                   ("401","200",False,b"{}", "authenticated observer response contract",None)]
            for phase in ("initial","restart","mixed"):
                for unauth,status,fail,response,stage,reason in cases:
                    with tempfile.TemporaryDirectory() as work:
                        wd=Path(work);bodyfile=wd/"body";bodyfile.write_bytes(response)
                        token="ic_"+"a"*64;state=wd/"state.json";cell="iso-"+profile+"-ro"
                        state.write_bytes(raw({"guest_tokens":{cell:token}}))
                        env={**os.environ,"WORK":work,"BODY":str(bodyfile),"UNAUTH":unauth,
                             "STATUS":status,"FAIL_TRANSPORT":"true" if fail else "false","STATE":str(state)}
                        shell="set -euo pipefail\ndaemon=''\nreceipt_tmp=''\nstate_file=$STATE\n"+cleanup+"\ntrap cleanup EXIT\n"+mock.replace("CELL",cell)+observer+f"\nguest_observe {phase}\n"
                        p=subprocess.run(["bash","-c",shell],cwd=ROOT,env=env,capture_output=True,text=True,timeout=5)
                        self.assertEqual(p.returncode==0,stage is None)
                        expected=(r.PROFILE_PREFIX[profile]+reason+"\n" if reason else "")+(f"{label} readonly KVM acceptance failed at {phase} {stage}\n" if stage else "")
                        self.assertEqual(p.stdout,expected)
                        self.assertNotIn(token,p.stdout+p.stderr)
                        self.assertEqual(list(wd.glob("receipt.*")),[])
                        if stage:
                            gated=subprocess.run([sys.executable,"-B",str(gate),profile,"--",sys.executable,"-c","import sys; sys.stdout.write(sys.argv[1]);sys.exit(1)",expected+"raw secret\n"],capture_output=True,text=True)
                            self.assertNotEqual(gated.returncode,0)
                            self.assertTrue(gated.stdout.startswith(expected))
                            self.assertNotIn("raw secret",gated.stdout)


if __name__=="__main__":unittest.main()

#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure/temporary regular-file tests only. Never invoke debugfs/resize/VM."""
from contextlib import redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import subprocess
import sys
import types
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("preboot",Path(__file__).with_name("kvm-memos-preboot.py"))
p = importlib.util.module_from_spec(spec);spec.loader.exec_module(p)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Preboot(unittest.TestCase):
    def setUp(self):
        work=tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        home=Path(work.name)
        self.temp=home/"runner";self.temp.mkdir(mode=0o700)
        self.root=home/"repo";(self.root/"dist/guest").mkdir(parents=True,mode=0o700)
        self.stock=self.root/"dist/guest/rootfs.ext4";self.stock.write_bytes(b"stock")
        self.output=home/"out";self.output.mkdir(mode=0o700)

    def test_exclusive_copy_and_readback(self):
        target=self.output/"file"
        ident=p.copy_fixed(self.stock,target,sha(b"stock"),1024,sparse=True)
        self.assertEqual(target.read_bytes(),b"stock")
        self.assertEqual(target.stat().st_mode & 0o777,0o600)
        self.assertNotEqual(ident,p.spent.identity(self.stock.stat()))
        with self.assertRaises(FileExistsError):
            p.copy_fixed(self.stock,target,sha(b"stock"),1024)
        self.assertEqual(target.read_bytes(),b"stock")

    def test_copy_no_symlink_or_hardlink(self):
        link=self.output/"link";link.symlink_to(self.stock)
        with self.assertRaises(OSError):
            p.copy_fixed(self.stock,link,sha(b"stock"),1024)
        hard=self.output/"hard";os.link(self.stock,hard)
        with self.assertRaises(ValueError):
            p.copy_fixed(self.stock,self.output/"copy",sha(b"stock"),1024)
        self.assertEqual(self.stock.read_bytes(),b"stock")

    def test_bad_hash_leaves_private_no_reuse(self):
        target=self.output/"file"
        with self.assertRaises(ValueError):
            p.copy_fixed(self.stock,target,sha(b"wrong"),1024)
        self.assertTrue(target.is_file())
        with self.assertRaises(FileExistsError):
            p.copy_fixed(self.stock,target,sha(b"stock"),1024)

    def test_fixed_generation_contract(self):
        guard=p.spent.Spent("a"*40,"123",self.temp,self.root)
        self.addCleanup(guard.close)
        gen=guard.take_generation()
        ready=p.generation_record(guard,gen,p.DESCRIPTOR,"c"*64)
        self.assertEqual(json.loads(ready),{
            "schema_version":1,"fixture":"memos_object_binding_fixture_v1","source_commit":"a"*40,
            "run_id":"123","run_attempt":"1","generation":gen.decode(),"generation_sha256":sha(gen),
            "descriptor_sha256":p.DESCRIPTOR,"manifest_digest":p.MANIFEST,"config_digest":p.CONFIG,"token_sha256":"c"*64})
        self.assertNotIn(gen, (self.temp/p.spent.SPENT/guard.marker).read_bytes())
        with self.assertRaises(ValueError):
            p.generation_record(guard,b"A"*64,p.DESCRIPTOR,"c"*64)
        with self.assertRaises(ValueError):
            p.generation_record(guard,gen,"b"*64,"c"*64)

    def test_binary_marker_and_no_wrong_variant(self):
        data=bytearray(20);data[:6]=b"\x7fELF\x02\x01";data[18:20]=b"\x3e\x00"
        data=bytes(data)+p.MARKER+p.ROUTE+b"/guest/v1/health"
        binary=self.output/"agent";binary.write_bytes(data)
        p.check_fixture_binary(binary,sha(data))
        binary.write_bytes(data+p.assets.NUMERIC_MARKER)
        with self.assertRaises(ValueError):
            p.check_fixture_binary(binary,sha(binary.read_bytes()))

    def test_stock_shape_refuses_extra_before_debugfs(self):
        (self.stock.parent/"extra").touch()
        expected=dict.fromkeys(p.CAPS,"1"*64);expected["vmlinux"]=p.assets.KERNEL
        with patch.object(p.assets,"verify") as verify, patch.object(p.assets,"production_evidence") as evidence:
            with self.assertRaises(ValueError):
                p.stock_evidence(self.root,"a"*40,expected)
            verify.assert_not_called();evidence.assert_not_called()

    def test_nested_stock_verification_preserves_singleton_gate_and_failures(self):
        bundle=self.stock.parent
        source="a"*40
        guest_sha="b"*64
        build=f"schema=1\nsource_commit={source}\nguestd_sha256={guest_sha}\n"
        for name in p.CAPS:
            if name=="GUEST-BUILD.txt":
                (bundle/name).write_text(build,encoding="ascii")
            elif name!="rootfs.ext4":
                (bundle/name).write_bytes(b"synthetic")
        expected={name:sha((bundle/name).read_bytes()) for name in p.CAPS}
        success="Memos object-binding fixture passed"
        failure="Memos object-binding fixture failed at preboot"
        for failed in (None,"verify","production"):
            with self.subTest(failed=failed):
                error=ValueError("synthetic verifier failure")
                def verify(path):
                    print("Verified guest kernel, rootfs and build evidence SHA-256 checksums")
                    self.assertEqual(path,bundle)
                    if failed=="verify": raise error
                def production(path,variant,commit):
                    print("Verified production guest variant standard: exact evidence and ext4 init/agent")
                    self.assertEqual((path,variant,commit),(bundle,"standard",source))
                    if failed=="production": raise error
                output=io.StringIO()
                with patch.object(p.assets,"KERNEL",expected["vmlinux"]), \
                     patch.object(p.assets,"verify",side_effect=verify) as first, \
                     patch.object(p.assets,"production_evidence",side_effect=production) as second, \
                     redirect_stdout(output):
                    if failed:
                        with self.assertRaises(ValueError) as caught:
                            p.stock_evidence(self.root,source,expected)
                        self.assertIs(caught.exception,error)
                    else:
                        self.assertEqual(p.stock_evidence(self.root,source,expected),guest_sha)
                    first.assert_called_once_with(bundle)
                    if failed=="verify": second.assert_not_called()
                    else: second.assert_called_once_with(bundle,"standard",source)
                    self.assertEqual(output.getvalue(),"")
                    print(failure if failed else success)
                # Reuse the actual unchanged process/marker gate with the
                # captured enclosing fixture output (no VM/debugfs calls).
                gate=Path(__file__).with_name("kvm-candidate-output.py")
                result=subprocess.run([sys.executable,"-B",str(gate),"memos-object-binding","--",
                    sys.executable,"-c","import sys; sys.stdout.write(sys.argv[1]);sys.exit(int(sys.argv[2]))",
                    output.getvalue(),str(int(failed is not None))],capture_output=True,text=True,timeout=10)
                self.assertEqual(result.returncode,int(failed is not None))
                self.assertEqual(result.stderr,"")
                if failed:
                    self.assertIn(failure+"\n",result.stdout)
                    self.assertNotIn(success,result.stdout)
                else:
                    self.assertEqual(result.stdout,success+"\n")

    def test_preboot_failure_burns_generation_before_mutation(self):
        guard=p.spent.Spent("a"*40,"123",self.temp,self.root)
        self.addCleanup(guard.close)
        with patch.object(p,"ROOT",self.root), patch.object(p,"stock_evidence",side_effect=ValueError("test")):
            with self.assertRaises(ValueError):
                p.prepare(guard,{},"1"*64,"2"*64,"3"*64,p.DESCRIPTOR,"5"*64)
        self.assertFalse(guard.work.exists())
        with self.assertRaises(ValueError):
            guard.take_generation()
        with self.assertRaises(FileExistsError):
            p.spent.Spent("a"*40,"123",self.temp,self.root)

    def test_runner_seed_handoff_root_copy_and_refusal(self):
        # Runs unprivileged with synthetic bytes. The mock validator checks
        # destination current ownership; incorrect source UID is rejected
        # without requiring chown or real root.
        runner_stage=self.temp/"ironcell-memos-seed";runner_stage.mkdir(mode=0o700)
        source=runner_stage/"memos-dir";source.mkdir(mode=0o700)
        manifest=b"manifest";config=b"config";version=b"version"
        manifest_pin="sha256:"+sha(manifest);config_pin="sha256:"+sha(config)
        layers=[bytes([i])*5 for i in range(1,6)]
        payload={"manifest.json":manifest,config_pin[7:]:config,"version":version,
                 **{sha(blob):blob for blob in layers}}
        for name,blob in payload.items():
            (source/name).write_bytes(blob)
            (source/name).chmod(0o600)
        expected={"manifest_digest":manifest_pin,"config_digest":config_pin,"layer_count":5,
                  "declared_volumes":["/var/opt/memos"],
                  "files":{name:"sha256:"+sha(blob) for name,blob in payload.items()}}
        def verify(dest):
            self.assertEqual(dest.name,"memos-dir")
            self.assertEqual(dest.stat().st_uid,os.geteuid())
            self.assertEqual(dest.stat().st_mode & 0o777,0o700)
            for name,blob in payload.items():
                self.assertEqual((dest/name).read_bytes(),blob)
                self.assertEqual((dest/name).stat().st_mode & 0o777,0o600)
            return expected
        seed=types.SimpleNamespace(DIR_NAME="memos-dir",MANIFEST=manifest_pin,CONFIG=config_pin,
             MANIFEST_SIZE=len(manifest),CONFIG_SIZE=len(config),VERSION=version,
             LAYERS=[(len(blob),sha(blob),"a"*64) for blob in layers],verify=verify)
        before={name:p.spent.file_stamp((source/name).stat()) for name in payload}
        uid=os.geteuid()
        self.assertGreater(uid,0)
        digest=sha(p.canonical_json(expected))
        with patch.object(p,"MANIFEST",manifest_pin),patch.object(p,"CONFIG",config_pin):
            with self.assertRaises(ValueError):
                p.handoff_seed(source,self.output/"memos-dir",uid+1,seed,digest)
            self.assertFalse((self.output/"memos-dir").exists())
            observed=p.handoff_seed(source,self.output/"memos-dir",uid,seed,digest)
            self.assertEqual(observed,expected)
            self.assertEqual(before,{name:p.spent.file_stamp((source/name).stat()) for name in payload})
            with self.assertRaises(FileExistsError):
                p.handoff_seed(source,self.output/"memos-dir",uid,seed,digest)
            other=self.output/"other";other.mkdir(mode=0o700)
            with self.assertRaises(ValueError):
                p.handoff_seed(source,other/"memos-dir",uid,seed,"0"*64)
            # Original source hardlink is rejected, not followed or changed.
            os.link(source/"version",runner_stage/"extra-link")
            third=self.output/"third";third.mkdir(mode=0o700)
            with self.assertRaises(ValueError):
                p.handoff_seed(source,third/"memos-dir",uid,seed,digest)
            self.assertFalse((third/"memos-dir").exists())

    def test_guest_directory_metadata(self):
        for kind,mode,uid,ok in ((b"directory",b"0700",b"0",True),(b"directory",b"0755",b"0",False),
                                  (b"directory",b"0777",b"0",False),(b"directory",b"0700",b"1",False),
                                  (b"symlink",b"0700",b"0",False)):
            raw=b"Type: directory Mode: "+mode+b" User: "+uid+b" Group: 0 Project: 0"
            with patch.object(p.disk,"inode_kind",return_value=(5,kind,raw)):
                if ok:
                    p.guest_dir(self.stock,p.LAUNCH,True)
                else:
                    with self.assertRaises(ValueError):
                        p.guest_dir(self.stock,p.LAUNCH,True)

    def test_injection_readback_mismatch(self):
        target=self.output/"disk";target.write_bytes(b"mock")
        source=self.output/"input";source.write_bytes(b"hello")
        verify=self.output/"verify"
        def extract(*args):
            verify.write_bytes(b"wrong")
            return (0o600,0,0,0,5)
        with patch.object(p.disk,"absent"),patch.object(p.disk,"debug"),patch.object(p.disk,"extract",side_effect=extract),patch.object(p.disk,"attrs"):
            with self.assertRaises(ValueError):
                p.inject(target,p.LAUNCH+"/ready",source,0o600,4096,sha(b"hello"),verify)
        self.assertEqual(target.read_bytes(),b"mock")

    def test_mocked_fixed_injection(self):
        # The command family is replaced entirely; all source paths/metadata
        # are temporary regular files. No debugging an actual ext4 image.
        target=self.output/"disk";target.write_bytes(b"mock")
        source=self.output/"input";source.write_bytes(b"hello")
        verify=self.output/"verify"
        def extract(image,path,out,limit):
            self.assertEqual((image,path),(target,p.LAUNCH+"/ready"))
            out.write_bytes(source.read_bytes())
            return (0o600,0,0,0,5)
        with patch.object(p.disk,"absent") as absent, patch.object(p.disk,"debug") as debug, \
             patch.object(p.disk,"extract",side_effect=extract), patch.object(p.disk,"attrs",return_value=None):
            p.inject(target,p.LAUNCH+"/ready",source,0o600,4096,sha(b"hello"),verify)
            absent.assert_called_once_with(target,p.LAUNCH+"/ready")
            commands=[call.args[1] for call in debug.call_args_list]
            self.assertEqual(commands,[f"write {source} {p.LAUNCH}/ready",
                f"sif {p.LAUNCH}/ready mode 0100600",f"sif {p.LAUNCH}/ready uid 0",f"sif {p.LAUNCH}/ready gid 0"])
            self.assertTrue(all(call.kwargs=={"write":True} for call in debug.call_args_list))
        self.assertEqual(target.read_bytes(),b"mock")


if __name__=="__main__":
    unittest.main()

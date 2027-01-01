#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure same-run handoff tests; synthetic files/receipts, no package, disk or VM execution."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location("evidence",Path(__file__).with_name("memos-prerequisite-evidence.py"))
e=importlib.util.module_from_spec(spec);spec.loader.exec_module(e)
p=e.p
SOURCE="a"*40
RUN="123"
BUILDER="sha256:"+"b"*64


class Evidence(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home=Path(tmp.name).resolve()
        self.root=home/"repo";self.temp=home/"runner";self.temp.mkdir(mode=0o700)
        self.directory=self.temp/e.EVIDENCE;self.directory.mkdir(mode=0o700)
        (self.directory/"registry-auth.json").write_text('{"auths":{}}\n')
        self.bundle=self.root/"dist/guest";self.bundle.mkdir(parents=True,mode=0o700)
        for name in p.CAPS:
            (self.bundle/name).write_bytes(name.encode())
        with (self.bundle/"rootfs.ext4").open("wb") as file:
            file.truncate(768<<20)
        self.tool=self.temp/p.TOOL_DIR;self.tool.mkdir(mode=0o700)
        self.rpm=b"synthetic rpm";self.exe=b"synthetic executable"
        self.rpms=(self.bundle/"GUEST-RPMS.txt").read_bytes()
        for name,raw in (("skopeo.rpm",self.rpm),("skopeo",self.exe),("builder-rpms",self.rpms)):
            path=self.tool/name;path.write_bytes(raw);path.chmod(0o600)
        self.fake_seed={"uncompressed_layer_bytes":1234,"layer_count":5,"files":{}}
        patches=[patch.object(e,"ROOT",self.root),
                 patch.object(p,"RPM",e.sha(self.rpm)),patch.object(p,"RPM_SIZE",len(self.rpm)),
                 patch.object(p,"SKOPEO",e.sha(self.exe)),patch.object(p,"SKOPEO_SIZE",len(self.exe)),
                 patch.object(p,"stock_evidence"),patch.object(e.seed,"verify",return_value=self.fake_seed)]
        original=p.checked_input
        def checked(path,cap):
            if path==self.bundle/"rootfs.ext4":
                return "c"*64,768<<20
            return original(path,cap)
        patches.append(patch.object(p,"checked_input",side_effect=checked))
        for item in patches:
            item.start();self.addCleanup(item.stop)
        self.signed_receipt()

    def signed_receipt(self,**changes):
        value={"schema":1,"source_commit":SOURCE,"run_id":RUN,"run_attempt":"1",
               "builder_image_id":BUILDER,"fedora_key_fingerprint":"4F50A6114CD5C6976A7F1179655A4B02F577861E",
               "skopeo_nevra":"1:1.25.1-2.fc45.x86_64","rpm_size":len(self.rpm),"rpm_sha256":e.sha(self.rpm),
               "skopeo_size":len(self.exe),"skopeo_sha256":e.sha(self.exe),
               "skopeo_version":"skopeo version 1.25.1 commit: 849f8f0f9443e56435f4302f81ccadcf6a56da21",
               "builder_rpms_sha256":e.sha(self.rpms)}|changes
        path=self.tool/"SEED-PROVENANCE.json"
        path.write_bytes(p.canonical_json(value));path.chmod(0o600)

    def pins(self):
        stock=self.directory/e.STOCK
        tool=self.tool/"SEED-PROVENANCE.json"
        return (e.sha(stock.read_bytes()) if stock.exists() else "0"*64,
                e.sha(tool.read_bytes()) if tool.exists() else "0"*64,
                e.sha(p.canonical_json(self.fake_seed)))

    def test_exact_capture_and_independent_verify(self):
        e.capture_stock(self.temp,SOURCE,RUN,BUILDER)
        digest=e.finish(self.temp,SOURCE,RUN,BUILDER,False,*self.pins(),p.spent.SOURCE_PREREQUISITE_SCOPE)
        self.assertEqual(e.finish(self.temp,SOURCE,RUN,BUILDER,True,*self.pins(),p.spent.SOURCE_PREREQUISITE_SCOPE),digest)
        self.assertEqual(p.stock_evidence.call_count,3)
        self.assertEqual(e.seed.verify.call_count,2)
        value=json.loads((self.directory/e.RESULT).read_bytes())
        self.assertEqual(value["scope"],"offline_memos_seed_prerequisites_only")
        self.assertEqual(value["signed_skopeo_receipt_sha256"],e.sha((self.tool/"SEED-PROVENANCE.json").read_bytes()))
        self.assertEqual(value["stock_rpms_sha256"],e.sha(self.rpms))
        self.assertEqual(value["seed_receipt_sha256"],e.sha((self.directory/e.SEED).read_bytes()))
        self.assertEqual(value["stock_receipt_sha256"],e.sha((self.directory/e.STOCK).read_bytes()))
        self.assertEqual(value["source_commit"],SOURCE)
        self.assertEqual(value["run_id"],RUN)
        with self.assertRaises((ValueError,FileExistsError)):
            e.finish(self.temp,SOURCE,RUN,BUILDER,False,*self.pins(),p.spent.SOURCE_PREREQUISITE_SCOPE)

    def test_prerequisite_scope_requires_exact_hosted_and_mutually_exclusive_flags(self):
        base={**p.spent.HOSTED,**dict.fromkeys(p.spent.COMPETITORS,"false"),
              "GITHUB_SHA":SOURCE,"GITHUB_WORKFLOW_SHA":SOURCE,"EXPECTED_MEMOS_SOURCE":SOURCE,
              "GITHUB_RUN_ID":RUN}
        for seed in ("false","true","",None,"True"):
            for runtime in ("false","true","",None,"True"):
                env=dict(base)
                if seed is not None:env["MEMOS_SEED_PREREQUISITE_ONLY"]=seed
                if runtime is not None:env["MEMOS_RUNTIME_ONLY"]=runtime
                if (seed,runtime)==("true","false"):
                    self.assertEqual(p.spent.prerequisite_scope(env),p.spent.SOURCE_PREREQUISITE_SCOPE)
                elif (seed,runtime)==("false","true"):
                    self.assertEqual(p.spent.prerequisite_scope(env),p.spent.RUNTIME_PREREQUISITE_SCOPE)
                else:
                    with self.assertRaises(ValueError):
                        p.spent.prerequisite_scope(env)
        for key in (*p.spent.COMPETITORS,"GITHUB_WORKFLOW_SHA","EXPECTED_MEMOS_SOURCE",
                    "MEMOS_OBJECT_BINDING_ONLY","GITHUB_RUN_ATTEMPT"):
            for mode in ({"MEMOS_SEED_PREREQUISITE_ONLY":"true","MEMOS_RUNTIME_ONLY":"false"},
                         {"MEMOS_SEED_PREREQUISITE_ONLY":"false","MEMOS_RUNTIME_ONLY":"true"}):
                with self.assertRaises(ValueError):
                    p.spent.prerequisite_scope({**base,**mode,key:"invalid"})

    def test_runtime_scope_distinct_and_never_accepted_as_source_only(self):
        e.capture_stock(self.temp,SOURCE,RUN,BUILDER)
        pins=self.pins()
        runtime=p.spent.RUNTIME_PREREQUISITE_SCOPE
        source=p.spent.SOURCE_PREREQUISITE_SCOPE
        digest=e.finish(self.temp,SOURCE,RUN,BUILDER,False,*pins,runtime)
        self.assertEqual(e.finish(self.temp,SOURCE,RUN,BUILDER,True,*pins,runtime),digest)
        value=json.loads((self.directory/e.RESULT).read_bytes())
        self.assertEqual(value["scope"],"offline_memos_runtime_prerequisites_only")
        with self.assertRaises(ValueError):
            e.finish(self.temp,SOURCE,RUN,BUILDER,True,*pins,source)
        with self.assertRaises(ValueError):
            e.finish(self.temp,SOURCE,RUN,BUILDER,True,*pins,"invented")
        # A rehashed source-only receipt still cannot satisfy the runtime
        # reader: canonical recomputation is scoped by actual mode.
        value["scope"]=source
        (self.directory/e.RESULT).write_bytes(p.canonical_json(value))
        with self.assertRaises(ValueError):
            e.finish(self.temp,SOURCE,RUN,BUILDER,True,*pins,runtime)

    def test_missing_provenance_no_seed_verification_or_combined_result(self):
        with self.assertRaises(OSError):
            e.finish(self.temp,SOURCE,RUN,BUILDER,False,*self.pins(),p.spent.SOURCE_PREREQUISITE_SCOPE)
        e.seed.verify.assert_not_called()
        self.assertFalse((self.directory/e.RESULT).exists())
        e.capture_stock(self.temp,SOURCE,RUN,BUILDER)
        (self.tool/"SEED-PROVENANCE.json").unlink()
        with self.assertRaises((OSError,ValueError)):
            e.finish(self.temp,SOURCE,RUN,BUILDER,False,*self.pins(),p.spent.SOURCE_PREREQUISITE_SCOPE)
        e.seed.verify.assert_not_called()
        self.assertFalse((self.directory/e.RESULT).exists())

    def test_wrong_builder_source_run_and_tool_bytes_refused(self):
        e.capture_stock(self.temp,SOURCE,RUN,BUILDER)
        for mutation in ({"builder_image_id":"sha256:"+"d"*64},{"source_commit":"d"*40},
                         {"run_id":"999"},{"run_attempt":"2"},{"unknown":True}):
            self.signed_receipt(**mutation)
            with self.assertRaises(ValueError):
                e.finish(self.temp,SOURCE,RUN,BUILDER,False,*self.pins(),p.spent.SOURCE_PREREQUISITE_SCOPE)
        self.signed_receipt()
        (self.tool/"skopeo").write_bytes(b"bad")
        with self.assertRaises(ValueError):
            e.finish(self.temp,SOURCE,RUN,BUILDER,False,*self.pins(),p.spent.SOURCE_PREREQUISITE_SCOPE)
        e.seed.verify.assert_not_called()
        self.assertFalse((self.directory/e.RESULT).exists())

    def test_reverify_detects_changed_stock_receipt_seed_result_or_tool(self):
        e.capture_stock(self.temp,SOURCE,RUN,BUILDER)
        pins=self.pins()
        e.finish(self.temp,SOURCE,RUN,BUILDER,False,*pins,p.spent.SOURCE_PREREQUISITE_SCOPE)
        for path in (self.directory/e.STOCK,self.directory/e.SEED,self.directory/e.RESULT):
            original=path.read_bytes();path.write_bytes(original+b"x")
            with self.assertRaises((ValueError,UnicodeError)):
                e.finish(self.temp,SOURCE,RUN,BUILDER,True,*pins,p.spent.SOURCE_PREREQUISITE_SCOPE)
            path.write_bytes(original)
        self.signed_receipt(builder_image_id="sha256:"+"d"*64)
        with self.assertRaises(ValueError):
            e.finish(self.temp,SOURCE,RUN,BUILDER,True,*pins,p.spent.SOURCE_PREREQUISITE_SCOPE)
        self.signed_receipt()
        self.assertEqual(self.pins(),pins)
        e.finish(self.temp,SOURCE,RUN,BUILDER,True,*pins,p.spent.SOURCE_PREREQUISITE_SCOPE)
        for index in range(3):
            wrong=list(pins);wrong[index]="f"*64
            with self.assertRaises(ValueError):
                e.finish(self.temp,SOURCE,RUN,BUILDER,True,*wrong,p.spent.SOURCE_PREREQUISITE_SCOPE)


if __name__=="__main__":
    unittest.main()

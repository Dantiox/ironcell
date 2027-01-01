#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Mocked HTTPS and synthetic regular files; never execute RPM/Podman tools."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("stage",Path(__file__).with_name("memos-skopeo-staging.py"))
s = importlib.util.module_from_spec(spec);spec.loader.exec_module(s)
p = s.preboot


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class Staging(unittest.TestCase):
    def setUp(self):
        work=tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        home=Path(work.name)
        self.temp=home/"runner";self.temp.mkdir(mode=0o700)
        self.root=home/"repo";(self.root/"dist/guest").mkdir(parents=True,mode=0o700)
        self.stage=self.temp/s.WORK
        self.rpm=b"fixture package bytes"
        self.exe=b"fixture binary bytes"
        self.rpms=b"podman\t0:test\n"
        (self.root/"dist/guest/GUEST-RPMS.txt").write_bytes(self.rpms)
        for target,name,value in ((p,"RPM",digest(self.rpm)),(p,"RPM_SIZE",len(self.rpm)),
                                  (p,"SKOPEO",digest(self.exe)),(p,"SKOPEO_SIZE",len(self.exe)),
                                  (s,"ROOT",self.root)):
            m=patch.object(target,name,value);m.start();self.addCleanup(m.stop)

    def test_preflight_exclusive(self):
        s.preflight(self.temp)
        self.stage.mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            s.preflight(self.temp)

    def test_download_strict_direct_http200(self):
        self.stage.mkdir(mode=0o700)
        def run(args,**kwargs):
            self.assertEqual(args[:2],["curl","--disable"])
            self.assertEqual(args[-2:],["--url",s.URL])
            self.assertNotIn("-L",args)
            self.assertNotIn("--location",args)
            self.assertNotIn("--insecure",args)
            self.assertEqual(args[args.index("--proto")+1],"=https")
            self.assertEqual(args[args.index("--max-filesize")+1],str(len(self.rpm)))
            self.assertEqual(kwargs["timeout"],90)
            self.assertEqual(kwargs["env"],{"PATH":"/usr/bin:/bin","LC_ALL":"C","HOME":str(self.stage)})
            Path(args[args.index("--output")+1]).write_bytes(self.rpm)
            return types.SimpleNamespace(stdout=b"200")
        s.download(self.temp,run)
        self.assertEqual((self.stage/"skopeo.rpm").read_bytes(),self.rpm)
        with self.assertRaises(ValueError):
            s.download(self.temp,run)

    def test_redirect_non200_and_wrong_hash_refused(self):
        for status,data in ((b"302",self.rpm),(b"404",self.rpm),(b"200",b"x"*len(self.rpm)),(b"200",self.rpm+b"x")):
            with tempfile.TemporaryDirectory(dir=self.temp) as directory:
                temp=Path(directory)
                stage=temp/s.WORK;stage.mkdir(mode=0o700)
                def run(args,**kwargs):
                    (stage/"skopeo.rpm").write_bytes(data)
                    return types.SimpleNamespace(stdout=status)
                with self.assertRaises(ValueError):
                    s.download(temp,run)
                self.assertFalse((temp/s.OUTPUT).exists())

    def seed_stage(self):
        self.stage.mkdir(mode=0o700)
        for name,raw in (("skopeo.rpm",self.rpm),("skopeo",self.exe),("builder-rpms",self.rpms)):
            (self.stage/name).write_bytes(raw)
            (self.stage/name).chmod(0o600)

    def test_closed_publish_and_preboot_reader_cross_contract(self):
        self.seed_stage()
        builder="sha256:"+"a"*64;source="b"*40
        result=s.publish(self.temp,source,"123",builder)
        final=self.temp/s.OUTPUT
        self.assertEqual({x.name for x in final.iterdir()},{"skopeo","skopeo.rpm","builder-rpms","SEED-PROVENANCE.json"})
        raw=(final/"SEED-PROVENANCE.json").read_bytes()
        self.assertEqual(result,digest(raw))
        self.assertEqual(json.loads(raw)["builder_image_id"],builder)
        self.assertEqual(final.stat().st_mode & 0o777,0o700)
        for path in final.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777,0o600)
        # Exact preboot consumer uses the same fixed receipt fields/pins.
        guard=types.SimpleNamespace(temp=self.temp,source=source,marker="run-123-attempt-1.spent")
        self.assertEqual(p.verify_skopeo(guard,result,digest(self.rpms)),final/"skopeo")
        with self.assertRaises(FileExistsError):
            s.publish(self.temp,source,"123",builder)

    def test_bad_inventory_or_binary_refused_without_receipt(self):
        self.seed_stage()
        (self.stage/"builder-rpms").write_bytes(b"drift")
        with self.assertRaises(ValueError):
            s.publish(self.temp,"b"*40,"123","sha256:"+"a"*64)
        self.assertFalse((self.temp/s.OUTPUT).exists())
        (self.stage/"builder-rpms").write_bytes(self.rpms)
        (self.stage/"skopeo").write_bytes(b"wrong")
        with self.assertRaises(ValueError):
            s.publish(self.temp,"b"*40,"123","sha256:"+"a"*64)
        self.assertFalse((self.temp/s.OUTPUT).exists())

    def test_fixed_signature_pipeline_precedes_publication(self):
        shell=(Path(__file__).with_name("ci-prepare-memos-skopeo.sh")).read_text()
        stages=["verified-bundle","builder-identity","fedora-key-read","fedora-key-identity","signed-package",
                "fixture-executable-extract","fixture-executable-identity","fixture-executable-deps",
                "fixture-executable-version","publish-receipt"]
        offsets=[shell.index("stage="+stage) for stage in stages]
        self.assertEqual(offsets,sorted(offsets))
        for required in ("set -euo pipefail","--network=none --pull=never --read-only",
                         "rpmkeys --dbpath /tmp/fixture-rpmdb --checksig --verbose",
                         "Header SHA256 digest: OK","Payload SHA256 digest: OK",
                         "./usr/bin/skopeo","1:1.25.1-2.fc45.x86_64","libsubid.so.6 =>",
                         "849f8f0f9443e56435f4302f81ccadcf6a56da21",
                         "memos-skopeo-staging.py publish"):
            self.assertIn(required,shell)
        self.assertNotIn("skopeo copy",shell)
        self.assertNotIn("rpm -i",shell)


if __name__=="__main__":
    unittest.main()

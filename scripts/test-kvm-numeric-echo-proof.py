#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure/real synthetic ext4 fixtures only; never boot a VM or import an image."""
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

spec=importlib.util.spec_from_file_location("echo",Path(__file__).with_name("kvm-numeric-echo-proof.py"))
echo=importlib.util.module_from_spec(spec);spec.loader.exec_module(echo)


class EchoTest(unittest.TestCase):
    def test_exact_typed_receipt(self):
        self.assertEqual(echo.EXPECTED["guest_uid"],66536)
        self.assertEqual(echo.EXPECTED["guest_gid"],66536)
        self.assertTrue(echo.EXPECTED["offline_content_verified"])
        self.assertTrue(echo.EXPECTED["no_ports"])
        self.assertEqual(echo.EXPECTED["pids_limit"],512)
        self.assertNotIn("rootless",echo.EXPECTED)
        self.assertNotIn("http",echo.EXPECTED)
        value=dict(echo.EXPECTED,version=True)
        self.assertFalse(echo.health.canonical_equal(value,echo.EXPECTED))

    def test_exact_authenticated_replay_refusal(self):
        raw=b'{"error":"numeric echo fixture proof unavailable"}'
        echo.exact_replay((503,["no-store"],raw))
        for bad in ((200,["no-store"],raw),(409,["no-store"],raw),(503,[],raw),
                    (503,["no-store","no-store"],raw),(503,["no-store"],b'{}'),
                    (503,["no-store"],b'{"error":"numeric echo fixture proof unavailable","extra":false}'),
                    (503,["no-store"],b'{"error":"wrong","error":"numeric echo fixture proof unavailable"}')):
            with self.subTest(bad=bad), self.assertRaises((ValueError,RuntimeError)):
                echo.exact_replay(bad)

    @unittest.skipUnless(shutil.which("mkfs.ext4") and shutil.which("debugfs"),"requires e2fsprogs")
    def test_exact_injection_preserves_fixed_metadata_and_does_not_replace(self):
        with tempfile.TemporaryDirectory() as work:
            folder=Path(work)
            root=folder/"root";root.mkdir()
            (root/"usr/bin").mkdir(parents=True)
            (root/"var/lib").mkdir(parents=True)
            image=folder/"fixture.ext4"
            subprocess.run(["mkfs.ext4","-q","-F","-d",str(root),str(image),"8192"],
                           check=True,capture_output=True)
            fixture=folder/"synthetic";fixture.write_bytes(b"synthetic executable not executed")
            echo.inject_file(image,"/usr/bin/skopeo",fixture,0o755,4096,folder/"verify-exec")
            echo.mk_dir(image,"/var/lib/ironcell-fixture")
            echo.mk_dir(image,"/var/lib/ironcell-fixture/http-echo-dir")
            echo.inject_file(image,"/var/lib/ironcell-fixture/http-echo-dir/manifest.json",
                             fixture,0o400,4096,folder/"verify-data")
            self.assertEqual(echo.disk_tools.directory_entries(image,"/var/lib/ironcell-fixture/http-echo-dir"),{"manifest.json"})
            with self.assertRaises((ValueError,RuntimeError)):
                echo.inject_file(image,"/usr/bin/skopeo",fixture,0o755,4096,folder/"verify-again")
            echo.disk_tools.fsck(image)

if __name__=="__main__":unittest.main()

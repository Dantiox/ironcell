#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure/real synthetic ext4 fixtures only; never boot a VM or import an image."""
import importlib.util
import json
import os
import hashlib
from unittest.mock import patch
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

    def test_stage_private_single_link_copy_and_fixture_reader(self):
        script=echo.ROOT/"scripts/stage-numeric-echo-fixture.sh"
        with tempfile.TemporaryDirectory() as work:
            folder=Path(work)
            base=folder/"target/numeric-echo-proof-fixture"
            debug=base/"debug";debug.mkdir(parents=True)
            source=debug/"ironcell-guestd"
            # Synthetic ELF identification and exact fixture-only markers.
            binary=b"\x7fELF\x02\x01"+b"\x00"*12+b"\x3e\x00"+echo.PROFILE.encode()+echo.ROUTE.encode()
            source.write_bytes(binary)
            os.link(source,debug/"cargo-deps-hardlink")
            self.assertEqual(source.stat().st_nlink,2)
            with self.assertRaises((ValueError,RuntimeError)):
                echo.health.bounded(source,128<<20)
            def stage(ok):
                result=subprocess.run(["bash",str(script)],cwd=folder,capture_output=True,timeout=5)
                self.assertEqual(result.returncode==0,ok)
            stage(True)
            copy=base/"staged/ironcell-guestd"
            self.assertEqual(copy.stat().st_nlink,1)
            self.assertEqual(copy.stat().st_mode&0o777,0o700)
            self.assertFalse(os.path.samefile(source,copy))
            with patch.object(echo,"ROOT",folder):
                actual,digest=echo.fixture_binary()
                self.assertEqual(actual,copy)
                self.assertEqual(digest,hashlib.sha256(binary).hexdigest())
            stage(False) # existing stage cannot be overwritten
            copy.unlink()
            os.link(source,base/"staged/ironcell-guestd")
            stage(False) # hardlinked destination unchanged
            self.assertEqual(source.stat().st_nlink,3)
            (base/"staged/ironcell-guestd").unlink()
            (base/"staged").rmdir()
            (base/"staged").symlink_to(base/"missing")
            stage(False)
            (base/"staged").unlink()
            source.unlink()
            source.symlink_to(debug/"cargo-deps-hardlink")
            stage(False)
            self.assertFalse((base/"staged").exists())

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

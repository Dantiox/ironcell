#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure offline full-patch artifact contract tests, not actual kernel builds."""
import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("secureblue",ROOT/"scripts/verify-secureblue-kernel.py")
secureblue=importlib.util.module_from_spec(spec);spec.loader.exec_module(secureblue)

def fixture(config):
    inner=b"\x7fELF"+b"abc"*20+b"IKCFG_ST"+gzip.compress(config)+b"IKCFG_ED"
    payload=gzip.compress(inner)
    image=bytearray(4096)
    image[0x1FE:0x200]=b"\x55\xaa";image[0x202:0x206]=b"HdrS";image[0x1F1]=7
    struct.pack_into("<H",image,0x206,0x20F)
    struct.pack_into("<II",image,0x248,0,len(payload))
    return bytes(image)+payload

class FullSecureblue(unittest.TestCase):
    def report(self):
        pins=json.loads((secureblue.POLICY/"secureblue-reference-patches.json").read_text())
        return [f"{name} {pins[name]} applied\n" for name in secureblue.ORDER]
    def test_exact_order_and_all_applied(self):
        lines=self.report()
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"report"
            path.write_text("".join(lines));secureblue.patch_report(path)
            for bad in (lines[:-1],lines+[lines[0]],list(reversed(lines)),
                        [x.replace("applied","applies") for x in lines],
                        [x.replace("applied","check_failed") for x in lines],
                        [lines[0].replace(lines[0].split()[1],"0"*64)]+lines[1:]):
                path.write_text("".join(bad))
                with self.assertRaises(ValueError):secureblue.patch_report(path)
    def test_complete_source_and_config_correlation(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);config=b"CONFIG_IKCONFIG=y\n"
            (root/"bzImage").write_bytes(fixture(config))
            (root/"KERNEL-CONFIG.txt").write_bytes(config)
            (root/"KERNEL-BUILDER-RPMS.txt").write_text("gcc\t0:1-1.fc45.x86_64\n")
            (root/"SECUREBLUE-PATCH-CHECK.txt").write_text("".join(self.report()))
            sha=lambda name:hashlib.sha256((root/name).read_bytes()).hexdigest()
            commit="1"*40
            evidence=dict(secureblue.PINS,schema="1",ironcell_source_commit=commit,
                          fragment_sha256=secureblue.base.digest(secureblue.POLICY/"ironcell.fragment",65536),
                          secureblue_fragment_sha256=secureblue.base.digest(secureblue.POLICY/"secureblue-full.fragment",65536),
                          final_config_sha256=sha("KERNEL-CONFIG.txt"),kernel_sha256=sha("bzImage"),
                          builder_rpms_sha256=sha("KERNEL-BUILDER-RPMS.txt"),
                          secureblue_patch_check_sha256=sha("SECUREBLUE-PATCH-CHECK.txt"),
                          kernel_size_bytes=str((root/"bzImage").stat().st_size))
            def write():
                (root/"KERNEL-BUILD.txt").write_text("".join(f"{key}={value}\n" for key,value in evidence.items()))
                (root/"SHA256SUMS.txt").write_text("".join(f"{sha(name)}  {name}\n" for name in secureblue.base.ARTIFACTS))
            write()
            # Synthetic bytes only; actual compiled config verifier is never mocked in CLI.
            with patch.object(secureblue.subprocess,"run"):
                self.assertEqual(secureblue.verify(root,commit),evidence)
                with self.assertRaises(ValueError):secureblue.verify(root,"2"*40)
                evidence["kernel_release"]=secureblue.base.PINS["kernel_release"];write()
                with self.assertRaises(ValueError):secureblue.verify(root,commit)
                evidence["kernel_release"]=secureblue.KERNEL_RELEASE
                (root/"KERNEL-CONFIG.txt").write_bytes(b"CONFIG_IKCONFIG=n\n")
                evidence["final_config_sha256"]=sha("KERNEL-CONFIG.txt");write()
                with self.assertRaises(ValueError):secureblue.verify(root,commit)
    def test_distinct_builder_fails_outside_hosted(self):
        path=ROOT/"scripts/build-secureblue-guest-kernel.sh"
        result=subprocess.run(["bash",str(path)],env={"PATH":os.environ["PATH"]},capture_output=True,timeout=5)
        self.assertNotEqual(result.returncode,0)
        text=path.read_text()
        self.assertIn("dist/guest-kernel-secureblue",text)
        self.assertIn("--network none --cap-drop=ALL",text)
        self.assertNotIn("/usr/share/ironcell",text)
        inner=(ROOT/"scripts/guest-kernel/build-secureblue-inside.sh").read_text()
        self.assertIn('["git","apply","--check","-"]',inner)
        self.assertIn('["git","apply",str(patch)]',inner)
        self.assertIn("secureblue-full.fragment",inner)
        self.assertNotEqual(secureblue.PINS["patch_policy"],secureblue.base.PINS["patch_policy"])
if __name__=="__main__":
    unittest.main()

#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import hashlib
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
SCRIPT=ROOT/"scripts/kvm-fixed-readonly-recheck.py"
spec=importlib.util.spec_from_file_location("recheck",SCRIPT)
recheck=importlib.util.module_from_spec(spec);spec.loader.exec_module(recheck)

class Recheck(unittest.TestCase):
    def test_refuse_nonhosted_entrypoint(self):
        result=subprocess.run([sys.executable,"-B",str(SCRIPT)],cwd=ROOT,
             env={**os.environ,"GITHUB_ACTIONS":"false"},capture_output=True,timeout=10)
        self.assertEqual(result.returncode,1)
        self.assertEqual(result.stderr,b"Fixed readonly recheck staging failed (details withheld)\n")

    def test_bundle_preserves_current_guest_source_and_exact_rootfs(self):
        with tempfile.TemporaryDirectory() as work:
            root=Path(work); original=root/"original";original.mkdir()
            kernel=root/"kernel";kernel.write_bytes(b"synthetic historical kernel")
            stock_kernel=b"synthetic stock kernel"
            stock_sha=hashlib.sha256(stock_kernel).hexdigest()
            commit="a"*40
            pin={**recheck.PIN,"kernel_sha256":hashlib.sha256(kernel.read_bytes()).hexdigest(),
                 "kernel_bytes":kernel.stat().st_size,"source_commit":"b"*40}
            fields={"schema":"1","source_commit":commit,"guest_base":"fixture",
                    "guest_base_original_tag":"fixture","guest_arch":"amd64","kernel_release":recheck.trial.STOCK_RELEASE,
                    "kernel_sha256":stock_sha,"guestd_sha256":"c"*64,"rootfs_size_mib":"1"}
            for file,data in (("vmlinux",stock_kernel),("rootfs.ext4",b"fixture rootfs"),("GUEST-RPMS.txt",b"fixture rpm\n")):
                (original/file).write_bytes(data)
            (original/"GUEST-BUILD.txt").write_text("".join(f"{key}={value}\n" for key,value in fields.items()))
            recheck.stock.write_manifest(original)
            destination=root/"new"
            with patch.object(recheck,"PIN",pin),patch.object(recheck.trial,"STOCK_SHA",stock_sha):
                recheck.package(original,destination,kernel,commit,ordinary=False)
                produced=recheck.builder.fields(destination/"GUEST-BUILD.txt")
                self.assertEqual(produced["source_commit"],commit)
                self.assertNotEqual(produced["source_commit"],pin["source_commit"])
                self.assertEqual(produced["kernel_sha256"],pin["kernel_sha256"])
                self.assertEqual((destination/"rootfs.ext4").read_bytes(),(original/"rootfs.ext4").read_bytes())
                with self.assertRaises(ValueError):
                    recheck.package(original,destination,kernel,commit,ordinary=False)
                with self.assertRaises(ValueError):
                    recheck.package(original,root/"bad",kernel,"d"*40,ordinary=False)
                kernel.write_bytes(b"tamper")
                with self.assertRaises(ValueError):
                    recheck.package(original,root/"bad",kernel,commit,ordinary=False)
                self.assertFalse((root/"bad").exists())

if __name__=="__main__":
    unittest.main()

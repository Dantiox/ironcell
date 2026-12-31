#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure byte-level tests: no network, Podman, RPM DB or kernel build."""
import gzip
import hashlib
import importlib.util
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import json

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("hardened_kernel",ROOT/"scripts/verify-hardened-kernel.py")
kernel=importlib.util.module_from_spec(spec)
spec.loader.exec_module(kernel)

def fixture(config=b"CONFIG_IKCONFIG=y\n", marker=True):
    inner=b"\x7fELF"+b"abc"*20
    if marker: inner+=b"IKCFG_ST"+gzip.compress(config)+b"IKCFG_ED"
    payload=gzip.compress(inner)
    start=4096
    image=bytearray(start)
    image[0x1FE:0x200]=b"\x55\xaa"
    image[0x202:0x206]=b"HdrS"
    image[0x1F1]=7
    struct.pack_into("<H",image,0x206,0x20F)
    struct.pack_into("<II",image,0x248,0,len(payload))
    return bytes(image)+payload

class HardenedKernel(unittest.TestCase):
    def test_exact_embedded_config(self):
        value=b"CONFIG_IKCONFIG=y\nCONFIG_KERNEL_GZIP=y\n"
        self.assertEqual(kernel.embedded_config(fixture(value)),value)
        for bad in (b"not a kernel",fixture(marker=False),fixture()[:-1],fixture()[:0x202]+b"FAIL"+fixture()[0x206:]):
            with self.assertRaises((ValueError,kernel.zlib.error)):
                kernel.embedded_config(bad)
        bad=bytearray(fixture())
        struct.pack_into("<II",bad,0x248,0,2**32-1)
        with self.assertRaises(ValueError): kernel.embedded_config(bad)
    def test_bounded_gzip_and_strict_metadata(self):
        with self.assertRaises(ValueError): kernel.bounded_gzip(gzip.compress(b"x"*4096),1024)
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); p=root/"evidence"
            p.write_text("schema=1\nschema=2\n")
            with self.assertRaises(ValueError): kernel.fields(p)
            p.write_text("schema=1")
            with self.assertRaises(ValueError): kernel.fields(p)
            p.write_text("schema=1\nbad key=value\n")
            with self.assertRaises(ValueError): kernel.fields(p)
            p.write_text("schema=1\n")
            self.assertEqual(kernel.fields(p),{"schema":"1"})
            (root/"link").symlink_to(p)
            with self.assertRaises(ValueError): kernel.fields(root/"link")
    def test_strict_manifest(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); rows=[]
            for name in kernel.ARTIFACTS:
                (root/name).write_bytes(name.encode())
                rows.append(f"{hashlib.sha256(name.encode()).hexdigest()}  {name}\n")
            manifest=root/"SHA256SUMS.txt"
            manifest.write_text("".join(rows))
            self.assertEqual(len(kernel.manifest(root)),5)
            for bad in (rows[:-1],rows+[rows[0]],rows+["0"*64+"  ../whoops\n"]):
                manifest.write_text("".join(bad))
                with self.assertRaises(ValueError):kernel.manifest(root)
            manifest.write_text("".join(rows)); (root/"bzImage").write_bytes(b"changed")
            with self.assertRaises(ValueError):kernel.manifest(root)
    def test_complete_evidence_and_actual_embedded_bytes(self):
        # A synthetic bzImage is not boot evidence; the subprocess seam is
        # only for this unit test, never used by the verifier CLI.
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            config=b"CONFIG_IKCONFIG=y\n"
            (root/"bzImage").write_bytes(fixture(config))
            (root/"KERNEL-CONFIG.txt").write_bytes(config)
            (root/"KERNEL-BUILDER-RPMS.txt").write_text("gcc\t0:1-1.fc45.x86_64\n")
            refs=json.loads((kernel.POLICY/"secureblue-reference-patches.json").read_text())
            (root/"SECUREBLUE-PATCH-CHECK.txt").write_text("".join(f"{key} {value} check_failed\n" for key,value in refs.items()))
            def sha(name): return hashlib.sha256((root/name).read_bytes()).hexdigest()
            source="1"*40
            evidence=dict(kernel.PINS,schema="1",ironcell_source_commit=source,
                          fragment_sha256=kernel.digest(kernel.POLICY/"ironcell.fragment",65536),
                          kernel_sha256=sha("bzImage"),final_config_sha256=sha("KERNEL-CONFIG.txt"),
                          builder_rpms_sha256=sha("KERNEL-BUILDER-RPMS.txt"),
                          secureblue_patch_check_sha256=sha("SECUREBLUE-PATCH-CHECK.txt"),
                          kernel_size_bytes=str((root/"bzImage").stat().st_size))
            def write():
                (root/"KERNEL-BUILD.txt").write_text("".join(f"{key}={value}\n" for key,value in evidence.items()))
                (root/"SHA256SUMS.txt").write_text("".join(f"{sha(name)}  {name}\n" for name in kernel.ARTIFACTS))
            write()
            with patch.object(kernel.subprocess,"run"):
                self.assertEqual(kernel.verify(root,source),evidence)
                with self.assertRaises(ValueError): kernel.verify(root,"2"*40)
                evidence["source_srpm_sha256"]="f"*64;write()
                with self.assertRaises(ValueError): kernel.verify(root,source)
                evidence["source_srpm_sha256"]=kernel.PINS["source_srpm_sha256"]
                # Forged report and manifest still cannot detach an embedded config.
                (root/"KERNEL-CONFIG.txt").write_bytes(b"CONFIG_IKCONFIG=n\n")
                evidence["final_config_sha256"]=sha("KERNEL-CONFIG.txt");write()
                with self.assertRaises(ValueError):kernel.verify(root,source)
    def test_hosted_gate_and_no_production_override(self):
        script=ROOT/"scripts/build-hardened-guest-kernel.sh"
        result=subprocess.run(["bash",str(script)],env={"PATH":os.environ["PATH"]},capture_output=True,timeout=5)
        self.assertNotEqual(result.returncode,0)
        source=script.read_text()
        for marker in ('= github-hosted','= workflow_dispatch','--network none','--cap-drop=ALL','--pull=never',"--max-filesize 180000000"):
            self.assertIn(marker,source)
        self.assertNotIn("/usr/share/ironcell",source)
        self.assertNotIn("--privileged",source)
        self.assertIn(kernel.STOCK_SHA,(ROOT/"scripts/build-guest.sh").read_text())
if __name__=="__main__":
    unittest.main()

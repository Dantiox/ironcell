#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure hosted CPU128 artifact and provenance tests, no actual build or VMM."""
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

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("cpu128_kernel",ROOT/"scripts/verify-secureblue-cpu128-kernel.py")
cpu=importlib.util.module_from_spec(spec);spec.loader.exec_module(cpu)


def config(after,extra=None):
    values=cpu.diff.cpu.full.policy()|{"CONFIG_LSM":'"lockdown,yama,selinux,landlock"'}
    for key,transition in cpu.diff.EXACT.items():
        value=transition[int(after)]
        if value is not None:values[key]=value
    for key,value in (extra or {}).items():
        if value is None:values.pop(key,None)
        else:values[key]=value
    return ("# Automatically generated file; DO NOT EDIT.\n"+"\n".join(
        f"# {key} is not set" if value=="n" else f"{key}={value}" for key,value in sorted(values.items()))+"\n").encode()


def image(config_data,release=cpu.KERNEL_RELEASE):
    inner=b"\x7fELF"+b"abc"*20+b"IKCFG_ST"+gzip.compress(config_data)+b"IKCFG_ED"
    payload=gzip.compress(inner)
    result=bytearray(4096)
    result[0x1FE:0x200]=b"\x55\xaa";result[0x202:0x206]=b"HdrS";result[0x1F1]=7
    struct.pack_into("<H",result,0x206,0x20F)
    struct.pack_into("<H",result,0x20E,0x100)
    version=(release+" (fixture)\x00").encode("ascii")
    result[0x300:0x300+len(version)]=version
    struct.pack_into("<II",result,0x248,0,len(payload))
    return bytes(result)+payload


class Candidate(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup);self.root=Path(temp.name)
        self.commit="a"*40
        self.full=config(False);self.final=config(True)
        self.write_files()
    def write_files(self):
        root=self.root
        (root/"bzImage").write_bytes(image(self.final))
        (root/"KERNEL-CONFIG.txt").write_bytes(self.final)
        (root/"FULL-BASELINE-CONFIG.txt").write_bytes(self.full)
        (root/"CPU128-CONFIG-DIFF.txt").write_bytes(cpu.diff.render(cpu.diff.verify(self.full,self.final)))
        (root/"KERNEL-BUILDER-RPMS.txt").write_text("gcc\t0:1-1.fc45.x86_64\n")
        pins=json.loads((cpu.POLICY/"secureblue-reference-patches.json").read_text())
        (root/"SECUREBLUE-PATCH-CHECK.txt").write_text("".join(f"{name} {pins[name]} applied\n" for name in cpu.full.ORDER))
        self.renew()
    def renew(self,changes=None):
        root=self.root
        sha=lambda name:hashlib.sha256((root/name).read_bytes()).hexdigest()
        metadata=dict(cpu.PINS,schema="1",ironcell_source_commit=self.commit,
                      fragment_sha256=cpu.base.digest(cpu.POLICY/"ironcell.fragment",65536),
                      secureblue_fragment_sha256=cpu.base.digest(cpu.POLICY/"secureblue-full.fragment",65536),
                      cpu128_fragment_sha256=cpu.base.digest(cpu.POLICY/"secureblue-cpu128.fragment",65536),
                      full_baseline_config_sha256=sha("FULL-BASELINE-CONFIG.txt"),
                      cpu128_config_diff_sha256=sha("CPU128-CONFIG-DIFF.txt"),
                      final_config_sha256=sha("KERNEL-CONFIG.txt"),
                      kernel_sha256=sha("bzImage"),builder_rpms_sha256=sha("KERNEL-BUILDER-RPMS.txt"),
                      secureblue_patch_check_sha256=sha("SECUREBLUE-PATCH-CHECK.txt"),
                      kernel_size_bytes=str((root/"bzImage").stat().st_size))
        metadata.update(changes or {})
        (root/"KERNEL-BUILD.txt").write_text("".join(f"{k}={v}\n" for k,v in sorted(metadata.items())))
        (root/"SHA256SUMS.txt").write_text("".join(f"{sha(name)}  {name}\n" for name in cpu.ARTIFACTS))
        return metadata
    def test_exact_hosted_artifact_and_no_native_substitute(self):
        expected=self.renew()
        self.assertEqual(cpu.verify(self.root,self.commit),expected)
        with self.assertRaises(ValueError):cpu.verify(self.root,"b"*40)
        (self.root/"KERNEL-LOCAL-BUILD.txt").write_text("builder_kind=authorized_native_fedora45_not_ci\n")
        with self.assertRaises(ValueError):cpu.verify(self.root,self.commit)
        (self.root/"KERNEL-LOCAL-BUILD.txt").unlink()
        self.renew({"patch_policy":cpu.full.PINS["patch_policy"]})
        with self.assertRaises(ValueError):cpu.verify(self.root,self.commit)
    def test_rehash_wrong_release_baseline_report_or_config_still_refused(self):
        for case in ("release","baseline","diff","embedded","patch","extra"):
            with self.subTest(case=case):
                self.write_files()
                if case=="release":(self.root/"bzImage").write_bytes(image(self.final,cpu.full.KERNEL_RELEASE))
                elif case=="baseline":(self.root/"FULL-BASELINE-CONFIG.txt").write_bytes(config(False,{"CONFIG_NR_CPUS":"4096"}))
                elif case=="diff":(self.root/"CPU128-CONFIG-DIFF.txt").write_text("CONFIG_NR_CPUS 8192 128\n")
                elif case=="embedded":(self.root/"bzImage").write_bytes(image(config(True,{"CONFIG_UNUSED":"y"})))
                elif case=="patch":(self.root/"SECUREBLUE-PATCH-CHECK.txt").write_text("incorrect\n")
                else:(self.root/"untracked").write_text("unexpected\n")
                self.renew()
                with self.assertRaises(ValueError):cpu.verify(self.root,self.commit)
                if case=="extra":(self.root/"untracked").unlink()
    def test_strict_manifest_and_hosted_guard(self):
        path=self.root/"SHA256SUMS.txt"
        path.write_text(path.read_text()+path.read_text().splitlines()[0]+"\n")
        with self.assertRaises(ValueError):cpu.verify(self.root,self.commit)
        builder=ROOT/"scripts/build-secureblue-cpu128-guest-kernel.sh"
        result=subprocess.run(["bash",str(builder)],env={"PATH":os.environ["PATH"]},capture_output=True,timeout=5)
        self.assertNotEqual(result.returncode,0)
        text=builder.read_text();inner=(cpu.POLICY/"build-secureblue-cpu128-inside.sh").read_text()
        self.assertIn("dist/guest-kernel-secureblue-cpu128",text)
        self.assertIn("--network none --cap-drop=ALL",text)
        self.assertIn("build-secureblue-cpu128-inside.sh",text)
        self.assertNotIn("/usr/share/ironcell",text)
        self.assertLess(inner.index("cp .config /work/FULL-BASELINE-CONFIG.txt"),inner.index("/policy/secureblue-cpu128.fragment"))
        self.assertLess(inner.index("verify-secureblue-cpu128-diff.py"),inner.index('make -j"$jobs" bzImage'))
        self.assertIn("cmp -s /work/CPU128-CONFIG-DIFF.txt /work/embedded-diff.txt",inner)
        prefix=inner.split("# Resolve and preserve the full baseline",1)[0]
        old=(cpu.POLICY/"build-secureblue-inside.sh").read_text().split("jobs=$(nproc)",1)[0]
        self.assertEqual(prefix.split("set -euo pipefail",1)[1],old.split("set -euo pipefail",1)[1])


if __name__=="__main__":unittest.main()

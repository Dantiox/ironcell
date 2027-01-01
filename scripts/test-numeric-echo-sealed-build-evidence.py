#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Synthetic bounded schema5 receipt fixtures; no guest payload or build."""
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location("evidence",Path(__file__).with_name("numeric-echo-sealed-build-evidence.py"))
evidence=importlib.util.module_from_spec(spec);spec.loader.exec_module(evidence)


class Schema5EvidenceTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.directory=Path(tmp.name)/evidence.BUNDLE.name;self.directory.mkdir()
        self.source="a"*40
        self.fields={"schema":"5","source_commit":self.source,"guest_base":"quay.io/fedora/fedora-minimal@sha256:"+"b"*64,
                     "guest_base_original_tag":"quay.io/fedora/fedora-minimal:45","guest_arch":"amd64",
                     "kernel_release":"ch-release-v7.2.8-20261223","kernel_sha256":evidence.KERNEL,
                     "guestd_sha256":"c"*64,"rootfs_size_mib":"768","guest_variant":evidence.VARIANT,
                     "outer_uid_count":"131072","outer_gid_count":"131072","init_sha256":evidence.INIT}
    def update(self,fields=None,rpms=b"podman\t5:6.2.1-1.fc45.x86_64\n"):
        build="".join(f"{k}={v}\n" for k,v in (fields or self.fields).items()).encode()
        entries={"vmlinux":evidence.KERNEL,"rootfs.ext4":"e"*64,
                 "GUEST-BUILD.txt":hashlib.sha256(build).hexdigest(),"GUEST-RPMS.txt":hashlib.sha256(rpms).hexdigest()}
        manifest="".join(f"{digest}  {name}\n" for name,digest in entries.items()).encode()
        for name,value in (("GUEST-BUILD.txt",build),("GUEST-RPMS.txt",rpms),("SHA256SUMS.txt",manifest)):
            (self.directory/name).write_bytes(value)
        return entries
    def capture(self,**kwargs):
        args={"source":self.source,"ref":evidence.SOURCE_REF,"run_id":"42","attempt":"1"}|kwargs
        return evidence.capture(self.directory,**args)
    def test_exact_closed_schema5_metadata(self):
        entries=self.update()
        value=self.capture()
        self.assertEqual(value["guest_build_schema"],5)
        self.assertEqual(value["guest_variant"],evidence.VARIANT)
        self.assertEqual(value["assets"],entries)
        self.assertEqual(value["manifest_sha256"],hashlib.sha256((self.directory/"SHA256SUMS.txt").read_bytes()).hexdigest())
        # This small receipt deliberately cannot re-extract full payloads.
        self.assertFalse((self.directory/"rootfs.ext4").exists())
    def test_schema_source_and_variant_swaps_refused(self):
        for key,bad in (("schema","4"),("schema","3"),("guest_variant","disjoint_numeric_v1"),("outer_uid_count","65536"),
                        ("outer_gid_count","65536"),("source_commit","f"*40),("kernel_sha256","0"*64),
                        ("init_sha256","d"*64),("init_sha256","short"),("rootfs_size_mib","8193"),("guest_arch","arm64")):
            self.update(self.fields|{key:bad})
            with self.assertRaises(ValueError):self.capture()
        self.update()
        for kwargs in ({"source":"d"*40},{"ref":"refs/heads/main"},{"run_id":"0"},{"attempt":"01"}):
            with self.assertRaises(ValueError):self.capture(**kwargs)
    def test_fixture_rpm_and_tampered_manifest_refused(self):
        for name in ("skopeo","qemu-system-x86","libvirt-daemon-driver-qemu"):
            self.update(rpms=f"podman\t5:6.2.1-1.fc45.x86_64\n{name}\t1:1.0-1.fc45.x86_64\n".encode())
            with self.assertRaises(ValueError):self.capture()
        self.update()
        checksum=self.directory/"SHA256SUMS.txt";raw=checksum.read_bytes()
        for invalid in (raw+raw.splitlines(keepends=True)[0],b"x"*4097,raw.replace(b"  rootfs.ext4",b"  ../rootfs.ext4")):
            checksum.write_bytes(invalid)
            with self.assertRaises(ValueError):self.capture()
        checksum.write_bytes(raw)
        (self.directory/"GUEST-BUILD.txt").write_bytes(b"tampered")
        with self.assertRaises(ValueError):self.capture()


    def test_actual_fedora_gpg_pseudo_nevra_and_no_generic_parentheses(self):
        keyrow=b"gpg-pubkey\t0:4f50a6114cd5c6976a7f1179655a4b02f577861e-6888bc98.(none)\n"
        podman=b"podman\t5:6.2.1-1.fc45.x86_64\n"
        self.update(rpms=keyrow+podman);self.capture()
        for bad in (keyrow.replace(b"gpg-pubkey",b"other-package"),
                    keyrow.replace(b"0:4f50",b"1:4f50"),keyrow.replace(b"6888bc98",b"6888bc9"),
                    keyrow.replace(b".(none)",b".x86_64"), keyrow.replace(b"4f50",b"4F50")):
            self.update(rpms=bad+podman)
            with self.assertRaises(ValueError):self.capture()

    def test_writer_independently_requires_full_payload_verifier(self):
        # Metadata-only capture accepts small evidence; the writer must not.
        self.update()
        from types import SimpleNamespace
        with patch.object(evidence,"BUNDLE",self.directory), patch.object(evidence.subprocess,"run",return_value=SimpleNamespace(returncode=1)) as verify:
            with self.assertRaisesRegex(ValueError,"payload verification"):
                evidence.capture_verified(self.directory,self.source,evidence.SOURCE_REF,"42","1")
            args=verify.call_args.args[0]
            self.assertIn("--production-variant",args)
            self.assertIn(evidence.VARIANT,args)
            self.assertIn(self.source,args)
        with patch.object(evidence,"BUNDLE",self.directory), patch.object(evidence.subprocess,"run",return_value=SimpleNamespace(returncode=0)):
            self.assertEqual(evidence.capture_verified(self.directory,self.source,evidence.SOURCE_REF,"42","1"),self.capture())


if __name__=="__main__":unittest.main()

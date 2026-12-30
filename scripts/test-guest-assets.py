#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the same guest-assets CLI that CI and the OCI build use."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("verify-guest-assets.py")
ARTIFACTS = ("vmlinux", "rootfs.ext4", "GUEST-BUILD.txt", "GUEST-RPMS.txt")


class GuestAssetsTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        for name in ARTIFACTS:
            (self.directory / name).write_bytes(name.encode() + b"\n")
        self.manifest = self.directory / "SHA256SUMS.txt"
        self.check_cli("--write", ok=True)

    def check_cli(self, *args, ok):
        result = subprocess.run(
            [sys.executable, str(SCRIPT), str(self.directory), *args],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        return result

    def test_roundtrip(self):
        self.check_cli(ok=True)

    def test_tampered_rootfs(self):
        (self.directory / "rootfs.ext4").write_bytes(b"tampered")
        self.assertIn("SHA-256 mismatch: rootfs.ext4", self.check_cli(ok=False).stderr)

    def test_missing_evidence(self):
        (self.directory / "GUEST-RPMS.txt").unlink()
        self.check_cli(ok=False)
        self.check_cli("--write", ok=False)

    def test_malformed_manifest(self):
        self.manifest.write_text("invalid\n")
        self.check_cli(ok=False)

    def test_traversal_and_duplicate(self):
        original = self.manifest.read_text()
        self.manifest.write_text(original + "0" * 64 + "  ../secret\n")
        self.check_cli(ok=False)
        self.manifest.write_text(original + original.splitlines()[0] + "\n")
        self.check_cli(ok=False)

    def test_omitted_entry_and_symlink(self):
        original = self.manifest.read_text()
        self.manifest.write_text("\n".join(original.splitlines()[:-1]) + "\n")
        self.check_cli(ok=False)
        self.manifest.write_text(original)
        (self.directory / "vmlinux").unlink()
        (self.directory / "vmlinux").symlink_to(self.directory / "rootfs.ext4")
        self.check_cli(ok=False)

    def test_missing_manifest(self):
        self.manifest.unlink()
        self.check_cli(ok=False)


if __name__ == "__main__":
    unittest.main()

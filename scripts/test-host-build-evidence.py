#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the actual host-evidence CLI with bounded synthetic fixtures."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("host-build-evidence.py")
COMMIT = "a" * 40
TAG = "ghcr.io/secureblue/iot-main-hardened:latest"
BINS = ("ironcelld", "ironcellctl", "ironcell-tui", "ironcell-setup")
PINS = (
    ("/usr/bin/cloud-hypervisor", "CH_SHA256"),
    ("/usr/bin/ch-remote", "CH_REMOTE_SHA256"),
    ("/usr/share/ironcell/firmware/hypervisor-fw", "HVF_SHA256"),
    ("/usr/share/ironcell/firmware/CLOUDHV.fd", "EDK2_SHA256"),
)


class HostEvidenceTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.out = self.root / "host-evidence"
        self.bins = self.root / "bin"
        self.bins.mkdir()
        self.source = self.root / "Containerfile"
        self.rpms = self.root / "rpm.txt"
        self.payloads = self.root / "payloads.txt"
        source = f"# source UTF-8 — comment\nARG BASE_IMAGE={TAG}\n"
        rows = []
        for name in BINS:
            payload = name.encode()
            (self.bins / name).write_bytes(payload)
            rows.append(f"{hashlib.sha256(payload).hexdigest()}  /usr/bin/{name}\n")
        for path, arg in PINS:
            pin = hashlib.sha256(path.encode()).hexdigest()
            source += f"ARG {arg}={pin}\n"
            rows.append(f"{pin}  {path}\n")
        self.source.write_text(source)
        self.payloads.write_text("".join(rows))
        self.rpms.write_text("zlib\t0\t1.2\t3.fc45\tx86_64\nbase\t1\t1.0~rc1\t1\tnoarch\n")

    def cli(self, command, *args, success=True):
        result = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), command, str(self.out), *args],
            capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode == 0, success, result.stderr)
        return result

    def create(self, *, success=True, **changes):
        args = {
            "commit": COMMIT, "base-tag": TAG,
            "base-digest": "sha256:" + "1" * 64,
            "base-image-id": "sha256:" + "2" * 64,
            "image-id": "sha256:" + "3" * 64,
            "containerfile": self.source, "bins": self.bins,
            "rpms": self.rpms, "payloads": self.payloads,
        } | changes
        return self.cli("write", *(str(value) for item in args.items()
                                   for value in ("--" + item[0], item[1])),
                        success=success)

    def verify_inputs(self, success=True):
        return self.cli("verify", "--commit", COMMIT, "--containerfile",
                        self.source, "--bins", self.bins, success=success)

    def test_roundtrip_and_canonical_order(self):
        self.create()
        self.verify_inputs()
        self.cli("verify")
        self.assertTrue((self.out / "HOST-RPMS.txt").read_text().startswith("base\t"))
        self.cli("verify", "--commit", "b" * 40, success=False)

    def test_manifest_tamper_and_extra_file(self):
        self.create()
        (self.out / "extra").write_text("extra")
        self.cli("verify", success=False)
        (self.out / "extra").unlink()
        with (self.out / "HOST-RPMS.txt").open("a") as stream:
            stream.write("zz\t0\t1\t1\tx86_64\n")
        self.cli("verify", success=False)

    def test_source_binary_changes(self):
        self.create()
        (self.bins / BINS[0]).write_text("changed")
        self.verify_inputs(success=False)

    def test_source_pin_changes(self):
        self.create()
        self.source.write_text(self.source.read_text().replace(
            hashlib.sha256(PINS[0][0].encode()).hexdigest(), "0" * 64))
        self.verify_inputs(success=False)

    def test_bad_image_identity(self):
        self.create(success=False, **{"image-id": "not-a-digest"})
        self.create(success=False, **{"image-id": "sha256:" + "2" * 64})

    def test_duplicate_unexpected_missing_payload(self):
        original = self.payloads.read_text()
        self.payloads.write_text(original + original.splitlines()[0] + "\n")
        self.create(success=False)
        self.payloads.write_text(original.replace("/usr/bin/ironcelld", "/tmp/file"))
        self.create(success=False)
        self.payloads.write_text("\n".join(original.splitlines()[:-1]) + "\n")
        self.create(success=False)

    def test_duplicate_malformed_oversized_inventory(self):
        original = self.rpms.read_text()
        self.rpms.write_text(original + original)
        self.create(success=False)
        self.rpms.write_text("package\tunknown\t1\t1\tx86_64\n")
        self.create(success=False)
        self.rpms.write_bytes(b"a" * (8 * 1024 * 1024 + 1))
        self.create(success=False)

    def test_rpm_key_pseudopackages_preserve_none_architecture(self):
        # Actual RPM 6.1 output has a full 40-hex fingerprint and no arch;
        # older RPM uses an 8-hex key ID and the same missing-value marker.
        keys = (
            "gpg-pubkey\t0\t" + "a" * 40 + "\t6888bc98\t(none)\n",
            "gpg-pubkey\t0\t1234abcd\t6888bc99\t(none)\n",
        )
        self.rpms.write_text(self.rpms.read_text() + "".join(keys))
        self.create()
        self.verify_inputs()
        inventory = (self.out / "HOST-RPMS.txt").read_text()
        for key in keys:
            self.assertIn(key, inventory)

    def test_none_architecture_is_not_accepted_for_malformed_or_ordinary_packages(self):
        invalid = (
            "podman\t0\t1\t1\t(none)\n",
            "gpg-pubkey\t1\t1234abcd\t6888bc98\t(none)\n",
            "gpg-pubkey\t0\tnot-a-key\t6888bc98\t(none)\n",
            "gpg-pubkey\t0\t1234abcd\tnot-a-time\t(none)\n",
            "gpg-pubkey\t0\t1234abcd\t6888bc98\t(none)\textra\n",
        )
        for row in invalid:
            with self.subTest(row=row):
                self.rpms.write_text(row)
                result = self.create(success=False)
                self.assertIn("malformed RPM NEVRA inventory at row 1", result.stderr)

    def test_symlink_evidence_and_rehashed_invalid_metadata(self):
        self.create()
        build = self.out / "HOST-BUILD.json"
        value = json.loads(build.read_text())
        value["scope"] = "unproven authenticity"
        build.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")
        manifest = self.out / "SHA256SUMS.txt"
        manifest.write_text("".join(
            f"{hashlib.sha256((self.out / name).read_bytes()).hexdigest()}  {name}\n"
            for name in ("HOST-BUILD.json", "HOST-RPMS.txt")))
        self.cli("verify", success=False)
        (self.out / "HOST-RPMS.txt").unlink()
        (self.out / "HOST-RPMS.txt").symlink_to(self.rpms)
        self.cli("verify", success=False)


if __name__ == "__main__":
    unittest.main()

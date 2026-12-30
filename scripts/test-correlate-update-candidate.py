#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("correlate-update-candidate.py")
SPEC = importlib.util.spec_from_file_location("correlate", SCRIPT)
check = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check)


class CandidateTest(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.root = Path(self.work.name)
        self.commit = "a" * 40
        self.config = "sha256:" + "b" * 64
        self.manifest = self.root / "manifest.json"
        self.report = self.root / "SIGNED-UPDATE-VERIFICATION.json"
        self.host = self.root / "host-evidence"
        self.host.mkdir()
        self.image = {
            "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "size": 42, "digest": self.config,
            },
            "layers": [{"size": 32, "digest": "sha256:" + "c" * 64}],
        }
        self.manifest.write_bytes(json.dumps(self.image).encode())
        self.digest = check.signed.sha256(self.manifest.read_bytes())
        self.signed_report = {
            "schema": 1, "repository": check.signed.REPOSITORY,
            "manifest_digest": self.digest, "config_digest": self.config,
            "public_key_file_sha256": check.signed.sha256(check.signed.KEY.read_bytes()),
            "platform": "linux/amd64", "verification": "containers-image-sigstore-signed-copy",
        }
        self.write_report()
        self.observed = {
            "schema": 1, "kind": "local-build-observation", "source_commit": self.commit,
            "platform": "linux/amd64", "base_tag": "ghcr.io/secureblue/base:tag",
            "base_digest": "sha256:" + "d" * 64,
            "base_image_id": "sha256:" + "e" * 64, "image_id": self.config,
            "payload_sha256": {name: "f" * 64 for name in check.host.PAYLOADS},
        }
        (self.host / check.host.RPMS).write_text("package\t0\t1\t1\tx86_64\n")
        self.write_host()

    def write_report(self):
        self.report.write_text(json.dumps(self.signed_report))

    def write_host(self):
        (self.host / check.host.BUILD).write_text(check.host.canonical(self.observed))
        (self.host / check.host.MANIFEST).write_text(
            "".join(f"{check.host.sha(self.host / item)}  {item}\n" for item in check.host.FILES)
        )

    def run_check(self, commit=None, digest=None):
        return check.correlate(commit if commit is not None else self.commit,
                               digest if digest is not None else self.digest,
                               self.manifest, self.report, self.host)

    def test_exact_identity_correlation_and_cli(self):
        expected = self.run_check()
        self.assertEqual(expected["registry_manifest_digest"], self.digest)
        self.assertEqual(expected["registry_config_digest"], self.config)
        self.assertEqual(expected["local_image_id"], self.config)
        self.assertEqual(expected["source_commit"], self.commit)
        self.assertFalse(expected["provenance_attestation"])
        cli = subprocess.run([sys.executable, "-B", str(SCRIPT), "--commit", self.commit,
                              "--digest", self.digest, "--manifest", str(self.manifest),
                              "--signature-report", str(self.report), "--host-evidence", str(self.host)],
                             check=True, capture_output=True, timeout=5)
        self.assertEqual(json.loads(cli.stdout), expected)

    def test_independent_expected_commit_and_digest_required(self):
        for commit, digest in [("latest", None), (None, "home-beta"), ("1" * 40, None),
                               (None, "sha256:" + "2" * 64)]:
            with self.subTest(commit=commit, digest=digest), self.assertRaises(
                    (ValueError, check.signed.VerificationError)):
                self.run_check(commit, digest)

    def test_report_values_cannot_select_another_source(self):
        for field, value in [
            ("repository", "docker.io/other"), ("manifest_digest", "sha256:" + "1" * 64),
            ("config_digest", "sha256:" + "2" * 64), ("public_key_file_sha256", "sha256:" + "3" * 64),
            ("platform", "linux/arm64"), ("verification", "unverified"), ("schema", True),
        ]:
            with self.subTest(field=field):
                original = self.signed_report[field]
                self.signed_report[field] = value
                self.write_report()
                with self.assertRaises(ValueError):
                    self.run_check()
                self.signed_report[field] = original

    def test_report_duplicate_and_unknown_fields(self):
        self.report.write_text('{"schema":1,"schema":1}')
        with self.assertRaises(check.signed.VerificationError):
            self.run_check()
        self.signed_report["extra"] = "unexpected"
        self.write_report()
        with self.assertRaises(ValueError):
            self.run_check()

    def test_manifest_digest_changed(self):
        self.manifest.write_bytes(self.manifest.read_bytes() + b"\n")
        with self.assertRaises(check.signed.VerificationError):
            self.run_check()

    def test_host_evidence_can_be_internally_valid_but_wrong_image(self):
        self.observed["image_id"] = "sha256:" + "1" * 64
        self.write_host()
        with self.assertRaisesRegex(ValueError, "registry config digest differs"):
            self.run_check()

    def test_host_evidence_tampering_and_extras(self):
        rpm_path = self.host / check.host.RPMS
        rpm_path.write_text("changed\t0\t1\t1\tx86_64\n")
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            self.run_check()
        self.write_host()
        (self.host / "unexpected.json").write_text("{}")
        with self.assertRaisesRegex(ValueError, "incomplete host evidence directory"):
            self.run_check()

    def test_manifest_and_report_symlinks_are_rejected(self):
        for target in [self.manifest, self.report]:
            with self.subTest(path=target.name):
                saved = target.with_suffix(".saved")
                target.rename(saved)
                target.symlink_to(saved)
                with self.assertRaises(OSError):
                    self.run_check()
                target.unlink()
                saved.rename(target)


if __name__ == "__main__":
    unittest.main()

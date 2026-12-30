#!/usr/bin/env python3
"""Offline adversarial tests of the signed-update preflight and its command contract."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import unittest
import unittest.mock

SPEC = importlib.util.spec_from_file_location(
    "verify_signed_update", Path(__file__).with_name("verify-signed-update.py")
)
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)


def blob(value):
    return json.dumps(value, separators=(",", ":")).encode()


def data(*, arch="amd64", label="1", kind="application/vnd.oci.image.manifest.v1+json"):
    config = blob({"os": "linux", "architecture": arch, "config": {
        "Labels": {"containers.bootc": label},
    }})
    manifest = blob({
        "schemaVersion": 2, "mediaType": kind,
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                   "size": len(config), "digest": verify.sha256(config)},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "size": 1, "digest": "sha256:" + "f" * 64}],
    })
    return manifest, config


class SignedUpdateTest(unittest.TestCase):
    def fixture_runner(self, manifest, config, *, fail=False, wrong_blob=False, symlink=False):
        seen = []

        def run(argv, **kwargs):
            seen.append(argv)
            self.assertEqual(argv[0], verify.PRLIMIT)
            self.assertTrue(argv[1].startswith("--fsize="))
            self.assertListEqual(argv[2:5], ["--", "/usr/bin/skopeo", "--policy"])
            if "inspect" in argv:
                self.work = Path(argv[5]).parent
                self.assertIn("--raw", argv)
                self.assertIn("--tls-verify=true", argv)
                self.assertEqual(argv[-1], "docker://" + verify.REPOSITORY + "@" + self.digest)
                kwargs["stdout"].write(manifest)
                return
            self.assertNotIn("--insecure-policy", argv)
            self.assertNotIn("--tls-verify=false", argv)
            self.assertIn("--src-tls-verify=true", argv)
            self.assertIn("--preserve-digests", argv)
            self.assertIn("--remove-signatures", argv)
            self.assertEqual(argv[-3], str(Path(argv[argv.index("--src-authfile") + 1])))
            self.assertEqual(argv[-2], "docker://" + verify.REPOSITORY + "@" + self.digest)
            self.assertTrue(argv[-1].startswith("dir:"))
            policy_path = Path(argv[5])
            self.work = policy_path.parent
            policy = json.loads(policy_path.read_bytes())
            self.assertEqual(policy["default"], [{"type": "reject"}])
            self.assertEqual(set(policy["transports"]), {"docker"})
            self.assertEqual(set(policy["transports"]["docker"]), {verify.REPOSITORY})
            rule = policy["transports"]["docker"][verify.REPOSITORY]
            self.assertEqual(len(rule), 1)
            self.assertEqual(rule[0]["type"], "sigstoreSigned")
            self.assertEqual(rule[0]["signedIdentity"], {"type": "matchRepository"})
            self.assertEqual(Path(rule[0]["keyPath"]).read_bytes(), verify.KEY.read_bytes())
            config_folder = Path(argv[argv.index("--registries.d") + 1])
            self.assertEqual((config_folder / "ironcell.yaml").read_text(),
                             "docker:\n  ghcr.io/dantiox/ironcell:\n    use-sigstore-attachments: true\n")
            self.assertEqual(json.loads(Path(argv[-3]).read_bytes()), {"auths": {}})
            self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
            self.assertEqual(kwargs["stdout"], subprocess.DEVNULL)
            self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)
            self.assertTrue(kwargs["check"])
            self.assertLessEqual(kwargs["timeout"], 2110)
            self.assertNotIn("GH_TOKEN", kwargs["env"])
            self.assertNotIn("REGISTRY_AUTH_FILE", kwargs["env"])
            self.assertEqual(Path(kwargs["env"]["HOME"]).parent, self.work)
            if fail:
                raise subprocess.CalledProcessError(1, argv)
            directory = Path(argv[-1][4:])
            if symlink:
                (directory / "manifest.json").symlink_to("/etc/hosts")
            else:
                (directory / "manifest.json").write_bytes(manifest)
            name = verify.sha256(config).split(":")[1]
            (directory / name).write_bytes(b"bad" if wrong_blob else config)

        return run, seen

    def check_fixture(self, manifest, config, **kwargs):
        self.digest = verify.sha256(manifest)
        run, seen = self.fixture_runner(manifest, config, **kwargs)
        result = verify.verify_release(self.digest, runner=run)
        self.assertEqual(len(seen), 2)
        self.assertFalse(self.work.exists())
        return result

    def setUp(self):
        self.work = None

    def tearDown(self):
        if self.work:
            self.assertFalse(self.work.exists())

    def test_exact_verified_source_and_evidence(self):
        manifest, config = data()
        with unittest.mock.patch.dict(os.environ, {"GH_TOKEN": "fixture-only", "REGISTRY_AUTH_FILE": "/bad"}):
            result = self.check_fixture(manifest, config)
        self.assertEqual(result["manifest_digest"], verify.sha256(manifest))
        self.assertEqual(result["config_digest"], verify.sha256(config))
        self.assertEqual(result["public_key_file_sha256"], verify.sha256(verify.KEY.read_bytes()))

    def test_reject_mutable_or_malformed_reference_before_runner(self):
        for bad in ["latest", "home-beta", "docker://evil/" + "f" * 64, "sha256:" + "A" * 64,
                    "sha256:" + "0" * 63, "--policy", "sha256:" + "0" * 64 + "\n"]:
            with self.subTest(bad=bad), self.assertRaises(verify.VerificationError):
                verify.verify_release(bad, runner=lambda *_a, **_kw: self.fail("runner invoked"))

    def test_unsigned_or_invalid_signature_command_fails_closed(self):
        with self.assertRaisesRegex(verify.VerificationError, "signed image copy or manifest preflight failed"):
            self.check_fixture(*data(), fail=True)

    def test_wrong_manifest_digest(self):
        manifest, config = data()
        self.digest = "sha256:" + "0" * 64
        run, _ = self.fixture_runner(manifest, config)
        with self.assertRaisesRegex(verify.VerificationError, "manifest digest differs"):
            verify.verify_release(self.digest, runner=run)

    def test_reject_architecture_and_label(self):
        for args in [{"arch": "arm64"}, {"label": "0"}]:
            with self.subTest(args=args), self.assertRaises(verify.VerificationError):
                self.check_fixture(*data(**args))

    def test_reject_multi_arch_index(self):
        with self.assertRaisesRegex(verify.VerificationError, "not an image index"):
            self.check_fixture(*data(kind="application/vnd.oci.image.index.v1+json"))

    def test_reject_modified_config_blob(self):
        with self.assertRaises(verify.VerificationError):
            self.check_fixture(*data(), wrong_blob=True)

    def test_reject_symlink_manifest(self):
        with self.assertRaises(OSError):
            self.check_fixture(*data(), symlink=True)

    def test_reject_oversized_and_external_layers_before_copy(self):
        manifest, config = data()
        for change in [{"size": verify.MAX_LAYER_BYTES + 1}, {"urls": ["https://example.invalid"]}]:
            value = json.loads(manifest)
            value["layers"][0].update(change)
            with self.subTest(change=change), self.assertRaises(verify.VerificationError):
                self.check_fixture(blob(value), config)

    def test_reject_duplicate_members(self):
        _, config = data()
        manifest = b'{"schemaVersion":2,"schemaVersion":2}'
        with self.assertRaisesRegex(verify.VerificationError, "duplicate JSON"):
            self.check_fixture(manifest, config)


if __name__ == "__main__":
    unittest.main()

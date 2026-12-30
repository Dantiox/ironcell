#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Actual CLI fixture tests for deterministic offline lock evidence."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("cargo-lock-inventory.py")
COMMIT = "a" * 40
OTHER_COMMIT = "b" * 40
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
CHECKSUM = "b" * 64
LOCAL = '''[[package]]
name = "local-crate"
version = "1.0.0-beta.1"
dependencies = ["remote-crate"]
'''
REMOTE = f'''[[package]]
name = "remote-crate"
version = "2.0.0+build.4"
source = "{REGISTRY}"
checksum = "{CHECKSUM}"
'''
FIXTURE = "version = 4\n\n" + REMOTE + "\n" + LOCAL


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.lock = self.root / "Cargo.lock"
        self.artifact = self.root / "CARGO-LOCK-INVENTORY.json"
        self.lock.write_text(FIXTURE, encoding="utf-8")

    def command(self, action, *, commit=COMMIT, succeed=True, lock=None, artifact=None):
        result = subprocess.run([
            sys.executable, "-B", str(SCRIPT), action,
            "--lock", str(self.lock if lock is None else lock),
            "--commit", commit,
            "--inventory", str(self.artifact if artifact is None else artifact),
        ], capture_output=True, timeout=5, check=False)
        self.assertEqual(result.returncode == 0, succeed, result.stderr)
        if not succeed:
            self.assertNotIn(b"secret-source-token", result.stderr)
        return result

    def test_exact_projection_and_deterministic_generation(self):
        self.command("generate")
        before = self.artifact.read_bytes()
        inventory = json.loads(before)
        self.assertEqual(inventory, {
            "schema": 1,
            "source_commit": COMMIT,
            "lock_format": 4,
            "cargo_lock_sha256": hashlib.sha256(self.lock.read_bytes()).hexdigest(),
            "package_count": 2,
            "source_counts": {"local": 1, "registry": 1},
            "packages": [
                {"name": "local-crate", "version": "1.0.0-beta.1",
                 "source_kind": "local", "source": None, "checksum_sha256": None},
                {"name": "remote-crate", "version": "2.0.0+build.4",
                 "source_kind": "registry", "source": REGISTRY, "checksum_sha256": CHECKSUM},
            ],
        })
        self.command("generate")
        self.assertEqual(before, self.artifact.read_bytes())
        self.command("verify")

    def test_distinct_versions_are_not_duplicates(self):
        with self.lock.open("a", encoding="utf-8") as stream:
            stream.write("\n" + REMOTE.replace("2.0.0+build.4", "2.0.1"))
        self.command("generate")
        self.assertEqual(json.loads(self.artifact.read_bytes())["package_count"], 3)
        self.command("verify")

    def test_invalid_packages_fail_closed_without_replacing_prior_artifact(self):
        self.command("generate")
        before = self.artifact.read_bytes()
        invalid = [
            FIXTURE.replace(f'checksum = "{CHECKSUM}"\n', ""),
            FIXTURE.replace(CHECKSUM, "A" * 64),
            FIXTURE.replace(CHECKSUM, "f" * 63),
            FIXTURE + "\n" + REMOTE,
            FIXTURE.replace('name = "local-crate"', 'name = "../path"'),
            FIXTURE.replace('version = "1.0.0-beta.1"', 'version = "01.0.0"'),
            FIXTURE.replace('version = "1.0.0-beta.1"', 'version = "1.0.0-01"'),
            FIXTURE.replace('version = "1.0.0-beta.1"', 'version = 1'),
            FIXTURE.replace('name = "local-crate"', 'name = "local-crate"\nchecksum = "' + CHECKSUM + '"'),
            FIXTURE.replace(REGISTRY, "registry+https://secret-source-token@example.invalid/index"),
            FIXTURE.replace(REGISTRY, "git+https://example.invalid/repo#abc"),
            FIXTURE.replace('dependencies = ["remote-crate"]', 'dependencies = ["remote-crate", "remote-crate"]'),
            FIXTURE.replace('dependencies = ["remote-crate"]', 'dependencies = [1]'),
            FIXTURE.replace('dependencies = ["remote-crate"]', 'unknown="unsupported"'),
            FIXTURE.replace("version = 4", "version = 3"),
            FIXTURE.replace("version = 4", "version = true"),
            FIXTURE + "\n[metadata]\nextra=1",
            FIXTURE + "[[package]]\nname =",
        ]
        for lock in invalid:
            with self.subTest(lock=lock):
                self.lock.write_text(lock, encoding="utf-8")
                self.command("generate", succeed=False)
                self.command("verify", succeed=False)
                self.assertEqual(self.artifact.read_bytes(), before)

    def test_verifier_rejects_tamper_schema_extras_and_noncanonical_format(self):
        self.command("generate")
        before = self.artifact.read_bytes()
        mutations = [
            lambda obj: obj.update(schema=2),
            lambda obj: obj.update(package_count=9),
            lambda obj: obj.update(extra="unexpected"),
            lambda obj: obj["packages"][0].update(source="invented"),
            lambda obj: obj["packages"][1].update(checksum_sha256="0" * 64),
            lambda obj: obj["packages"].reverse(),
            lambda obj: obj["source_counts"].update(local=99),
        ]
        for mutate in mutations:
            obj = json.loads(before)
            mutate(obj)
            self.artifact.write_text(json.dumps(obj, sort_keys=True, indent=2) + "\n",
                                     encoding="ascii")
            self.command("verify", succeed=False)
        self.artifact.write_text(json.dumps(json.loads(before)), encoding="ascii")
        self.command("verify", succeed=False)
        self.artifact.write_bytes(before + b"\n")
        self.command("verify", succeed=False)
        self.artifact.write_bytes(before)
        self.command("verify")

    def test_verifier_requires_exact_lock_bytes_and_commit(self):
        self.command("generate")
        self.command("verify", commit=OTHER_COMMIT, succeed=False)
        self.command("generate", commit="invalid", succeed=False)
        self.lock.write_text(FIXTURE + "\n", encoding="utf-8")
        self.command("verify", succeed=False)
        self.lock.write_text(FIXTURE, encoding="utf-8")
        self.command("verify")

    def test_bounded_regular_inputs_and_distinct_paths(self):
        self.command("generate", artifact=self.lock, succeed=False)
        self.assertEqual(self.lock.read_text(), FIXTURE)
        link = self.root / "symlink-lock"
        link.symlink_to(self.lock)
        self.command("generate", lock=link, succeed=False)
        self.command("generate")
        link.unlink()
        link.symlink_to(self.artifact)
        self.command("verify", artifact=link, succeed=False)
        with self.lock.open("wb") as stream:
            stream.truncate(4 * 1024 * 1024 + 1)
        self.command("generate", succeed=False)
        self.lock.write_text(FIXTURE, encoding="utf-8")
        with self.artifact.open("wb") as stream:
            stream.truncate(4 * 1024 * 1024 + 1)
        self.command("verify", succeed=False)

    def test_package_count_and_empty_or_wrong_root_shape(self):
        for invalid in ("version = 4\npackage = []", "version = 4\npackage = 1",
                        "version = 4\n"):
            self.lock.write_text(invalid, encoding="utf-8")
            self.command("generate", succeed=False)
        self.lock.write_text("version = 4\n" + "".join(
            f'\n[[package]]\nname = "crate-{number}"\nversion = "1.0.0"\n'
            for number in range(4097)), encoding="utf-8")
        self.command("generate", succeed=False)

    def test_actual_repository_lock(self):
        lock = SCRIPT.parent.parent / "Cargo.lock"
        self.command("generate", lock=lock)
        self.command("verify", lock=lock)
        inventory = json.loads(self.artifact.read_bytes())
        self.assertGreater(inventory["source_counts"]["local"], 0)
        self.assertGreater(inventory["source_counts"]["registry"], 0)
        self.assertEqual(inventory["package_count"], len(inventory["packages"]))
        self.assertEqual(inventory["cargo_lock_sha256"], hashlib.sha256(lock.read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()

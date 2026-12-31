#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Synthetic strict config contract only; no kernel build or runtime mutation."""
import hashlib
import importlib.util
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).parent
SPEC = importlib.util.spec_from_file_location("secureblue_config", ROOT / "verify-secureblue-config.py")
full = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(full)


def generated(values):
    return ("# Automatically generated file; DO NOT EDIT.\n"
            + "\n".join(f"# {key} is not set" if value == "n" else f"{key}={value}"
                        for key, value in values.items())
            + "\n").encode()


class SecureblueConfig(unittest.TestCase):
    def config(self):
        return full.policy() | {"CONFIG_LSM": '"lockdown,yama,selinux,landlock"'}

    def test_exact_overlay_and_base_unchanged(self):
        minimal = full.base.parse(full.base.read_bounded(full.base.FRAGMENT), generated=False)
        self.assertEqual(full.policy(), minimal | full.REQUIRED)
        self.assertEqual(len(full.REQUIRED), 8)
        self.assertFalse(minimal.keys() & full.REQUIRED.keys())
        data = generated(self.config())
        self.assertEqual(full.verify(data),
                         (hashlib.sha256(data).hexdigest(),
                          sum(value == "y" for value in full.policy().values()),
                          sum(value == "n" for value in full.policy().values())))

    def test_each_security_symbol_required(self):
        for key in full.REQUIRED:
            for replacement in (None, "n", "m"):
                values = self.config()
                if replacement is None:
                    values.pop(key)
                else:
                    values[key] = replacement
                with self.subTest(key=key, replacement=replacement):
                    with self.assertRaises(full.base.InvalidConfig):
                        full.verify(generated(values))

    def test_base_policy_still_strict(self):
        for key, value in (("CONFIG_USER_NS", "n"), ("CONFIG_SECCOMP_FILTER", "n"),
                           ("CONFIG_INIT_ON_FREE_DEFAULT_ON", "n"), ("CONFIG_VIRTIO_NET", "n"),
                           ("CONFIG_MODULES", "y"), ("CONFIG_CMDLINE_OVERRIDE", "y"),
                           ("CONFIG_UNREVIEWED", "m"), ("CONFIG_LSM", '"selinux"')):
            with self.subTest(key=key):
                with self.assertRaises(full.base.InvalidConfig):
                    full.verify(generated(self.config() | {key: value}))

    def test_overlay_cannot_drop_or_override_policy(self):
        for altered in ({key:value for key,value in full.REQUIRED.items() if key != "CONFIG_OPENPAX"},
                        full.REQUIRED | {"CONFIG_USER_NS":"n"},
                        full.REQUIRED | {"CONFIG_OPENPAX_MPROTECT":"n"}):
            with tempfile.TemporaryDirectory() as work:
                file = pathlib.Path(work) / "overlay"
                file.write_bytes(generated(altered))
                with patch.object(full, "OVERLAY", file):
                    with self.assertRaises(full.base.InvalidConfig):
                        full.policy()

    def test_cli_rejects_bad_input_without_reading_symlink(self):
        with tempfile.TemporaryDirectory() as work:
            config = pathlib.Path(work) / "config"
            config.write_bytes(generated(self.config()))
            call = [sys.executable, "-B", str(ROOT / "verify-secureblue-config.py")]
            self.assertEqual(subprocess.run(call + [str(config)], capture_output=True).returncode, 0)
            link = config.with_name("link")
            link.symlink_to(config)
            self.assertEqual(subprocess.run(call + [str(link)], capture_output=True).returncode, 2)
            config.write_bytes(generated(self.config()).replace(b"CONFIG_OPENPAX=y",b"CONFIG_OPENPAX=n"))
            result = subprocess.run(call + [str(config)], capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn(b"CONFIG_OPENPAX", result.stderr)


if __name__ == "__main__":
    unittest.main()

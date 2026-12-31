#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Synthetic CPU128 policy tests; no kernel build or runtime mutation."""
import hashlib
import importlib.util
import pathlib
import unittest
from unittest.mock import patch
import tempfile

ROOT = pathlib.Path(__file__).parent
SPEC = importlib.util.spec_from_file_location("cpu128", ROOT / "verify-secureblue-cpu128-config.py")
cpu = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cpu)


def config(changes=None):
    values = cpu.full.policy() | cpu.EXACT | {
        "CONFIG_LSM": '"lockdown,yama,selinux,landlock"'
    }
    if changes:
        for key, value in changes.items():
            if value is None:
                values.pop(key, None)
            else:
                values[key] = value
    return ("# Automatically generated file; DO NOT EDIT.\n"
            + "\n".join(f"# {key} is not set" if value == "n" else f"{key}={value}"
                        for key, value in values.items())
            + "\n").encode()


class Cpu128Config(unittest.TestCase):
    def test_exact_size_only(self):
        data = config()
        digest, enabled, disabled = cpu.verify(data)
        self.assertEqual(digest, hashlib.sha256(data).hexdigest())
        self.assertEqual((enabled, disabled), (146, 46))
        self.assertEqual(cpu.verify(config({"CONFIG_MAXSMP":None}))[1:], (146,46))

    def test_wrong_cpu_bounds_refused(self):
        for changes in ({"CONFIG_MAXSMP":"y"}, {"CONFIG_NR_CPUS": None},
                        {"CONFIG_NR_CPUS":"8192"}, {"CONFIG_NR_CPUS":"64"},
                        {"CONFIG_NR_CPUS":"129"}, {"CONFIG_NR_CPUS":"m"}):
            with self.subTest(changes=changes):
                with self.assertRaises(cpu.full.base.InvalidConfig):
                    cpu.verify(config(changes))

    def test_security_and_virtual_io_still_required(self):
        for key in ("CONFIG_SMP", "CONFIG_OPENPAX", "CONFIG_OPENPAX_MPROTECT",
                    "CONFIG_INIT_ON_FREE_DEFAULT_ON", "CONFIG_SECURITY_PERF_EVENTS_RESTRICT",
                    "CONFIG_USER_NS", "CONFIG_VIRTIO_BLK", "CONFIG_SECCOMP_FILTER"):
            with self.subTest(key=key):
                with self.assertRaises(cpu.full.base.InvalidConfig):
                    cpu.verify(config({key:"n"}))

    def test_overlay_cannot_gain_unreviewed_options(self):
        for text in ("CONFIG_NR_CPUS=128\n",
                     "# CONFIG_MAXSMP is not set\nCONFIG_NR_CPUS=64\n",
                     "# CONFIG_MAXSMP is not set\nCONFIG_NR_CPUS=128\n# CONFIG_SECURE_BOOT is not set\n"):
            with tempfile.TemporaryDirectory() as work:
                name = pathlib.Path(work) / "fragment"
                name.write_text(text)
                with patch.object(cpu, "OVERLAY", name):
                    with self.assertRaises(cpu.full.base.InvalidConfig):
                        cpu.verify(config())


if __name__ == "__main__":
    unittest.main()

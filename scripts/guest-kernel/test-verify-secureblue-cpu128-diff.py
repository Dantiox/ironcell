#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Synthetic exact resolved CPU128 diff tests; no kernel build."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).parent
spec = importlib.util.spec_from_file_location("diff", ROOT / "verify-secureblue-cpu128-diff.py")
diff = importlib.util.module_from_spec(spec)
spec.loader.exec_module(diff)


def config(cpu128: bool, changes=None):
    values = diff.cpu.full.policy() | {"CONFIG_LSM": '"lockdown,yama,selinux,landlock"'}
    for key, transition in diff.EXACT.items():
        value = transition[int(cpu128)]
        if value is not None:
            values[key] = value
    for key, value in (changes or {}).items():
        if value is None:
            values.pop(key, None)
        else:
            values[key] = value
    return ("# Automatically generated file; DO NOT EDIT.\n" +
            "\n".join(f"# {key} is not set" if value == "n" else f"{key}={value}"
                      for key, value in sorted(values.items())) + "\n").encode()


class Cpu128Diff(unittest.TestCase):
    def test_exact_eight_and_canonical_report(self):
        actual = diff.verify(config(False), config(True))
        self.assertEqual(actual, diff.EXACT)
        report = diff.render(actual).decode().splitlines()
        self.assertEqual(len(report), 8)
        self.assertEqual(report, sorted(report))
        self.assertIn("CONFIG_NR_CPUS 8192 128", report)
        self.assertIn("CONFIG_CPUMASK_OFFSTACK y <absent>", report)
        self.assertIn("CONFIG_DEBUG_KMAP_LOCAL_FORCE_MAP <absent> n", report)

    def test_reject_any_extra_wrong_or_missing_transition(self):
        for changes in (
            {"CONFIG_OTHER_UNRELATED": "y"},
            {"CONFIG_ARCH_SUPPORTS_KMAP_LOCAL_FORCE_MAP": None},
            {"CONFIG_DEBUG_KMAP_LOCAL_FORCE_MAP": "y"},
            {"CONFIG_DEBUG_KMAP_LOCAL_FORCE_MAP": None},
            {"CONFIG_CPUMASK_OFFSTACK": "n"},
            {"CONFIG_NR_CPUS_RANGE_END": "8192"},
            {"CONFIG_OPENPAX": "n"},
            {"CONFIG_NR_CPUS": "64"},
        ):
            with self.subTest(changes=changes):
                with self.assertRaises(diff.cpu.full.base.InvalidConfig):
                    diff.verify(config(False), config(True, changes))
        with self.assertRaises(diff.cpu.full.base.InvalidConfig):
            diff.verify(config(False, {"CONFIG_NR_CPUS": "4096"}), config(True))
        with self.assertRaises(diff.cpu.full.base.InvalidConfig):
            diff.render({"CONFIG_NR_CPUS": ("8192", "128")})

    def test_reject_ambiguous_or_malformed_configs(self):
        for data in (config(True) + b"CONFIG_NR_CPUS=128\n", config(True)[:-1], b"CONFIG_NR_CPUS=128\n"):
            with self.assertRaises(diff.cpu.full.base.InvalidConfig):
                diff.verify(config(False), data)


if __name__ == "__main__":
    unittest.main()

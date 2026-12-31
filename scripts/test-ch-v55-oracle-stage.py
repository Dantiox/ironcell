#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Offline closed-diagnostic tests; never invoke permitted provisioning."""
from pathlib import Path
import re
import subprocess
import unittest

SCRIPTS = Path(__file__).resolve().parent
STAGES = (
    "hosted_context", "hosted_identity", "scratch", "sources",
    "apt_update", "apt_install", "musl_version", "tool_owner",
    "package_metadata", "package_download", "linker_presence",
    "provision", "sandbox_prepare", "isolation_compile",
)
GROUPS = ("sandbox", "musl", "compiler")


class StageTests(unittest.TestCase):
    def assert_receipt(self, result, stage, group="none"):
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stderr, "")
        self.assertEqual(
            result.stdout,
            f"NOT VERIFIED: hosted oracle stage={stage} package_group={group}\n",
        )

    def exercise(self, stage, group, explicit):
        return subprocess.run(
            ["/bin/bash", "-c",
             'set -Eeuo pipefail; source "$1"; trap \'fail\' ERR; stage="$2"; '
             'package_group="$3"; if [[ "$4" == yes ]]; then fail; else false; fi',
             "fixture", str(SCRIPTS / "ch-v55-oracle-stage.sh"), stage, group,
             "yes" if explicit else "no"],
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            text=True, capture_output=True, timeout=5,
        )

    def test_explicit_and_implicit_failure_all_stages(self):
        for stage in STAGES:
            for explicit in (True, False):
                for group in (*GROUPS, "private/path\nsecret"):
                    with self.subTest(stage=stage, group=group, explicit=explicit):
                        expected = group if stage.startswith("package_") and group in GROUPS else "none"
                        self.assert_receipt(self.exercise(stage, group, explicit), stage, expected)

    def test_unknown_values_never_escape(self):
        self.assert_receipt(
            self.exercise("/sensitive/path\nSECRET", "secret", False), "internal",
        )

    def test_real_hosted_script_missing_context_refuses_before_work(self):
        result = subprocess.run(
            ["/bin/bash", str(SCRIPTS / "ch-v55-oracle-hosted.sh")],
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            text=True, capture_output=True, timeout=5,
        )
        self.assert_receipt(result, "hosted_context")

    def test_all_hosted_stage_assignments_are_closed(self):
        source = (SCRIPTS / "ch-v55-oracle-hosted.sh").read_text()
        self.assertEqual(tuple(re.findall(r"^\s*stage=([a-z_]+)$", source, re.MULTILINE)), STAGES)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Static/disposable shell guard checks: never run real KVM or a guest build."""
import itertools
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
FLAGS = {
    "STATEFUL": "uptime-kuma",
    "PUBLIC": "http-echo",
    "PROVIDER": "nginx-dual",
    "READONLY": "nginx-readonly",
    "REMAP": "fixture-v1",
    "WHOAMI_READONLY": "whoami-readonly",
}
MARKERS = ("/guest/v1/debug/whoami-readonly", "io.ironcell.kvm.whoami-readonly")


class CandidateContract(unittest.TestCase):
    def test_all_candidate_pairs_refuse_before_work(self):
        text = (ROOT / "scripts/kvm-test.sh").read_text()
        # Execute only pure environment parsing, not the host preflight or
        # any KVM/network/daemon commands.
        guards = text[text.index("stateful_candidate="):text.index("# Timing is optional")]
        env = {"PATH": os.environ["PATH"], "RUNNER_ENVIRONMENT": "github-hosted",
               "GITHUB_EVENT_NAME": "workflow_dispatch"}
        for left, right in itertools.combinations(FLAGS, 2):
            supplied = dict(env)
            for key in (left, right):
                supplied[f"IRONCELL_KVM_{key}_ACCEPTANCE"] = FLAGS[key]
            result = subprocess.run(["bash", "-ec", guards], env=supplied, capture_output=True)
            self.assertNotEqual(result.returncode, 0, (left, right))
        supplied = dict(env, IRONCELL_KVM_WHOAMI_READONLY_ACCEPTANCE="whoami-readonly")
        self.assertEqual(subprocess.run(["bash", "-ec", guards], env=supplied).returncode, 0)
        for key in ("RUNNER_ENVIRONMENT", "GITHUB_EVENT_NAME"):
            self.assertNotEqual(subprocess.run(["bash", "-ec", guards], env=dict(supplied, **{key: "invalid"})).returncode, 0)

    def test_unapproved_observer_build_rejected_before_output(self):
        build = ROOT / "scripts/build-guest.sh"
        for marker in MARKERS:
            with tempfile.TemporaryDirectory() as work:
                temp = Path(work)
                binary = temp / "fixture"
                binary.write_text(marker)
                result = subprocess.run(["bash", str(build), "dist/guest", str(binary)], cwd=temp,
                                        env={"PATH": os.environ["PATH"]}, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((temp / "dist").exists())
                result = subprocess.run(["bash", str(build), "dist/guest-whoami-readonly-fixture", str(binary)],
                    cwd=temp, env={"PATH": os.environ["PATH"], "IRONCELL_KVM_WHOAMI_READONLY_BUILD": "fixture-v1"},
                    capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((temp / "dist").exists())

    def test_candidate_preflight_fixed_failure_without_host_access(self):
        script = ROOT / "scripts/kvm-whoami-readonly-candidate.sh"
        result = subprocess.run(["bash", str(script)], env={"PATH": os.environ["PATH"]},
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), "Whoami readonly KVM acceptance failed at preflight")

    def test_workflow_independent_and_redacted(self):
        text = (ROOT / ".github/workflows/kvm.yml").read_text()
        flags = ("stateful_candidate", "public_catalog_candidate", "provider_catalog_candidate",
                 "readonly_nginx_candidate", "remap_candidate", "whoami_readonly_candidate")
        for line in (line for line in text.splitlines() if "always()" in line and "inputs." in line):
            self.assertTrue(all(f"inputs.{flag}" in line for flag in flags), line)
        self.assertEqual(sum("always()" in line and "inputs.whoami_readonly_candidate" in line for line in text.splitlines()), 2)
        start = text.index("      - name: Build separate opt-in Whoami")
        fixture = text[start:text.index("      - name: Summarize opted-in candidate acceptance", start)]
        self.assertIn("steps.kvm.outcome == 'success' && steps.timing_evidence.outcome == 'success'", fixture)
        self.assertIn("kvm-whoami-readonly-observer", fixture)
        self.assertIn("2>/dev/null | grep -Ex", fixture)
        self.assertIn("steps.whoami_fixture.outcome != 'success'", fixture)
        verifier = (ROOT / "scripts/verify-guest-assets.py").read_text()
        for marker in MARKERS:
            self.assertIn(marker, verifier)

if __name__ == "__main__":
    unittest.main()

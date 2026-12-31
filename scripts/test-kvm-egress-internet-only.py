#!/usr/bin/env python3
"""Offline contract checks only; does not execute nft, ip, or KVM."""
import os
import pathlib
import re
import subprocess
import tempfile
import tomllib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/kvm-egress-internet-only-candidate.sh"
WORKFLOW = ROOT / ".github/workflows/kvm.yml"
SOURCE = SCRIPT.read_text()
YAML = WORKFLOW.read_text()

class Fixture(unittest.TestCase):
    def test_guard_rejects_non_hosted_before_mutations(self):
        for env in ({}, {"GITHUB_ACTIONS":"true"}, {"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","GITHUB_EVENT_NAME":"push"}):
            result = subprocess.run(["bash", str(SCRIPT)], cwd=ROOT, env={"PATH":os.environ["PATH"], **env}, capture_output=True, text=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout.strip(), "InternetOnly KVM acceptance failed at preflight")

    def test_exact_manifest_and_cli_contract(self):
        fixture=tomllib.loads(SOURCE.split("<<'TOML'\n",1)[1].split("\nTOML",1)[0])
        self.assertEqual(fixture, {"containers":[{"name":"egress-nginx","image":"docker.io/nginx/nginx-unprivileged@sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8","identity_policy":"image_user_acknowledged","placement":"isolated","vcpus":1,"memory_mib":128,"cap_add":[],"ports":[{"host_port":23015,"container_port":8080,"protocol":"tcp"}]}]})
        self.assertIn('stack "$work/stack.toml" --plan', SOURCE)
        self.assertIn('stack "$work/stack.toml" --apply-plan "$digest"', SOURCE)
        self.assertLess(SOURCE.index('--plan'), SOURCE.index('--apply-plan'))

    def test_witness_is_passive_and_after_managed(self):
        witness=SOURCE.split("<<'NFT'\n",1)[1].split("\nNFT",1)[0]
        self.assertIn("hook forward priority 1; policy accept;",witness)
        rules=[line for line in witness.splitlines() if line.startswith("add rule ")]
        self.assertEqual(len(rules),4)
        self.assertTrue(all(re.search(r"counter name \w+$",rule) for rule in rules))
        self.assertNotRegex(witness,r"\b(dnat to|snat to|masquerade|jump|drop|queue)\b")
        self.assertIn("ip daddr 10.66.0.2 ct direction reply ct status dnat",witness)
        self.assertIn('curl -q --noproxy',SOURCE)
        self.assertIn('--interface 10.66.0.2',SOURCE)

    def test_workflow_opt_in_and_reciprocal_guards(self):
        flag="inputs.egress_internet_only_candidate"
        self.assertIn('egress_internet_only_candidate:\n        description:',YAML)
        self.assertTrue(all(flag in line for line in YAML.splitlines() if "OTHER_CANDIDATE:" in line))
        self.assertTrue(all(flag in line for line in YAML.splitlines() if "if:" in line and "always() && !(" in line))
        line=next(line for line in YAML.splitlines() if 'if:' in line and 'steps.kvm.outcome' in line and flag in line)
        self.assertIn("steps.kvm.outcome == 'success'",line)
        self.assertIn("steps.timing_evidence.outcome == 'success'",line)
        self.assertIn('2>/dev/null | grep -Ex \'InternetOnly dedicated KVM acceptance completed',YAML)

    def test_bash_syntax(self):
        for script in (SCRIPT,ROOT/"scripts/kvm-test.sh"):
            subprocess.run(["bash","-n",str(script)],check=True)

if __name__=="__main__":
    unittest.main()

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
        self.assertEqual(len(rules),3)
        self.assertTrue(all(re.search(r"counter name \w+$",rule) for rule in rules))
        self.assertNotRegex(witness,r"\b(dnat to|snat to|masquerade|jump|drop|queue)\b")
        reply=next(line for line in SOURCE.splitlines() if line.startswith("nft add rule "))
        self.assertIn('ip saddr "$cell_ip" ip daddr 10.66.0.2 ct direction reply ct status dnat tcp sport 23015 ct original proto-dst 23015 counter name private_reply',reply)
        self.assertNotIn("tcp sport 8080",reply)
        self.assertIn('length==1 and .[0].name=="iso-egress-nginx"',SOURCE)
        self.assertIn('curl -q --noproxy',SOURCE)
        self.assertIn('--interface 10.66.0.2',SOURCE)

    def test_structured_policy_preflight_predicate(self):
        import copy
        import json
        expression=SOURCE.split("nft -j list chain inet ironcell forward | jq -e '\n",1)[1].split("' >/dev/null",1)[0]
        # Upstream nftables 1.0.9 tests/py/inet/ct.t.json, exact old
        # key token and direction. The alternative structured family
        # representation is accepted without weakening IPv4/direction.
        old={"key":"ip daddr","dir":"original"}
        new={"key":"daddr","family":"ip","dir":"original"}
        def rule(destination):
            return {"family":"inet","table":"ironcell","chain":"forward","expr":[
                {"match":{"left":{"ct":{"key":"direction"}},"right":"original","op":"=="}},
                {"match":{"left":{"ct":destination},"right":{"set":["10.0.0.0/8"]},"op":"=="}},
                {"counter":{"packets":0,"bytes":0}},
                {"drop":None}]}
        def status(*rules):
            return subprocess.run(["jq","-e",expression],input=json.dumps({"nftables":[{"rule":r} for r in rules]}),text=True,capture_output=True,timeout=5).returncode
        self.assertEqual(status(rule(old)),0)
        self.assertEqual(status(rule(new)),0)
        self.assertNotEqual(status(rule(old),rule(new)),0)
        for destination in ({"key":"ip6 daddr","dir":"original"},
                {"key":"ip daddr","dir":"reply"}, {"key":"ip daddr","dir":"original","family":"ip"},
                {"key":"daddr","family":"ip6","dir":"original"},
                {"key":"daddr","family":"ip","dir":"reply"}, {"key":"daddr","dir":"original"},
                {"key":"ip saddr","dir":"original"}, {"key":"unknown","dir":"original"}):
            with self.subTest(destination=destination):
                self.assertNotEqual(status(rule(destination)),0)
        for key,value in (("right","reply"),("op","!=")):
            wrong=copy.deepcopy(rule(old))
            wrong["expr"][0]["match"][key]=value
            self.assertNotEqual(status(wrong),0)
        wrong=copy.deepcopy(rule(old))
        wrong["expr"][1]["match"]["op"]="!="
        self.assertNotEqual(status(wrong),0)
        for verdict in ({"accept":None},{"drop":False},{"reject":None},{"jump":{"target":"other"}}):
            wrong=copy.deepcopy(rule(new))
            wrong["expr"][-1]=verdict
            self.assertNotEqual(status(wrong),0)
        wrong=rule(old)
        self.assertNotEqual(status({**wrong,"expr":wrong["expr"][:-1]}),0)
        self.assertNotEqual(status({**wrong,"chain":"other"}),0)
        self.assertNotEqual(status({**wrong,"family":"ip6"}),0)
        # Direction and destination in different rules must not combine.
        left={**wrong,"expr":[wrong["expr"][0],wrong["expr"][-1]]}
        right={**wrong,"expr":[wrong["expr"][1],wrong["expr"][-1]]}
        self.assertNotEqual(status(left,right),0)

    def test_workflow_opt_in_and_reciprocal_guards(self):
        flag="inputs.egress_internet_only_candidate"
        self.assertIn('egress_internet_only_candidate:\n        description:',YAML)
        self.assertTrue(all(flag in line for line in YAML.splitlines() if "OTHER_CANDIDATE:" in line))
        self.assertTrue(all(flag in line for line in YAML.splitlines() if "if:" in line and "always() && !(" in line))
        line=next(line for line in YAML.splitlines() if 'if:' in line and 'steps.kvm.outcome' in line and flag in line)
        self.assertIn("steps.kvm.outcome == 'success'",line)
        self.assertIn("steps.timing_evidence.outcome == 'success'",line)
        self.assertIn("python3 -B scripts/kvm-candidate-output.py internet-only --",YAML)

    def test_bash_syntax(self):
        for script in (SCRIPT,ROOT/"scripts/kvm-test.sh"):
            subprocess.run(["bash","-n",str(script)],check=True)

if __name__=="__main__":
    unittest.main()

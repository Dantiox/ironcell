#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Static/disposable shell guard checks: never run real KVM or a guest build."""
import copy
import itertools
import json
import re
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
    "PRODUCTION_REMAP": "production-v1",
    "CYBERCHEF_READONLY": "cyberchef-readonly",
    "CONTAINER_START": "typed-start-v1",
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

    def test_exact_published_registry_receipts_are_consistent(self):
        text = (ROOT / "scripts/kvm-whoami-readonly-candidate.sh").read_text()
        # Execute only pure jq predicates from the actual fixture, against
        # tiny synthetic registry data. No daemon, VMM or filesystem state.
        filters = re.findall(r"jq -e '(\.schema_version==6 and \(\.cells\|length==[13]\).*?)' \"\$state_file\"", text, re.S)
        self.assertEqual(len(filters), 2)
        def run(predicate, value):
            return subprocess.run(["jq", "-e", predicate], input=json.dumps(value), text=True,
                                  capture_output=True, timeout=5).returncode
        def forward(name, host_port, ip):
            return dict(host_port=host_port,container_port=8080,protocol="tcp",
                        cell_name="iso-"+name,target_ip=ip,container_name=name,active=True)
        state = dict(schema_version=6, cells={"iso-whoami-ro":{"ip_address":"10.77.0.10"}},
                     containers={"whoami-ro":{"runtime_profile":"whoami_readonly_v1"}},
                     pending_deployments={},port_forwards=[forward("whoami-ro",23007,"10.77.0.10")])
        self.assertEqual(run(filters[0],state),0)
        mixed=copy.deepcopy(state)
        mixed["cells"].update({"iso-whoami-mixed-nginx":{"ip_address":"10.77.0.11"},
                               "iso-whoami-schema-volume":{"volume_owner":"whoami-schema-volume"}})
        mixed["containers"].update({"whoami-mixed-nginx":{"runtime_profile":"nginx_readonly_v1"},
                                    "whoami-schema-volume":{"runtime_profile":None}})
        mixed["port_forwards"].append(forward("whoami-mixed-nginx",23008,"10.77.0.11"))
        self.assertEqual(run(filters[1],mixed),0)
        for predicate, original in zip(filters,[state,mixed]):
            for changes in ({"container_name":"other"},{"cell_name":"other"},{"target_ip":"10.77.0.99"},
                            {"host_port":1234},{"container_port":80},{"protocol":"udp"},{"active":False}):
                wrong=copy.deepcopy(original);wrong["port_forwards"][0].update(changes)
                self.assertNotEqual(run(predicate,wrong),0,changes)
            for rules in ([],original["port_forwards"]+[forward("extra",23009,"10.77.0.12")]):
                wrong=copy.deepcopy(original);wrong["port_forwards"]=rules
                self.assertNotEqual(run(predicate,wrong),0)

    def test_workflow_independent_and_redacted(self):
        text = (ROOT / ".github/workflows/kvm.yml").read_text()
        flags = ("stateful_candidate", "public_catalog_candidate", "provider_catalog_candidate",
                 "readonly_nginx_candidate", "remap_candidate", "whoami_readonly_candidate", "production_remap_candidate", "cyberchef_readonly_candidate", "container_start_candidate", "egress_internet_only_candidate","interrupted_launch_candidate","guest_only_candidate","memos_phase1_candidate","memos_phase2_candidate")
        for line in (line for line in text.splitlines() if "always()" in line and "inputs." in line):
            self.assertTrue(all(f"inputs.{flag}" in line for flag in flags), line)
        self.assertEqual(sum("always()" in line and "inputs.whoami_readonly_candidate" in line for line in text.splitlines()), 2)
        start = text.index("      - name: Build separate opt-in Whoami")
        fixture = text[start:text.index("      - name: Summarize opted-in candidate acceptance", start)]
        self.assertIn("steps.kvm.outcome == 'success' && steps.timing_evidence.outcome == 'success'", fixture)
        self.assertIn("kvm-whoami-readonly-observer", fixture)
        self.assertIn("python3 -B scripts/kvm-candidate-output.py whoami --", fixture)
        self.assertIn("steps.whoami_fixture.outcome != 'success'", fixture)
        verifier = (ROOT / "scripts/verify-guest-assets.py").read_text()
        for marker in MARKERS:
            self.assertIn(marker, verifier)

if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Validate reviewed-catalog acceptance input and fixture without a daemon, image pull, or VM."""
import importlib.util
import subprocess
import sys
import tomllib
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CANDIDATE = ROOT / "config/catalog-candidates/uptime-kuma.toml"
EXPECTED_IMAGE = (
    "docker.io/louislam/uptime-kuma:2.5.13-slim-rootless@sha256:"
    "095cd15bbd8cb5dee65bdfa52456eabbe0e6b8985341250d6632769b08ba30b2"
)


class ReviewedCandidate(unittest.TestCase):
    def test_exact_published_digest_and_minimal_nonroot_contract(self):
        manifest = tomllib.loads(CANDIDATE.read_text())
        self.assertEqual(manifest, {"containers": [{
            "name": "uptime-kuma",
            "image": EXPECTED_IMAGE,
            "placement": "isolated",
            "vcpus": 1,
            "memory_mib": 1024,
            "user": "1000:1000",
            "sensitive": True,
            "volumes": ["data:/app/data"],
        }]})
        # This independent TOML is the expected registered preset, not a
        # fallback deployment source for the fresh catalog route.

    def test_fixture_plan_and_disk_checks(self):
        spec = importlib.util.spec_from_file_location(
            "kuma_fixture", ROOT / "scripts/kvm-uptime-kuma-candidate.py")
        fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture)
        with unittest.mock.patch.dict("os.environ", {}, clear=True):
            with self.assertRaises(RuntimeError):
                fixture.guarded()
        # No network or daemon: test that the actor's explicit bearer is
        # attached to the fixed Unix API, not implicit local trust.
        conn = unittest.mock.Mock()
        conn.getresponse.return_value.status = 200
        conn.getresponse.return_value.read.return_value = b"[]"
        token = "ic_" + "b" * 64
        with unittest.mock.patch.object(fixture, "UnixConnection", return_value=conn), \
                unittest.mock.patch.object(fixture, "API_TOKEN", token):
            self.assertEqual(fixture.api("GET", "/v1/cells"), [])
        conn.request.assert_called_once_with("GET", "/v1/cells", body=None,
            headers={"Content-Type": "application/json", "Authorization": "Bearer " + token})
        with unittest.mock.patch.object(fixture, "API_TOKEN", None), \
                unittest.mock.patch.object(fixture, "UnixConnection") as no_call:
            with self.assertRaises(RuntimeError):
                fixture.api("GET", "/v1/cells")
            no_call.assert_not_called()
        item = fixture.request()
        self.assertEqual(item["ports"], [{"host_port": 23001, "container_port": 3001, "protocol": "tcp"}])
        self.assertNotIn("env", item)
        self.assertTrue(fixture.ownership_matches(
            "Type: regular Mode:  0644\nUser: 1000 Group: 1000 Size: 4096"))
        self.assertFalse(fixture.ownership_matches(
            "Type: regular Mode: 0644\nUser: 0 Group: 0 Size: 4096"))
        self.assertFalse(fixture.ownership_matches(
            "Type: regular Mode: 0644\nUser: 1000 Group: 1000 Size: 0"))
        comment = 'comment "ic:iso-uptime-kuma:uptime-kuma:tcp:23001"'
        pre = 'iifname "ic-host" fib daddr type local tcp dport 23001 dnat ip to 10.77.0.10:23001 ' + comment
        pub = 'iifname "ic-host" ct status dnat ip daddr 10.77.0.10 tcp dport 23001 ct original proto-dst 23001 accept ' + comment
        self.assertTrue(fixture.private_rule_matches(pre, "prerouting"))
        self.assertTrue(fixture.private_rule_matches(pub, "published"))
        self.assertFalse(fixture.private_rule_matches(pre.replace('iifname "ic-host"', 'iifname != "irbr0"'), "prerouting"))
        self.assertFalse(fixture.private_rule_matches(pre + "\n" + pre, "prerouting"))
        self.assertFalse(fixture.private_rule_matches(pub.replace("ct original proto-dst 23001", ""), "published"))
        # nft's default listing preserves symbolic constants like
        # ct status dnat and fib daddr type local; -n makes them numeric.
        with unittest.mock.patch.object(fixture.subprocess, "run", side_effect=[
            subprocess.CompletedProcess([], 0, stdout=pre),
            subprocess.CompletedProcess([], 0, stdout=pub),
            subprocess.CompletedProcess([], 7),
        ]) as commands:
            fixture.assert_private_publication()
        self.assertEqual(commands.call_args_list[0].args[0], [
            "nsenter", "--net=/proc/1/ns/net", "--", "nft", "list", "chain",
            "inet", "ironcell", "prerouting",
        ])
        self.assertEqual(commands.call_args_list[1].args[0], [
            "nsenter", "--net=/proc/1/ns/net", "--", "nft", "list", "chain",
            "inet", "ironcell", "published",
        ])
        entry = {"name": fixture.NAME, "action": "create", "registered_cell": None,
                 "pending_cell": None, "proposed_cell": fixture.CELL, "creates_cell": True}
        plan = {"mode": "live_registered_preview", "persistence_healthy": True,
                "maintenance_enabled": False, "live_guest_checked": False,
                "plan_digest": "a" * 64, "entries": [entry]}
        applied = {"mode": "checked_registered_apply", "live_guest_checked": False,
                   "complete": True, "entries": [{"name": fixture.NAME, "action": "created",
                                                "registered_cell": fixture.CELL,
                                                "registered_state": "running"}]}
        recovery = {**plan, "entries": [{**entry, "creates_cell": False}]}
        call = unittest.mock.Mock(side_effect=[recovery, applied])
        fixture.checked_create(item, False, call)
        self.assertEqual(call.call_args_list[1].args,
                         ("POST", "/v1/containers/apply", {"containers": [item], "plan_digest": "a" * 64}))
        for invalid in ({**plan, "maintenance_enabled": True},
                        {**plan, "entries": [{**entry, "action": "match"}]},
                        {**plan, "plan_digest": "invalid"}):
            call = unittest.mock.Mock(return_value=invalid)
            with self.assertRaises(RuntimeError):
                fixture.checked_create(item, False, call)
            call.assert_called_once()
        call = unittest.mock.Mock()
        with self.assertRaises(RuntimeError):
            fixture.checked_create(item, True, call)
        call.assert_not_called()

        unpublished = {"name": fixture.NAME, "host_port": None}
        published = {"name": fixture.NAME, "host_port": 23001}
        generic_digest = "b" * 64
        actual_digest = "c" * 64
        call = unittest.mock.Mock(side_effect=[
            plan, [], [], [], {"error": "stale"}, [], [], [],
            {**plan, "plan_digest": generic_digest}, {"error": "foreign"}, [], [], [],
            {**plan, "plan_digest": actual_digest}, applied, {"error": "consumed"},
        ])
        fixture.catalog_checked_create(item, call, lambda: b"state")
        expected = unittest.mock.call
        inventory = [expected("GET", path) for path in ("/v1/cells", "/v1/containers", "/v1/ports")]
        self.assertEqual(call.call_args_list, [
            expected("POST", fixture.CATALOG_PLAN, unpublished), *inventory,
            expected("POST", fixture.CATALOG_APPLY, {**published, "plan_digest": "a" * 64}, statuses=(409,)),
            *inventory, expected("POST", "/v1/containers/plan", {"containers": [item]}),
            expected("POST", fixture.CATALOG_APPLY, {**published, "plan_digest": generic_digest}, statuses=(409,)),
            *inventory, expected("POST", fixture.CATALOG_PLAN, published),
            expected("POST", fixture.CATALOG_APPLY, {**published, "plan_digest": actual_digest}),
            expected("POST", fixture.CATALOG_APPLY, {**published, "plan_digest": actual_digest}, statuses=(409,)),
        ])
        self.assertFalse(any(c.args[1] == "/v1/containers/apply" for c in call.call_args_list))
        refused = {**plan, "plan_digest": None, "entries": [{**entry,
            "action": "conflict", "reason": fixture.CATALOG_FRESH_CONFLICT, "creates_cell": False}]}
        call = unittest.mock.Mock(return_value=refused)
        fixture.catalog_retained_rejected(item, call, lambda: b"state")
        call.assert_called_once_with("POST", fixture.CATALOG_PLAN, published)
        for invalid in (plan, {**refused, "plan_digest": "d" * 64},
                        {**refused, "entries": [{**refused["entries"][0], "reason": "other"}]}):
            call = unittest.mock.Mock(return_value=invalid)
            with self.assertRaises(RuntimeError):
                fixture.catalog_retained_rejected(item, call, lambda: b"state")
            call.assert_called_once()

    @unittest.skipUnless(len(sys.argv) > 1, "optional offline ironcellctl binary not provided")
    def test_offline_cli_policy_only(self):
        # --check must not touch the intentionally invalid HTTP endpoint.
        binary = sys.argv[1]
        run = subprocess.run(
            [binary, "--api-url", "http://127.0.0.1:1", "stack", str(CANDIDATE), "--check"],
            text=True, capture_output=True, timeout=15, check=False,
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        import json
        report = json.loads(run.stdout)
        self.assertFalse(report["live_inventory_checked"])


if __name__ == "__main__":
    # Preserve optional binary arg for the test but do not pass it to unittest.
    unittest.main(argv=[sys.argv[0]])

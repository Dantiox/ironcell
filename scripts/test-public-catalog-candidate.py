#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Synthetic contract tests only: no Docker Hub network, credentials, or KVM."""
import importlib.util
import os
import unittest
from unittest.mock import Mock, patch
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("public_candidate", ROOT / "scripts/kvm-public-catalog-candidate.py")
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)
RESOLUTION = "v1.2000000000." + "a" * 64
TICKET = "v2.2000000000." + fixture.CONFIG_DIGEST.removeprefix("sha256:") + "." + "a" * 64
ADMIN = "ic_" + "b" * 64
OPERATOR = "ic_" + "c" * 64


def receipt():
    return {"registry":"docker.io","source":"docker_hub_tag_metadata","repository":fixture.REPOSITORY,
            "tag":fixture.TAG,"platform":"linux/amd64","manifest_digest":fixture.DIGEST,
            "image_reference":fixture.IMAGE,"verification":"registry_reported_unverified",
            "observed_at":"2026-12-30T00:00:00Z","resolution_ticket":RESOLUTION}


def inspection():
    return {"registry":"docker.io","repository":fixture.REPOSITORY,"tag":fixture.TAG,
            "platform":"linux/amd64","manifest_digest":fixture.DIGEST,"config_digest":fixture.CONFIG_DIGEST,
            "verification":"metadata_digest_verified","volumes":"none_declared","install_ticket":TICKET}


def plan(digest):
    return {"mode":"live_registered_preview","live_guest_checked":False,
            "persistence_healthy":True,"maintenance_enabled":False,"plan_digest":digest,
            "entries":[{"entry":1,"name":fixture.NAME,"action":"create","registered_cell":None,
                        "registered_state":None,"pending_cell":None,"proposed_cell":fixture.CELL,
                        "creates_cell":True}]}


def created():
    return {"mode":"checked_registered_apply","live_guest_checked":False,"complete":True,
            "entries":[{"entry":1,"name":fixture.NAME,"action":"created",
                        "reason":"registered_deployment_created","registered_cell":fixture.CELL,
                        "registered_state":"running","pending_cell":None,"failure_status":None}]}


class PublicCandidateContract(unittest.TestCase):
    def test_exact_publisher_metadata_only_and_explicit_private_port(self):
        self.assertEqual(fixture.IMAGE, "docker.io/hashicorp/http-echo@sha256:2c213d6c05a0f68adfe9c7fe1a78a314e5c4fee783e2ee8592d49f10d0c4513f")
        self.assertEqual(fixture.resolved_ticket(receipt()), RESOLUTION)
        self.assertEqual(fixture.inspected_ticket(inspection(), RESOLUTION), TICKET)
        self.assertEqual(fixture.descriptor(TICKET), {
            "repository":fixture.REPOSITORY,"tag":fixture.TAG,"manifest_digest":fixture.DIGEST,
            "resolution_ticket":TICKET,"name":fixture.NAME,"user_mode":"non_root_default",
            "port":None,"publish_acknowledged":False})
        published = fixture.descriptor(TICKET, True)
        self.assertEqual(published["port"], {"host_port":23002,"container_port":5678,"protocol":"tcp"})
        self.assertTrue(published["publish_acknowledged"])
        self.assertFalse(any(key in published for key in ("env","command","volumes","cap_add","privileged")))
        for key, value in [("manifest_digest","sha256:"+"b"*64),("verification","verified"),
                           ("platform","linux/arm64"),("resolution_ticket","invalid"),
                           ("image_reference","docker.io/hashicorp/http-echo:latest")]:
            bad = receipt()
            bad[key] = value
            with self.assertRaises(RuntimeError):
                fixture.resolved_ticket(bad)

    def test_exact_resolution_and_apply_wire_without_fallback(self):
        no_port, published = "d"*64, "e"*64
        call = Mock(side_effect=[receipt(), None, None, inspection(), None, None,
                                 plan(no_port), plan(published), None, None, None, created(), None])
        fingerprint = Mock(side_effect=[b"old"]*6 + [b"new"]*2)
        fixture.checked_install(ADMIN, OPERATOR, call, fingerprint)
        requests = [item.args for item in call.call_args_list]
        self.assertEqual(requests[0], (OPERATOR,"GET",fixture.RESOLVE))
        self.assertEqual(requests[1], (OPERATOR,"POST",fixture.PLAN,fixture.descriptor(RESOLUTION)))
        self.assertEqual(requests[2], (ADMIN,"POST",fixture.INSPECT,fixture.inspect_descriptor(RESOLUTION)))
        self.assertEqual(requests[3], (OPERATOR,"POST",fixture.INSPECT,fixture.inspect_descriptor(RESOLUTION)))
        self.assertEqual(requests[4], (ADMIN,"POST",fixture.PLAN,fixture.descriptor(TICKET)))
        self.assertEqual(requests[5], (OPERATOR,"POST",fixture.PLAN,fixture.descriptor("v2.2000000000."+"0"*64+"."+"a"*64)))
        self.assertEqual(requests[6], (OPERATOR,"POST",fixture.PLAN,fixture.descriptor(TICKET)))
        self.assertEqual(requests[7], (OPERATOR,"POST",fixture.PLAN,fixture.descriptor(TICKET,True)))
        exact = {**fixture.descriptor(TICKET,True),"plan_digest":published}
        self.assertEqual(requests[8], (ADMIN,"POST",fixture.APPLY,exact))
        self.assertEqual(requests[9][3]["plan_digest"], no_port)
        self.assertEqual(requests[10][3]["user_mode"], "image_user_acknowledged")
        self.assertEqual(requests[11], (OPERATOR,"POST",fixture.APPLY,exact))
        self.assertEqual(requests[12], requests[11])
        self.assertEqual([x.kwargs.get("statuses") for x in call.call_args_list],
                         [None,(409,),(409,),None,(409,),(409,),None,None,(409,),(409,),(409,),None,(409,)])
        bad = receipt(); bad["manifest_digest"] = "sha256:"+"b"*64
        call = Mock(return_value=bad)
        with self.assertRaises(RuntimeError):
            fixture.checked_install(ADMIN, OPERATOR, call, Mock(return_value=b"old"))
        call.assert_called_once_with(OPERATOR, "GET", fixture.RESOLVE)
        self.assertNotIn("/v1/containers/apply", [x[2] for x in requests])

    def test_inspection_requires_verified_pinned_config_and_never_falls_back(self):
        for key,value in [
            ("config_digest","sha256:"+"b"*64), ("volumes","declared"),
            ("verification","registry_reported_unverified"), ("install_ticket",None),
            ("install_ticket",RESOLUTION), ("install_ticket",TICKET.replace("2000000000","2000000001")),
            ("install_ticket",TICKET.replace(fixture.CONFIG_DIGEST.removeprefix("sha256:"),"0"*64)),
        ]:
            bad = inspection(); bad[key] = value
            call = Mock(side_effect=[receipt(),None,None,bad])
            with self.assertRaises(RuntimeError):
                fixture.checked_install(ADMIN,OPERATOR,call,Mock(return_value=b"old"))
            self.assertEqual(call.call_count,4)
            self.assertEqual(call.call_args.args[2],fixture.INSPECT)
        self.assertEqual(fixture.inspect_descriptor(RESOLUTION), {
            "repository":fixture.REPOSITORY,"tag":fixture.TAG,"manifest_digest":fixture.DIGEST,
            "resolution_ticket":RESOLUTION})

    def test_guard_and_memory_only_authenticated_wire(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(RuntimeError):
                fixture.guarded()
        conn = Mock()
        conn.getresponse.return_value.status = 200
        conn.getresponse.return_value.getheader.return_value = "no-store"
        conn.getresponse.return_value.read.return_value = b"{}"
        with patch.object(fixture,"UnixConnection",return_value=conn):
            self.assertEqual(fixture.api(OPERATOR,"GET",fixture.RESOLVE), {})
        conn.request.assert_called_once_with("GET", fixture.RESOLVE, body=None,
            headers={"Content-Type":"application/json","Authorization":"Bearer "+OPERATOR})
        with patch.object(fixture,"UnixConnection") as no_call:
            with self.assertRaises(RuntimeError):
                fixture.api("invalid","GET",fixture.RESOLVE)
            no_call.assert_not_called()

    def test_exact_http_probe_not_just_status_and_opt_in_workflow(self):
        with patch.object(fixture,"http_read",side_effect=[b"hello-world\n",b'{"status":"ok"}\n']) as read:
            fixture.probe()
            self.assertEqual([call.args for call in read.call_args_list], [("/",),("/health",)])
        with patch.object(fixture,"http_read",return_value=b"wrong"):
            with self.assertRaises(RuntimeError):
                fixture.probe()
        shell = (ROOT / "scripts/kvm-test.sh").read_text()
        workflow = (ROOT / ".github/workflows/kvm.yml").read_text()
        self.assertLess(shell.index("scripts/kvm-benchmark.py write --acceptance-passed"),
                        shell.index("scripts/kvm-public-catalog-candidate.py"))
        self.assertIn('if [[ "$public_candidate" == http-echo ]]',shell)
        self.assertIn("env -i",shell)
        self.assertIn("public_catalog_candidate:",workflow)
        self.assertIn("inputs.public_catalog_candidate",workflow)
        self.assertIn("inputs.stateful_candidate || inputs.public_catalog_candidate",workflow)
        self.assertIn('test -z "$IRONCELL_KVM_STATEFUL_ACCEPTANCE" || test -z "$IRONCELL_KVM_PUBLIC_ACCEPTANCE"',workflow)


if __name__ == "__main__":
    unittest.main()

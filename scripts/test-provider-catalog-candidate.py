#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Offline route/receipt fixture tests; no registry, credentials, or KVM."""
import hashlib
import importlib.util
import json
import os
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("provider_candidate", ROOT / "scripts/kvm-provider-catalog-candidate.py")
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)
ADMIN, OPERATOR = "ic_" + "a"*64, "ic_" + "b"*64


def tickets(provider):
    mac = ("a" if provider == "quay" else "b") * 64
    v1 = "v1.2000000000." + fixture.INDEX.removeprefix("sha256:") + "." + mac
    v2 = "v2.2000000000." + fixture.INDEX.removeprefix("sha256:") + "." + fixture.CONFIG.removeprefix("sha256:") + "." + mac
    return v1, v2


def resolution(provider):
    return {"registry":fixture.host(provider),"source":provider+"_registry_manifest","repository":fixture.REPO,
            "tag":fixture.TAG,"platform":"linux/amd64","index_digest":fixture.INDEX,"manifest_digest":fixture.DIGEST,
            "manifest_bytes":2614,"manifest_media_type":"application/vnd.oci.image.manifest.v1+json",
            "image_reference":fixture.image(provider),"verification":"manifest_bytes_verified_publisher_unverified",
            "observed_at":"2026-12-30T00:00:00Z","resolution_ticket":tickets(provider)[0]}


def inspection(provider):
    return {"registry":fixture.host(provider),"repository":fixture.REPO,"tag":fixture.TAG,
            "platform":"linux/amd64","index_digest":fixture.INDEX,"manifest_digest":fixture.DIGEST,
            "config_digest":fixture.CONFIG,"verification":"metadata_digest_verified","volumes":"none_declared",
            "install_ticket":tickets(provider)[1]}


def plan(provider, body):
    digest = hashlib.sha256(json.dumps([provider,body],sort_keys=True).encode()).hexdigest()
    return {"mode":"live_registered_preview","live_guest_checked":False,"persistence_healthy":True,
            "maintenance_enabled":False,"plan_digest":digest,
            "entries":[{"entry":1,"name":body["name"],"action":"create","registered_cell":None,
                        "registered_state":None,"pending_cell":None,"proposed_cell":"iso-"+body["name"],
                        "creates_cell":True}]}


def created(provider):
    return {"mode":"checked_registered_apply","live_guest_checked":False,"complete":True,
            "entries":[{"entry":1,"name":fixture.name(provider),"action":"created",
                        "reason":"registered_deployment_created","registered_cell":fixture.cell(provider),
                        "registered_state":"running","pending_cell":None,"failure_status":None}]}


def response(token, method, path, body=None, statuses=(200,)):
    if statuses == (409,):
        return None
    provider = path.split("/")[3]
    if path == fixture.route(provider,"resolve"):
        return resolution(provider)
    if path == fixture.route(provider,"inspect"):
        return inspection(provider)
    if path == fixture.route(provider,"plan"):
        return plan(provider,body)
    if path == fixture.route(provider,"apply"):
        return created(provider)
    raise AssertionError("unexpected route")


class ProviderCandidate(unittest.TestCase):
    def test_exact_pins_and_receipts(self):
        for p in fixture.PROVIDERS:
            self.assertEqual(fixture.resolve_ticket(p,resolution(p)),tickets(p)[0])
            self.assertEqual(fixture.install_ticket(p,inspection(p),tickets(p)[0]),tickets(p)[1])
            self.assertEqual(fixture.descriptor(p,tickets(p)[1],False)["port"],None)
            desc=fixture.descriptor(p,tickets(p)[1])
            self.assertEqual(desc["user_mode"],"non_root_default")
            self.assertEqual(desc["port"],{"host_port":fixture.PORTS[p],"container_port":8080,"protocol":"tcp"})
            self.assertTrue(desc["publish_acknowledged"])
            for key, value in [("index_digest","sha256:"+"0"*64),("manifest_digest","sha256:"+"0"*64),
                               ("config_digest","sha256:"+"0"*64),("volumes","declared"),("install_ticket",None),
                               ("verification","verified"),("registry","docker.io")]:
                bad=inspection(p);bad[key]=value
                with self.assertRaises(RuntimeError):
                    fixture.install_ticket(p,bad,tickets(p)[0])
            for key,value in [("manifest_bytes",2615),("index_digest","sha256:"+"0"*64),
                              ("image_reference",fixture.REPO+":"+fixture.TAG),("verification","verified")]:
                bad=resolution(p);bad[key]=value
                with self.assertRaises(RuntimeError):
                    fixture.resolve_ticket(p,bad)
        self.assertNotEqual(fixture.PORTS["quay"],fixture.PORTS["ghcr"])
        self.assertNotEqual(fixture.image("quay"),fixture.image("ghcr"))

    def test_replay_matrix_includes_same_descriptor_no_mutation(self):
        call=Mock(side_effect=response)
        fingerprint=Mock(return_value=b"unchanged")
        result=fixture.cross_provider_review(ADMIN,OPERATOR,call,fingerprint)
        calls=call.call_args_list
        self.assertEqual(set(result),set(fixture.PROVIDERS))
        self.assertNotEqual(result["quay"]["plan_digest"],result["ghcr"]["plan_digest"])
        for request in calls:
            if request.args[2].endswith("/apply"):
                self.assertEqual(request.kwargs["statuses"],(409,))
        for p,other in (("quay","ghcr"),("ghcr","quay")):
            call.assert_any_call(OPERATOR,"POST",fixture.route(p,"inspect"),fixture.inspect_body(tickets(other)[0]),statuses=(409,))
            call.assert_any_call(OPERATOR,"POST",fixture.route(p,"plan"),fixture.descriptor(p,tickets(other)[1]), statuses=(409,))
            call.assert_any_call(OPERATOR,"POST",fixture.route(p,"apply"),
                                 {**fixture.descriptor(p,tickets(p)[1]),"plan_digest":result[other]["plan_digest"]},
                                 statuses=(409,))
        alias={**fixture.descriptor("quay",tickets("quay")[1]),"resolution_ticket":tickets("ghcr")[1]}
        call.assert_any_call(OPERATOR,"POST",fixture.route("ghcr","apply"),
                             {**alias,"plan_digest":result["quay"]["plan_digest"]},statuses=(409,))
        self.assertEqual(fingerprint.call_count,2)

    def test_fresh_second_review_and_exact_apply_once_then_replay(self):
        call=Mock(side_effect=response)
        reviewed=fixture.fresh_review("ghcr",OPERATOR,call,Mock(return_value=b"unchanged"))
        self.assertEqual([x.args[2] for x in call.call_args_list],
                         [fixture.route("ghcr",a) for a in ("resolve","inspect","plan")])
        call.reset_mock()
        fixture.checked_install("ghcr",OPERATOR,reviewed,call,Mock(return_value=b"created"))
        self.assertEqual(len(call.call_args_list),2)
        self.assertEqual(call.call_args_list[0].args,call.call_args_list[1].args)
        self.assertEqual(call.call_args_list[1].kwargs,{"statuses":(409,)})

    def test_abort_mismatch_and_http_content(self):
        bad=inspection("quay");bad["volumes"]="declared";bad["install_ticket"]=None
        call=Mock(side_effect=[resolution("quay"),bad])
        with self.assertRaises(RuntimeError):
            fixture.fresh_review("quay",OPERATOR,call,Mock(return_value=b"unchanged"))
        self.assertEqual(call.call_count,2)
        with patch.object(fixture,"http_read",return_value=b"<h1>Welcome to nginx!</h1>"):
            fixture.probe("quay")
        with patch.object(fixture,"http_read",return_value=b"unrelated"):
            with self.assertRaises(RuntimeError):
                fixture.probe("ghcr")

    def test_guard_and_workflow_separation(self):
        with patch.dict(os.environ,{},clear=True):
            with self.assertRaises(RuntimeError):
                fixture.guarded()
        shell=(ROOT/"scripts/kvm-test.sh").read_text()
        workflow=(ROOT/".github/workflows/kvm.yml").read_text()
        self.assertIn("provider_catalog_candidate:",workflow)
        self.assertIn("test -z \"$IRONCELL_KVM_PROVIDER_ACCEPTANCE\" ||",workflow)
        self.assertIn("inputs.stateful_candidate || inputs.public_catalog_candidate || inputs.provider_catalog_candidate",workflow)
        self.assertIn('if [[ "$provider_candidate" == nginx-dual ]]',shell)
        self.assertIn("timeout 900 ip netns exec client env -i",shell)
        self.assertIn("dport (23003|23004)",shell)
        self.assertLess(shell.index("scripts/kvm-benchmark.py write --acceptance-passed"),
                        shell.index("scripts/kvm-provider-catalog-candidate.py"))
        # Candidate-only output must be allowlisted; collection/upload disabled.
        self.assertIn("raw diagnostics withheld",shell)
        self.assertEqual(workflow.count(
            "always() && !(github.event_name == 'workflow_dispatch' && "
            "(inputs.stateful_candidate || inputs.public_catalog_candidate || "
            "inputs.provider_catalog_candidate || inputs.readonly_nginx_candidate || "
            "inputs.remap_candidate || inputs.whoami_readonly_candidate || inputs.production_remap_candidate || inputs.cyberchef_readonly_candidate || inputs.container_start_candidate || inputs.egress_internet_only_candidate || inputs.interrupted_launch_candidate || inputs.guest_only_candidate || inputs.memos_phase1_candidate || inputs.memos_phase2_candidate || inputs.vikunja_private_candidate))"), 2)
        # The independent readonly fixture must also suppress raw diagnostics
        # and cannot select a second candidate or replace ordinary guest evidence.
        self.assertIn('test -z "$IRONCELL_KVM_READONLY_ACCEPTANCE" || { '
                      'test -z "$IRONCELL_KVM_PROVIDER_ACCEPTANCE" && '
                      'test -z "$IRONCELL_KVM_PUBLIC_ACCEPTANCE" && '
                      'test -z "$IRONCELL_KVM_STATEFUL_ACCEPTANCE"; }', workflow)
        self.assertLess(workflow.index("Upload complete KVM timing evidence"),
                        workflow.index("Build separate opt-in readonly guest instrumentation"))
        self.assertLess(workflow.index("Build separate opt-in readonly guest instrumentation"),
                        workflow.index("Run dedicated readonly candidate with kernel observation"))
        self.assertIn('test -z "$IRONCELL_KVM_REMAP_ACCEPTANCE" || { '
                      'test -z "$IRONCELL_KVM_READONLY_ACCEPTANCE" && '
                      'test -z "$IRONCELL_KVM_PROVIDER_ACCEPTANCE" && '
                      'test -z "$IRONCELL_KVM_PUBLIC_ACCEPTANCE" && '
                      'test -z "$IRONCELL_KVM_STATEFUL_ACCEPTANCE"; }', workflow)
        self.assertIn('IRONCELL_KVM_REMAP_ACCEPTANCE="$IRONCELL_KVM_REMAP_ACCEPTANCE"', workflow)
        self.assertIn('"$remap_candidate" == fixture-v1', shell)
        self.assertLess(workflow.index("Upload complete KVM timing evidence"),
                        workflow.index("Build separate opt-in root remap guest"))
        self.assertLess(workflow.index("Build separate opt-in root remap guest"),
                        workflow.index("Run dedicated root-remap workload experiment"))
        self.assertIn('test -z "$IRONCELL_KVM_WHOAMI_READONLY_ACCEPTANCE" || { '
                      'test -z "$IRONCELL_KVM_REMAP_ACCEPTANCE" && '
                      'test -z "$IRONCELL_KVM_READONLY_ACCEPTANCE" && '
                      'test -z "$IRONCELL_KVM_PROVIDER_ACCEPTANCE" && '
                      'test -z "$IRONCELL_KVM_PUBLIC_ACCEPTANCE" && '
                      'test -z "$IRONCELL_KVM_STATEFUL_ACCEPTANCE"; }', workflow)
        self.assertLess(workflow.index("Upload complete KVM timing evidence"),
                        workflow.index("Build separate opt-in Whoami readonly guest instrumentation"))
        self.assertLess(workflow.index("Build separate opt-in Whoami readonly guest instrumentation"),
                        workflow.index("Run dedicated Whoami readonly candidate with kernel observation"))
        self.assertIn('test -z "$IRONCELL_KVM_PRODUCTION_REMAP_ACCEPTANCE" || { '
                      'test -z "$IRONCELL_KVM_WHOAMI_READONLY_ACCEPTANCE" && '
                      'test -z "$IRONCELL_KVM_REMAP_ACCEPTANCE" && '
                      'test -z "$IRONCELL_KVM_READONLY_ACCEPTANCE" && '
                      'test -z "$IRONCELL_KVM_PROVIDER_ACCEPTANCE" && '
                      'test -z "$IRONCELL_KVM_PUBLIC_ACCEPTANCE" && '
                      'test -z "$IRONCELL_KVM_STATEFUL_ACCEPTANCE"; }', workflow)
        self.assertLess(workflow.index("Upload complete KVM timing evidence"),
                        workflow.index("Build exact opt-in production remap-v1 release guest"))
        self.assertLess(workflow.index("Build exact opt-in production remap-v1 release guest"),
                        workflow.index("Run dedicated production remap acceptance"))


if __name__=="__main__":
    unittest.main()

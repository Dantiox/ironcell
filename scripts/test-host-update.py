#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Isolated test of the actual updater runner using a fake absolute bootc."""
import fcntl
import importlib.util
import json
import os
import socket
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location("host_update", Path(__file__).with_name("ironcell-host-update.py"))
helper = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(helper)

REF = {"image": "ghcr.io/dantiox/ironcell:home-beta", "transport": "registry", "signature": "containerPolicy"}


def image(digit, ref=REF):
    return {"image": ref, "imageDigest": "sha256:" + digit * 64, "version": "2026." + digit}


def deployment(digit, ref=REF):
    return {"image": image(digit, ref), "cachedUpdate": None, "incompatible": False,
            "store": "ostreeContainer", "downloadOnly": False}


def status():
    return {"apiVersion": "org.containers.bootc/v1", "kind": "BootcHost",
            "spec": {"image": REF, "bootOrder": "default"},
            "status": {"booted": deployment("1"), "staged": None, "rollback": deployment("0"),
                       "rollbackQueued": False}}


class HelperTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.data = self.directory / "fixture.json"
        self.log = self.directory / "argv.log"
        self.control = self.directory / "control"
        self.bootc = self.directory / "fake-bootc"
        self.data.write_text(json.dumps(status()))
        self.bootc.write_text(f"""#!/usr/bin/python3
import json,sys
from pathlib import Path
data=Path({str(self.data)!r})
log=Path({str(self.log)!r})
control=Path({str(self.control)!r})
with log.open('a') as f: f.write(json.dumps(sys.argv[1:])+'\\n')
value=json.loads(data.read_text())
args=sys.argv[1:]
if args==['status','--format','json','--format-version','1']:
    if control.exists() and control.read_text()=='oversized':
        sys.stdout.write('a'*300000); sys.exit(0)
    print(json.dumps(value)); sys.exit(0)
if args==['upgrade','--check']:
    candidate=value['status']['booted']['image'].copy()
    candidate['imageDigest']='sha256:'+'2'*64
    value['status']['booted']['cachedUpdate']=candidate
elif args==['upgrade']:
    if control.exists() and control.read_text()=='failure': sys.exit(3)
    if not (control.exists() and control.read_text()=='no_update'):
        staged=value['status']['booted'].copy()
        staged['image']=staged['image'].copy()
        staged['image']['imageDigest']='sha256:'+'3'*64
        staged['image']['version']='2026.3'
        value['status']['staged']=staged
elif args==['rollback']:
    value['spec']['bootOrder']='rollback'
    value['status']['rollbackQueued']=True
else:
    sys.exit(5)
data.write_text(json.dumps(value))
""")
        self.bootc.chmod(0o700)

    def invoke(self, action, trusted=True, automatic=True):
        return helper.invoke(action, directory=self.directory, bootc=self.bootc,
                             trusted=lambda: trusted, automatic_safe=lambda _: automatic,
                             owner=os.getuid())

    def argv(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def test_local_status_distinguishes_channel_cache_and_download_only(self):
        value = self.invoke("status")
        self.assertEqual(value["tracked_channel"], "home-beta")
        self.assertEqual(value["next_boot_state"], "none")
        self.assertEqual(value["candidate_evidence"], "not_observed")
        self.assertFalse(value["release_signature_verified_here"])
        fixture = status()
        fixture["status"]["booted"]["cachedUpdate"] = image("2")
        fixture["status"]["staged"] = deployment("3")
        fixture["status"]["staged"]["downloadOnly"] = True
        self.data.write_text(json.dumps(fixture))
        value = self.invoke("status")
        self.assertEqual(value["next_boot_state"], "download_only")
        self.assertEqual(value["candidate_evidence"], "advisory_local_cache")
        self.assertFalse(value["reboot_required"])
        self.assertFalse(value["can_stage"])
        self.assertFalse(value["can_rollback"])
        self.assertFalse(value["release_signature_verified_here"])
        self.assertEqual(self.argv(), [list(helper.COMMANDS["status"])] * 2)
        fixture["status"]["staged"]["downloadOnly"] = False
        self.data.write_text(json.dumps(fixture))
        self.assertEqual(self.invoke("status")["next_boot_state"], "queued_update")
        del fixture["status"]["staged"]["downloadOnly"]
        self.data.write_text(json.dumps(fixture))
        self.assertIsNone(self.invoke("status")["next_boot_state"])
        fixture["status"]["staged"]["downloadOnly"] = "false"
        self.data.write_text(json.dumps(fixture))
        self.assertEqual(self.invoke("status")["state"], "unavailable")

    def test_local_status_channel_and_recovery_projection(self):
        fixture = status()
        ref = {**REF, "image": helper.REPO + ":latest"}
        fixture["spec"]["image"] = ref
        fixture["status"]["booted"] = deployment("1", ref)
        fixture["status"]["rollback"] = deployment("0", ref)
        fixture["spec"]["bootOrder"] = "rollback"
        fixture["status"]["rollbackQueued"] = True
        self.data.write_text(json.dumps(fixture))
        value = self.invoke("status")
        self.assertEqual(value["tracked_channel"], "latest")
        self.assertEqual(value["next_boot_state"], "queued_rollback")
        self.assertTrue(value["reboot_required"])
        self.assertFalse(value["release_signature_verified_here"])
        (self.directory / "operation.pending").write_text("rollback")
        value = self.invoke("status")
        self.assertEqual(value["state"], "recovery_required")
        self.assertEqual(value["next_boot_state"], "queued_rollback")
        self.assertFalse(value["can_stage"] or value["can_rollback"] or value["can_check"])

    def test_check_then_stage_actual_digest_no_reboot(self):
        self.assertEqual(self.invoke("status")["state"], "ready")
        checked = self.invoke("check")
        self.assertTrue(checked["operation_performed"])
        self.assertEqual(checked["update_candidate"]["digest"], "sha256:" + "2" * 64)
        self.assertIsNone(checked["staged"])
        staged = self.invoke("stage")
        self.assertTrue(staged["operation_performed"])
        self.assertEqual(staged["staged"]["digest"], "sha256:" + "3" * 64)
        self.assertEqual(staged["staged"]["version"], "2026.3")
        self.assertTrue(staged["reboot_required"])
        self.assertEqual(staged["next_boot_state"], "queued_update")
        self.assertFalse(staged["can_stage"])
        self.assertFalse(staged["can_rollback"])
        self.assertFalse((self.directory / "operation.pending").exists())
        self.assertIn(["upgrade"], self.argv())
        self.assertIn(["upgrade", "--check"], self.argv())
        self.assertFalse(any("--apply" in x or "reboot" in x for x in self.argv()))
        self.assertFalse(self.invoke("rollback")["operation_performed"])
        self.assertNotIn(["rollback"], self.argv())

    def test_rollback_queues_existing_previous_deployment(self):
        result = self.invoke("rollback")
        self.assertTrue(result["operation_performed"])
        self.assertEqual(result["boot_order"], "rollback")
        self.assertEqual(result["rollback"]["digest"], "sha256:" + "0" * 64)
        self.assertTrue(result["reboot_required"])
        self.assertFalse(result["can_rollback"])
        self.assertIn(["rollback"], self.argv())

    def test_no_update_is_not_staged(self):
        self.control.write_text("no_update")
        result = self.invoke("stage")
        self.assertTrue(result["operation_performed"])
        self.assertEqual(result["reason"], "no_update")
        self.assertIsNone(result["staged"])
        self.assertFalse(result["reboot_required"])

    def test_failed_stage_retains_marker_refuses_second_attempt(self):
        self.control.write_text("failure")
        result = self.invoke("stage")
        self.assertEqual(result["state"], "recovery_required")
        self.assertTrue((self.directory / "operation.pending").exists())
        old = self.argv().count(["upgrade"])
        self.assertEqual(self.invoke("stage")["state"], "recovery_required")
        self.assertEqual(self.argv().count(["upgrade"]), old)

    def test_untrusted_or_unverified_origin_refused(self):
        self.assertEqual(self.invoke("stage", trusted=False)["reason"], "untrusted_policy")
        self.assertFalse(self.argv())
        fixture = status()
        fixture["spec"]["image"] = {**REF, "signature": "insecure"}
        self.data.write_text(json.dumps(fixture))
        self.assertEqual(self.invoke("stage")["reason"], "unsupported_source")
        self.assertNotIn(["upgrade"], self.argv())
        fixture = status()
        fixture["status"]["rollback"]["image"]["image"] = {**REF, "image": "ghcr.io/other/image:latest"}
        self.data.write_text(json.dumps(fixture))
        self.assertEqual(self.invoke("rollback")["reason"], "unsupported_source")
        self.assertNotIn(["rollback"], self.argv())

    def test_cross_channel_rollback_already_queued_is_unavailable(self):
        fixture = status()
        fixture["status"]["rollback"]["image"]["image"] = {**REF, "image": helper.REPO + ":latest"}
        fixture["spec"]["bootOrder"] = "rollback"
        fixture["status"]["rollbackQueued"] = True
        self.data.write_text(json.dumps(fixture))
        result = self.invoke("status")
        self.assertEqual(result["state"], "unavailable")
        self.assertEqual(result["reason"], "unsupported_source")
        self.assertIsNone(result["reboot_required"])
        self.assertFalse(result["can_rollback"])
        self.assertFalse(result["can_stage"])

    def test_inbound_kernel_peer_uid_and_non_socket_rejection(self):
        first, second = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        with first, second:
            self.assertEqual(helper.peer_uid(first.fileno()), os.geteuid())
        with self.data.open("rb") as stream:
            self.assertIsNone(helper.peer_uid(stream.fileno()))

    def test_automatic_updates_and_busy_lock_refuse(self):
        self.assertEqual(self.invoke("stage", automatic=False)["reason"], "native_updates_enabled")
        self.assertNotIn(["upgrade"], self.argv())
        with (self.directory / "operation.lock").open("wb") as stream:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertEqual(self.invoke("status")["state"], "busy")
        self.assertEqual(self.invoke("reboot")["reason"], "unsupported_status")

    def test_oversized_output_is_rejected(self):
        self.control.write_text("oversized")
        self.assertEqual(self.invoke("status")["state"], "unavailable")

    def test_policy_exact_key_and_narrower_override(self):
        key = self.directory / "public"
        key.write_bytes(Path(__file__).resolve().parents[1].joinpath("rootfs/usr/share/pki/containers/ironcell-home.pub").read_bytes())
        policy = self.directory / "policy"
        override = self.directory / "user-policy"
        policy_value = {"default": [{"type":"reject"}], "transports": {"docker": {helper.REPO: [{
            "type":"sigstoreSigned","keyPath":str(helper.KEY),"signedIdentity":{"type":"matchRepository"}}]}}}
        policy.write_text(json.dumps(policy_value))
        check = lambda: helper.policy_ok(policy, key, override, owner=os.getuid())
        self.assertTrue(check())
        absent = self.directory / "absent-etc"
        self.assertTrue(helper.policy_ok(absent, key, override, owner=os.getuid(), fallback=policy))
        absent.symlink_to(policy)
        self.assertFalse(helper.policy_ok(absent, key, override, owner=os.getuid(), fallback=policy))
        policy_value["transports"]["docker"][helper.REPO + ":home-beta"] = [{"type":"insecureAcceptAnything"}]
        policy.write_text(json.dumps(policy_value))
        self.assertFalse(check())
        del policy_value["transports"]["docker"][helper.REPO + ":home-beta"]
        policy.write_text(json.dumps(policy_value))
        override.write_text("{}")
        self.assertFalse(check())
        override.unlink()
        key.write_text("wrong public key")
        self.assertFalse(check())


if __name__ == "__main__":
    unittest.main()

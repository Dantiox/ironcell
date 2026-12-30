#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
import copy
import importlib.util
import pathlib
import unittest

spec = importlib.util.spec_from_file_location("acceptance", pathlib.Path(__file__).with_name("installed-update-acceptance.py"))
acceptance = importlib.util.module_from_spec(spec)
spec.loader.exec_module(acceptance)
OLD = "sha256:" + "a" * 64
NEW = "sha256:" + "b" * 64
REF = {"image": "ghcr.io/dantiox/ironcell:home-beta", "transport": "registry", "signature": "containerPolicy"}


def entry(digest):
    return {"image": {"image": copy.deepcopy(REF), "imageDigest": digest}, "incompatible": False}


def status(booted, staged=None, rollback=None, queued=False):
    return {"kind": "BootcHost", "apiVersion": "org.containers.bootc/v1", "spec": {"image": copy.deepcopy(REF), "bootOrder": "rollback" if queued else "default"},
            "status": {"booted": entry(booted), "staged": entry(staged) if staged else None,
                       "rollback": entry(rollback) if rollback else None, "rollbackQueued": queued}}


class TestTransition(unittest.TestCase):
    def assert_phase(self, phase, state):
        return acceptance.verify_transition(state, phase, "home-beta", OLD, NEW)

    def test_exact_five_phases(self):
        for phase, state in [
            ("baseline", status(OLD)),
            ("update-staged", status(OLD, NEW)),
            ("updated", status(NEW, rollback=OLD)),
            ("rollback-queued", status(NEW, rollback=OLD, queued=True)),
            ("rolled-back", status(OLD, rollback=NEW)),
        ]:
            with self.subTest(phase=phase):
                self.assert_phase(phase, state)

    def test_reject_unsigned_wrong_channel_wrong_digest_download_only(self):
        cases = []
        for field, value in [("signature", None), ("signature", "insecure"), ("image", "ghcr.io/dantiox/ironcell:latest"), ("transport", "containers-storage")]:
            state = status(OLD, NEW)
            state["status"]["staged"]["image"]["image"][field] = value
            cases.append(state)
        state = status(OLD, NEW)
        state["spec"]["image"]["signature"] = "insecure"
        cases.append(state)
        state = status(OLD, NEW)
        state["status"]["staged"]["downloadOnly"] = True
        cases.append(state)
        state = status(OLD, NEW)
        state["status"]["staged"]["store"] = "composefs"
        cases.append(state)
        state = status(OLD, NEW)
        state["apiVersion"] = "org.containers.bootc/v1alpha1"
        cases.append(state)
        state = status(NEW, OLD)
        cases.append(state)
        for state in cases:
            with self.assertRaises(acceptance.EvidenceError):
                self.assert_phase("update-staged", state)

    def test_rollback_requires_real_queue_and_distinct_known_images(self):
        for state in [status(NEW, rollback=OLD), status(NEW, rollback=NEW, queued=True),
                      status(NEW, staged=OLD, rollback=OLD, queued=True)]:
            with self.assertRaises(acceptance.EvidenceError):
                self.assert_phase("rollback-queued", state)
        state = status(NEW, rollback=OLD, queued=True)
        state["spec"]["bootOrder"] = "default"
        with self.assertRaises(acceptance.EvidenceError):
            self.assert_phase("rollback-queued", state)

    def test_boot_instance_changes_only_at_reboots(self):
        first = acceptance.boot_marker(b"550e8400-e29b-41d4-a716-446655440000\n")
        second = acceptance.boot_marker(b"550e8400-e29b-41d4-a716-446655440001\n")
        acceptance.verify_boot_marker("baseline", first, None)
        acceptance.verify_boot_marker("update-staged", first, first)
        acceptance.verify_boot_marker("updated", second, first)
        acceptance.verify_boot_marker("rollback-queued", second, second)
        acceptance.verify_boot_marker("rolled-back", first, second)
        for phase, current, previous in [("updated", first, first), ("rollback-queued", first, second),
                                         ("rolled-back", second, second), ("baseline", first, first)]:
            with self.assertRaises(acceptance.EvidenceError):
                acceptance.verify_boot_marker(phase, current, previous)

    def test_native_units_require_masked_inactive(self):
        from unittest.mock import patch
        good = b"LoadState=masked\nUnitFileState=masked\nActiveState=inactive\n"
        with patch.object(acceptance, "command", return_value=good) as called:
            acceptance.verify_native_updaters()
            self.assertEqual(called.call_count, len(acceptance.UNITS))
        for bad in [good.replace(b"inactive", b"active"), good.replace(b"masked", b"disabled"), b""]:
            with patch.object(acceptance, "command", return_value=bad):
                with self.assertRaises(acceptance.EvidenceError):
                    acceptance.verify_native_updaters()


if __name__ == "__main__":
    unittest.main()

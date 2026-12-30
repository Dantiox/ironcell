#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Fixture-only tests; never read the running computer's /sys."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).with_name("observe-installed-boot.py")
SPEC = importlib.util.spec_from_file_location("observe_installed_boot", SCRIPT)
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)


class InstalledBootObservationTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "sys"
        self.root.mkdir()
        self.efi = self.root / "firmware/efi/efivars"
        self.tpm = self.root / "class/tpm"
        self.security = self.root / "kernel/security"
        for path in (self.efi, self.tpm, self.security):
            path.mkdir(parents=True)
        self.set_efi(1, 0)
        self.set_tpm(0, b"2\n", event=True)

    def efi_path(self, name):
        return self.efi / (name + "-" + probe.GLOBAL_VARIABLE)

    def set_efi(self, secure, setup):
        self.efi_path("SecureBoot").write_bytes(probe.UEFI_ATTRIBUTES + bytes([secure]))
        self.efi_path("SetupMode").write_bytes(probe.UEFI_ATTRIBUTES + bytes([setup]))

    def set_tpm(self, index, version, *, event=False, link=False):
        name = "tpm" + str(index)
        chip = self.tpm / name
        if link:
            device = self.root / "devices/fixture" / name
            device.mkdir(parents=True)
            chip.symlink_to("../../devices/fixture/" + name)
            chip = device
        else:
            chip.mkdir(exist_ok=True)
        (chip / "tpm_version_major").write_bytes(version)
        if event:
            log_dir = self.security / name
            log_dir.mkdir(exist_ok=True)
            # Even an empty pseudo-file can have metadata; we never read it.
            (log_dir / "binary_bios_measurements").write_bytes(b"fixture-sensitive-event-contents")
        return chip

    def observe(self):
        return probe.observe(self.root)

    def state(self, report, field):
        return report[field]["state"]

    def test_nominal_observations_never_claim_verification(self):
        real_read = probe.read_small
        names = []
        def check_read(parent, name, limit):
            names.append((name, limit))
            return real_read(parent, name, limit)
        with patch.object(probe, "read_small", side_effect=check_read):
            result = self.observe()
        self.assertEqual(self.state(result, "uefi"), "observed")
        self.assertEqual(self.state(result, "firmware_secure_boot"), "firmware_enabled")
        self.assertEqual(self.state(result, "tpm2"), "kernel_reported_tpm2")
        self.assertEqual(self.state(result, "tpm2_event_log"), "metadata_observed")
        self.assertEqual(result["observation_gate"], "observations_present")
        self.assertEqual(names, [
            ("SecureBoot-" + probe.GLOBAL_VARIABLE, 5), ("SetupMode-" + probe.GLOBAL_VARIABLE, 5),
            ("tpm_version_major", 2),
        ])
        for field in ("boot_chain_verified", "measurements_verified", "remote_attestation",
                      "state_encryption_verified"):
            self.assertIs(result[field], False)
        text = json.dumps(result)
        for forbidden in ("tpm0", "fixture-sensitive", str(self.root), probe.GLOBAL_VARIABLE,
                          "binary_bios_measurements"):
            self.assertNotIn(forbidden, text)

    def test_disabled_setup_and_inconsistent_flags_never_pass(self):
        for secure, setup, expected in [(0, 0, "firmware_disabled"), (0, 1, "setup_mode"),
                                         (1, 1, "unknown")]:
            with self.subTest(secure=secure, setup=setup):
                self.set_efi(secure, setup)
                result = self.observe()
                self.assertEqual(self.state(result, "firmware_secure_boot"), expected)
                self.assertEqual(result["observation_gate"], "incomplete")

    def test_efivar_wrong_length_attributes_or_value(self):
        for bad in [b"", b"\x01", b"\x06\x00\x00\x00\x02",
                    b"\x07\x00\x00\x00\x01", probe.UEFI_ATTRIBUTES + b"\x01\x00"]:
            with self.subTest(bad=bad):
                self.efi_path("SecureBoot").write_bytes(bad)
                result = self.observe()
                self.assertEqual(self.state(result, "firmware_secure_boot"), "unknown")
                self.assertEqual(result["observation_gate"], "incomplete")

    def test_missing_efi_path_and_missing_variable_are_distinct(self):
        self.efi_path("SetupMode").unlink()
        report = self.observe()
        self.assertEqual(self.state(report, "uefi"), "observed")
        self.assertEqual(self.state(report, "firmware_secure_boot"), "unknown")
        (self.root / "firmware/efi").rename(self.root / "firmware/moved")
        report = self.observe()
        self.assertEqual(self.state(report, "uefi"), "not_observed")
        self.assertEqual(self.state(report, "firmware_secure_boot"), "unknown")

    def test_tpm1_and_bad_tpm_version_never_pass(self):
        for value, expected in [(b"1\n", "not_observed"), (b"3\n", "unknown"),
                                 (b"2", "unknown"), (b"2\nextra", "unknown")]:
            with self.subTest(value=value):
                self.set_tpm(0, value)
                result = self.observe()
                self.assertEqual(self.state(result, "tpm2"), expected)
                self.assertEqual(self.state(result, "tpm2_event_log"), "unknown")
                self.assertEqual(result["observation_gate"], "incomplete")

    def test_expected_kernel_class_symlink_and_partial_multi_tpm_log(self):
        self.set_tpm(1, b"2\n", event=True, link=True)
        self.assertEqual(self.observe()["observation_gate"], "observations_present")
        (self.security / "tpm1/binary_bios_measurements").unlink()
        result = self.observe()
        self.assertEqual(self.state(result, "tpm2_event_log"), "unknown")
        self.assertEqual(result["observation_gate"], "incomplete")

    def test_unsafe_ancestor_and_final_symlinks_rejected(self):
        variable = self.efi_path("SecureBoot")
        variable.unlink()
        fake = self.root.parent / "outside-value"
        fake.write_bytes(probe.UEFI_ATTRIBUTES + b"\x01")
        variable.symlink_to(fake)
        self.assertEqual(self.state(self.observe(), "firmware_secure_boot"), "unknown")
        (self.tpm / "tpm1").symlink_to("../../../outside-dir")
        self.assertEqual(self.state(self.observe(), "tpm2"), "unknown")
        event_path = self.security / "tpm0/binary_bios_measurements"
        event_path.unlink()
        event_path.symlink_to(fake)
        self.assertEqual(self.state(self.observe(), "tpm2_event_log"), "unknown")

    def test_missing_and_unavailable_event_log_class(self):
        (self.security / "tpm0/binary_bios_measurements").unlink()
        self.assertEqual(self.state(self.observe(), "tpm2_event_log"), "not_observed")
        self.security.rename(self.root / "kernel/moved")
        self.assertEqual(self.state(self.observe(), "tpm2_event_log"), "unknown")
        self.tpm.rename(self.root / "class/moved")
        self.assertEqual(self.state(self.observe(), "tpm2"), "unknown")

    def test_special_file_is_not_read(self):
        path = self.efi_path("SecureBoot")
        path.unlink()
        os.mkfifo(path)
        # Would block if the observer attempted to open a FIFO for input.
        self.assertEqual(self.state(self.observe(), "firmware_secure_boot"), "unknown")

    def test_permission_and_io_errors_report_fixed_reasons(self):
        with patch.object(probe, "read_small", side_effect=PermissionError("secret host details")):
            result = self.observe()
        self.assertEqual(self.state(result, "firmware_secure_boot"), "unknown")
        self.assertEqual(self.state(result, "tpm2"), "unknown")
        self.assertNotIn("secret", json.dumps(result))

    def test_absent_sysfs_root_remains_unknown_and_cli_gate(self):
        result = probe.observe(self.root / "missing")
        self.assertEqual(self.state(result, "uefi"), "unknown")
        self.assertEqual(result["observation_gate"], "incomplete")
        for fixture, code in [(result, 2), (self.observe(), 0)]:
            buffer = io.StringIO()
            # Patch entry point to guarantee the actual /sys is never read.
            with patch.object(probe, "observe", return_value=fixture), patch.object(
                    probe.sys, "argv", ["fixture"]), contextlib.redirect_stdout(buffer):
                self.assertEqual(probe.main(), code)
            self.assertEqual(json.loads(buffer.getvalue()), fixture)

    def test_scan_range_bounded(self):
        self.set_tpm(probe.TPM_SCAN_BOUND, b"3\n", event=True)
        self.assertEqual(self.observe()["observation_gate"], "observations_present")


if __name__ == "__main__":
    unittest.main()

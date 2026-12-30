#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Test the runtime-status assertion using synthetic records, not live KVM."""
import pathlib
import subprocess
import unittest

CHECK = pathlib.Path(__file__).with_name("kvm-capability-status.awk")
ZERO = "0000000000000000"
BIND = "0000000000000400"


def status(mask, nnp="1"):
    return f"Name:\tawk\nCapPrm:\t{mask}\nCapEff:\t{mask}\nCapBnd:\t{mask}\nNoNewPrivs:\t{nnp}\nSeccomp:\t2\nSeccomp_filters:\t1\n"


def valid(text, expected):
    return subprocess.run(
        ["awk", "-v", f"expected={expected}", "-f", str(CHECK)],
        input=text, text=True, capture_output=True, timeout=5, check=False,
    ).returncode == 0


class CapabilityStatusTests(unittest.TestCase):
    def test_exact_zero_and_bind(self):
        for mask in (ZERO, BIND):
            self.assertTrue(valid(status(mask), mask))

    def test_missing_extra_or_duplicate_status_rejected(self):
        for field in ("CapEff", "CapPrm", "CapBnd"):
            text = status(ZERO)
            line = f"{field}:\t{ZERO}\n"
            for altered in (text.replace(line, ""), text + line,
                            text.replace(line, f"{field}:\t{BIND}\n")):
                self.assertFalse(valid(altered, ZERO))
        self.assertFalse(valid(status(ZERO, "0"), ZERO))
        self.assertFalse(valid(status("0"), ZERO))
        self.assertFalse(valid(status(ZERO, "01"), ZERO))
        self.assertFalse(valid(status(ZERO).replace("NoNewPrivs:\t1\n", ""), ZERO))
        self.assertFalse(valid(status(ZERO) + "NoNewPrivs:\t1\n", ZERO))

    def test_kernel_seccomp_mode_and_positive_filter_count_required(self):
        text = status(ZERO)
        self.assertTrue(valid(text.replace("Seccomp_filters:\t1", "Seccomp_filters:\t2"), ZERO))
        for line, alternative in (("Seccomp:\t2\n", "Seccomp:\t0\n"),
                                  ("Seccomp_filters:\t1\n", "Seccomp_filters:\t0\n")):
            for changed in (text.replace(line, ""), text + line, text.replace(line, alternative)):
                self.assertFalse(valid(changed, ZERO))
        self.assertFalse(valid(text.replace("Seccomp_filters:\t1", "Seccomp_filters:\t-1"), ZERO))
        self.assertFalse(valid(text.replace("Seccomp_filters:\t1", "Seccomp_filters:\tgarbage"), ZERO))

    def test_extra_capabilities_even_when_bind_requested_rejected(self):
        self.assertFalse(valid(status("0000000000000401"), BIND))
        self.assertFalse(valid(status(BIND), ZERO))
        self.assertFalse(valid(status(ZERO), BIND))
        self.assertFalse(valid(status("0000000000000401"), "0000000000000401"))


if __name__ == "__main__":
    unittest.main()

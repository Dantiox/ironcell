#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Test readonly mountinfo and masked-device checks using synthetic fixtures."""
import pathlib
import subprocess
import tempfile
import unittest

BASE = pathlib.Path(__file__).parent
HELPER = BASE / "kvm-proc-profile-check.sh"
AWK = (BASE / "kvm-mountinfo-profile.awk").read_text()
PROC = "10 1 0:7 /sys /proc/sys ro,nosuid,nodev,noexec - proc proc rw\n"
CGROUP = "11 1 0:8 / /sys/fs/cgroup ro,nosuid,nodev,noexec - cgroup2 cgroup rw\n"


class ProcProfileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)

    def invoke(self, script, *args):
        return subprocess.run(
            ["sh", "-c", '. "$1"; shift; ' + script, "fixture", str(HELPER), *map(str, args)],
            capture_output=True, timeout=5, check=False,
        ).returncode == 0

    def mountinfo(self, text):
        fixture = self.root / "mountinfo"
        fixture.write_text(text)
        return self.invoke('check_mountinfo_profile "$1" "$2"', fixture, AWK)

    def test_exact_mount_flags_and_readonly_nested(self):
        self.assertTrue(self.mountinfo(PROC + CGROUP))
        child = "12 10 0:7 /sys/kernel /proc/sys/kernel ro - proc proc rw\n"
        self.assertTrue(self.mountinfo(PROC + CGROUP + child))
        unrelated = "13 1 0:9 / /proc/system rw - tmpfs tmpfs rw\n"
        self.assertTrue(self.mountinfo(PROC + CGROUP + unrelated))

    def test_missing_duplicate_writable_wrong_type_or_truncated_denied(self):
        for text in (
            PROC, CGROUP, PROC + CGROUP + PROC,
            PROC.replace("ro,", "rw,") + CGROUP,
            PROC.replace("ro,", "ro,rw,") + CGROUP,
            PROC + CGROUP.replace("cgroup2", "tmpfs"),
            PROC + CGROUP + "12 10 0:7 /sys/kernel /proc/sys/kernel rw - proc proc rw\n",
            PROC + CGROUP + "12 11 0:8 /child /sys/fs/cgroup/child rw - cgroup2 cgroup rw\n",
            PROC + CGROUP.rstrip("\n"),
            PROC + CGROUP + "x" * 65537 + "\n",
        ):
            self.assertFalse(self.mountinfo(text))

    def test_mask_device_identity_and_noncharacter_rejection(self):
        self.assertTrue(self.invoke('same_null_device "$1" "$2"', "1:3", "1:3"))
        for left, right in (("1:3", "1:5"), ("1:5", "1:5"), ("", ""), ("1:3", "")):
            self.assertFalse(self.invoke('same_null_device "$1" "$2"', left, right))
        ordinary = self.root / "ordinary"
        ordinary.write_text("untouched")
        linked = self.root / "linked"
        linked.symlink_to(ordinary)
        for path in (ordinary, linked, self.root / "absent"):
            self.assertFalse(self.invoke('check_masked_entry "$1" 1:3', path))
        self.assertEqual(ordinary.read_text(), "untouched")
        self.assertTrue(linked.is_symlink())


if __name__ == "__main__":
    unittest.main()

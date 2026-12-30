#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Test the fixed KVM pids.max assertion using disposable file fixtures."""
import pathlib
import subprocess
import tempfile
import unittest

CHECK = pathlib.Path(__file__).with_name("kvm-pids-limit-check.sh")


class PidsLimitTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.proc = self.root / "cgroup"
        self.fs = self.root / "fs"
        self.fs.mkdir()

    def valid(self, cgroup, limit, subpath=""):
        self.proc.write_text(cgroup)
        path = self.fs / subpath
        path.mkdir(parents=True, exist_ok=True)
        pids = path / "pids.max"
        if limit is None:
            pids.unlink(missing_ok=True)
        else:
            pids.write_text(limit)
        return subprocess.run(
            ["sh", "-c", '. "$1"; check_pids_limit "$2" "$3"',
             "fixture", str(CHECK), str(self.proc), str(self.fs)],
            capture_output=True, timeout=5, check=False,
        ).returncode == 0

    def test_exact_private_or_subpath_limit(self):
        self.assertTrue(self.valid("0::/\n", "512\n"))
        self.assertTrue(self.valid("0::/libpod.container/scope_1\n", "512\n",
                                   "libpod.container/scope_1"))

    def test_rejects_wrong_or_missing_limit(self):
        for limit in ("max\n", "511\n", "513\n", "0512\n", "512", None, "512\n\n",
                      "512\ntrailing", "512\n" + " " * 64):
            self.assertFalse(self.valid("0::/\n", limit))
        self.assertTrue(self.valid("0::/\n", "512\n"))
        self.assertFalse(self.valid("0::/nested\n", None, "nested"))

    def test_rejects_unknown_or_unsafe_cgroup_paths(self):
        for text in ("", "1:pids:/nested\n", "0::relative\n", "0::/../nested\n",
                     "0::/nested/.\n", "0::/nested/..\n", "0:://nested\n",
                     "0::/nested\n1:pids:/\n", "0::/" + "a" * 4097 + "\n"):
            self.assertFalse(self.valid(text, "512\n"))


if __name__ == "__main__":
    unittest.main()

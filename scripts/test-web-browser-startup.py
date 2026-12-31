#!/usr/bin/env python3
"""Synthetic local readiness fixtures: never launch the admin panel or use secrets."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

from web_browser_smoke import wait_for_devtools_port, _read_devtools_port, DEVTOOLS_PORT_FILE_LIMIT

PORT_FILE = b"43210\n/devtools/browser/12345678-9abc-4def-8123-456789abcdef"

class BrowserStartup(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.active = Path(self.temp.name) / "DevToolsActivePort"

    def child(self, code):
        process = subprocess.Popen([sys.executable, "-c", code, str(self.active)],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        def stop():
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=5)
        self.addCleanup(stop)
        return process

    def test_delayed_partial_file_while_child_alive(self):
        process = self.child("import sys,time,pathlib; p=pathlib.Path(sys.argv[1]); "
            "time.sleep(.12); p.write_bytes(b'43210\\n'); time.sleep(.12); "
            f"p.write_bytes({PORT_FILE!r}); time.sleep(5)")
        self.assertEqual(wait_for_devtools_port(process,self.active,timeout=3),43210)
        self.assertIsNone(process.poll())

    def test_dead_child_even_with_stale_valid_file(self):
        self.active.write_bytes(PORT_FILE)
        process = self.child("pass")
        process.wait(timeout=5)
        with self.assertRaisesRegex(AssertionError, "^browser startup failed: child-exited$"):
            wait_for_devtools_port(process,self.active,timeout=1)

    def test_bounded_timeout_while_alive(self):
        process = self.child("import time; time.sleep(5)")
        started=time.monotonic()
        with self.assertRaisesRegex(AssertionError, "^browser startup failed: port-file-timeout$"):
            wait_for_devtools_port(process,self.active,timeout=.075)
        self.assertIsNone(process.poll())
        self.assertLess(time.monotonic()-started,1)

    def test_fixed_invalid_diagnostics_do_not_echo_contents(self):
        process=self.child("import time; time.sleep(5)")
        for invalid in [b"private-secret\nnot-a-path",b"65536\n/devtools/browser/",b"0\n",b"3\nhttps://host/private",
                        b"1\n" + b"x"*(DEVTOOLS_PORT_FILE_LIMIT+1)]:
            self.active.write_bytes(invalid)
            with self.assertRaisesRegex(AssertionError, "^browser startup failed: port-file-invalid$"):
                wait_for_devtools_port(process,self.active,timeout=1)
        self.active.unlink()
        self.active.symlink_to(Path(self.temp.name)/"absent")
        with self.assertRaisesRegex(AssertionError, "^browser startup failed: port-file-invalid$"):
            wait_for_devtools_port(process,self.active,timeout=1)
        self.active.unlink()
        os.mkfifo(self.active)
        with self.assertRaisesRegex(AssertionError, "^browser startup failed: port-file-invalid$"):
            wait_for_devtools_port(process,self.active,timeout=1)

    def test_valid_complete_file_and_partial_forms(self):
        for suffix in (b"",b"\n"):
            self.active.write_bytes(PORT_FILE+suffix)
            self.assertEqual(_read_devtools_port(self.active),43210)
        for partial in (b"",b"4",b"43210\n",b"43210\n/devtool",b"43210\n/devtools/browser/1234"):
            self.active.write_bytes(partial)
            self.assertIsNone(_read_devtools_port(self.active))

if __name__=="__main__":
    unittest.main()

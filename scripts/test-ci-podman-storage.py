#!/usr/bin/env python3
"""Exercise the hosted-runner repair on temporary SQLite databases only."""
import importlib.util
from contextlib import closing
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("repair-ci-podman-storage.py")
spec = importlib.util.spec_from_file_location("repair_ci_storage", SCRIPT)
repair = importlib.util.module_from_spec(spec)
spec.loader.exec_module(repair)


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "db.sql"

    def initialize(self, *drivers):
        with closing(sqlite3.connect(self.db)) as connection, connection:
            connection.execute("CREATE TABLE DBConfig (GraphDriver TEXT, Marker TEXT)")
            connection.executemany("INSERT INTO DBConfig VALUES (?, 'preserve')", [(v,) for v in drivers])
            connection.execute("CREATE TABLE unrelated (value TEXT)")
            connection.execute("INSERT INTO unrelated VALUES ('metadata')")

    def read(self):
        with closing(sqlite3.connect(self.db)) as connection:
            return connection.execute("SELECT * FROM DBConfig").fetchall(), connection.execute("SELECT * FROM unrelated").fetchall()

    def test_exact_empty_field_and_repeat(self):
        self.initialize("")
        self.assertEqual(repair.repair(self.db), 1)
        self.assertEqual(self.read(), ([("overlay", "preserve")], [("metadata",)]))
        self.assertEqual(repair.repair(self.db), 0)

    def test_existing_overlay_and_fresh_database(self):
        self.assertEqual(repair.repair(self.db), 0)
        self.assertFalse(self.db.exists())
        self.initialize("overlay")
        self.assertEqual(repair.repair(self.db), 0)

    def test_other_driver_refused(self):
        self.initialize("vfs")
        with self.assertRaises(ValueError):
            repair.repair(self.db)
        self.assertEqual(self.read()[0], [("vfs", "preserve")])

    def test_multiple_records_refused(self):
        self.initialize("", "overlay")
        with self.assertRaises(ValueError):
            repair.repair(self.db)
        self.assertEqual(self.read()[0], [("", "preserve"), ("overlay", "preserve")])

    def test_symlink_refused(self):
        other = self.db.with_name("other")
        other.touch()
        self.db.symlink_to(other)
        with self.assertRaises(ValueError):
            repair.repair(self.db)

    def test_cli_fails_outside_hosted_runner(self):
        env = dict(os.environ, GITHUB_ACTIONS="false", RUNNER_ENVIRONMENT="self-hosted")
        result = subprocess.run([sys.executable, str(SCRIPT)], env=env, capture_output=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"outside a root process on GitHub-hosted CI", result.stderr)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Actual private temporary filesystem tests; no hosted VM or production state."""
import concurrent.futures
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("spent", Path(__file__).with_name("kvm-memos-spent.py"))
spent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(spent)
SOURCE = "1" * 40


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Fixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        home = Path(self.temp.name)
        self.runner = home / "runner"
        self.root = home / "repo"
        self.runner.mkdir(mode=0o700)
        (self.root / "dist/guest").mkdir(parents=True, mode=0o700)
        self.bundle = self.root / "dist/guest/rootfs.ext4"
        self.bundle.write_bytes(b"stock")
        self.marker = self.runner / spent.SPENT / "run-123-attempt-1.spent"

    def reserve(self):
        item = spent.Spent(SOURCE, "123", self.runner, self.root)
        self.addCleanup(item.close)
        return item

    def clone(self, item):
        generation = item.take_generation()
        self.assertEqual(len(generation), 64)
        self.assertRegex(generation, rb"^[a-f0-9]{64}$")
        self.assertEqual(digest(generation), item.generation_sha256)
        self.assertNotIn(generation, self.marker.read_bytes())
        item.work.mkdir(mode=0o700)
        item.clone.write_bytes(b"fixture")
        item.clone.chmod(0o600)
        return generation

    def bind(self, item):
        self.clone(item)
        item.bind_clone(digest(b"stock"), digest(b"fixture"))

    def test_fixed_hosted_contract(self):
        env = dict(spent.HOSTED, **dict.fromkeys(spent.COMPETITORS,"false"), GITHUB_SHA=SOURCE, EXPECTED_MEMOS_SOURCE=SOURCE,
                   GITHUB_WORKFLOW_SHA=SOURCE, GITHUB_RUN_ID="123")
        self.assertEqual(spent.hosted_identity(env),(SOURCE,"123"))
        for key,value in (("GITHUB_RUN_ATTEMPT","2"),("GITHUB_REPOSITORY","other/repo"),
                          ("GITHUB_RUN_ID","0123"),("GITHUB_WORKFLOW_SHA","2"*40),
                          ("GITHUB_REF","refs/heads/main"),("NUMERIC_ECHO_PROOF_ONLY","true"),
                          ("VIKUNJA_ONLY","true")):
            with self.assertRaises(ValueError):
                spent.hosted_identity(dict(env,**{key:value}))
        for key in spent.COMPETITORS:
            for bad in (None,"true","FALSE",""):
                changed=dict(env)
                if bad is None:
                    changed.pop(key)
                else:
                    changed[key]=bad
                with self.assertRaises(ValueError):
                    spent.hosted_identity(changed)

    def test_guest_adapter_ascii_known_vector(self):
        # Rust adapter.rs::hash_token hashes the 64 ASCII characters
        # rather than decoding the 32 random bytes.
        expected="ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"
        with patch.object(spent.secrets,"token_hex",return_value="a"*64) as entropy:
            item=self.reserve()
        entropy.assert_called_once_with(32)
        generation=item.take_generation()
        self.assertEqual(generation,b"a"*64)
        self.assertEqual(item.generation_sha256,expected)
        self.assertEqual(json.loads(self.marker.read_bytes())["generation_sha256"],expected)
        self.assertNotEqual(digest(bytes.fromhex(generation.decode())),expected)


    def test_marker_replaced_before_post(self):
        item = self.reserve()
        self.bind(item)
        record = self.marker.read_bytes()
        self.marker.rename(self.marker.with_name("old"))
        self.marker.write_bytes(record)
        self.marker.chmod(0o600)
        with self.assertRaises(ValueError):
            item.consume_post()

    def test_once_and_cleanup(self):
        item = self.reserve()
        self.assertEqual(self.marker.stat().st_mode & 0o777, 0o600)
        record = json.loads(self.marker.read_bytes())
        self.assertEqual(record, {"schema":1,"source_commit":SOURCE,"run_id":"123","run_attempt":"1",
                                  "generation_sha256":item.generation_sha256})
        self.bind(item)
        item.consume_post()
        # Running disk content can legitimately mutate at same size.
        item.clone.write_bytes(b"changed")
        item.recheck()
        with self.assertRaises(ValueError):
            item.consume_post()
        item.close()
        item.clone.unlink()
        item.work.rmdir()
        self.assertTrue(self.marker.is_file())
        with self.assertRaises(FileExistsError):
            self.reserve()

    def test_concurrent_reservations(self):
        barrier = threading.Barrier(2)
        def run():
            barrier.wait(timeout=3)
            try:
                item = spent.Spent(SOURCE, "123", self.runner, self.root)
            except FileExistsError:
                return False
            item.close()
            return True
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            result = list(pool.map(lambda _: run(), range(2)))
        self.assertEqual(sorted(result), [False, True])
        self.assertTrue(self.marker.is_file())

    def test_failed_fsync_burns(self):
        with patch.object(spent.os,"fsync",side_effect=OSError("test")):
            with self.assertRaises(OSError):
                self.reserve()
        self.assertTrue(self.marker.is_file())
        with self.assertRaises(FileExistsError):
            self.reserve()

    def test_failed_parent_fsync_burns(self):
        real = os.fsync
        calls = 0
        def fail(fd):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError("test")
            real(fd)
        with patch.object(spent.os,"fsync",side_effect=fail):
            with self.assertRaises(OSError):
                self.reserve()
        self.assertTrue(self.marker.is_file())
        with self.assertRaises(FileExistsError):
            self.reserve()

    def test_parent_symlink_and_existing_work_refused(self):
        (self.runner / spent.SPENT).symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(OSError):
            self.reserve()
        (self.runner / spent.SPENT).unlink()
        (self.runner / "ironcell-memos-object-binding-123").mkdir()
        with self.assertRaises(ValueError):
            self.reserve()
        self.assertFalse(self.marker.exists())

    def test_marker_hardlink_and_replacement(self):
        item = self.reserve()
        os.link(self.marker, self.runner / "link")
        with self.assertRaises(ValueError):
            item.take_generation()
        (self.runner / "link").unlink()
        with self.assertRaises(ValueError):
            item.take_generation()

    def test_spent_parent_replaced(self):
        item = self.reserve()
        old = self.runner / spent.SPENT
        old.rename(self.runner / "old-spent")
        old.mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            item.take_generation()

    def test_clone_hash_or_path_replacement(self):
        item = self.reserve()
        self.bind(item)
        item.clone.rename(item.work / "old")
        item.clone.write_bytes(b"fixture")
        item.clone.chmod(0o600)
        with self.assertRaises(ValueError):
            item.consume_post()
        with self.assertRaises(ValueError):
            item.recheck()

    def test_clone_symlink_and_source_mutation(self):
        item = self.reserve()
        item.take_generation()
        item.work.mkdir(mode=0o700)
        item.clone.symlink_to(self.bundle)
        with self.assertRaises(OSError):
            item.bind_clone(digest(b"stock"),digest(b"stock"))
        with self.assertRaises(ValueError):
            item.consume_post()

    def test_source_mutation(self):
        item = self.reserve()
        self.bind(item)
        self.bundle.write_bytes(b"alter")
        with self.assertRaises(ValueError):
            item.consume_post()

    def test_bad_clone_hash_sticky(self):
        item = self.reserve()
        self.clone(item)
        with self.assertRaises(ValueError):
            item.bind_clone(digest(b"stock"),digest(b"wrong"))
        with self.assertRaises(ValueError):
            item.bind_clone(digest(b"stock"),digest(b"fixture"))

    def test_generation_one_shot(self):
        item = self.reserve()
        item.take_generation()
        with self.assertRaises(ValueError):
            item.take_generation()
        with self.assertRaises(ValueError):
            item.consume_post()


if __name__ == "__main__":
    unittest.main()

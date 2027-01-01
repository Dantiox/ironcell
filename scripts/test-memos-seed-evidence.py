#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Synthetic OCI directory evidence only; no registry, extraction or import."""
import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zlib

spec = importlib.util.spec_from_file_location("seed", Path(__file__).with_name("memos-seed-evidence.py"))
seed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(seed)


class SeedTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name) / seed.DIR_NAME
        self.directory.mkdir(mode=0o700)

    def build(self, mutate=None, layer_transform=None, raw_transform=None):
        layers = []
        expanded = 0
        for index in range(5):
            plain = bytes([index]) * (20 + index)
            raw = gzip.compress(plain, mtime=0)
            if index == 0 and layer_transform:
                raw = layer_transform(raw)
            sha = hashlib.sha256(raw).hexdigest()
            layers.append((len(raw), sha, hashlib.sha256(plain).hexdigest()))
            (self.directory / sha).write_bytes(raw)
            expanded += len(plain)
        cfg = {"architecture": "amd64", "os": "linux", "created": "x",
               "history": [{"comment": "x", "created": "x", "created_by": "x"} for _ in range(11)],
               "config": {"User": "root", "Volumes": {"/var/opt/memos": {}},
                          "Env": [], "WorkingDir": "/", "ExposedPorts": {"5230/tcp": {}},
                          "Entrypoint": ["/usr/local/memos/entrypoint.sh", "/usr/local/memos/memos"]},
               "rootfs": {"type": "layers", "diff_ids": ["sha256:" + item[2] for item in layers]}}
        if mutate:
            mutate(cfg)
        config = json.dumps(cfg).encode()
        if raw_transform:
            config = raw_transform(config)
        config_sha = seed.digest(config)
        (self.directory / config_sha[7:]).write_bytes(config)
        manifest = json.dumps({"schemaVersion": 2, "mediaType": seed.MEDIA,
            "config": seed.descriptor(seed.CONFIG_MEDIA, len(config), config_sha),
            "layers": [seed.descriptor(seed.LAYER_MEDIA, n, "sha256:"+sha) for n, sha, _ in layers]}).encode()
        (self.directory / "manifest.json").write_bytes(manifest)
        (self.directory / "version").write_bytes(seed.VERSION)
        self.layers = layers
        self.expanded = expanded
        return patch.multiple(seed, MANIFEST=seed.digest(manifest), MANIFEST_SIZE=len(manifest),
                              CONFIG=config_sha, CONFIG_SIZE=len(config), LAYERS=tuple(layers),
                              COMPRESSED_BYTES=sum(item[0] for item in layers))

    def test_exact_pins_from_public_metadata(self):
        self.assertEqual((seed.MANIFEST_SIZE, seed.CONFIG_SIZE, len(seed.LAYERS)), (1240, 2672, 5))
        self.assertEqual(sum(layer[0] for layer in seed.LAYERS), 30626305)
        for size, sha, diff in seed.LAYERS:
            self.assertLessEqual(size, seed.MAX_COMPRESSED)
            for identity in (sha, diff):
                self.assertRegex(identity, r"^[0-9a-f]{64}$")
        doc = (Path(__file__).parent.parent / "docs/MEMOS-OFFLINE-SEED-METADATA.md").read_text()
        for size, sha, diff in seed.LAYERS:
            self.assertIn(f"{size:,} | {sha} | {diff}", doc)

    def test_five_layers_exact_and_small_chunks(self):
        with self.build(), patch.object(seed, "CHUNK", 7):
            result = seed.verify(self.directory)
            self.assertEqual(result["uncompressed_layer_bytes"], self.expanded)
            self.assertEqual(result["declared_volumes"], ["/var/opt/memos"])
            self.assertEqual(len(result["files"]), 8)
            with patch.object(seed, "MAX_EXPANDED", self.expanded - 1), self.assertRaises(ValueError):
                seed.verify(self.directory)

    def test_trailing_concatenated_truncated_and_crc(self):
        for transform in (lambda x: x+b"\0", lambda x: x+gzip.compress(b"x"),
                          lambda x: x[:-1], lambda x: x[:-8]+b"\x00"*8):
            with self.subTest(transform=transform):
                for f in self.directory.iterdir():
                    f.unlink()
                with self.build(layer_transform=transform), self.assertRaises((ValueError, zlib.error)):
                    seed.verify(self.directory)

    def test_config_contract_and_duplicate(self):
        for mutate in (lambda c:c.update(os="windows"),
                       lambda c:c["config"].update(Volumes={"/wrong":{}}),
                       lambda c:c["config"].update(Unknown=True),
                       lambda c:c.update(extra=None),
                       lambda c:c["rootfs"]["diff_ids"].reverse(),
                       lambda c:c["history"][0].update(unknown=True)):
            with self.subTest(mutate=mutate):
                for f in self.directory.iterdir():
                    f.unlink()
                with self.build(mutate=mutate), self.assertRaises(ValueError):
                    seed.verify(self.directory)
        for f in self.directory.iterdir():
            f.unlink()
        with self.build(raw_transform=lambda b:b.replace(b'"os": "linux"',b'"os":"linux","os":"linux"')), self.assertRaises(ValueError):
            seed.verify(self.directory)

    def test_manifest_exact_order_type_schema_and_raw_hash(self):
        with self.build():
            path = self.directory / "manifest.json"
            original = path.read_bytes()
            cfg = (self.directory / seed.CONFIG[7:]).read_bytes()
            variants = (
                lambda m:m["layers"].reverse(),
                lambda m:m["layers"][0].update(urls=["https://example.invalid"]),
                lambda m:m.update(schemaVersion=2.0),
                lambda m:m["config"].update(size=float(m["config"]["size"])),
                lambda m:m.update(annotations={}),
                lambda m:m.update(mediaType="application/vnd.docker.distribution.manifest.v2+json"),
            )
            for mutate in variants:
                m = json.loads(original)
                mutate(m)
                raw = json.dumps(m).encode()
                with self.assertRaises(ValueError):
                    seed.verify_metadata(raw,cfg)
                with patch.multiple(seed, MANIFEST=seed.digest(raw), MANIFEST_SIZE=len(raw)), self.assertRaises(ValueError):
                    seed.verify_metadata(raw,cfg)
            raw = original.replace(b'"schemaVersion": 2',b'"schemaVersion":2,"schemaVersion":2')
            with patch.multiple(seed, MANIFEST=seed.digest(raw), MANIFEST_SIZE=len(raw)), self.assertRaises(ValueError):
                seed.verify_metadata(raw,cfg)

    def test_extra_missing_corrupt_hardlink_symlink_and_fifo(self):
        with self.build():
            unexpected = self.directory / "stray"
            unexpected.write_bytes(b"x")
            with self.assertRaises(ValueError):
                seed.verify(self.directory)
            unexpected.unlink()
            target = self.directory / self.layers[0][1]
            raw = target.read_bytes()
            target.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
            with self.assertRaises((ValueError,zlib.error)):
                seed.verify(self.directory)
            target.unlink()
            with self.assertRaises(ValueError):
                seed.verify(self.directory)
            external = self.directory.parent / "external"
            external.write_bytes(raw)
            os.link(external, target)
            with self.assertRaises(ValueError):
                seed.verify(self.directory)
            target.unlink()
            target.symlink_to(external)
            with self.assertRaises(OSError):
                seed.verify(self.directory)
            target.unlink()
            os.mkfifo(target)
            with self.assertRaises(ValueError):
                seed.verify(self.directory)
            target.unlink()
            target.write_bytes(raw)
            target.chmod(0o666)
            with self.assertRaises(ValueError):
                seed.verify(self.directory)

    def test_private_directory_and_no_parent_symlink(self):
        with self.build():
            self.directory.chmod(0o755)
            with self.assertRaises(ValueError):
                seed.verify(self.directory)
            self.directory.chmod(0o700)
            alias = self.directory.parent / "alias"
            alias.symlink_to(self.directory.parent, target_is_directory=True)
            with self.assertRaises(OSError):
                seed.verify(alias / seed.DIR_NAME)
            with self.assertRaises(ValueError):
                seed.verify(self.directory.parent / ".." / self.directory.parent.name / seed.DIR_NAME)

    def test_cli_fixed_refusal_no_path_or_traceback(self):
        result = subprocess.run([sys.executable, "-B", seed.__file__, str(self.directory)],
                                capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(result.stderr, b"Memos seed evidence refused\n")


if __name__ == "__main__":
    unittest.main()

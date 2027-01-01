#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Synthetic local dir transport tests; no image fetch or Podman."""
import gzip
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("seed", Path(__file__).with_name("numeric-echo-seed-evidence.py"))
seed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(seed)


class SeedTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name) / seed.DIR_NAME
        self.directory.mkdir()
        self.plain = b"synthetic fixture bytes"
        self.layer = gzip.compress(self.plain)
        self.layer_name = seed.digest(self.layer)[7:]
        (self.directory / "version").write_bytes(seed.VERSION)
        (self.directory / self.layer_name).write_bytes(self.layer)

    def build(self, volumes=None, diff=None, media=None):
        config = json.dumps({"architecture": "amd64", "os": "linux", "config": {"Volumes": volumes},
                             "rootfs": {"type": "layers", "diff_ids": [diff or seed.digest(self.plain)]}}).encode()
        self.config_name = seed.digest(config)[7:]
        (self.directory / self.config_name).write_bytes(config)
        manifest = json.dumps({"schemaVersion": 2, "mediaType": media or seed.MEDIA,
            "config": {"mediaType": seed.CONFIG_MEDIA, "size": len(config), "digest": seed.digest(config)},
            "layers": [{"mediaType": seed.LAYER_MEDIA, "size": len(self.layer), "digest": seed.digest(self.layer)}]}).encode()
        (self.directory / "manifest.json").write_bytes(manifest)
        return patch.multiple(seed, MANIFEST=seed.digest(manifest), CONFIG=seed.digest(config),
                              CONFIG_SIZE=len(config), LAYERS=1, COMPRESSED_BYTES=len(self.layer))

    def test_exact_local_bytes_and_missing_extra_file(self):
        with self.build():
            value = seed.verify(self.directory)
            self.assertEqual(value["declared_volumes"], 0)
            self.assertEqual(value["uncompressed_layer_bytes"], len(self.plain))
            stray = self.directory / "extra"
            stray.write_bytes(b"x")
            with self.assertRaises(ValueError):
                seed.verify(self.directory)
            stray.unlink()
            (self.directory / self.layer_name).unlink()
            with self.assertRaises(ValueError):
                seed.verify(self.directory)

    def test_wrong_volume(self):
        with self.build(volumes={"/data": {}}), self.assertRaises(ValueError):
            seed.verify(self.directory)

    def test_wrong_uncompressed_digest(self):
        with self.build(diff="sha256:"+"f"*64), self.assertRaises(ValueError):
            seed.verify(self.directory)

    def test_oci_conversion_refused_even_when_synthetic_digest_updated(self):
        with self.build(media="application/vnd.oci.image.manifest.v1+json"), self.assertRaises(ValueError):
            seed.verify(self.directory)

    def test_symlink_corrupt_layer_and_expansion_limit(self):
        with self.build():
            with patch.object(seed, "MAX_UNCOMPRESSED", 1), self.assertRaises(ValueError):
                seed.verify(self.directory)
            blob = self.directory / self.layer_name
            blob.write_bytes(b"corrupt")
            with self.assertRaises(ValueError):
                seed.verify(self.directory)
            blob.unlink()
            blob.symlink_to(self.directory / "version")
            with self.assertRaises(ValueError):
                seed.verify(self.directory)


if __name__ == "__main__":
    unittest.main()

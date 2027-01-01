#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Synthetic local dir transport tests; no image fetch or Podman."""
import gzip
import importlib.util
import json
import os
import subprocess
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

    def test_packaged_fedora45_key_path_and_identity_gate(self):
        script=Path(__file__).with_name("ci-prepare-numeric-echo-seed.sh").read_text()
        read, identity=script.split("stage=fedora-key-read\n",1)[1].split("stage=fedora-key-identity\n",1)
        identity=identity.split("stage=signed-package\n",1)[0]
        self.assertIn('--network=none --pull=never --read-only --entrypoint /bin/cat "$builder"',read)
        self.assertIn('/usr/share/pki/rpm-gpg/RPM-GPG-KEY-fedora-45-primary',read)
        self.assertNotIn('/etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-45-primary',script)
        self.assertIn('= 1672',identity)
        self.assertIn('846912c73a910dab32da8ef0c0d68cb89d11ff514f598d2d1dd96d04d58b2425',identity)
        self.assertIn('4F50A6114CD5C6976A7F1179655A4B02F577861E',identity)
        self.assertLess(identity.index('sha256sum -c -'),identity.index('gpg --batch --show-keys'))
        # Exercise the actual shell checks without a Fedora image or key fetch.
        # Both malformed sizes and exact-size wrong bytes fail before GPG.
        with tempfile.TemporaryDirectory() as work:
            for data in (b"x",b"x"*1672):
                (Path(work)/"fedora45.asc").write_bytes(data)
                result=subprocess.run(["bash","-e","-o","pipefail","-c",identity],
                    env=dict(os.environ,work=work),capture_output=True,timeout=5)
                self.assertNotEqual(result.returncode,0)
                self.assertFalse((Path(work)/"gnupg").exists())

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

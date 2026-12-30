#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the same installer bundle verification CLI used in release CI."""
import hashlib
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("verify-release-assets.py")
ISO = "ironcell-beta-x86_64.iso"
MANIFEST = "SHA256SUMS.txt"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class InstallerBundleTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name) / "bundle"
        self.directory.mkdir()
        self.manifest = self.directory / MANIFEST

    def write_manifest(self, entries):
        self.manifest.write_text(
            "".join(f"{digest}  {name}\n" for name, digest in entries),
            encoding="ascii",
        )

    def whole(self, data=b"fixture ISO bytes"):
        (self.directory / ISO).write_bytes(data)
        self.write_manifest([(ISO, sha(data))])

    def split(self, parts=(b"abcd", b"efgh", b"ij")):
        entries = [(ISO, sha(b"".join(parts)))]
        for index, data in enumerate(parts):
            name = f"{ISO}.part.{index:02d}"
            (self.directory / name).write_bytes(data)
            entries.append((name, sha(data)))
        self.write_manifest(entries)
        return entries

    def check_cli(self, *args, ok, directory=None):
        target = self.directory if directory is None else directory
        result = subprocess.run(
            [sys.executable, str(SCRIPT), str(target), *args],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        return result

    def test_whole_and_manifest_pin(self):
        self.whole()
        pin = sha(self.manifest.read_bytes())
        unpinned = self.check_cli(ok=True)
        self.assertIn("complete ISO", unpinned.stdout)
        self.assertIn("authenticity is not established", unpinned.stdout)
        pinned = self.check_cli("--manifest-sha256", pin, ok=True)
        self.assertIn("digest pin matched", pinned.stdout)
        self.assertIn("authenticity depends on its trusted source", pinned.stdout)
        self.assertIn("independently supplied pin", self.check_cli(
            "--manifest-sha256", "0" * 64, ok=False
        ).stderr)
        for malformed in ["gg" * 32, "ABC" * 21, "0" * 63, "0" * 65]:
            self.check_cli("--manifest-sha256", malformed, ok=False)
        # Replacing both image and manifest is internally consistent but
        # cannot pass a previously authenticated external manifest digest.
        self.whole(b"replacement bytes")
        self.check_cli(ok=True)
        self.check_cli("--manifest-sha256", pin, ok=False)

    def test_tampered_whole(self):
        self.whole()
        (self.directory / ISO).write_bytes(b"tampered")
        self.assertIn("SHA-256 mismatch", self.check_cli(ok=False).stderr)

    def test_split_streaming_and_combined_digest(self):
        entries = self.split()
        report = self.check_cli(ok=True)
        self.assertIn("3 contiguous parts and combined ISO (10 bytes)", report.stdout)
        self.assertFalse((self.directory / ISO).exists(), "verifier must not write combined ISO")
        # A manifest's line order is irrelevant; reassembly is by exact
        # contiguous numeric suffix, not untrusted manifest ordering.
        self.write_manifest(list(reversed(entries)))
        self.check_cli(ok=True)
        (self.directory / f"{ISO}.part.01").write_bytes(b"xxxx")
        self.assertIn("SHA-256 mismatch", self.check_cli(ok=False).stderr)
        # Even if the part's own checksum is updated, the combined digest
        # must independently match the reconstructed byte stream.
        fixed_part = [(name, sha(b"xxxx") if name.endswith(".01") else digest)
                      for name, digest in entries]
        self.write_manifest(fixed_part)
        self.assertIn("combined ISO SHA-256 mismatch", self.check_cli(ok=False).stderr)

    def test_missing_part_gap_and_unlisted_part(self):
        entries = self.split()
        part = self.directory / f"{ISO}.part.01"
        original = part.read_bytes()
        part.unlink()
        self.check_cli(ok=False)
        self.write_manifest([(name, digest) for name, digest in entries if not name.endswith(".01")])
        self.assertIn("contiguous", self.check_cli(ok=False).stderr)
        part.write_bytes(original)
        self.write_manifest(entries)
        (self.directory / f"{ISO}.part.03").write_bytes(b"extra")
        self.check_cli(ok=False)

    def test_empty_or_inconsistent_part_length_and_extra_combined_file(self):
        entries = self.split()
        part = self.directory / f"{ISO}.part.01"
        part.write_bytes(b"")
        self.check_cli(ok=False)
        part.write_bytes(b"e")
        self.write_manifest([(name, sha(b"e") if name.endswith(".01") else digest)
                             for name, digest in entries])
        self.assertIn("consistent", self.check_cli(ok=False).stderr)
        part.write_bytes(b"efgh")
        self.write_manifest(entries)
        (self.directory / ISO).write_bytes(b"abcdefghij")
        self.check_cli(ok=False)

    def test_manifest_strict_names_and_shape(self):
        self.whole()
        original = self.manifest.read_bytes()
        for bad in [
            b"", b"bad\n", original.rstrip(b"\n"), original + original,
            original + b"0" * 64 + b"  ../secret\n",
            original + b"0" * 64 + b"  /etc/passwd\n",
            original + b"0" * 64 + b"  unrelated\n",
            original.replace(b"  ", b" *", 1),
            b"0" * 64 + b"  " + ISO.encode() + b"\r\n",
            original + b"\xff\n",
            b"x" * (16 * 1024 + 1),
        ]:
            with self.subTest(bad=bad[:100]):
                self.manifest.write_bytes(bad)
                self.check_cli(ok=False)
        self.manifest.write_bytes(original)
        (self.directory / "unexpected.txt").write_text("extra")
        self.check_cli(ok=False)

    def test_links_fifo_and_directory_rejected(self):
        self.whole()
        image = self.directory / ISO
        outside = Path(self.temp.name) / "unrelated"
        outside.write_bytes(image.read_bytes())
        image.unlink()
        image.symlink_to(outside)
        self.check_cli(ok=False)
        image.unlink()
        image.hardlink_to(outside)
        self.check_cli(ok=False)
        image.unlink()
        # The verifier must reject non-regular files without blocking.
        import os
        os.mkfifo(image)
        self.check_cli(ok=False)
        image.unlink()
        image.mkdir()
        self.check_cli(ok=False)
        image.rmdir()
        image.write_bytes(outside.read_bytes())
        original = self.manifest.read_bytes()
        self.manifest.unlink()
        outside.write_bytes(original)
        self.manifest.symlink_to(outside)
        self.check_cli(ok=False)
        self.manifest.unlink()
        self.manifest.write_bytes(original)
        directory_link = Path(self.temp.name) / "bundle-link"
        directory_link.symlink_to(self.directory, target_is_directory=True)
        self.check_cli(ok=False, directory=directory_link)

    def test_pinned_original_combined_manifest_survives_split_only(self):
        entries = self.split()
        original = f"{entries[0][1]}  {ISO}\n".encode("ascii")
        pin = sha(original)
        self.check_cli("--source-manifest-sha256", pin, ok=True)
        self.split((b"xxxx", b"yyyy", b"zz"))
        self.check_cli(ok=True)
        self.assertIn("pinned original", self.check_cli("--source-manifest-sha256", pin, ok=False).stderr)
        reordered = self.split()
        self.write_manifest(list(reversed(reordered)))
        self.check_cli(ok=True)
        self.check_cli("--source-manifest-sha256", pin, ok=False)

    def test_sparse_oversize_rejected_before_hashing(self):
        self.whole()
        image = self.directory / ISO
        # Sparse fixture tests the metadata bound without allocating 64 GiB.
        with image.open("r+b") as stream:
            stream.truncate(64 * 1024**3 + 1)
        self.assertIn("size exceeds verification limit", self.check_cli(ok=False).stderr)


spec = importlib.util.spec_from_file_location("release_verifier", SCRIPT)
verifier = importlib.util.module_from_spec(spec)
# Do not leave a generated bytecode file in the source checkout.
sys.dont_write_bytecode = True
spec.loader.exec_module(verifier)


class ExistingReleaseTest(unittest.TestCase):
    def lookup(self, names, local, ok=True, release_status=200, repo_status=200, asset_status=200):
        calls = []
        def get(path):
            calls.append(path)
            if path == "/repos/owner/repo":
                return repo_status, {"full_name":"owner/repo"}
            if path.endswith("/releases/tags/beta-latest"):
                return release_status, {"id": 7, "tag_name":"beta-latest"}
            if "/releases/7/assets?" in path:
                return asset_status, [{"name": name} for name in names]
            raise AssertionError(path)
        if ok:
            verifier.check_release_assets("owner/repo", "beta-latest", local, get)
        else:
            with self.assertRaises(verifier.VerificationError):
                verifier.check_release_assets("owner/repo", "beta-latest", local, get)
        return calls

    def test_old_whole_or_extra_parts_are_refused(self):
        whole = {ISO, MANIFEST}
        parts = {MANIFEST, f"{ISO}.part.00", f"{ISO}.part.01"}
        self.lookup([ISO, MANIFEST], parts, ok=False)
        self.lookup([f"{ISO}.part.00", MANIFEST], whole, ok=False)
        self.lookup([*parts, f"{ISO}.part.02"], parts, ok=False)

    def test_same_names_and_noninstaller_assets_are_allowed(self):
        self.lookup([ISO, MANIFEST, "notes.txt"], {ISO, MANIFEST})
        parts = {MANIFEST, f"{ISO}.part.00", f"{ISO}.part.01"}
        self.lookup(list(parts), parts)

    def test_only_confirmed_missing_release_allows_404(self):
        calls = self.lookup([], {ISO, MANIFEST}, release_status=404)
        self.assertEqual(len(calls), 2)
        self.lookup([], {ISO, MANIFEST}, ok=False, repo_status=404)
        self.lookup([], {ISO, MANIFEST}, ok=False, release_status=403)
        self.lookup([], {ISO, MANIFEST}, ok=False, asset_status=404)

    def test_pagination_checks_stale_names_on_later_pages(self):
        def get(path):
            if path == "/repos/owner/repo":
                return 200, {"full_name":"owner/repo"}
            if path.endswith("/releases/tags/beta-latest"):
                return 200, {"id":7,"tag_name":"beta-latest"}
            if path.endswith("page=1"):
                return 200, [{"name": f"other-{index}"} for index in range(100)]
            if path.endswith("page=2"):
                return 200, [{"name": f"{ISO}.part.00"}]
            raise AssertionError(path)
        with self.assertRaisesRegex(verifier.VerificationError, "stale"):
            verifier.check_release_assets("owner/repo", "beta-latest", {ISO, MANIFEST}, get)


if __name__ == "__main__":
    unittest.main()

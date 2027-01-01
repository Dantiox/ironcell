#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the same guest-assets CLI that CI and the OCI build use."""
from pathlib import Path
import subprocess
import shutil
import importlib.util
from unittest.mock import patch
import sys
import os
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("verify-guest-assets.py")
ARTIFACTS = ("vmlinux", "rootfs.ext4", "GUEST-BUILD.txt", "GUEST-RPMS.txt")


class GuestAssetsTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        for name in ARTIFACTS:
            (self.directory / name).write_bytes(name.encode() + b"\n")
        self.manifest = self.directory / "SHA256SUMS.txt"
        self.check_cli("--write", ok=True)

    def check_cli(self, *args, ok):
        result = subprocess.run(
            [sys.executable, str(SCRIPT), str(self.directory), *args],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        return result

    def test_build_refuses_seed_only_agent_before_side_effects(self):
        for marker in (b"/guest/v1/kvm/app-prefetch", b"paired_app_prefetch_v1", b"paired_app_prefetch_halt_v1"):
            with self.subTest(marker=marker):
                agent = self.directory / "seed-agent"
                agent.write_bytes(b"synthetic " + marker)
                output = self.directory / "not-created"
                result = subprocess.run(
                    ["bash", str(SCRIPT.with_name("build-guest.sh")), str(output), str(agent)],
                    capture_output=True, timeout=5, check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b"seed-only prefetch binary forbidden", result.stderr)
                self.assertFalse(output.exists())

    def test_numeric_preflight_refuses_invalid_variants_without_side_effects(self):
        agent = self.directory / "agent"
        cases = [
            ("dist/guest", b"disjoint_numeric_v1", "disjoint_numeric_v1", {}),
            ("dist/guest-remap-v1", b"disjoint_numeric_v1", "disjoint_numeric_v1", {}),
            ("dist/guest-remap-numeric-v1", b"disjoint_numeric_v1", "standard", {}),
            ("dist/guest-remap-numeric-v1", b"ordinary", "standard", {}),
            ("dist/guest-remap-numeric-v1", b"workload_root_remap_v1", "disjoint_numeric_v1", {}),
            ("dist/guest-remap-numeric-v1", b"disjoint_numeric_v1 workload_root_remap_v1", "disjoint_numeric_v1", {}),
            ("dist/guest-remap-numeric-v1", b"disjoint_numeric_v1 /guest/v1/debug/future", "disjoint_numeric_v1", {}),
            ("dist/guest-remap-numeric-v1", b"disjoint_numeric_v1", "disjoint_numeric_v1", {"IRONCELL_BUILD_COMMIT": "unknown"}),
            ("dist/guest-remap-numeric-v1", b"disjoint_numeric_v1", "disjoint_numeric_v1", {"IRONCELL_KVM_REMAP_BUILD": "fixture-v1"}),
        ]
        for output, marker, variant, overrides in cases:
            with self.subTest(output=output, marker=marker, overrides=overrides):
                agent.write_bytes(marker)
                result = subprocess.run(
                    ["bash", str(SCRIPT.with_name("build-guest.sh")), output, str(agent), variant],
                    cwd=self.directory, env=dict(os.environ, IRONCELL_BUILD_COMMIT="a"*40) | overrides,
                    capture_output=True, timeout=5, check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((self.directory / "dist").exists())

    def test_roundtrip(self):
        self.check_cli(ok=True)

    def test_tampered_rootfs(self):
        (self.directory / "rootfs.ext4").write_bytes(b"tampered")
        self.assertIn("SHA-256 mismatch: rootfs.ext4", self.check_cli(ok=False).stderr)

    def test_missing_evidence(self):
        (self.directory / "GUEST-RPMS.txt").unlink()
        self.check_cli(ok=False)
        self.check_cli("--write", ok=False)

    def test_malformed_manifest(self):
        self.manifest.write_text("invalid\n")
        self.check_cli(ok=False)

    def test_traversal_and_duplicate(self):
        original = self.manifest.read_text()
        self.manifest.write_text(original + "0" * 64 + "  ../secret\n")
        self.check_cli(ok=False)
        self.manifest.write_text(original + original.splitlines()[0] + "\n")
        self.check_cli(ok=False)

    def test_omitted_entry_and_symlink(self):
        original = self.manifest.read_text()
        self.manifest.write_text("\n".join(original.splitlines()[:-1]) + "\n")
        self.check_cli(ok=False)
        self.manifest.write_text(original)
        (self.directory / "vmlinux").unlink()
        (self.directory / "vmlinux").symlink_to(self.directory / "rootfs.ext4")
        self.check_cli(ok=False)

    def test_missing_manifest(self):
        self.manifest.unlink()
        self.check_cli(ok=False)


class ProductionGuestEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        spec = importlib.util.spec_from_file_location("guest_verifier", SCRIPT)
        self.verifier = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.verifier)
        (self.directory / "vmlinux").write_bytes(b"synthetic kernel")
        self.kernel = self.verifier.digest(self.directory / "vmlinux")
        self.source = "a" * 40

    def bundle(self, remap=True, wrong_map=False, observer=False, wrong_agent=False, observer_index=0, numeric=False, marker=None, wrong_invocation=False):
        root = self.directory / "fixture-root"
        for name in ("sbin", "usr/local/bin"):
            (root / name).mkdir(parents=True, exist_ok=True)
        count = "131072" if remap and not wrong_map else "65536"
        init = root / "sbin/init"
        invocation = f"exec unshare --user --map-users=0:0:{count} --map-groups=0:0:{count} --mount --propagation private /usr/local/bin/ironcell-guestd "
        if numeric:
            init.write_text("#!/bin/sh\n" + invocation + chr(92) + '\n  --listen "0.0.0.0:$AGENT_PORT" '
                            + chr(92) + "\n  --token-hash-file /run/ironcell-guest/token.sha256\n")
        else:
            init.write_text("#!/bin/sh\n" + invocation + "--listen fixture\n")
        if wrong_invocation:
            init.write_text(init.read_text().replace("--token-hash-file", "--other"))
        agent = root / "usr/local/bin/ironcell-guestd"
        agent.write_bytes(b"synthetic" + (marker if marker is not None else
                          (self.verifier.NUMERIC_MARKER if numeric else self.verifier.MARKER if remap else b"")) +
                          (self.verifier.OBSERVERS[observer_index] if observer else b""))
        disk = self.directory / "rootfs.ext4"
        disk.unlink(missing_ok=True)
        subprocess.run(["mkfs.ext4", "-q", "-F", "-d", str(root), str(disk), "8192"], check=True, capture_output=True)
        fields = dict(schema="3" if numeric else "2" if remap else "1", source_commit=self.source,
                      guest_base="quay.io/fedora/fedora-minimal@sha256:" + "b"*64,
                      guest_base_original_tag="quay.io/fedora/fedora-minimal:45", guest_arch="amd64",
                      kernel_release="ch-release-v7.2.8-20261223", kernel_sha256=self.kernel,
                      guestd_sha256=("0"*64 if wrong_agent else self.verifier.digest(agent)), rootfs_size_mib="8")
        if remap:
            fields.update(guest_variant=self.verifier.NUMERIC_VARIANT if numeric else "workload_root_remap_v1", outer_uid_count="131072",
                          outer_gid_count="131072", init_sha256=self.verifier.digest(init))
        (self.directory / "GUEST-BUILD.txt").write_text("".join(f"{k}={v}\n" for k,v in fields.items()))
        (self.directory / "GUEST-RPMS.txt").write_text("podman\t0:1.0-1.x86_64\n")
        self.verifier.write_manifest(self.directory)
        self.verifier.verify(self.directory)

    def verify(self, variant, source=None):
        # The production kernel pin remains unchanged; only synthetic tests
        # substitute fixture bytes. The actual ext4 extraction is real.
        with patch.object(self.verifier, "KERNEL", self.kernel):
            self.verifier.production_evidence(self.directory, variant, source or self.source)

    @unittest.skipUnless(shutil.which("mkfs.ext4") and shutil.which("debugfs"), "requires e2fsprogs")
    def test_exact_production_variants_and_cross_variant_refusal(self):
        for remap, variant, other in [(True, "workload_root_remap_v1", "standard"), (False, "standard", "workload_root_remap_v1")]:
            self.bundle(remap=remap)
            self.verify(variant)
            with self.assertRaises(ValueError):
                self.verify(other)
            with self.assertRaisesRegex(ValueError, "source commit"):
                self.verify(variant, "c"*40)

    @unittest.skipUnless(shutil.which("mkfs.ext4") and shutil.which("debugfs"), "requires e2fsprogs")
    def test_numeric_exact_ext4_evidence_and_swapped_contracts(self):
        numeric = self.verifier.NUMERIC_VARIANT
        self.bundle(numeric=True)
        with self.assertRaisesRegex(ValueError, "asset directory"):
            self.verify(numeric)
        original = self.directory
        self.directory = original / self.verifier.NUMERIC_DIRECTORY
        self.directory.mkdir()
        (self.directory / "vmlinux").write_bytes(b"synthetic kernel")
        self.bundle(numeric=True)
        self.verify(numeric)
        with self.assertRaisesRegex(ValueError, "asset directory"):
            self.verify("workload_root_remap_v1")
        for kwargs, error in [
            ({"wrong_map": True}, "map policy"),
            ({"wrong_invocation": True}, "init invocation"),
            ({"marker": self.verifier.MARKER}, "observer"),
            ({"marker": b""}, "observer"),
            ({"marker": self.verifier.NUMERIC_MARKER + self.verifier.MARKER}, "observer"),
            ({"marker": self.verifier.NUMERIC_MARKER + b"/guest/v1/debug/future"}, "observer"),
            ({"wrong_agent": True}, "agent digest"),
        ]:
            with self.subTest(kwargs=kwargs):
                self.bundle(numeric=True, **kwargs)
                with self.assertRaisesRegex(ValueError, error):
                    self.verify(numeric)
        for index in range(len(self.verifier.OBSERVERS)):
            self.bundle(numeric=True, observer=True, observer_index=index)
            with self.assertRaisesRegex(ValueError, "observer"):
                self.verify(numeric)
        for old, new, error in [
            ("schema=3", "schema=2", "schema"),
            ("guest_variant=disjoint_numeric_v1", "guest_variant=workload_root_remap_v1", "identity"),
            ("outer_uid_count=131072", "outer_uid_count=65536", "identity"),
            ("outer_gid_count=131072", "outer_gid_count=65536", "identity"),
            ("init_sha256=", "extra_sha256=", "fields"),
        ]:
            self.bundle(numeric=True)
            evidence = self.directory / "GUEST-BUILD.txt"
            evidence.write_text(evidence.read_text().replace(old, new))
            self.verifier.write_manifest(self.directory)
            with self.assertRaisesRegex(ValueError, error):
                self.verify(numeric)
        self.directory = original
        for remap, variant in ((True, "workload_root_remap_v1"), (False, "standard")):
            self.bundle(remap=remap, marker=self.verifier.NUMERIC_MARKER)
            with self.assertRaisesRegex(ValueError, "observer"):
                self.verify(variant)

    @unittest.skipUnless(shutil.which("mkfs.ext4") and shutil.which("debugfs"), "requires e2fsprogs")
    def test_actual_ext4_wrong_mapping_observer_agent_and_duplicate_evidence(self):
        for kwargs, error in [({"wrong_map": True}, "map policy"), ({"observer": True}, "observer"),
                              ({"wrong_agent": True}, "agent digest")]:
            self.bundle(**kwargs)
            with self.assertRaisesRegex(ValueError, error):
                self.verify("workload_root_remap_v1")
        for index in range(len(self.verifier.OBSERVERS)):
            for remap, variant in ((True, "workload_root_remap_v1"), (False, "standard")):
                self.bundle(remap=remap, observer=True, observer_index=index)
                with self.assertRaisesRegex(ValueError, "observer"):
                    self.verify(variant)
        self.bundle()
        with (self.directory / "GUEST-BUILD.txt").open("a") as out:
            out.write("outer_uid_count=131072\n")
        self.verifier.write_manifest(self.directory)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.verify("workload_root_remap_v1")


if __name__ == "__main__":
    unittest.main()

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

    def test_memos_fixture_binary_refused_by_every_builder_variant_before_effects(self):
        agent = self.directory / "fixture-agent"
        markers = (b"memos_object_binding_fixture_v1", b"/guest/v1/kvm/memos-object-binding",
                   b"Memos object binding fixture unavailable: hosted guard not connected")
        for variant, target in (("standard","guest"),("workload_root_remap_v1","guest-remap-v1"),
                                ("disjoint_numeric_v1","guest-remap-numeric-v1"),
                                ("disjoint_numeric_echo_release_v1","guest-remap-numeric-echo-v1"),
                                ("disjoint_numeric_echo_sealed_v1","guest-remap-numeric-echo-sealed-v1")):
            for marker in markers:
                agent.write_bytes(b"synthetic " + marker)
                result = subprocess.run(["bash",str(SCRIPT.with_name("build-guest.sh")),
                                         "dist/"+target,str(agent),variant], cwd=self.directory,
                                        capture_output=True, timeout=5, check=False)
                self.assertNotEqual(result.returncode,0)
                self.assertIn(b"Memos object binding fixture binary forbidden",result.stderr)
                self.assertFalse((self.directory/"dist").exists())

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

    def test_echo_release_preflight_cross_markers_and_output_refusal(self):
        agent = self.directory / "agent"
        variant = "disjoint_numeric_echo_release_v1"
        target = "dist/guest-remap-numeric-echo-v1"
        required = b"disjoint_numeric_echo_release_v1 numeric_echo_profile /guest/v1/numeric-echo/admit /guest/v1/quiesce"
        cases = [
            ("dist/guest", required, variant, {}),
            ("dist/guest-remap-v1", required, variant, {}),
            ("dist/guest-remap-numeric-v1", required, variant, {}),
            (target, required, "standard", {}),
            (target, b"ordinary", "standard", {}),
            ("dist/guest", required, "standard", {}),
            ("dist/guest-remap-v1", required, "workload_root_remap_v1", {}),
            ("dist/guest-remap-numeric-v1", required, "disjoint_numeric_v1", {}),
            (target, b"disjoint_numeric_echo_release_v1", variant, {}),
            (target, required, variant, {"IRONCELL_BUILD_COMMIT": "unknown"}),
            (target, required, variant, {"IRONCELL_KVM_REMAP_BUILD": "fixture-v1"}),
        ]
        for marker in (b"disjoint_numeric_v1", b"workload_root_remap_v1", b"numeric_echo_proof_fixture_v1",
                       b"/guest/v1/kvm/numeric-echo-proof", b"/guest/v1/containers",
                       b"/guest/v1/debug/future", b"/usr/bin/skopeo", b"/var/lib/ironcell-fixture",
                       b"http-echo-dir", b"offline_content_verified", b"numeric-echo-proof.attempted",
                       b"containers-storage:[vfs@"):
            cases.append((target, required+b" "+marker, variant, {}))
        for output, marker, chosen, override in cases:
            with self.subTest(output=output, marker=marker, chosen=chosen, override=override):
                agent.write_bytes(marker)
                result = subprocess.run(["bash", str(SCRIPT.with_name("build-guest.sh")), output, str(agent), chosen],
                                        cwd=self.directory, env=dict(os.environ, IRONCELL_BUILD_COMMIT="a"*40)|override,
                                        capture_output=True, timeout=5)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((self.directory/"dist").exists())
        # Positive preflight is exercised with a fake curl that refuses all
        # downloads; no actual guest artifact or registry operation occurs.
        fake=self.directory/"bin";fake.mkdir()
        curl=fake/"curl";curl.write_text("#!/bin/sh\necho 'fixture blocked download' >&2\nexit 19\n")
        curl.chmod(0o700)
        agent.write_bytes(required)
        result=subprocess.run(["bash",str(SCRIPT.with_name("build-guest.sh")),target,str(agent),variant],
                              cwd=self.directory,env=dict(os.environ,IRONCELL_BUILD_COMMIT="a"*40,
                              PATH=str(fake)+os.pathsep+os.environ["PATH"]),capture_output=True,timeout=5)
        self.assertNotEqual(result.returncode,0)
        self.assertIn(b"fixture blocked download",result.stderr)
        self.assertEqual({p.name for p in (self.directory/"dist").iterdir()},{"guest-remap-numeric-echo-v1"})

    def test_sealed_release_builder_only_exact_fresh_target(self):
        agent = self.directory / "agent"
        variant = "disjoint_numeric_echo_sealed_v1"
        target = "dist/guest-remap-numeric-echo-sealed-v1"
        required = (b"disjoint_numeric_echo_sealed_v1 numeric_echo_sealed_profile http_echo_numeric_sealed_v1 "
                    b"/guest/v1/health /guest/v1/numeric-echo/acquire /guest/v1/numeric-echo/{name}/cache-proof "
                    b"/guest/v1/numeric-echo/{name}/run /guest/v1/quiesce")
        cases = [(target, b"ordinary", "standard", {}), (target, required, "standard", {}),
                 ("dist/guest", required, variant, {}), ("dist/guest-remap-numeric-echo-v1", required, variant, {}),
                 ("dist/guest-remap-numeric-echo-v1", required, "disjoint_numeric_echo_release_v1", {}),
                 (target, required, variant, {"IRONCELL_BUILD_COMMIT": "unknown"}),
                 (target, required, variant, {"ROOTFS_SIZE_MB": "0"}),
                 (target, required, variant, {"ROOTFS_SIZE_MB": "8193"}),
                 (target, required, variant, {"IRONCELL_KVM_REMAP_BUILD": "fixture-v1"}),
                 (target, required.replace(b"/guest/v1/numeric-echo/{name}/run", b""), variant, {})]
        for marker in (b"disjoint_numeric_echo_release_v1", b"workload_root_remap_v1", b"disjoint_numeric_v1",
                       b"numeric_echo_profile", b"/guest/v1/numeric-echo/admit", b"/guest/v1/containers",
                       b"/guest/v1/debug/future", b"/guest/v1/kvm/numeric-echo-proof", b"/usr/bin/skopeo",
                       b"http-echo-dir", b"offline_content_verified", b"containers-storage:[vfs@"):
            cases.append((target, required + b" " + marker, variant, {}))
        for output, binary, selected, overrides in cases:
            with self.subTest(output=output, binary=binary, selected=selected):
                agent.write_bytes(binary)
                result = subprocess.run(["bash", str(SCRIPT.with_name("build-guest.sh")), output, str(agent), selected],
                                        cwd=self.directory, env=dict(os.environ, IRONCELL_BUILD_COMMIT="a"*40)|overrides,
                                        capture_output=True, timeout=5)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((self.directory/"dist").exists())
        fake = self.directory / "fake"; fake.mkdir()
        curl = fake / "curl"; curl.write_text("#!/bin/sh\necho 'sealed fixture blocked download' >&2\nexit 19\n")
        curl.chmod(0o700)
        agent.write_bytes(required)
        cmd = ["bash", str(SCRIPT.with_name("build-guest.sh")), target, str(agent), variant]
        env = dict(os.environ, IRONCELL_BUILD_COMMIT="a"*40, PATH=str(fake)+os.pathsep+os.environ["PATH"])
        result = subprocess.run(cmd, cwd=self.directory, env=env, capture_output=True, timeout=5)
        self.assertIn(b"sealed fixture blocked download", result.stderr)
        self.assertEqual({p.name for p in (self.directory/"dist").iterdir()}, {Path(target).name})
        result = subprocess.run(cmd, cwd=self.directory, env=env, capture_output=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b"sealed fixture blocked download", result.stderr)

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

    def bundle(self, remap=True, wrong_map=False, observer=False, wrong_agent=False, observer_index=0, numeric=False, marker=None, wrong_invocation=False, echo=False, fixture_path=None, sealed=False):
        root = self.directory.parent / "sealed-fixture-root" if sealed else self.directory / "fixture-root"
        for name in ("sbin", "usr/local/bin"):
            (root / name).mkdir(parents=True, exist_ok=True)
        count = "131072" if remap and not wrong_map else "65536"
        init = root / "sbin/init"
        invocation = f"exec unshare --user --map-users=0:0:{count} --map-groups=0:0:{count} --mount --propagation private /usr/local/bin/ironcell-guestd "
        if numeric or echo or sealed:
            init.write_text("#!/bin/sh\n" + invocation + chr(92) + '\n  --listen "0.0.0.0:$AGENT_PORT" '
                            + chr(92) + "\n  --token-hash-file /run/ironcell-guest/token.sha256\n")
        else:
            init.write_text("#!/bin/sh\n" + invocation + "--listen fixture\n")
        if wrong_invocation:
            init.write_text(init.read_text().replace("--token-hash-file", "--other"))
        agent = root / "usr/local/bin/ironcell-guestd"
        agent.write_bytes(b"synthetic" + (marker if marker is not None else
                          (b" ".join(self.verifier.SEALED_REQUIRED_MARKERS) if sealed else b" ".join(self.verifier.ECHO_REQUIRED_MARKERS) if echo else self.verifier.NUMERIC_MARKER if numeric else self.verifier.MARKER if remap else b"")) +
                          (self.verifier.OBSERVERS[observer_index] if observer else b""))
        if fixture_path is not None:
            extra = root / fixture_path.lstrip("/")
            extra.parent.mkdir(parents=True, exist_ok=True)
            extra.write_bytes(b"fixture")
        disk = self.directory / "rootfs.ext4"
        disk.unlink(missing_ok=True)
        subprocess.run(["mkfs.ext4", "-q", "-F", "-d", str(root), str(disk), "8192"], check=True, capture_output=True)
        fields = dict(schema="5" if sealed else "4" if echo else "3" if numeric else "2" if remap else "1", source_commit=self.source,
                      guest_base="quay.io/fedora/fedora-minimal@sha256:" + "b"*64,
                      guest_base_original_tag="quay.io/fedora/fedora-minimal:45", guest_arch="amd64",
                      kernel_release="ch-release-v7.2.8-20261223", kernel_sha256=self.kernel,
                      guestd_sha256=("0"*64 if wrong_agent else self.verifier.digest(agent)), rootfs_size_mib="8")
        if remap:
            fields.update(guest_variant=self.verifier.SEALED_VARIANT if sealed else self.verifier.ECHO_VARIANT if echo else self.verifier.NUMERIC_VARIANT if numeric else "workload_root_remap_v1", outer_uid_count="131072",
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
    def test_memos_fixture_markers_refused_by_every_production_variant(self):
        original=self.directory
        cases = [("standard","guest",b"",{"remap":False}),
                 ("workload_root_remap_v1","guest-remap-v1",self.verifier.MARKER,{}),
                 (self.verifier.NUMERIC_VARIANT,self.verifier.NUMERIC_DIRECTORY,self.verifier.NUMERIC_MARKER,{"numeric":True}),
                 (self.verifier.ECHO_VARIANT,self.verifier.ECHO_DIRECTORY,b" ".join(self.verifier.ECHO_REQUIRED_MARKERS),{"echo":True}),
                 (self.verifier.SEALED_VARIANT,self.verifier.SEALED_DIRECTORY,b" ".join(self.verifier.SEALED_REQUIRED_MARKERS),{"sealed":True})]
        for variant,target,required,kwargs in cases:
            self.directory=original/target
            self.directory.mkdir()
            (self.directory/"vmlinux").write_bytes(b"synthetic kernel")
            for marker in self.verifier.MEMOS_FIXTURE_MARKERS:
                self.bundle(marker=required+b" "+marker,**kwargs)
                fixture_pin = (self.verifier.digest(original/"sealed-fixture-root/sbin/init")
                               if kwargs.get("sealed") else self.verifier.SEALED_INIT_SHA256)
                # Synthetic sealed init alone uses the fixture pin; the
                # existing dedicated test verifies actual source init bytes.
                with patch.object(self.verifier,"SEALED_INIT_SHA256",fixture_pin):
                    with self.assertRaisesRegex(ValueError,"guest binary variant marker/observer mismatch"):
                        self.verify(variant)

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
    def test_echo_release_exact_ext4_evidence_and_swapped_contracts(self):
        verifier=self.verifier
        variant=verifier.ECHO_VARIANT
        original=self.directory
        self.bundle(echo=True)
        with self.assertRaisesRegex(ValueError,"asset directory"):
            self.verify(variant)
        self.directory=original/verifier.ECHO_DIRECTORY
        self.directory.mkdir()
        (self.directory/"vmlinux").write_bytes(b"synthetic kernel")
        self.bundle(echo=True)
        self.verify(variant)
        # Named schema4 assets cannot advertise a checksum manifest via
        # generic --write or an old variant/source selection.
        existing_manifest=(self.directory/"SHA256SUMS.txt").read_bytes()
        for args in (["--write"],["--write","--production-variant",variant],
                     ["--write","--production-variant",verifier.NUMERIC_VARIANT,"--expected-source",self.source]):
            result=subprocess.run([sys.executable,str(SCRIPT),str(self.directory),*args],capture_output=True,timeout=5)
            self.assertNotEqual(result.returncode,0)
            self.assertEqual((self.directory/"SHA256SUMS.txt").read_bytes(),existing_manifest)
        for other in ("standard","workload_root_remap_v1",verifier.NUMERIC_VARIANT):
            with self.assertRaisesRegex(ValueError,"asset directory"):
                self.verify(other)
        with self.assertRaisesRegex(ValueError,"source commit"):
            self.verify(variant,"b"*40)
        required=b" ".join(verifier.ECHO_REQUIRED_MARKERS)
        for marker in (b"",verifier.ECHO_MARKER,verifier.NUMERIC_MARKER,verifier.MARKER,
                       *(required+b" "+bad for bad in verifier.OBSERVERS+verifier.ECHO_FIXTURE_MARKERS+verifier.ECHO_FORBIDDEN_MARKERS+(verifier.NUMERIC_MARKER,verifier.MARKER))):
            self.bundle(echo=True,marker=marker)
            with self.assertRaisesRegex(ValueError,"marker/observer"):
                self.verify(variant)
        for kwargs,error in (({"wrong_map":True},"map policy"),({"wrong_invocation":True},"init invocation"),
                             ({"wrong_agent":True},"agent digest")):
            self.bundle(echo=True,**kwargs)
            with self.assertRaisesRegex(ValueError,error):
                self.verify(variant)
        for path in verifier.ECHO_FORBIDDEN_PATHS:
            self.bundle(echo=True,fixture_path=path)
            with self.assertRaisesRegex(ValueError,"fixture path"):
                self.verify(variant)
            (self.directory/"fixture-root"/path.lstrip("/")).unlink()
        for old,new,error in (
            ("schema=4","schema=3","schema"),
            ("guest_variant=disjoint_numeric_echo_release_v1","guest_variant=disjoint_numeric_v1","identity"),
            ("outer_uid_count=131072","outer_uid_count=65536","identity"),
            ("outer_gid_count=131072","outer_gid_count=65536","identity"),
            ("init_sha256=","extra_sha256=","fields"),
        ):
            self.bundle(echo=True)
            evidence=self.directory/"GUEST-BUILD.txt"
            evidence.write_text(evidence.read_text().replace(old,new))
            self.verifier.write_manifest(self.directory)
            with self.assertRaisesRegex(ValueError,error):
                self.verify(variant)
        self.bundle(echo=True)
        (self.directory/"GUEST-RPMS.txt").write_text("skopeo\t1:1.25.1-2.fc45.x86_64\n")
        self.verifier.write_manifest(self.directory)
        with self.assertRaisesRegex(ValueError,"fixture RPM"):
            self.verify(variant)
        self.directory=original/verifier.NUMERIC_DIRECTORY
        self.directory.mkdir()
        (self.directory/"vmlinux").write_bytes(b"synthetic kernel")
        self.bundle(numeric=True,marker=verifier.NUMERIC_MARKER+required)
        with self.assertRaisesRegex(ValueError,"marker/observer"):
            self.verify(verifier.NUMERIC_VARIANT)
        self.directory=original
        for remap,other in ((True,"workload_root_remap_v1"),(False,"standard")):
            self.bundle(remap=remap,marker=required)
            with self.assertRaisesRegex(ValueError,"marker/observer"):
                self.verify(other)

    @unittest.skipUnless(shutil.which("mkfs.ext4") and shutil.which("debugfs"), "requires e2fsprogs")
    def test_sealed_exact_ext4_evidence_and_exclusive_contract(self):
        v = self.verifier
        variant = v.SEALED_VARIANT
        original = self.directory
        self.directory = original / v.SEALED_DIRECTORY
        self.directory.mkdir()
        (self.directory / "vmlinux").write_bytes(b"synthetic kernel")
        self.bundle(sealed=True)
        init = self.directory.parent / "sealed-fixture-root" / "sbin/init"
        fixture_init = v.digest(init)
        # Exact production init pin is independently asserted against the
        # unchanged source heredoc; only this synthetic ext4 uses a fixture pin.
        builder = SCRIPT.with_name("build-guest.sh").read_bytes()
        source_init = builder.split(b'cat > "$TMPDIR/rootfs/sbin/init" <<\'EOF\'\n', 1)[1].split(b'\nEOF\n', 1)[0]+b'\n'
        source_init = source_init.replace(b"--map-users=0:0:65536 --map-groups=0:0:65536",
                                          b"--map-users=0:0:131072 --map-groups=0:0:131072")
        import hashlib
        self.assertEqual(hashlib.sha256(source_init).hexdigest(), v.SEALED_INIT_SHA256)
        with self.assertRaisesRegex(ValueError, "exact init digest"):
            self.verify(variant)
        with patch.object(v, "SEALED_INIT_SHA256", fixture_init):
            self.verify(variant)
            for other in ("standard", "workload_root_remap_v1", v.NUMERIC_VARIANT, v.ECHO_VARIANT):
                with self.assertRaisesRegex(ValueError, "asset directory"):
                    self.verify(other)
            for args in (["--write"],["--write","--production-variant",variant],
                         ["--write","--production-variant",v.ECHO_VARIANT,"--expected-source",self.source]):
                result = subprocess.run([sys.executable,str(SCRIPT),str(self.directory),*args],capture_output=True,timeout=5)
                self.assertNotEqual(result.returncode,0)
            required = b" ".join(v.SEALED_REQUIRED_MARKERS)
            for marker in (b"", v.ECHO_MARKER, v.NUMERIC_MARKER, v.MARKER,
                           *(required+b" "+bad for bad in v.ECHO_REQUIRED_MARKERS[:-1]+v.OBSERVERS+v.ECHO_FIXTURE_MARKERS+v.ECHO_FORBIDDEN_MARKERS+(v.NUMERIC_MARKER,v.MARKER))):
                self.bundle(sealed=True,marker=marker)
                with self.assertRaisesRegex(ValueError,"marker/observer"):
                    self.verify(variant)
            for kwargs,error in (({"wrong_map":True},"map policy"),({"wrong_invocation":True},"init invocation"),
                                 ({"wrong_agent":True},"agent digest")):
                self.bundle(sealed=True,**kwargs)
                with self.assertRaisesRegex(ValueError,error):
                    self.verify(variant)
            self.bundle(sealed=True)
            for old,new,error in (("schema=5","schema=4","schema"),
                                  ("outer_uid_count=131072","outer_uid_count=65536","identity"),
                                  ("outer_gid_count=131072","outer_gid_count=65536","identity"),
                                  ("guest_variant="+variant,"guest_variant="+v.ECHO_VARIANT,"identity"),
                                  ("source_commit="+self.source,"source_commit="+"b"*40,"source commit")):
                self.bundle(sealed=True)
                evidence=self.directory/"GUEST-BUILD.txt"
                evidence.write_text(evidence.read_text().replace(old,new))
                v.write_manifest(self.directory)
                with self.assertRaisesRegex(ValueError,error):
                    self.verify(variant)
            self.bundle(sealed=True)
            # Actual public Fedora45 RPM6 inventory uses a pseudo-package
            # key record with the literal architecture (none).
            keyrow = "gpg-pubkey\t0:4f50a6114cd5c6976a7f1179655a4b02f577861e-6888bc98.(none)\n"
            podman = "podman\t0:1.0-1.x86_64\n"
            (self.directory/"GUEST-RPMS.txt").write_text(keyrow+podman)
            v.write_manifest(self.directory)
            self.verify(variant)
            for bad in (keyrow.replace("gpg-pubkey", "other-package"), keyrow.replace("0:4f50", "1:4f50"),
                        keyrow.replace("6888bc98", "6888bc9"), keyrow.replace(".(none)", ".x86_64"),
                        keyrow.replace("4f50", "4F50")):
                (self.directory/"GUEST-RPMS.txt").write_text(bad+podman)
                v.write_manifest(self.directory)
                with self.assertRaisesRegex(ValueError,"RPM"):
                    self.verify(variant)
            for marker in ("skopeo","qemu-system-x86","libvirt-daemon-driver-qemu"):
                (self.directory/"GUEST-RPMS.txt").write_text("podman\t0:1.0-1.x86_64\n"+marker+"\t0:1-1.x86_64\n")
                v.write_manifest(self.directory)
                with self.assertRaisesRegex(ValueError,"RPM"):
                    self.verify(variant)
            for path in v.ECHO_FORBIDDEN_PATHS:
                self.bundle(sealed=True,fixture_path=path)
                with self.assertRaisesRegex(ValueError,"fixture path"):
                    self.verify(variant)
                (self.directory.parent/"sealed-fixture-root"/path.lstrip("/")).unlink()
            self.bundle(sealed=True)
            extra=self.directory/"unexpected"
            extra.write_bytes(b"unexpected")
            with self.assertRaisesRegex(ValueError,"asset files"):
                self.verify(variant)
            extra.unlink()
            self.verify(variant)
        self.directory=original/v.ECHO_DIRECTORY
        self.directory.mkdir()
        (self.directory/"vmlinux").write_bytes(b"synthetic kernel")
        self.bundle(echo=True,marker=b" ".join(v.ECHO_REQUIRED_MARKERS+v.SEALED_REQUIRED_MARKERS))
        with self.assertRaisesRegex(ValueError,"marker/observer"):
            self.verify(v.ECHO_VARIANT)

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

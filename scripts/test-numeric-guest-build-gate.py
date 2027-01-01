#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Static workflow routing and read-only preflight tests; no runner build."""
import os
import hashlib
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
PREFLIGHT = ROOT / "scripts/ci-numeric-guest-build-preflight.sh"
WORKFLOW = ROOT / ".github/workflows/build.yml"
NUMERIC = "github.event_name == 'workflow_dispatch' && (inputs.numeric_guest_build_only == true || inputs.expected_numeric_source != '')"
ORDINARY = "github.event_name != 'workflow_dispatch' || (inputs.numeric_guest_build_only != true && inputs.expected_numeric_source == '')"
PUBLICATION = "github.event_name != 'pull_request' && (github.ref == 'refs/heads/main' || startsWith(github.ref, 'refs/tags/v'))"


class NumericGateTest(unittest.TestCase):
    def test_exact_workflow_route_and_permissions(self):
        workflow = yaml.load(WORKFLOW.read_text(), Loader=yaml.BaseLoader)
        dispatch = workflow["on"]["workflow_dispatch"]["inputs"]
        self.assertEqual(dispatch["numeric_guest_build_only"]["type"], "boolean")
        self.assertEqual(dispatch["numeric_guest_build_only"]["default"], "false")
        self.assertEqual(dispatch["expected_numeric_source"]["type"], "string")
        self.assertEqual(dispatch["expected_numeric_source"]["default"], "")
        jobs = workflow["jobs"]
        self.assertEqual(set(jobs), {"numeric-guest-build-only", "rust-build", "build-image-and-iso", "publish-release"})
        for name in ("rust-build", "build-image-and-iso"):
            self.assertEqual(jobs[name]["if"], ORDINARY)
        self.assertEqual(jobs["build-image-and-iso"]["needs"], "rust-build")
        self.assertEqual(jobs["publish-release"]["needs"], "build-image-and-iso")
        self.assertEqual(jobs["publish-release"]["if"], f"({ORDINARY}) && {PUBLICATION}")
        self.assertEqual(next(step for step in jobs["build-image-and-iso"]["steps"]
                              if step.get("id") == "push-candidate")["if"], PUBLICATION)
        gate = jobs["numeric-guest-build-only"]
        self.assertEqual(gate["if"], NUMERIC)
        self.assertEqual(gate["permissions"], {"contents": "read"})
        self.assertNotIn("needs", gate)
        self.assertEqual(gate["runs-on"], "ubuntu-24.04")
        self.assertEqual(gate["defaults"]["run"]["shell"], "bash")
        steps = gate["steps"]
        self.assertEqual(steps[0]["with"], {"ref": "$"+"{{ github.sha }}", "persist-credentials": "false"})
        self.assertEqual(steps[0]["uses"], "actions/checkout@11d5960a326750d5838078e36cf38b85af677262")
        self.assertEqual(steps[1]["run"], "bash scripts/ci-numeric-guest-build-preflight.sh")
        self.assertEqual(set(steps[1]["env"]), {"NUMERIC_BUILD_ONLY", "EXPECTED_NUMERIC_SOURCE"})
        self.assertEqual(steps[-1]["uses"], "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02")
        self.assertEqual(steps[-1]["with"]["if-no-files-found"], "error")
        self.assertEqual(steps[-1]["with"]["path"].splitlines(), [
            "dist/guest-remap-numeric-v1/GUEST-BUILD.txt",
            "dist/guest-remap-numeric-v1/GUEST-RPMS.txt",
            "dist/guest-remap-numeric-v1/SHA256SUMS.txt",
            "dist/guest-remap-numeric-v1/NUMERIC-BUILD-CI.json",
        ])
        for step in steps:
            if "run" in step:
                run = step["run"]
                self.assertNotIn("$"+"{{", run)
                self.assertNotIn("secrets.", run)
                self.assertNotIn("podman push", run)
                self.assertNotIn("podman login", run)
                self.assertNotIn("kvm-test", run)
                subprocess.run(["bash", "-n"], input=run, text=True, check=True)

    def test_route_truth_table_preserves_ordinary_and_denies_incomplete_opt_in(self):
        # Expressions above are pinned exactly; this independently enumerates
        # their reciprocal logical conditions and narrow publication guard.
        for event, ref, flag, source, expected in [
            ("push", "refs/heads/main", False, "", (False, True, True)),
            ("push", "refs/tags/v1", False, "", (False, True, True)),
            ("pull_request", "refs/pull/1/merge", False, "", (False, True, False)),
            ("workflow_dispatch", "refs/heads/feat/ironcell-roadmap", False, "", (False, True, False)),
            ("workflow_dispatch", "refs/heads/main", False, "", (False, True, True)),
            ("workflow_dispatch", "refs/heads/beta", False, "", (False, True, False)),
            ("workflow_dispatch", "refs/heads/feat/ironcell-roadmap", True, "", (True, False, False)),
            ("workflow_dispatch", "refs/heads/main", True, "a"*40, (True, False, False)),
            ("workflow_dispatch", "refs/heads/feat/ironcell-roadmap", False, "a"*40, (True, False, False)),
            ("workflow_dispatch", "refs/heads/feat/ironcell-roadmap", True, "a"*40, (True, False, False)),
        ]:
            with self.subTest(event=event, ref=ref, flag=flag, source=source):
                numeric = event == "workflow_dispatch" and (flag or source != "")
                ordinary = event != "workflow_dispatch" or (not flag and source == "")
                publish = ordinary and event != "pull_request" and (ref == "refs/heads/main" or ref.startswith("refs/tags/v"))
                self.assertEqual((numeric, ordinary, publish), expected)

    def test_bounded_same_run_evidence_metadata_is_not_a_payload_proof(self):
        spec = importlib.util.spec_from_file_location("receipt", ROOT / "scripts/numeric-guest-ci-evidence.py")
        receipt = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(receipt)
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work) / receipt.BUNDLE.name
            directory.mkdir()
            sha = "a"*40
            build = ("schema=3\nsource_commit=" + sha + "\nguest_variant=disjoint_numeric_v1\n"
                     "outer_uid_count=131072\nouter_gid_count=131072\n").encode()
            rpms = b"synthetic\n"
            entries = {"GUEST-BUILD.txt": hashlib.sha256(build).hexdigest(),
                       "GUEST-RPMS.txt": hashlib.sha256(rpms).hexdigest(),
                       "vmlinux": "b"*64, "rootfs.ext4": "c"*64}
            manifest = "".join(f"{digest}  {name}\n" for name, digest in entries.items()).encode()
            (directory / "GUEST-BUILD.txt").write_bytes(build)
            (directory / "GUEST-RPMS.txt").write_bytes(rpms)
            checksum = directory / "SHA256SUMS.txt"
            checksum.write_bytes(manifest)
            def capture(source=sha, ref=receipt.SOURCE_REF, run="12", attempt="1"):
                return receipt.capture(directory, source, ref, run, attempt)
            result = capture()
            self.assertEqual(result["assets"], entries)
            self.assertEqual(result["manifest_sha256"], hashlib.sha256(manifest).hexdigest())
            self.assertEqual((result["source_commit"], result["source_ref"], result["run_id"], result["run_attempt"]),
                             (sha, receipt.SOURCE_REF, "12", "1"))
            # The fixture contains no kernel/rootfs: capture is only a same-run
            # metadata receipt after the distinct full verifier step.
            self.assertFalse((directory / "rootfs.ext4").exists())
            for kwargs in ({"source": "d"*40}, {"ref": "refs/heads/main"}, {"run": "0"}, {"attempt": "01"}):
                with self.assertRaises(ValueError):
                    capture(**kwargs)
            for changed in (manifest + manifest.splitlines(keepends=True)[0], b"x"*4097,
                            manifest.replace(b"  rootfs.ext4", b"  ../rootfs.ext4")):
                checksum.write_bytes(changed)
                with self.assertRaises(ValueError):
                    capture()
            checksum.write_bytes(manifest)
            (directory / "GUEST-RPMS.txt").write_bytes(b"x")
            with self.assertRaises(ValueError):
                capture()

    def test_preflight_exact_context_and_negative_inputs(self):
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work)
            def git(*args):
                return subprocess.check_output(["git", "-C", str(directory), *args],
                                               stderr=subprocess.DEVNULL).decode().strip()
            git("init", "-q")
            (directory / "Cargo.lock").write_text("synthetic lock\n")
            git("add", "Cargo.lock")
            git("-c", "user.name=fixture", "-c", "user.email=fixture@localhost",
                "-c", "commit.gpgsign=false", "commit", "-qm", "fixture")
            sha = git("rev-parse", "HEAD")
            env = dict(os.environ, GITHUB_ACTIONS="true", RUNNER_ENVIRONMENT="github-hosted",
                       GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REPOSITORY="Dantiox/ironcell",
                       GITHUB_REF="refs/heads/feat/ironcell-roadmap", GITHUB_REF_TYPE="branch",
                       NUMERIC_BUILD_ONLY="true", EXPECTED_NUMERIC_SOURCE=sha, GITHUB_SHA=sha)
            def attempt(overrides=None, ok=False):
                result = subprocess.run(["bash", str(PREFLIGHT)], cwd=directory, env=env | (overrides or {}),
                                        capture_output=True, timeout=5, check=False)
                self.assertEqual(result.returncode == 0, ok)
                if not ok:
                    self.assertIn(b"Numeric guest build-only dispatch/source refused", result.stderr)
            attempt(ok=True)
            for key, value in [
                ("GITHUB_ACTIONS", "false"), ("RUNNER_ENVIRONMENT", "self-hosted"),
                ("GITHUB_EVENT_NAME", "push"), ("GITHUB_REPOSITORY", "untrusted/fork"),
                ("GITHUB_REF", "refs/heads/main"), ("GITHUB_REF", "refs/heads/beta"),
                ("GITHUB_REF", "refs/tags/v1"), ("GITHUB_REF_TYPE", "tag"),
                ("NUMERIC_BUILD_ONLY", "false"), ("EXPECTED_NUMERIC_SOURCE", ""),
                ("EXPECTED_NUMERIC_SOURCE", "$(false)"), ("EXPECTED_NUMERIC_SOURCE", sha.upper()),
                ("GITHUB_SHA", "b"*40),
            ]:
                with self.subTest(key=key, value=value):
                    attempt({key: value})
            # A syntactically valid but different source and SHA still fails
            # against the checked-out git object.
            attempt({"EXPECTED_NUMERIC_SOURCE": "b"*40, "GITHUB_SHA": "b"*40})
            (directory / "Cargo.lock").write_text("changed lock\n")
            attempt()


if __name__ == "__main__":
    unittest.main()

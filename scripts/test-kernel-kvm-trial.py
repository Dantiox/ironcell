#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
import hashlib
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/prepare-kernel-kvm-trial.py"
spec = importlib.util.spec_from_file_location("trial", SCRIPT)
trial = importlib.util.module_from_spec(spec)
spec.loader.exec_module(trial)
live_spec = importlib.util.spec_from_file_location("live", ROOT / "scripts/kvm-kernel-live-evidence.py")
live = importlib.util.module_from_spec(live_spec)
live_spec.loader.exec_module(live)


class KernelTrial(unittest.TestCase):
    def setUp(self):
        self.rust = (ROOT / trial.RUST).read_text()
        self.python = (ROOT / trial.PYTHON).read_text()
        self.sha = "a" * 64
        self.commit = "b" * 40

    def test_exact_source_only_stock_anchors(self):
        rust, python = trial.retarget(self.rust, self.python, trial.CANDIDATE_RELEASE, self.sha)
        self.assertIn(self.sha, rust)
        self.assertIn(self.sha, python)
        self.assertNotIn(trial.STOCK_SHA, rust)
        self.assertNotIn(trial.STOCK_SHA, python)
        self.assertEqual((rust.replace(self.sha, trial.STOCK_SHA).replace(trial.CANDIDATE_RELEASE, trial.STOCK_RELEASE),
                          python.replace(self.sha, trial.STOCK_SHA).replace(trial.CANDIDATE_RELEASE, trial.STOCK_RELEASE)),
                         (self.rust, self.python))

    def test_missing_duplicated_or_invalid_anchors_denied(self):
        for rust, python, version, sha in (
                (self.rust.replace(trial.STOCK_SHA, ""), self.python, trial.CANDIDATE_RELEASE, self.sha),
                (self.rust+self.rust, self.python, trial.CANDIDATE_RELEASE, self.sha),
                (self.rust, self.python+self.python, trial.CANDIDATE_RELEASE, self.sha),
                (self.rust, self.python, "arbitrary", self.sha),
                (self.rust, self.python, trial.CANDIDATE_RELEASE, trial.STOCK_SHA),
                (self.rust, self.python, trial.CANDIDATE_RELEASE, "not-a-digest")):
            with self.assertRaises(ValueError):
                trial.retarget(rust, python, version, sha)

    def test_exact_binary_and_source_bound(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            data = b"synthetic-kernel-only"
            sha = hashlib.sha256(data).hexdigest()
            kernel = root / "bzImage"
            evidence = root / "KERNEL-BUILD.txt"
            kernel.write_bytes(data)
            text = (f"ironcell_source_commit={self.commit}\nkernel_release={trial.CANDIDATE_RELEASE}\n"
                    f"kernel_sha256={sha}\n")
            evidence.write_text(text)
            self.assertEqual(trial.candidate_identity(root, self.commit), (trial.CANDIDATE_RELEASE, sha))
            for bad in (text.replace(self.commit, "c"*40), text.replace(sha, self.sha), text+f"kernel_sha256={sha}\n"):
                evidence.write_text(bad)
                with self.assertRaises(ValueError):
                    trial.candidate_identity(root, self.commit)
            evidence.write_text(text)
            kernel.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                trial.candidate_identity(root, self.commit)
            kernel.unlink()
            kernel.symlink_to(evidence)
            with self.assertRaises(OSError):
                trial.candidate_identity(root, self.commit)

    def test_cli_fails_outside_hosted_manual_context(self):
        env = {**os.environ, "GITHUB_ACTIONS": "false"}
        result = subprocess.run([sys.executable, "-B", str(SCRIPT)], cwd=ROOT, env=env,
                                capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"candidate verification or detached source preparation failed", result.stderr)


    def test_exact_live_version_and_only_bounded_version_projection(self):
        secret = b"ironcell.token_hash=" + b"f"*64
        log = b"[    0.000000] Linux version 7.3.11-ironcell-hardened-min-v1 (builder@example)\n" + secret
        self.assertEqual(live.observed_version(log, "hardened"), trial.CANDIDATE_RELEASE)
        self.assertEqual(live.observed_version(b"Linux version 7.2.8+ (upstream)\n", "stock"), "7.2.8+")
        for bad in (secret, log.replace(b"7.3.11", b"7.3.12"),
                    log.replace(b"-hardened-min-v1", b"-hardened-v1"),
                    log+b"\nLinux version 7.2.8 (stock)\n", log.replace(b"-v1 ", b"-v1+ ")):
            with self.assertRaises(ValueError):
                live.observed_version(bad, "hardened")

    def test_live_kernel_digest_size_and_source_are_exact(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            data = b"synthetic-kernel-not-executable"
            sha = hashlib.sha256(data).hexdigest()
            (root / "vmlinux").write_bytes(data)
            fields = f"source_commit={self.commit}\nkernel_release={trial.CANDIDATE_RELEASE}\nkernel_sha256={sha}\n"
            (root / "GUEST-BUILD.txt").write_text(fields)
            self.assertEqual(live.kernel_identity(root, "hardened", self.commit), (trial.CANDIDATE_RELEASE, sha, len(data)))
            with self.assertRaises(ValueError):
                live.kernel_identity(root, "stock", self.commit)
            with self.assertRaises(ValueError):
                live.kernel_identity(root, "hardened", "c"*40)
            (root / "vmlinux").write_bytes(data+b"x")
            with self.assertRaises(ValueError):
                live.kernel_identity(root, "hardened", self.commit)
            with self.assertRaises(ValueError):
                live.unique_object([("schema",1),("schema",1)])

    def test_runtime_evidence_records_and_verifies_only_identity(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            data = b"synthetic-kernel-proof"
            sha = hashlib.sha256(data).hexdigest()
            config = f"source_commit={self.commit}\nkernel_release={trial.CANDIDATE_RELEASE}\nkernel_sha256={sha}\n"
            evidence = root / "evidence"
            evidence.mkdir()
            stages = {}
            secret = b"ironcell.token_hash="+b"f"*64
            for stage,cell in (("ordinary","standard"),("remap","isolated")):
                guest = root / stage
                guest.mkdir()
                (guest / "vmlinux").write_bytes(data)
                (guest / "GUEST-BUILD.txt").write_text(config)
                (root / cell).mkdir()
                (root / cell / "serial.log").write_bytes(b"Linux version 7.3.11-ironcell-hardened-min-v1 (private)\n"+secret)
                stages[stage]=(cell,guest)
            ci={"source_commit":self.commit,"run_id":"42","run_attempt":"1","mode":"hardened"}
            with patch.object(live,"ROOT",root),patch.object(live,"STAGES",stages),patch.object(live,"context",return_value=(evidence,ci)):
                live.record("hardened","ordinary")
                live.record("hardened","remap")
                live.verify("hardened","remap")
                with self.assertRaises(FileExistsError):
                    live.record("hardened","ordinary")
                for path in evidence.glob("*.json"):
                    raw = path.read_bytes()
                    self.assertNotIn(secret,raw)
                    self.assertNotIn(b"private",raw)
                    self.assertLess(len(raw),4096)
                path=evidence/"remap.json"
                path.write_bytes(path.read_bytes().replace(sha.encode(),b"d"*64))
                with self.assertRaises(ValueError):
                    live.verify("hardened","remap")

    def test_manual_matrix_is_separate_and_old_modes_are_exclusive(self):
        workflow = (ROOT / ".github/workflows/kvm.yml").read_text()
        self.assertIn("guest_kernel_candidate:", workflow)
        self.assertIn("integration:\n    if: ${{ !(github.event_name == 'workflow_dispatch' && (inputs.guest_kernel_candidate || inputs.guest_kernel_performance || inputs.guest_kernel_compile_check || inputs.guest_kernel_pinned_reuse || inputs.guest_kernel_readonly_recheck || inputs.guest_kernel_min_performance || inputs.guest_kernel_secureblue_performance || inputs.guest_kernel_secureblue_cpu128_performance || inputs.guest_kernel_direct_app_probe || inputs.guest_kernel_stock_init_free_diagnostic || inputs.ch_v55_config_oracle)) }}", workflow)
        block = workflow.split("  kernel-comparison:", 1)[1]
        self.assertIn("github.event_name == 'workflow_dispatch' && inputs.guest_kernel_candidate", block)
        self.assertIn("kernel: [stock, hardened]", block)
        self.assertIn("fixture: [readonly, remap]", block)
        for flag in ("stateful_candidate","public_catalog_candidate","provider_catalog_candidate",
                     "readonly_nginx_candidate","remap_candidate","whoami_readonly_candidate",
                     "production_remap_candidate","cyberchef_readonly_candidate","container_start_candidate","egress_internet_only_candidate","interrupted_launch_candidate","guest_only_candidate","memos_phase1_candidate","memos_phase2_candidate"):
            self.assertIn("inputs."+flag, block.split("run: |",1)[0])
        self.assertIn('test -z "$OTHER_CANDIDATE"', block)
        self.assertIn("git worktree add --detach", block)
        self.assertIn("scripts/prepare-kernel-kvm-trial.py", block)
        self.assertIn("Candidate verifier unexpectedly accepted stock kernel", block)
        self.assertIn("cmp -s dist/guest/rootfs.ext4", block)
        self.assertIn("scripts/kvm-test.sh >/dev/null 2>&1", block)
        self.assertIn("scripts/kvm-kernel-live-evidence.py verify", block)
        self.assertNotIn("diagnostics/", block)
        self.assertNotIn("always()", block)
        self.assertLess(block.index("scripts/kvm-benchmark.py verify"), block.index("scripts/kvm-readonly-candidate.sh"))
        self.assertLess(block.index("scripts/kvm-kernel-live-evidence.py verify"), block.index("actions/upload-artifact"))
        for path, stage in (("kvm-test.sh","ordinary"),("kvm-readonly-candidate.sh","readonly"),
                            ("kvm-production-remap-candidate.sh","remap")):
            script = (ROOT / "scripts" / path).read_text()
            self.assertIn('if [[ -n "${IRONCELL_KVM_KERNEL_TRIAL:-}" ]]; then',script)
            self.assertIn(f'--stage {stage}',script)


if __name__ == "__main__":
    unittest.main()

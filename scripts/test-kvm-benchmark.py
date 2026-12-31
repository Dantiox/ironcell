#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Test the timing artifact contract with synthetic fixtures only (no KVM run)."""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest


SOURCE = Path(__file__).with_name("kvm-benchmark.py")
ROOT = SOURCE.parents[1]
spec = importlib.util.spec_from_file_location("benchmark", SOURCE)
benchmark = importlib.util.module_from_spec(spec)
spec.loader.exec_module(benchmark)

COMMIT = "a" * 40
RUN = "12345"
ATTEMPT = "2"
BASE = 12_345_678_900_000
FIXTURE_HOST = {
    "os_id": "ubuntu", "os_version": "24.04", "architecture": "x86_64",
    "kernel_release": "6.8.0-fixture", "logical_cpu_count": 4,
    "available_cpu_count": 2, "memory_total_bytes": 8 * 1024**3,
    "cpu_model": "Fixture CPU (not measured)",
    "virtualization": "workflow KVM device probe; bare-metal versus nested depth not measured",
}


def dummy_timings():
    start = end = BASE
    lines = []
    for case, _condition, _window, paired in benchmark.CASES:
        if paired is None:
            start = end + 100_000
        # All numbers are deliberately artificial test values, never uploaded.
        end = max(start, end) + 1_000_000
        lines.append(f"{case}\t{start}\t{end}")
    return lines


class BenchmarkArtifactTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.guest = self.directory / "guest"
        self.guest.mkdir()
        self.containerfile = self.directory / "Containerfile"
        self.containerfile.write_text(
            "ARG CH_VERSION=v55.0\n"
            "ARG CH_SHA256=" + "a" * 64 + "\n"
            "ARG CH_REMOTE_SHA256=" + "b" * 64 + "\n"
        )
        evidence = (
            f"schema=1\nsource_commit={COMMIT}\n"
            "guest_base=quay.io/fedora/fedora-minimal@sha256:" + "c" * 64 + "\n"
            "guest_base_original_tag=quay.io/fedora/fedora-minimal:45\n"
            "guest_arch=amd64\nkernel_release=ch-release-fixture\n"
            "kernel_sha256=" + "d" * 64 + "\n"
            "guestd_sha256=" + "e" * 64 + "\nrootfs_size_mib=768\n"
        ).encode()
        (self.guest / "GUEST-BUILD.txt").write_bytes(evidence)
        self.manifest = self.guest / "SHA256SUMS.txt"
        self.manifest.write_text(
            "d" * 64 + "  vmlinux\n" +
            "f" * 64 + "  rootfs.ext4\n" +
            hashlib.sha256(evidence).hexdigest() + "  GUEST-BUILD.txt\n" +
            "1" * 64 + "  GUEST-RPMS.txt\n"
        )
        self.timings = self.directory / "timings.txt"
        self.timings.write_text("\n".join(dummy_timings()) + "\n")
        self.output = self.directory / "report.json"
        self.ci = benchmark.expected_ci(COMMIT, RUN, ATTEMPT)
        self.artifacts = benchmark.guest_artifacts(self.guest, self.containerfile, COMMIT)

    def report(self):
        return benchmark.make_report(self.ci, self.artifacts, FIXTURE_HOST,
                                     benchmark.read_observations(self.timings))

    def verify_cli(self, *, source_commit=COMMIT, run_id=RUN, attempt=ATTEMPT, expected=0):
        proc = subprocess.run(
            [sys.executable, "-B", str(SOURCE), "verify",
             "--source-commit", source_commit, "--run-id", run_id,
             "--run-attempt", attempt, "--guest-dir", str(self.guest),
             "--containerfile", str(self.containerfile), "--report", str(self.output)],
            capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(proc.returncode, expected, proc.stderr)
        self.assertNotIn(str(self.directory), proc.stdout)
        self.assertNotIn(str(self.directory), proc.stderr)
        return proc

    def test_exact_bounded_contract_and_independent_cli_validation(self):
        report = self.report()
        observations = report["observations"]
        self.assertEqual(len(observations), 13)
        self.assertEqual(observations[0]["start_offset_ns"], 0)
        self.assertEqual(observations[1]["start_offset_ns"], 0)
        self.assertEqual(observations[0]["duration_ns"], 1_000_000)
        self.assertEqual(observations[1]["duration_ns"], 2_000_000)
        self.assertIsNone(report["acceptance_scope"]["latency_percentiles"])
        self.assertFalse(report["acceptance_scope"]["installed_node"])
        benchmark.write_report(self.output, report)
        raw = self.output.read_text()
        self.assertLess(len(raw.encode()), benchmark.REPORT_LIMIT)
        self.assertNotIn(str(BASE), raw)
        self.assertNotIn(str(self.directory), raw)
        self.assertNotIn("POSTGRES_PASSWORD", raw)
        self.assertNotIn("Bearer", raw)
        self.assertEqual(json.loads(raw), report)
        self.assertIn("13 fixed observations", self.verify_cli().stdout)
        self.verify_cli(run_id="999", expected=1)
        self.verify_cli(source_commit="1" * 40, expected=1)
        self.verify_cli(attempt="3", expected=1)

    def test_report_forbids_extra_claims_partial_or_wrong_types(self):
        for mutate in (
            lambda r: r.update(complete=False),
            lambda r: r.update(schema_version=True),
            lambda r: r.update(secret="should not be exposed"),
            lambda r: r["acceptance_scope"].update(latency_percentiles={"p95": 1}),
            lambda r: r["acceptance_scope"].update(installed_node=True),
            lambda r: r["acceptance_scope"].update(observations_per_case=True),
            lambda r: r["fixture_conditions"]["store"].update(prepull=0),
            lambda r: r["fixture_conditions"]["store"].update(requested_vcpus=True),
            lambda r: r["ci"].update(run_id="888"),
            lambda r: r["guest_build_evidence"].update(guest_rootfs_sha256="2" * 64),
            lambda r: r["host_environment"].update(hostname="private-host"),
            lambda r: r["host_environment"].update(cpu_model="bad\ninjected"),
            lambda r: r["host_environment"].update(os_id="fedora"),
            lambda r: r["observations"][0].update(duration_ns=True),
            lambda r: r["observations"][0].update(condition="pure_vmm_boot"),
            lambda r: r["observations"].pop(),
        ):
            with self.subTest(mutation=mutate):
                report = copy.deepcopy(self.report())
                mutate(report)
                self.output.write_text(json.dumps(report))
                self.verify_cli(expected=1)

    def test_timings_require_complete_ordered_positive_nonoverlapping_windows(self):
        baseline = dummy_timings()
        bad = [
            baseline[:-1],
            baseline + [baseline[-1]],
            [baseline[1], baseline[0], *baseline[2:]],
            [baseline[0], baseline[0], *baseline[2:]],
            ["stack_fresh_apply\t0\t0", *baseline[1:]],
            ["stack_fresh_apply\t123\t122", *baseline[1:]],
            ["stack_fresh_apply\t1\t" + str(benchmark.MAX_NS + 2), *baseline[1:]],
            [baseline[0], "stack_fresh_verified\t" + str(BASE + 100_001) + "\t" +
             str(BASE + 2_100_000), *baseline[2:]],
            [baseline[0], "stack_fresh_verified\t" + str(BASE + 100_000) + "\t" +
             str(BASE + 200_000), *baseline[2:]],
            [*baseline[:2], "db_existing_disk_start\t" + str(BASE + 100_000) + "\t" +
             str(BASE + 2_200_000), *baseline[3:]],
        ]
        for lines in bad:
            with self.subTest(lines=lines[:2]):
                self.timings.write_text("\n".join(lines) + "\n")
                with self.assertRaises(benchmark.InvalidReport):
                    benchmark.read_observations(self.timings)

    def test_input_size_duplicate_json_nonfinite_and_nonregular_rejected(self):
        self.output.write_bytes(b"{" + b"x" * benchmark.REPORT_LIMIT)
        self.verify_cli(expected=1)
        self.output.write_text('{"complete":true,"complete":false}')
        self.verify_cli(expected=1)
        self.output.write_text('{"duration_ns":NaN}')
        self.verify_cli(expected=1)
        self.output.unlink()
        (self.directory / "other.json").write_text(json.dumps(self.report()))
        self.output.symlink_to(self.directory / "other.json")
        self.verify_cli(expected=1)
        self.timings.write_bytes(b"x" * (benchmark.TIMING_LIMIT + 1))
        with self.assertRaises(benchmark.InvalidReport):
            benchmark.read_observations(self.timings)

    def test_guest_evidence_and_expected_pins_must_match(self):
        original = self.manifest.read_text()
        self.manifest.write_text(original + original.splitlines()[0] + "\n")
        with self.assertRaises(benchmark.InvalidReport):
            benchmark.guest_artifacts(self.guest, self.containerfile, COMMIT)
        self.manifest.write_text(original.replace("d" * 64, "9" * 64))
        with self.assertRaises(benchmark.InvalidReport):
            benchmark.guest_artifacts(self.guest, self.containerfile, COMMIT)
        self.manifest.write_text(original)
        self.containerfile.write_text("ARG CH_VERSION=v55.0\n")
        with self.assertRaises(benchmark.InvalidReport):
            benchmark.guest_artifacts(self.guest, self.containerfile, COMMIT)

    def test_output_is_new_and_writer_requires_disposable_ci(self):
        report = self.report()
        benchmark.write_report(self.output, report)
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o644)
        original = self.output.read_bytes()
        with self.assertRaises(FileExistsError):
            benchmark.write_report(self.output, report)
        self.assertEqual(self.output.read_bytes(), original)
        self.output.unlink()
        proc = subprocess.run(
            [sys.executable, "-B", str(SOURCE), "write", "--acceptance-passed",
             "--source-commit", COMMIT, "--run-id", RUN, "--run-attempt", ATTEMPT,
             "--guest-dir", str(self.guest), "--containerfile", str(self.containerfile),
             "--timings", str(self.timings), "--report", str(self.output)],
            env={**os.environ, "GITHUB_ACTIONS": "false"},
            capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("requires disposable GitHub Actions context", proc.stderr)
        self.assertFalse(self.output.exists())

    def test_shell_case_order_and_ci_success_only_contract(self):
        script = (ROOT / "scripts/kvm-test.sh").read_text()
        cases = re.findall(r"^benchmark_finish ([a-z0-9_]+) ", script, re.MULTILINE)
        self.assertEqual(cases, [entry[0] for entry in benchmark.CASES])
        self.assertIn("time.monotonic_ns()", script)
        self.assertLess(script.index('test ! -e /var/lib/ironcell'), script.index("benchmark_log="))
        self.assertLess(script.index("Store template left a stale DNAT rule"),
                        script.index("scripts/kvm-benchmark.py write --acceptance-passed"))
        subprocess.run(["bash", "-n", str(ROOT / "scripts/kvm-test.sh")], check=True)
        workflow = (ROOT / ".github/workflows/kvm.yml").read_text()
        # Normal runs remain bounded to 900s. Only explicit hosted dispatch
        # can extend the deadline for the separate app acceptance; complete
        # normal timing is written before that independently failing gate.
        self.assertIn("deadline=900", workflow)
        self.assertIn("deadline=1800", workflow)
        self.assertIn("github.event_name == 'workflow_dispatch' && inputs.stateful_candidate", workflow)
        self.assertLess(workflow.index('timeout "$deadline" bash scripts/kvm-test.sh'),
                        workflow.index("scripts/kvm-benchmark.py verify"))
        self.assertLess(script.index("scripts/kvm-benchmark.py write --acceptance-passed"),
                        script.index('scripts/kvm-uptime-kuma-candidate.py'))
        self.assertIn("steps.kvm.outcome == 'success' || steps.kvm.outcome == 'failure'", workflow)
        self.assertLess(workflow.index("scripts/kvm-benchmark.py verify"),
                        workflow.index("Upload complete KVM timing evidence"))
        upload = workflow.split("Upload complete KVM timing evidence", 1)[1].split(
            "Summarize verified behavior", 1)[0]
        self.assertIn("if-no-files-found: error", upload)
        self.assertIn("!cancelled() && steps.timing_evidence.outcome == 'success'", upload)
        self.assertNotIn("always()", upload)
        self.assertNotIn("continue-on-error", upload)


    def test_shell_timing_hooks_use_real_monotonic_clock_and_noop_when_disabled(self):
        script = (ROOT / "scripts/kvm-test.sh").read_text()
        # Execute only the two inert timing functions, never kvm-test.sh:
        # the latter creates namespaces, firewall rules and real VMs.
        start = script.index("benchmark_now() {")
        end = script.index("\nmkdir -p /etc/ironcell", start)
        hooks = script[start:end]
        log = self.directory / "real-clock-fixture.tsv"
        env = {**os.environ, "TIMING_FIXTURE_PATH": str(log)}
        body = """set -euo pipefail
""" + hooks + """
benchmark_log=""
disabled_started=$(benchmark_now)
benchmark_finish fixture "$disabled_started"
test ! -e "$TIMING_FIXTURE_PATH"
benchmark_log="$TIMING_FIXTURE_PATH"
actual_started=$(benchmark_now)
sleep 0.01
benchmark_finish fixture "$actual_started"
"""
        subprocess.run(["bash", "-c", body], env=env, check=True, timeout=5)
        label, started, ended = log.read_text().strip().split("\t")
        self.assertEqual(label, "fixture")
        self.assertGreaterEqual(int(ended) - int(started), 10_000_000)
        # This is a timing-function unit test, not a workload measurement.


    def test_fixture_metadata_matches_current_requested_workloads(self):
        stack = tomllib.loads((ROOT / "config/stack.example.toml").read_text())["containers"]
        declared = benchmark.CONDITIONS["stack"]
        self.assertEqual(len(stack), declared["workload_count"])
        self.assertEqual([entry["image"] for entry in stack], declared["requested_images"])
        self.assertEqual([entry["memory_mib"] for entry in stack], declared["requested_workload_memory_mib"])
        self.assertEqual([entry["placement"] for entry in stack], declared["requested_workload_placement"])
        self.assertEqual([entry.get("user") for entry in stack], declared["requested_workload_user"])
        self.assertEqual([entry.get("identity_policy") for entry in stack], declared["requested_identity_policy"])
        self.assertEqual([entry.get("volumes", []) for entry in stack], declared["requested_workload_volume_claims"])
        self.assertTrue(all("vcpus" not in entry for entry in stack))
        config = tomllib.loads((ROOT / "config/config.toml").read_text())["placement"]
        self.assertEqual(config["shared_memory_mib"], declared["shared_cell_memory_mib"])
        self.assertEqual(config["isolated_vcpus"], declared["default_isolated_cell_vcpus"])
        self.assertEqual(config["isolated_memory_mib"], declared["default_isolated_cell_memory_mib"])
        self.assertEqual(config["default_disk_gib"], declared["default_logical_disk_gib"])
        script = (ROOT / "scripts/kvm-test.sh").read_text()
        self.assertIn(f"shared_vcpus = {declared['shared_cell_vcpus']}", script)
        request = json.loads(re.search(r"^store_request='(.*)'$", script, re.MULTILINE)[1])
        store = benchmark.CONDITIONS["store"]
        self.assertEqual(request["image"], store["requested_image"])
        self.assertEqual(request["placement"], store["placement"])
        self.assertEqual(request["identity_policy"], store["identity_policy"])
        self.assertEqual(request["vcpus"], store["requested_vcpus"])
        self.assertEqual(request["memory_mib"], store["requested_memory_mib"])
        self.assertEqual(request["ports"][0]["host_port"], store["published_host_port"])
        self.assertEqual(request["ports"][0]["container_port"], store["guest_container_port"])
        self.assertEqual(len(request["cap_add"]), store["added_capabilities"])


if __name__ == "__main__":
    unittest.main()

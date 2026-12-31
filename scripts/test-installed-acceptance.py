#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Test the installed acceptance entry point without touching host services/network."""
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
from types import SimpleNamespace
import unittest

SOURCE = Path(__file__).with_name("installed-host-acceptance.py")
spec = importlib.util.spec_from_file_location("acceptance", SOURCE)
acceptance = importlib.util.module_from_spec(spec)
spec.loader.exec_module(acceptance)

DIGEST = "sha256:" + "a" * 64
IMAGE = "docker.io/library/busybox@sha256:" + "b" * 64
COMMIT = "c" * 40
ISO = "d" * 64
BASE = ["--target-kind", "nested-kvm", "--expected-booted-digest", DIGEST,
        "--expected-source-commit", COMMIT, "--iso-sha256", ISO]
WORKLOAD = BASE + ["--disposable-workload-check", "--workload-image", IMAGE]


class FakeHost:
    def __init__(self):
        self.commands = []
        self.requests = []
        self.kvm_calls = []
        self.cells = []
        self.containers = []
        self.ports = []
        self.namespaces = set()
        self.links = set()
        self.os_identity = b'NAME="IronCell OS"\nVARIANT_ID=ironcell\n'
        self.enforcing = b"1\n"
        self.booted = DIGEST
        self.external_interface = "icaccept"
        self.package_list = b"cloud-hypervisor\ncoreutils\n"
        self.diagnostics = True
        self.partial_deploy = False
        self.fail_network = False
        self.foreign_workload = False
        self.orphan_process = False
        self.marker = None

    def root_amd64(self): return True

    def read(self, path, limit=1024 * 1024):
        files = {
            "/usr/lib/os-release": self.os_identity,
            "/etc/ironcell/config.toml": f'[network]\nexternal_interface="{self.external_interface}"\n'.encode(),
            "/sys/fs/selinux/enforce": self.enforcing,
            acceptance.ASSETS + "/GUEST-RPMS.txt": b"podman\t0:1.0-1.x86_64\n",
            acceptance.ASSETS + "/GUEST-BUILD.txt": f"source_commit={COMMIT}\n".encode(),
            acceptance.REMAP_ASSETS + "/GUEST-RPMS.txt": b"podman\t0:1.0-1.x86_64\n",
            acceptance.REMAP_ASSETS + "/GUEST-BUILD.txt": f"source_commit={COMMIT}\n".encode(),
        }
        return files[path]

    def command(self, argv, **kwargs):
        argv = [str(x) for x in argv]
        self.commands.append(argv)
        def result(data=b"", code=0):
            if isinstance(data, (list, dict)): data = json.dumps(data).encode()
            return SimpleNamespace(stdout=data, returncode=code)
        if argv[:3] == ["bootc", "status", "--json"]:
            return result({"status": {"booted": {"image": {"imageDigest": self.booted}}}})
        if argv[0] == "systemctl": return result()
        if argv[0] == "rpm": return result(self.package_list)
        if argv[0] == "find": return result(b"cloud-hypervisor\nfoo\n")
        if argv[0] == "/usr/bin/cloud-hypervisor": return result(b"Cloud Hypervisor v55.0")
        if len(argv) > 1 and argv[1].endswith("verify-guest-assets.py"): return result()
        if argv[0] == "debugfs":
            name = {"ls -p /usr/bin": "podman", "ls -p /usr/local/bin": "ironcell-guestd"}.get(argv[2], "other")
            return result(f"/13/100755/0/0/{name}/1024/\n".encode())
        if argv[:4] == ["ip", "-j", "link", "show"]:
            return result([{"ifname": link} for link in self.links])
        if argv[:4] == ["ip", "-j", "route", "show"]: return result([])
        if argv[:4] == ["ip", "-j", "netns", "list"]:
            return result([{"name": name} for name in self.namespaces])
        if argv[:3] == ["ip", "netns", "add"]:
            self.namespaces.add(argv[3]); return result()
        if argv[:3] == ["ip", "netns", "delete"]:
            self.namespaces.remove(argv[3]); return result()
        if argv[:4] == ["ip", "link", "add", "name"]:
            self.links.add(argv[4]); return result()
        if argv[:3] == ["ip", "link", "delete"]:
            self.links.remove(argv[3]); return result()
        if argv[:3] == ["ip", "addr", "add"] and self.fail_network:
            raise acceptance.AcceptanceError("Injected network command failure.")
        if argv[:3] == ["ip", "netns", "exec"] and argv[4] == "curl":
            running = any(rule.get("active") for rule in self.ports)
            return result((self.marker + "\n").encode() if running else b"", 0 if running else 7)
        if argv[0] == "ip": return result()
        raise AssertionError("Unexpected command in mock: " + repr(argv))

    def kvm(self, create=False): self.kvm_calls.append(create)

    def prepare_token(self): pass

    def cli(self): return {"node_name": "private-node-name", "version": "0.1.0-beta.1"}

    def test_port_free(self, port): assert port == 18080

    def path_exists(self, path):
        return any(cell["name"] in path and
                   (not path.endswith(".sock") or cell["state"] == "running")
                   for cell in self.cells)

    def process_alive(self, pid, identity):
        return self.orphan_process or any(cell.get("pid") == pid for cell in self.cells)

    def api(self, path, *, method="GET", body=None, expected=200, auth=True):
        self.requests.append((method, path, body))
        if path == "/v1/status":
            if not auth:
                assert expected == 401
                return None
            return self.cli()
        if path == "/v1/diagnostics":
            return {"ready_for_workloads": self.diagnostics, "checks": [{"id": "kvm", "status": "pass"}]}
        if method == "GET":
            return {"/v1/cells": self.cells, "/v1/containers": self.containers,
                    "/v1/ports": self.ports}[path][:]
        if method == "POST" and path == "/v1/containers":
            name = body["name"]
            cell = "iso-" + name
            assert body["image"] == IMAGE and body["placement"] == "isolated"
            self.marker = body["command"][-1]
            self.cells.append({"name": cell, "kind": "isolated", "state": "running", "pid": 42,
                               "process_identity": {"boot_id": "test", "start_ticks": 1}})
            self.links.add("irtap-" + hashlib.sha256(cell.encode()).hexdigest()[:8])
            self.containers.append({"name": name, "cell_name": cell, "state": "running", "image": IMAGE})
            self.ports.append({"host_port": 18080, "cell_name": cell, "container_name": name, "active": True})
            if self.foreign_workload:
                self.containers.append({"name": "unrelated", "cell_name": cell, "state": "running"})
            if self.partial_deploy:
                raise acceptance.AcceptanceError("Injected deploy failure after resource creation.")
            return self.containers[0]
        if method == "POST" and path.endswith("/stop"):
            name = path.split("/")[-2]
            if path.startswith("/v1/containers"):
                item = next(c for c in self.containers if c["name"] == name)
                item["state"] = "stopped"
                for rule in self.ports: rule["active"] = False
                return item
            cell = next(c for c in self.cells if c["name"] == name)
            cell.update(state="stopped", pid=None, process_identity=None)
            self.links.discard("irtap-" + hashlib.sha256(name.encode()).hexdigest()[:8])
            for item in self.containers: item["state"] = "stopped"
            for rule in self.ports: rule["active"] = False
            return cell
        if method == "DELETE":
            name = path.split("/")[-1]
            if path.startswith("/v1/containers"):
                self.containers = [item for item in self.containers if item["name"] != name]
                self.ports = [rule for rule in self.ports if rule["container_name"] != name]
            else:
                self.cells = [cell for cell in self.cells if cell["name"] != name]
                self.containers = [item for item in self.containers if item["cell_name"] != name]
                self.ports = [rule for rule in self.ports if rule["cell_name"] != name]
            return {"deleted": name}
        raise AssertionError("Unexpected API call: " + path)


def entry_point(args, host):
    output = io.StringIO()
    result = acceptance.main(args, host=host, output=output)
    return result, json.loads(output.getvalue())


class AcceptanceTests(unittest.TestCase):
    def assert_no_mutations(self, host):
        self.assertTrue(all(method == "GET" for method, _, _ in host.requests))
        self.assertFalse(any(cmd[:3] in (["ip", "netns", "add"], ["ip", "link", "add"])
                             for cmd in host.commands))
        self.assertNotIn(True, host.kvm_calls)

    def test_both_production_guest_bundles_required_and_source_matches(self):
        host = FakeHost()
        self.assertEqual(acceptance.guest_evidence(host, COMMIT), COMMIT)
        checks = [cmd for cmd in host.commands if len(cmd) > 1 and cmd[1].endswith("verify-guest-assets.py")]
        self.assertEqual([cmd[2:5] for cmd in checks], [
            [acceptance.ASSETS, "--production-variant", "standard"],
            [acceptance.REMAP_ASSETS, "--production-variant", "workload_root_remap_v1"],
        ])
        class DifferentRevision(FakeHost):
            def read(self, path, limit=1024 * 1024):
                if path == acceptance.REMAP_ASSETS + "/GUEST-BUILD.txt":
                    return b"source_commit=" + b"b"*40 + b"\n"
                return super().read(path, limit)
        with self.assertRaises(acceptance.AcceptanceError):
            acceptance.guest_evidence(DifferentRevision(), None)

    def test_read_only_preflight_scope(self):
        host = FakeHost()
        result, report = entry_point(BASE, host)
        self.assertEqual(result, 0, report)
        self.assertEqual(report["scope"], "installed-host-preflight")
        self.assertFalse(report["installed_workload_verified"])
        self.assertEqual(report["observed_booted_image_digest"], DIGEST)
        self.assertEqual(report["observed_guest_source_commit"], COMMIT)
        self.assertNotIn("private-node-name", json.dumps(report))
        self.assert_no_mutations(host)
        self.assertEqual(host.kvm_calls, [False])

    def test_wrong_os_image_or_selinux_fail_before_mutation(self):
        for field, value in (("os_identity", b"NAME=NotIronCell\n"),
                             ("booted", "sha256:" + "f" * 64),
                             ("enforcing", b"0\n"),
                             ("package_list", b"qemu-img\n"),
                             ("diagnostics", False)):
            with self.subTest(field=field):
                host = FakeHost()
                setattr(host, field, value)
                code, report = entry_point(WORKLOAD, host)
                self.assertEqual(code, 1, report)
                self.assertFalse(report["installed_workload_verified"])
                self.assert_no_mutations(host)

    def test_fixture_refuses_nonempty_inventory_and_unrestricted_publication(self):
        host = FakeHost()
        host.cells = [{"name": "existing"}]
        code, report = entry_point(WORKLOAD, host)
        self.assertEqual(code, 1, report)
        self.assert_no_mutations(host)
        self.assertEqual(host.cells, [{"name": "existing"}])
        host = FakeHost()
        host.external_interface = ""
        code, report = entry_point(WORKLOAD, host)
        self.assertEqual(code, 1, report)
        self.assert_no_mutations(host)

    def test_disposable_lifecycle_and_cleanup(self):
        host = FakeHost()
        code, report = entry_point(WORKLOAD, host)
        self.assertEqual(code, 0, report)
        self.assertTrue(report["installed_workload_verified"])
        self.assertEqual(host.kvm_calls, [False, True])
        self.assertEqual((host.cells, host.containers, host.ports), ([], [], []))
        self.assertEqual((host.links, host.namespaces), (set(), set()))
        checks = {item["id"]: item["status"] for item in report["checks"]}
        self.assertEqual(checks["published_service"], "pass")
        self.assertEqual(checks["stop_delete"], "pass")
        self.assertEqual(checks["fixture_cleanup"], "pass")
        self.assertEqual(sum(method == "DELETE" for method, _, _ in host.requests), 2)
        self.assertEqual(report["fixture"]["workload_image"], IMAGE)
        # Exact response marker is used only to probe and is not reported.
        self.assertNotIn(host.marker, json.dumps(report))

    def test_partial_deploy_error_still_cleans_own_resources(self):
        host = FakeHost()
        host.partial_deploy = True
        code, report = entry_point(WORKLOAD, host)
        self.assertEqual(code, 1, report)
        self.assertFalse(report["installed_workload_verified"])
        self.assertEqual((host.cells, host.containers, host.ports), ([], [], []))
        self.assertEqual((host.links, host.namespaces), (set(), set()))
        self.assertEqual(report["checks"][-1]["id"], "fixture_cleanup")
        self.assertEqual(report["checks"][-1]["status"], "pass")

    def test_network_setup_failure_removes_only_generated_interface_and_namespace(self):
        host = FakeHost()
        host.fail_network = True
        code, report = entry_point(WORKLOAD, host)
        self.assertEqual(code, 1, report)
        self.assertEqual((host.links, host.namespaces), (set(), set()))
        self.assertTrue(all(method == "GET" for method, _, _ in host.requests))

    def test_unrelated_cell_occupant_is_never_deleted(self):
        host = FakeHost()
        host.foreign_workload = True
        code, report = entry_point(WORKLOAD, host)
        self.assertEqual(code, 1, report)
        self.assertIn("unrelated", [item["name"] for item in host.containers])
        self.assertFalse(any(method == "DELETE" for method, _, _ in host.requests))
        self.assertEqual(report["checks"][-1]["status"], "fail")
        self.assertNotIn(acceptance.TEST_IFACE, host.links)
        self.assertEqual(host.namespaces, set())

    def test_orphan_process_is_not_a_pass_and_is_not_signaled(self):
        host = FakeHost()
        host.orphan_process = True
        code, report = entry_point(WORKLOAD, host)
        self.assertEqual(code, 1, report)
        self.assertFalse(report["installed_workload_verified"])
        self.assertFalse(any(cmd[0] in ("kill", "killall") for cmd in host.commands))

    def test_digest_pinning_and_opt_in_are_required(self):
        for args in (BASE + ["--workload-image", IMAGE],
                     BASE + ["--disposable-workload-check", "--workload-image", "docker.io/library/busybox:latest"],
                     BASE + ["--disposable-workload-check"]):
            with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    acceptance.parse_args(args)

    @unittest.skipUnless(shutil.which("mkfs.ext4") and shutil.which("debugfs"), "requires e2fsprogs")
    def test_real_ext4_executable_gate_rejects_qemu_without_mount(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            root = path / "root"
            for directory in ("usr/bin", "usr/sbin", "usr/local/bin", "usr/local/sbin", "usr/libexec"):
                (root / directory).mkdir(parents=True, exist_ok=True)
            (root / "usr/bin/podman").touch()
            (root / "usr/local/bin/ironcell-guestd").touch()
            image = path / "guest.ext4"
            def build():
                with image.open("wb") as stream: stream.truncate(8 * 1024 * 1024)
                subprocess.run(["mkfs.ext4", "-q", "-F", "-d", str(root), str(image)],
                               check=True, capture_output=True)
            build()
            acceptance.guest_binary_gate(acceptance.Host(), str(image))
            (root / "usr/bin/qemu-img").touch()
            build()
            with self.assertRaises(acceptance.AcceptanceError):
                acceptance.guest_binary_gate(acceptance.Host(), str(image))


if __name__ == "__main__":
    unittest.main()

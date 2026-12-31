#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Acceptance evidence on a booted IronCell node; read-only unless explicitly opted in.

Run only on the chosen installed test system. Never install, reboot, upgrade,
change host firewall policy or alter an existing workload from this script.
"""
import argparse
import datetime
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shlex
import signal
import socket
import stat
import subprocess
import sys
import time
import tomllib

SOCKET = "/run/ironcell/api.sock"
STATE_DIR = "/var/lib/ironcell"
ASSETS = "/usr/share/ironcell/guest"
REMAP_ASSETS = "/usr/share/ironcell/guest-remap-v1"
CONFIG = "/etc/ironcell/config.toml"
TEST_IFACE = "icaccept"
PEER_IFACE = "icpeer"
TEST_NET = "192.0.2.0/30"
HOST_IP = "192.0.2.1"
PEER_IP = "192.0.2.2"
SAFE_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"}
MAX_RESPONSE = 4 * 1024 * 1024
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
ISO_SHA = re.compile(r"[0-9a-f]{64}")
SOURCE_COMMIT = re.compile(r"[0-9a-f]{40}")
BUSYBOX_IMAGE = re.compile(r"docker\.io/library/busybox@sha256:[0-9a-f]{64}")
FORBIDDEN = re.compile(r"^(qemu($|[-_.])|libvirt-daemon-driver-qemu($|[-_.]))", re.I)


class AcceptanceError(Exception):
    """A fixed, safe diagnostic suitable for evidence; never raw command output."""


def require(condition, summary):
    if not condition:
        raise AcceptanceError(summary)


def decode_json(data):
    try:
        return json.loads(data)
    except (ValueError, UnicodeError) as error:
        raise AcceptanceError("A command or API returned invalid JSON.") from error


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


class Evidence:
    def __init__(self, args):
        self.report = {
            "schema": 1,
            "scope": "installed-host-workload" if args.disposable_workload_check else "installed-host-preflight",
            "started_at": utc_now(),
            "declared_target_kind": args.target_kind,
            "declared_verified_iso_sha256": args.iso_sha256,
            "expected_booted_image_digest": args.expected_booted_digest,
            "observed_booted_image_digest": None,
            "observed_guest_source_commit": None,
            "installed_workload_verified": False,
            "checks": [],
        }

    def check(self, key, summary, fn):
        try:
            result = fn()
        except AcceptanceError as error:
            self.report["checks"].append({"id": key, "status": "fail", "summary": str(error)})
            raise
        except Exception:
            self.report["checks"].append({
                "id": key, "status": "fail",
                "summary": "The check could not complete; inspect the local test node.",
            })
            raise AcceptanceError("A required check could not complete.") from None
        self.report["checks"].append({"id": key, "status": "pass", "summary": summary})
        return result

    def skip(self, key, summary):
        self.report["checks"].append({"id": key, "status": "skip", "summary": summary})

    def finish(self, passed):
        self.report["completed_at"] = utc_now()
        self.report["passed"] = bool(passed)
        return self.report


class UnixConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(SOCKET)


class Host:
    """Real local node operations. Tests inject an in-memory implementation."""

    def __init__(self):
        self.token = None

    def root_amd64(self):
        return os.geteuid() == 0 and platform.machine() == "x86_64"

    def read(self, path, limit=1024 * 1024):
        with open(path, "rb") as stream:
            data = stream.read(limit + 1)
        require(len(data) <= limit, "A required local metadata file is unexpectedly large.")
        return data

    def command(self, argv, *, timeout=60, allowed=(0,), extra_env=None):
        try:
            result = subprocess.run(
                [str(arg) for arg in argv],
                stdin=subprocess.DEVNULL, capture_output=True, check=False,
                timeout=timeout, env={**SAFE_ENV, **(extra_env or {})},
            )
        except (OSError, subprocess.SubprocessError) as error:
            raise AcceptanceError("A required local command failed to execute or timed out.") from error
        require(result.returncode in allowed, "A required local command returned an error.")
        require(len(result.stdout) <= MAX_RESPONSE, "A required local command returned excessive output.")
        return result

    def kvm(self, create=False):
        fd = os.open("/dev/kvm", os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            require(stat.S_ISCHR(os.fstat(fd).st_mode), "KVM is not a character device.")
            require(fcntl.ioctl(fd, 0xAE00) == 12, "Unexpected KVM API version.")
            if create:
                vm_fd = fcntl.ioctl(fd, 0xAE01, 0)
                os.close(vm_fd)
        finally:
            os.close(fd)

    def prepare_token(self):
        token = os.environ.get("IRONCELL_TOKEN")
        if token is None:
            fd = os.open("/etc/ironcell/auth/bootstrap-token",
                         os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
                        and info.st_mode & 0o077 == 0,
                        "Bootstrap credential file is not a private regular root-owned file.")
                token = stream.read(1025).decode("ascii").strip()
        require(isinstance(token, str) and 1 <= len(token) <= 1024
                and all(0x21 <= ord(c) <= 0x7e for c in token), "Invalid local acceptance credential.")
        self.token = token

    def api(self, path, *, method="GET", body=None, expected=200, auth=True):
        headers = {"Accept": "application/json"}
        if auth:
            require(self.token is not None, "A valid local acceptance credential is required.")
            headers["Authorization"] = "Bearer " + self.token
        payload = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            payload = json.dumps(body).encode()
        conn = UnixConnection("localhost", timeout=300)
        try:
            conn.request(method, path, payload, headers)
            response = conn.getresponse()
            raw = response.read(MAX_RESPONSE + 1)
            require(len(raw) <= MAX_RESPONSE, "Management API response exceeded the evidence bound.")
            require(response.status == expected, f"Management API returned HTTP {response.status}; expected {expected}.")
            # Deliberately do not retain/error-print any untrusted response.
            return decode_json(raw) if raw and expected < 400 else None
        except (OSError, http.client.HTTPException) as error:
            raise AcceptanceError("The local management API could not complete a request.") from error
        finally:
            conn.close()

    def cli(self):
        require(self.token is not None, "A valid local acceptance credential is required.")
        return decode_json(self.command(
            ["ironcellctl", "--json", "--api-url", "unix://" + SOCKET, "status"],
            extra_env={"IRONCELL_TOKEN": self.token},
        ).stdout)

    def test_port_free(self, port):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("0.0.0.0", port))

    def path_exists(self, path):
        return os.path.lexists(path)

    def process_alive(self, pid, identity):
        require(isinstance(pid, int) and not isinstance(pid, bool) and pid > 0
                and isinstance(identity, dict) and isinstance(identity.get("start_ticks"), int)
                and isinstance(identity.get("boot_id"), str), "Unexpected recorded VMM process identity.")
        try:
            raw = self.read(f"/proc/{pid}/stat", 65536).decode("utf-8")
        except FileNotFoundError:
            return False
        # The command name may contain spaces and parentheses. The fields
        # after its final right parenthesis begin at proc(5) field 3.
        fields = raw.rsplit(")", 1)[-1].split()
        require(len(fields) > 19 and fields[19].isdigit(), "Could not verify the recorded VMM process identity.")
        boot_id = self.read("/proc/sys/kernel/random/boot_id", 128).decode("ascii").strip()
        return boot_id == identity["boot_id"] and int(fields[19]) == identity["start_ticks"]


def read_os_release(host):
    data = {}
    for line in host.read("/usr/lib/os-release").decode("utf-8").splitlines():
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        parsed = shlex.split(value)
        if len(parsed) == 1:
            data[key] = parsed[0]
    require(data.get("NAME") == "IronCell OS" and data.get("VARIANT_ID") == "ironcell",
            "Not the installed IronCell operating system; refusing to run acceptance.")


def booted_digest(host, expected):
    status = decode_json(host.command(["bootc", "status", "--json"]).stdout)
    try:
        booted = status["status"]["booted"]
        digest = booted["image"]["imageDigest"]
    except (KeyError, TypeError):
        raise AcceptanceError("bootc did not report a booted image digest.") from None
    require(isinstance(digest, str) and DIGEST.fullmatch(digest),
            "bootc did not report a valid booted image digest.")
    require(digest == expected, "The installed booted image digest does not match the independently expected digest.")
    return digest


def config_for(host):
    """Acceptance is targeted at the standard installed file/socket layout."""
    config = tomllib.loads(host.read(CONFIG).decode("utf-8"))
    api = config.get("api", {})
    auth = config.get("auth", {})
    runtime = config.get("runtime", {})
    require(all(isinstance(section, dict) for section in (api, auth, runtime, config.get("network", {}))),
            "Installed configuration has an unexpected section shape.")
    require(config.get("state_dir", STATE_DIR) == STATE_DIR
            and api.get("unix_socket", SOCKET) == SOCKET
            and runtime.get("guest_kernel", ASSETS + "/vmlinux") == ASSETS + "/vmlinux"
            and runtime.get("guest_rootfs", ASSETS + "/rootfs.ext4") == ASSETS + "/rootfs.ext4"
            and runtime.get("run_dir", "/run/ironcell/vms") == "/run/ironcell/vms"
            and auth.get("trust_unix_socket", False) is False,
            "Acceptance requires the standard installed paths and authenticated local Unix API.")
    return config


def verify_services(host):
    for unit in ("ironcell-network.service", "ironcelld.service"):
        host.command(["systemctl", "is-active", "--quiet", unit])
    failed = host.command(["systemctl", "--failed", "--no-legend", "--plain", "--no-pager"]).stdout
    require(not failed.strip(), "The installed system reports failed systemd units.")


def qemu_absent(names):
    require(not any(FORBIDDEN.search(name) for name in names),
            "A forbidden QEMU package or binary was detected.")


def host_qemu_gate(host):
    packages = host.command(["rpm", "-qa", "--qf", "%{NAME}\\n"]).stdout.decode("utf-8").splitlines()
    require(bool(packages), "Host RPM package inventory was unavailable.")
    qemu_absent(packages)
    # Use a fixed command with fixed system paths; do not emit its raw listing.
    names = host.command(["find", "-L", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/libexec",
                          "-maxdepth", "1", "-printf", "%f\\n"]).stdout.decode("utf-8").splitlines()
    require("cloud-hypervisor" in names, "Host executable inventory did not contain Cloud Hypervisor.")
    qemu_absent(names)
    host.command(["/usr/bin/cloud-hypervisor", "--version"])


def ext4_names(host, image, directory):
    result = host.command(["debugfs", "-R", "ls -p " + directory, image])
    names = []
    for line in result.stdout.decode("utf-8").splitlines():
        # debugfs ls -p emits /inode/mode/uid/gid/name/size/ records.
        parts = line.split("/")
        if len(parts) >= 8 and parts[0] == "":
            names.append(parts[5])
    return names


def guest_binary_gate(host, image):
    bins = ext4_names(host, image, "/usr/bin")
    local = ext4_names(host, image, "/usr/local/bin")
    require("podman" in bins and "ironcell-guestd" in local,
            "Guest executable directory could not be verified in the ext4 image.")
    qemu_absent(bins + local + ext4_names(host, image, "/usr/sbin")
                + ext4_names(host, image, "/usr/local/sbin") + ext4_names(host, image, "/usr/libexec"))


def guest_evidence(host, expected_source):
    verifier = Path(__file__).with_name("verify-guest-assets.py")
    observed = []
    for assets, variant in ((ASSETS, "standard"), (REMAP_ASSETS, "workload_root_remap_v1")):
        command = [sys.executable, verifier, assets, "--production-variant", variant]
        if expected_source:
            command += ["--expected-source", expected_source]
        host.command(command, timeout=180)
        packages = host.read(assets + "/GUEST-RPMS.txt").decode("utf-8").splitlines()
        require(bool(packages), "Guest RPM package evidence is empty.")
        qemu_absent([line.split("\t", 1)[0] for line in packages])
        records = host.read(assets + "/GUEST-BUILD.txt", 65536).decode("utf-8").splitlines()
        sources = [line.split("=", 1)[1] for line in records if line.startswith("source_commit=")]
        require(len(sources) == 1 and SOURCE_COMMIT.fullmatch(sources[0]),
                "Guest build evidence did not include a valid source commit.")
        if expected_source:
            require(sources[0] == expected_source, "Guest source commit does not match the independently expected revision.")
        guest_binary_gate(host, assets + "/rootfs.ext4")
        observed.append(sources[0])
    require(observed[0] == observed[1], "Production guest bundles have different source commits.")
    return observed[0]


def verify_auth(host):
    host.prepare_token()
    host.api("/v1/status", auth=False, expected=401)
    status = host.api("/v1/status")
    cli_status = host.cli()
    require(isinstance(status, dict) and isinstance(cli_status, dict)
            and isinstance(status.get("node_name"), str)
            and status.get("node_name") == cli_status.get("node_name")
            and isinstance(status.get("version"), str) and status.get("version") == cli_status.get("version"),
            "Authenticated local CLI and API did not report the same node/version.")


def verify_diagnostics(host):
    data = host.api("/v1/diagnostics")
    require(isinstance(data, dict) and data.get("ready_for_workloads") is True
            and isinstance(data.get("checks"), list) and bool(data["checks"]),
            "The authenticated API did not report workload readiness.")


def inventory(host):
    items = tuple(host.api(path) for path in ("/v1/cells", "/v1/containers", "/v1/ports"))
    require(all(isinstance(part, list) and all(isinstance(item, dict) for item in part)
                for part in items), "Management inventory did not have the expected list shape.")
    return items


def verify_empty(host):
    require(all(not items for items in inventory(host)),
            "The node has existing cells, containers, or forwarding rules; refusing the disposable workload check.")


def verify_fixture_profile(host, config, port):
    network = config.get("network", {})
    api = config.get("api", {})
    require(network.get("external_interface", "") == TEST_IFACE
            and network.get("auto_port_forward", True) is True
            and api.get("listen_tcp", False) is False,
            "Disposable workload check requires publication restricted to the dedicated icaccept test interface, automatic forwarding, and HTTPS disabled.")
    verify_empty(host)
    links = decode_json(host.command(["ip", "-j", "link", "show"]).stdout)
    require(isinstance(links, list) and all(isinstance(link, dict) for link in links)
            and not any(link.get("ifname") == TEST_IFACE for link in links),
            "The reserved acceptance network interface is already in use.")
    routes = decode_json(host.command(["ip", "-j", "route", "show", "exact", TEST_NET]).stdout)
    require(routes == [], "The reserved acceptance peer network route is already in use.")
    host.test_port_free(port)


class Fixture:
    """Owns only generated resources; never deletes pre-existing inventory."""

    def __init__(self, host, port, image):
        self.host = host
        self.port = port
        self.image = image
        self.run_id = secrets.token_hex(6)
        self.container = "ic-accept-" + self.run_id
        self.cell = "iso-" + self.container
        self.namespace = "ic-accept-" + self.run_id
        self.marker = "ironcell-acceptance-" + self.run_id
        self.namespace_created = False
        self.link_created = False
        self.deploy_attempted = False
        self.process = None

    def verify_resources_gone(self):
        tap = "irtap-" + hashlib.sha256(self.cell.encode("ascii")).hexdigest()[:8]
        links = decode_json(self.host.command(["ip", "-j", "link", "show"]).stdout)
        require(isinstance(links, list) and all(isinstance(item, dict) for item in links)
                and not any(item.get("ifname") == tap for item in links)
                and not self.host.path_exists(f"{STATE_DIR}/vms/{self.cell}")
                and not self.host.path_exists(f"/run/ironcell/vms/{self.cell}.sock"),
                "Generated cell disk, socket or TAP still exists; refusing an acceptance pass.")
        if self.process is not None:
            require(not self.host.process_alive(*self.process),
                    "The recorded VMM process identity still exists after cleanup.")

    def network_up(self):
        host = self.host
        namespaces = decode_json(host.command(["ip", "-j", "netns", "list"]).stdout)
        require(isinstance(namespaces, list)
                and all(isinstance(item, dict) for item in namespaces)
                and not any(item.get("name") == self.namespace for item in namespaces),
                "Generated test network namespace already exists.")
        host.command(["ip", "netns", "add", self.namespace])
        self.namespace_created = True
        host.command(["ip", "link", "add", "name", TEST_IFACE, "type", "veth",
                      "peer", "name", PEER_IFACE, "netns", self.namespace])
        self.link_created = True
        host.command(["ip", "addr", "add", HOST_IP + "/30", "dev", TEST_IFACE])
        host.command(["ip", "link", "set", TEST_IFACE, "up"])
        host.command(["ip", "netns", "exec", self.namespace, "ip", "link", "set", "lo", "up"])
        host.command(["ip", "netns", "exec", self.namespace, "ip", "addr", "add", PEER_IP + "/30", "dev", PEER_IFACE])
        host.command(["ip", "netns", "exec", self.namespace, "ip", "link", "set", PEER_IFACE, "up"])

    def probe(self, expect_running):
        for attempt in range(15 if expect_running else 1):
            result = self.host.command(
                ["ip", "netns", "exec", self.namespace, "curl", "--silent", "--show-error",
                 "--noproxy", "*", "--connect-timeout", "2", "--max-time", "3",
                 "--max-filesize", "1024", f"http://{HOST_IP}:{self.port}/"],
                timeout=5, allowed=(0, 7, 28),
            )
            if expect_running and result.returncode == 0 and result.stdout.strip() == self.marker.encode():
                return
            if not expect_running and result.returncode in (7, 28):
                return
            if expect_running and attempt < 14:
                time.sleep(1)
        raise AcceptanceError("The isolated test peer did not observe the expected published service state.")

    def deploy(self):
        # Recheck empty inventory immediately before the only workload creation.
        verify_empty(self.host)
        self.verify_resources_gone()
        self.deploy_attempted = True
        result = self.host.api("/v1/containers", method="POST", expected=201, body={
            "name": self.container,
            "image": self.image,
            "placement": "isolated",
            "memory_mib": 128,
            "ports": [{"host_port": self.port, "container_port": 8080, "protocol": "tcp"}],
            "command": ["/bin/sh", "-ec",
                        "mkdir -p /tmp/ironcell-acceptance; printf '%s\\n' \"$1\" > /tmp/ironcell-acceptance/index.html; exec /bin/busybox httpd -f -p 8080 -h /tmp/ironcell-acceptance",
                        "ironcell-acceptance", self.marker],
        })
        require(isinstance(result, dict) and result.get("name") == self.container
                and result.get("cell_name") == self.cell and result.get("state") == "running",
                "The deployed workload was not reported running in its expected dedicated cell.")
        cells, containers, ports = inventory(self.host)
        require(len(cells) == 1 and cells[0].get("name") == self.cell
                and cells[0].get("kind") == "isolated" and cells[0].get("state") == "running"
                and isinstance(cells[0].get("pid"), int) and cells[0]["pid"] > 0
                and isinstance(cells[0].get("process_identity"), dict)
                and len(containers) == 1 and containers[0].get("name") == self.container
                and containers[0].get("image") == self.image and containers[0].get("state") == "running"
                and len(ports) == 1 and ports[0].get("host_port") == self.port
                and ports[0].get("container_name") == self.container
                and ports[0].get("cell_name") == self.cell and ports[0].get("active") is True,
                "The daemon did not report exactly the expected live microVM, workload and active publication.")
        self.process = (cells[0]["pid"], cells[0]["process_identity"])

    def stop_and_delete(self):
        host = self.host
        host.api(f"/v1/containers/{self.container}/stop", method="POST")
        cells, containers, ports = inventory(host)
        require(len(containers) == 1 and containers[0].get("name") == self.container
                and containers[0].get("state") == "stopped"
                and all(rule.get("active") is False for rule in ports),
                "Container stop did not leave the test workload and publication inactive.")
        self.probe(False)
        host.api(f"/v1/containers/{self.container}", method="DELETE")
        host.api(f"/v1/cells/{self.cell}/stop", method="POST")
        cells, containers, ports = inventory(host)
        require(len(cells) == 1 and cells[0].get("name") == self.cell
                and cells[0].get("state") == "stopped" and cells[0].get("pid") is None
                and cells[0].get("process_identity") is None and not containers and not ports,
                "The test cell did not reach a verified stopped inventory state.")
        # Inspect the actual test cell disk only after the daemon reports it
        # stopped. No mount, no alteration of guest storage or host packages.
        guest_binary_gate(host, f"{STATE_DIR}/vms/{self.cell}/rootfs.ext4")
        host.api(f"/v1/cells/{self.cell}", method="DELETE")
        verify_empty(host)
        self.verify_resources_gone()
        self.probe(False)

    def cleanup(self):
        host = self.host
        failures = []
        if self.deploy_attempted:
            try:
                cells, containers, _ = inventory(host)
                matching = [cell for cell in cells if cell.get("name") == self.cell]
                owned_container = [item for item in containers if item.get("name") == self.container]
                # Refuse to touch the generated cell if another workload was
                # assigned to it or the named workload belongs to another cell.
                require(not any(item.get("cell_name") == self.cell and item.get("name") != self.container
                                for item in containers)
                        and not any(item.get("cell_name") != self.cell for item in owned_container),
                        "Unexpected workload ownership; refusing automatic cleanup.")
                require(len(matching) <= 1, "Duplicate generated cell identity; refusing automatic cleanup.")
                if matching:
                    cell = matching[0]
                    if self.process is None and isinstance(cell.get("pid"), int) and isinstance(cell.get("process_identity"), dict):
                        self.process = (cell["pid"], cell["process_identity"])
                    if cell.get("state") != "stopped" or cell.get("pid") is not None:
                        host.api(f"/v1/cells/{self.cell}/stop", method="POST")
                    cells, containers, _ = inventory(host)
                    cell = next((item for item in cells if item.get("name") == self.cell), None)
                    require(cell is not None and cell.get("state") == "stopped"
                            and cell.get("pid") is None and cell.get("process_identity") is None
                            and not any(item.get("cell_name") == self.cell and item.get("name") != self.container
                                        for item in containers),
                            "The generated cell could not be verified stopped for safe cleanup.")
                    host.api(f"/v1/cells/{self.cell}", method="DELETE")
                verify_empty(host)
                self.verify_resources_gone()
            except Exception:
                failures.append("The generated cell/workload could not be fully cleaned via the API.")
        else:
            try:
                verify_empty(host)
            except Exception:
                failures.append("Inventory changed during the disposable acceptance check.")
        if self.link_created:
            try:
                host.command(["ip", "link", "delete", TEST_IFACE])
                links = decode_json(host.command(["ip", "-j", "link", "show"]).stdout)
                require(isinstance(links, list) and all(isinstance(link, dict) for link in links)
                        and not any(link.get("ifname") == TEST_IFACE for link in links),
                        "Dedicated test interface still exists.")
            except Exception:
                failures.append("The dedicated test interface could not be verified removed.")
        if self.namespace_created:
            try:
                host.command(["ip", "netns", "delete", self.namespace])
                namespaces = decode_json(host.command(["ip", "-j", "netns", "list"]).stdout)
                require(isinstance(namespaces, list) and all(isinstance(item, dict) for item in namespaces)
                        and not any(item.get("name") == self.namespace for item in namespaces),
                        "Dedicated test namespace still exists.")
            except Exception:
                failures.append("The dedicated test namespace could not be verified removed.")
        require(not failures, " ".join(failures))


def run_acceptance(args, host):
    evidence = Evidence(args)
    check = evidence.check
    report = evidence.report
    fixture = None
    passed = False
    workload_completed = False
    try:
        check("root_amd64", "Root on amd64 target.", lambda: require(host.root_amd64(), "Acceptance requires root on an amd64 target."))
        check("installed_identity", "Installed IronCell OS identity confirmed.", lambda: read_os_release(host))
        report["observed_booted_image_digest"] = check(
            "booted_image", "Bootc booted digest matched the expected image.", lambda: booted_digest(host, args.expected_booted_digest))
        config = check("installed_configuration", "Canonical installed paths and authenticated Unix API configured.", lambda: config_for(host))
        check("systemd", "Required units active and no failed units reported.", lambda: verify_services(host))
        check("selinux", "SELinux enforcing indicator confirmed.", lambda: require(host.read("/sys/fs/selinux/enforce", 8).strip() == b"1", "SELinux is not confirmed enforcing."))
        check("kvm_api", "KVM API version 12 queried without creating a VM.", lambda: host.kvm())
        check("host_qemu_gate", "Host RPM and standard executable inventories passed the QEMU-free gate.", lambda: host_qemu_gate(host))
        report["observed_guest_source_commit"] = check(
            "guest_assets", "Installed guest asset checksums, package evidence and base ext4 executable inventory passed.",
            lambda: guest_evidence(host, args.expected_source_commit))
        check("api_cli_auth", "Local API rejected no credential; authenticated CLI and API agreed on node/version.", lambda: verify_auth(host))
        check("diagnostics", "Authenticated node diagnostic preflight reported readiness.", lambda: verify_diagnostics(host))
        if args.disposable_workload_check:
            check("empty_disposable_profile", "Empty inventory, dedicated publication interface, no HTTPS listener and free test port confirmed.",
                  lambda: verify_fixture_profile(host, config, args.host_port))
            check("kvm_create_vm", "Created and immediately closed a real KVM VM descriptor.", lambda: host.kvm(create=True))
            fixture = Fixture(host, args.host_port, args.workload_image)
            report["fixture"] = {"cell_name": fixture.cell, "container_name": fixture.container,
                                 "namespace": fixture.namespace, "workload_image": fixture.image}
            check("isolated_peer", "Created a dedicated temporary test peer interface and network namespace.", fixture.network_up)
            check("deploy", "Digest-pinned test workload and dedicated KVM cell reported running with one active publication.", fixture.deploy)
            check("published_service", "Isolated peer received the exact run-specific HTTP response marker.", lambda: fixture.probe(True))
            check("stop_delete", "Stopped workload, withdrew publish rule, verified stopped disk QEMU gate, deleted test cell and verified empty inventory/unreachable service.", fixture.stop_and_delete)
            workload_completed = True
        else:
            evidence.skip("runtime_workload", "Read-only preflight: no workload, namespace, firewall or persistent host changes were performed.")
        passed = True
    except AcceptanceError:
        passed = False
    except KeyboardInterrupt:
        evidence.report["checks"].append({
            "id": "interrupted", "status": "fail", "summary": "Acceptance was interrupted; cleanup attempted.",
        })
        passed = False
    finally:
        if fixture is not None:
            try:
                check("fixture_cleanup", "Verified empty inventory and removed only generated acceptance network resources.", fixture.cleanup)
            except AcceptanceError:
                passed = False
    report["installed_workload_verified"] = bool(passed and workload_completed)
    return evidence.finish(passed)


def digest_arg(value):
    if not DIGEST.fullmatch(value):
        raise argparse.ArgumentTypeError("expected sha256:<64 lowercase hexadecimal digits>")
    return value


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-kind", choices=("bare-metal", "nested-kvm"), required=True,
                        help="operator-declared type of installed test target")
    parser.add_argument("--expected-booted-digest", required=True, type=digest_arg,
                        help="independently obtained expected bootc image manifest digest")
    parser.add_argument("--expected-source-commit", help="optional independently expected guest source commit")
    parser.add_argument("--iso-sha256", help="operator-declared SHA-256 of verified source ISO (required for workload check)")
    parser.add_argument("--disposable-workload-check", action="store_true",
                        help="explicitly authorize temporary workload, disk, DNAT and peer network resources on a disposable empty installed test node, and their removal")
    parser.add_argument("--workload-image", help="reviewed docker.io/library/busybox@sha256:<digest> (required for workload check)")
    parser.add_argument("--host-port", type=int, default=18080)
    args = parser.parse_args(argv)
    if args.expected_source_commit and not SOURCE_COMMIT.fullmatch(args.expected_source_commit):
        parser.error("--expected-source-commit must be 40 lowercase hexadecimal digits")
    if args.iso_sha256 and not ISO_SHA.fullmatch(args.iso_sha256):
        parser.error("--iso-sha256 must be 64 lowercase hexadecimal digits")
    if not 10240 <= args.host_port <= 49151:
        parser.error("--host-port must be between 10240 and 49151")
    if args.disposable_workload_check:
        if not args.iso_sha256 or not args.workload_image or not BUSYBOX_IMAGE.fullmatch(args.workload_image):
            parser.error("disposable workload check requires --iso-sha256 and an exact docker.io/library/busybox@sha256:<digest>")
    elif args.workload_image:
        parser.error("--workload-image requires explicit --disposable-workload-check")
    return args


def main(argv=None, host=None, output=None):
    args = parse_args(argv)
    report = run_acceptance(args, host if host is not None else Host())
    print(json.dumps(report, indent=2, sort_keys=True), file=output or sys.stdout)
    return 0 if report["passed"] else 1


def interrupt(_signum, _frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupt)
    sys.exit(main())

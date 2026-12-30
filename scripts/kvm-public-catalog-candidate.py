#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Opt-in real Docker Hub resolution + checked public install on an empty KVM CI node."""
import datetime
import hashlib
import http.client
import json
import os
import re
import socket
import stat
import subprocess
import time
from pathlib import Path

REPOSITORY = "hashicorp/http-echo"
TAG = "1.0.0"
DIGEST = "sha256:2c213d6c05a0f68adfe9c7fe1a78a314e5c4fee783e2ee8592d49f10d0c4513f"
CONFIG_DIGEST = "sha256:04fa556e62bddac2a783622a3cccc35d6d5c599199eecf75b6b4f2bc76c8c825"
IMAGE = f"docker.io/{REPOSITORY}@{DIGEST}"
NAME = "public-http-echo"
CELL = "iso-public-http-echo"
APP_HOST = "192.0.2.1"
HOST_PORT = 23002
CONTAINER_PORT = 5678
SOCKET = "/run/ironcell/api.sock"
TOKEN_FILE = Path("/etc/ironcell/auth/bootstrap-token")
RESOLVE = "/v1/catalog/public/resolve?repository=hashicorp%2Fhttp-echo&tag=1.0.0"
INSPECT = "/v1/catalog/public/inspect"
PLAN, APPLY = "/v1/catalog/public/plan", "/v1/catalog/public/apply"
STAGE = "preflight"
MAX_BODY = 128 * 1024


def require(condition):
    if not condition:
        raise RuntimeError("public catalog fixture condition failed")


def guarded():
    require(os.environ.get("GITHUB_ACTIONS") == "true")
    require(os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted")
    require(os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch")
    require(os.environ.get("IRONCELL_KVM_PUBLIC_ACCEPTANCE") == "http-echo")
    require(os.geteuid() == 0 and os.uname().machine == "x86_64")
    require(os.readlink("/proc/self/ns/net") != os.readlink("/proc/1/ns/net"))
    result = subprocess.run(["ip", "netns", "identify"], capture_output=True,
                            timeout=5, check=True, text=True)
    require(result.stdout.strip() == "client")
    for key in ("DEBUG", "PYTHONFAULTHANDLER", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        require(not os.environ.get(key))


class UnixConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(SOCKET)


def load_bootstrap(path=TOKEN_FILE):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        require(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == 0
                and metadata.st_mode & 0o077 == 0 and metadata.st_nlink == 1
                and metadata.st_size <= 80)
        token = stream.read(80).strip()
    require(re.fullmatch(rb"ic_[0-9a-f]{64}", token) is not None)
    return token.decode("ascii")


def api(token, method, path, body=None, statuses=(200,)):
    require(isinstance(token, str) and re.fullmatch(r"ic_[0-9a-f]{64}", token) is not None)
    conn = UnixConnection("localhost", timeout=240)
    try:
        # Never disclose bearer, ticket, raw request or response in logs.
        conn.request(method, path, body=None if body is None else json.dumps(body),
                     headers={"Content-Type": "application/json", "Authorization": "Bearer " + token})
        response = conn.getresponse()
        data = response.read(MAX_BODY + 1)
        require(len(data) <= MAX_BODY and response.status in statuses)
        if path.startswith(("/v1/catalog/public/", "/v1/catalog/quay/", "/v1/catalog/ghcr/")):
            require(response.getheader("Cache-Control") == "no-store")
        return json.loads(data) if data else None
    finally:
        conn.close()


def state_fingerprint():
    fd = os.open("/var/lib/ironcell/state.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        require(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == 0
                and metadata.st_mode & 0o077 == 0 and metadata.st_nlink == 1
                and metadata.st_size <= 1024 * 1024)
        raw = stream.read(1024 * 1024 + 1)
    require(len(raw) <= 1024 * 1024)
    return hashlib.sha256(raw).digest()


def empty_inventory(token, call=api):
    for path in ("/v1/cells", "/v1/containers", "/v1/ports"):
        require(call(token, "GET", path) == [])


def resolved_ticket(receipt):
    require(set(receipt) == {"registry", "source", "repository", "tag", "platform",
                             "manifest_digest", "image_reference", "verification",
                             "observed_at", "resolution_ticket"})
    require(receipt["registry"] == "docker.io" and receipt["source"] == "docker_hub_tag_metadata")
    require(receipt["repository"] == REPOSITORY and receipt["tag"] == TAG)
    require(receipt["platform"] == "linux/amd64" and receipt["manifest_digest"] == DIGEST)
    require(receipt["image_reference"] == IMAGE and receipt["verification"] == "registry_reported_unverified")
    observed = datetime.datetime.fromisoformat(receipt["observed_at"])
    require(observed.tzinfo is not None and observed.utcoffset() == datetime.timedelta(0))
    ticket = receipt["resolution_ticket"]
    require(isinstance(ticket, str) and re.fullmatch(r"v1\.[0-9]{1,12}\.[a-f0-9]{64}", ticket) is not None)
    return ticket


def inspect_descriptor(ticket):
    return {"repository": REPOSITORY, "tag": TAG, "manifest_digest": DIGEST,
            "resolution_ticket": ticket}


def inspected_ticket(receipt, resolution):
    require(set(receipt) == {"registry", "repository", "tag", "platform",
                             "manifest_digest", "config_digest", "verification",
                             "volumes", "install_ticket"})
    require(receipt["registry"] == "docker.io" and receipt["repository"] == REPOSITORY
            and receipt["tag"] == TAG and receipt["platform"] == "linux/amd64"
            and receipt["manifest_digest"] == DIGEST and receipt["config_digest"] == CONFIG_DIGEST
            and receipt["verification"] == "metadata_digest_verified"
            and receipt["volumes"] == "none_declared")
    ticket = receipt["install_ticket"]
    require(isinstance(ticket, str) and re.fullmatch(r"v2\.[0-9]{1,12}\.[a-f0-9]{64}\.[a-f0-9]{64}", ticket) is not None)
    _, expiry, config_hex, _ = ticket.split(".")
    require(config_hex == CONFIG_DIGEST.removeprefix("sha256:")
            and 0 < int(expiry) <= int(resolution.split(".")[1]))
    return ticket


def descriptor(ticket, publish=False):
    return {"repository": REPOSITORY, "tag": TAG, "manifest_digest": DIGEST,
            "resolution_ticket": ticket, "name": NAME, "user_mode": "non_root_default",
            "port": {"host_port": HOST_PORT, "container_port": CONTAINER_PORT, "protocol": "tcp"} if publish else None,
            "publish_acknowledged": publish}


def checked_plan_digest(plan):
    require(plan["mode"] == "live_registered_preview" and plan["live_guest_checked"] is False)
    require(plan["persistence_healthy"] is True and plan["maintenance_enabled"] is False)
    digest = plan["plan_digest"]
    require(isinstance(digest, str) and re.fullmatch(r"[a-f0-9]{64}", digest) is not None)
    require(len(plan["entries"]) == 1)
    entry = plan["entries"][0]
    require(entry["entry"] == 1 and entry["name"] == NAME and entry["action"] == "create")
    require(entry["registered_cell"] is None and entry["registered_state"] is None
            and entry["pending_cell"] is None and entry["proposed_cell"] == CELL
            and entry["creates_cell"] is True)
    return digest


def checked_created(result):
    require(result["mode"] == "checked_registered_apply" and result["live_guest_checked"] is False)
    require(result["complete"] is True and len(result["entries"]) == 1)
    entry = result["entries"][0]
    require(entry["entry"] == 1 and entry["name"] == NAME and entry["action"] == "created")
    require(entry["reason"] == "registered_deployment_created" and entry["registered_cell"] == CELL
            and entry["registered_state"] == "running" and entry["pending_cell"] is None
            and entry["failure_status"] is None)


def checked_install(admin, operator, call=api, fingerprint=state_fingerprint):
    before = fingerprint()
    resolution = resolved_ticket(call(operator, "GET", RESOLVE))
    require(fingerprint() == before)
    # A tag-report receipt is not a digest-verified config receipt. The
    # foreign actor cannot inspect or install using another operator's proof.
    call(operator, "POST", PLAN, descriptor(resolution), statuses=(409,))
    call(admin, "POST", INSPECT, inspect_descriptor(resolution), statuses=(409,))
    ticket = inspected_ticket(call(operator, "POST", INSPECT, inspect_descriptor(resolution)), resolution)
    call(admin, "POST", PLAN, descriptor(ticket), statuses=(409,))
    parts = ticket.split(".")
    parts[2] = "0" * 64
    call(operator, "POST", PLAN, descriptor(".".join(parts)), statuses=(409,))
    require(fingerprint() == before)
    unpublished = descriptor(ticket)
    published = descriptor(ticket, True)
    # Demonstrate default no publication, then a different explicitly
    # approved test-only mapping on the already reviewed exact image.
    no_port = checked_plan_digest(call(operator, "POST", PLAN, unpublished))
    require(fingerprint() == before)
    digest = checked_plan_digest(call(operator, "POST", PLAN, published))
    require(digest != no_port and fingerprint() == before)
    fixed = {**published, "plan_digest": digest}
    # Different actor, changed descriptor and stale digest cannot consume
    # the valid reviewed plan. The registry remains byte-for-byte unchanged.
    call(admin, "POST", APPLY, fixed, statuses=(409,))
    call(operator, "POST", APPLY, {**fixed, "plan_digest": no_port}, statuses=(409,))
    call(operator, "POST", APPLY, {**fixed, "user_mode": "image_user_acknowledged"}, statuses=(409,))
    require(fingerprint() == before)
    checked_created(call(operator, "POST", APPLY, fixed))
    created = fingerprint()
    call(operator, "POST", APPLY, fixed, statuses=(409,))
    require(fingerprint() == created)


def check_inventory(token, call=api):
    containers = call(token, "GET", "/v1/containers")
    require(len(containers) == 1)
    c = containers[0]
    require(c["name"] == NAME and c["image"] == IMAGE and c["cell_name"] == CELL
            and c["state"] == "running" and c.get("last_error") is None
            and c["memory_mib"] == 512 and c["vcpus"] == 1
            and c["placement"]["cell_kind"] == "isolated" and not c.get("volumes", []))
    require(c["ports"] == [{"host_port": HOST_PORT, "container_port": CONTAINER_PORT, "protocol": "tcp"}])
    cells = call(token, "GET", "/v1/cells")
    require(len(cells) == 1 and cells[0]["name"] == CELL and cells[0]["kind"] == "isolated"
            and cells[0]["state"] == "running" and cells[0]["container_count"] == 1)
    ports = call(token, "GET", "/v1/ports")
    require(len(ports) == 1 and ports[0]["container_name"] == NAME and ports[0]["cell_name"] == CELL
            and ports[0]["host_port"] == HOST_PORT and ports[0]["container_port"] == CONTAINER_PORT
            and ports[0]["protocol"] == "tcp" and ports[0]["active"] is True)


def http_read(path):
    conn = http.client.HTTPConnection(APP_HOST, HOST_PORT, timeout=5)
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        data = response.read(1025)
        require(response.status == 200 and len(data) <= 1024)
        return data
    finally:
        conn.close()


def probe():
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        try:
            require(http_read("/") == b"hello-world\n")
            require(http_read("/health") == b'{"status":"ok"}\n')
            return
        except (OSError, http.client.HTTPException):
            time.sleep(1)
    require(False)


def unreachable():
    try:
        conn = socket.create_connection((APP_HOST, HOST_PORT), timeout=3)
    except OSError:
        return
    else:
        conn.close()
        require(False)


def main():
    global STAGE
    guarded()
    admin = load_bootstrap()
    empty_inventory(admin)
    require(not Path(f"/var/lib/ironcell/vms/{CELL}").exists())
    require(not Path(f"/run/ironcell/vms/{CELL}.sock").exists())
    unreachable()
    STAGE = "authenticated resolution, immutable inspection and checked install"
    issued = api(admin, "POST", "/v1/auth/credentials", {
        "label": "public-catalog-fixture", "role": "operator", "ttl_seconds": 900}, statuses=(201,))
    operator, credential_id = issued["token"], issued["credential"]["id"]
    require(re.fullmatch(r"ic_[a-f0-9]{64}", operator) is not None)
    require(re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", credential_id) is not None)
    checked_install(admin, operator)
    STAGE = "real HTTP and inventory"
    check_inventory(operator)
    probe()

    STAGE = "disposable teardown"
    api(operator, "POST", f"/v1/containers/{NAME}/stop")
    unreachable()
    api(admin, "DELETE", f"/v1/containers/{NAME}")
    api(admin, "DELETE", f"/v1/cells/{CELL}")
    empty_inventory(admin)
    unreachable()
    require(not Path(f"/var/lib/ironcell/vms/{CELL}").exists())
    require(not Path(f"/run/ironcell/vms/{CELL}.sock").exists())
    api(admin, "DELETE", f"/v1/auth/credentials/{credential_id}", statuses=(204,))
    api(operator, "GET", "/v1/status", statuses=(401,))
    print("Public catalog dedicated KVM acceptance completed")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # Intentionally do not stringify exceptions, raw responses, tokens,
        # resolution tickets, upstream metadata or app contents.
        print("Public catalog KVM acceptance failed at " + STAGE)
        raise SystemExit(1)

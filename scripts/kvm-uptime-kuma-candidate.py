#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Opt-in reviewed-catalog Uptime Kuma acceptance on an EMPTY disposable KVM CI node.

Run inside the existing kvm-test.sh client net namespace. Never run on
an installed node. No test credentials or raw response/errors are logged.
"""
import hashlib
import http.client
import json
import os
import re
import secrets
import socket
import stat
import subprocess
import threading
import time
import tomllib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAME = "uptime-kuma"
CELL = "iso-uptime-kuma"
CELL_PATH = f"/v1/cells/{CELL}"
CATALOG_PLAN = "/v1/catalog/uptime-kuma/plan"
CATALOG_APPLY = "/v1/catalog/uptime-kuma/apply"
CATALOG_FRESH_CONFLICT = "catalog requires a fresh isolated cell; retained data recovery is manual"
SNAPSHOT = f"{CELL_PATH}/snapshots/kuma-before"
APP = "http://192.0.2.1:23001"
PEER = "192.0.2.2"
PEER_PORT = 38081
SOCKET = "/run/ironcell/api.sock"
TOKEN_FILE = Path("/etc/ironcell/auth/bootstrap-token")
API_TOKEN = None
STAGE = "preflight"


def require(condition):
    if not condition:
        raise RuntimeError("fixture condition failed")


def guarded():
    require(os.environ.get("GITHUB_ACTIONS") == "true")
    require(os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted")
    require(os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch")
    browser = os.environ.get("IRONCELL_KVM_CANDIDATE_BROWSER")
    require(browser == "/usr/bin/google-chrome" and os.access(browser, os.X_OK))
    require(os.environ.get("IRONCELL_KVM_STATEFUL_ACCEPTANCE") == NAME)
    require(os.geteuid() == 0)
    require(os.readlink("/proc/self/ns/net") != os.readlink("/proc/1/ns/net"))
    result = subprocess.run(["ip", "netns", "identify"], capture_output=True,
                            timeout=5, check=True, text=True)
    require(result.stdout.strip() == "client")
    for key in ("DEBUG", "PWDEBUG", "PLAYWRIGHT_DEBUG", "NODE_DEBUG"):
        require(not os.environ.get(key))
    require(os.uname().machine == "x86_64")


class UnixConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(SOCKET)


def load_api_token(path=TOKEN_FILE):
    # The default CI config denies implicit local Unix admin. Use exactly
    # the fixture daemon's bootstrap bearer, in process memory only, for
    # both the actor-bound plan and apply; never pass it to the browser.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        require(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == 0
                and metadata.st_mode & 0o077 == 0 and metadata.st_nlink == 1)
        token = stream.read(80).strip()
    require(re.fullmatch(rb"ic_[0-9a-f]{64}", token))
    return token.decode("ascii")


def api(method, path, body=None, statuses=(200,)):
    require(API_TOKEN is not None)
    conn = UnixConnection("localhost", timeout=600)
    try:
        conn.request(method, path, body=None if body is None else json.dumps(body),
                     headers={"Content-Type": "application/json", "Authorization": "Bearer " + API_TOKEN})
        response = conn.getresponse()
        data = response.read(1024 * 1024 + 1)
        require(len(data) <= 1024 * 1024)
        require(response.status in statuses)
        return json.loads(data) if data else None
    finally:
        conn.close()


def request():
    manifest = tomllib.loads((ROOT / "config/catalog-candidates/uptime-kuma.toml").read_text())
    require(len(manifest["containers"]) == 1)
    item = manifest["containers"][0]
    require(item["name"] == NAME and item["placement"] == "isolated")
    require(item["user"] == "1000:1000" and item["volumes"] == ["data:/app/data"])
    require("ports" not in item and "env" not in item and "command" not in item)
    return {**item, "ports": [{"host_port": 23001, "container_port": 3001, "protocol": "tcp"}]}


def checked_plan_digest(plan, creates_cell):
    require(plan["mode"] == "live_registered_preview")
    require(plan["persistence_healthy"] and not plan["maintenance_enabled"])
    require(plan["live_guest_checked"] is False)
    digest = plan["plan_digest"]
    require(isinstance(digest, str) and re.fullmatch(r"[a-f0-9]{64}", digest))
    require(len(plan["entries"]) == 1)
    entry = plan["entries"][0]
    require(entry["name"] == NAME and entry["action"] == "create")
    require(entry["registered_cell"] is None and entry["pending_cell"] is None)
    require(entry["proposed_cell"] == CELL and entry["creates_cell"] is creates_cell)
    return digest


def checked_created(result):
    require(result["mode"] == "checked_registered_apply" and result["live_guest_checked"] is False)
    require(result["complete"] is True and len(result["entries"]) == 1)
    entry = result["entries"][0]
    require(entry["name"] == NAME and entry["action"] == "created")
    require(entry["registered_cell"] == CELL and entry["registered_state"] == "running")


def empty_inventory(call=api):
    for path in ("/v1/cells", "/v1/containers", "/v1/ports"):
        require(call("GET", path) == [])


def state_fingerprint():
    # Compare exact durable registry bytes locally; never emit the digest
    # or state contents. The disposable fixture has only a tiny inventory.
    fd = os.open("/var/lib/ironcell/state.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        require(stat.S_ISREG(metadata.st_mode) and metadata.st_size <= 1024 * 1024)
        raw = stream.read(1024 * 1024 + 1)
    require(len(raw) <= 1024 * 1024)
    return hashlib.sha256(raw).digest()


def catalog_checked_create(item, call=api, fingerprint=state_fingerprint):
    # The catalog server selects the reviewed preset. The client can set
    # only identity and an optional port, not image, UID, volume or command.
    unpublished = {"name": NAME, "host_port": None}
    published = {"name": NAME, "host_port": item["ports"][0]["host_port"]}
    require(published["host_port"] == 23001)
    before = fingerprint()
    null_digest = checked_plan_digest(call("POST", CATALOG_PLAN, unpublished), True)
    empty_inventory(call)
    require(fingerprint() == before)
    # A default-unpublished review cannot be used to publish the app.
    call("POST", CATALOG_APPLY, {**published, "plan_digest": null_digest}, statuses=(409,))
    empty_inventory(call)
    require(fingerprint() == before)

    # A generic stack digest, even for the exact same workload, must not
    # authorize the catalog-specific route. No actual deployment fallback.
    generic = call("POST", "/v1/containers/plan", {"containers": [item]})
    generic_digest = checked_plan_digest(generic, True)
    call("POST", CATALOG_APPLY, {**published, "plan_digest": generic_digest}, statuses=(409,))
    empty_inventory(call)
    require(fingerprint() == before)

    digest = checked_plan_digest(call("POST", CATALOG_PLAN, published), True)
    require(digest not in {null_digest, generic_digest} and fingerprint() == before)
    result = call("POST", CATALOG_APPLY, {**published, "plan_digest": digest})
    checked_created(result)
    # A consumed create-only receipt must never be treated as a match or
    # a restart. The caller subsequently verifies the single inventory.
    created = fingerprint()
    call("POST", CATALOG_APPLY, {**published, "plan_digest": digest}, statuses=(409,))
    require(fingerprint() == created)


def catalog_retained_rejected(item, call=api, fingerprint=state_fingerprint):
    # The identical name and claim may explicitly recover old data through
    # the generic checked stack path, but never through the fresh catalog.
    body = {"name": NAME, "host_port": item["ports"][0]["host_port"]}
    before = fingerprint()
    result = call("POST", CATALOG_PLAN, body)
    require(fingerprint() == before)
    require(result["mode"] == "live_registered_preview" and result.get("plan_digest") is None)
    require(result["persistence_healthy"] and not result["maintenance_enabled"])
    require(result["live_guest_checked"] is False)
    require(len(result["entries"]) == 1)
    entry = result["entries"][0]
    require(entry["name"] == NAME and entry["action"] == "conflict"
            and entry["reason"] == CATALOG_FRESH_CONFLICT)


def checked_create(item, creates_cell, call=api):
    # Explicit manual recovery is the only acceptable generic creation
    # here, after the catalog has refused reusing the retained data cell.
    require(creates_cell is False)
    body = {"containers": [item]}
    digest = checked_plan_digest(call("POST", "/v1/containers/plan", body), creates_cell)
    checked_created(call("POST", "/v1/containers/apply", {**body, "plan_digest": digest}))


def inventory(item, workload=True):
    cells = api("GET", "/v1/cells")
    require(len(cells) == 1 and cells[0]["name"] == CELL)
    require(cells[0]["volume_owner"] == NAME)
    require(cells[0]["container_count"] == int(workload))
    containers = api("GET", "/v1/containers")
    require(len(containers) == int(workload))
    if workload:
        require(containers[0]["name"] == NAME and containers[0]["cell_name"] == CELL)
        require(containers[0]["image"] == item["image"])
        require(containers[0]["volumes"] == item["volumes"])
        require(containers[0]["state"] == "running")
        require(containers[0]["memory_mib"] == item["memory_mib"] and containers[0]["vcpus"] == item["vcpus"])
        require(containers[0]["placement"]["cell_kind"] == "isolated")
        require(containers[0]["ports"] == item["ports"])
    ports = api("GET", "/v1/ports")
    require(len(ports) == int(workload))
    if workload:
        require(ports[0]["container_name"] == NAME and ports[0]["cell_name"] == CELL
                and ports[0]["active"] is True and ports[0]["host_port"] == 23001
                and ports[0]["container_port"] == 3001 and ports[0]["protocol"] == "tcp")




def private_rule_matches(output, chain):
    # The guest uses host_port on its own VM interface; Podman publishes
    # container_port behind it. The outer rule must select only ic-host.
    lines = [line for line in output.splitlines() if re.search(r"\btcp dport 23001\b", line)]
    if len(lines) != 1:
        return False
    rule = lines[0]
    comment = 'comment "ic:iso-uptime-kuma:uptime-kuma:tcp:23001"'
    if 'iifname "ic-host" ' not in rule or 'iifname !=' in rule or comment not in rule:
        return False
    if chain == "prerouting":
        return "fib daddr type local" in rule and bool(re.search(r"\bdnat ip to 10\.77\.0\.[0-9]+:23001\b", rule))
    return (chain == "published" and "ct status dnat" in rule
            and "ct original proto-dst 23001" in rule and " accept " in rule)


def assert_private_publication():
    # Only the disposable runner's outer namespace, and read-only rules
    # plus a fixed loopback connection probe. No route/interface changes.
    target = ["nsenter", "--net=/proc/1/ns/net", "--"]
    for chain in ("prerouting", "published"):
        result = subprocess.run([*target, "nft", "-n", "list", "chain", "inet", "ironcell", chain],
                                capture_output=True, timeout=10, check=True, text=True)
        require(private_rule_matches(result.stdout, chain))
    outside = subprocess.run([*target, "curl", "--noproxy", "*", "--connect-timeout", "2",
                              "--max-time", "3", "--silent", "--output", "/dev/null",
                              "http://127.0.0.1:23001/"], capture_output=True, timeout=5)
    require(outside.returncode in (7, 28))


def ownership_matches(output):
    return bool(re.search(r"Type:\s+regular\b", output)
                and re.search(r"User:\s+1000\s+Group:\s+1000\b", output)
                and re.search(r"Size:\s+[1-9][0-9]*\b", output))


def check_snapshot_ownership():
    # Offline read-only stat on the private snapshot, not the live guest disk.
    disk = Path("/var/lib/ironcell/snapshots") / CELL / "kuma-before/rootfs.ext4"
    require(disk.is_file() and not disk.is_symlink())
    physical = hashlib.sha256(b"ironcell-workload-volume-v1\0uptime-kuma\0data").hexdigest()
    filename = f"/var/lib/containers/storage/volumes/ironcell-vol-{physical}/_data/kuma.db"
    run = subprocess.run(["debugfs", "-R", f"stat {filename}", str(disk)],
                         capture_output=True, timeout=30, check=True, text=True)
    require(ownership_matches(run.stdout))


class Peer:
    def __init__(self, markers):
        self.counts = {marker: 0 for marker in markers}
        self.lock = threading.Lock()
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                with owner.lock:
                    marker = self.path.removeprefix("/")
                    found = marker in owner.counts
                    if found:
                        owner.counts[marker] += 1
                self.send_response(200 if found else 404)
                self.send_header("Content-Length", "0")
                self.end_headers()

        self.server = ThreadingHTTPServer((PEER, PEER_PORT), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def count(self, marker):
        with self.lock:
            return self.counts[marker]

    def wait(self, marker, after=0):
        deadline = time.monotonic() + 150
        while self.count(marker) <= after and time.monotonic() < deadline:
            time.sleep(1)
        require(self.count(marker) > after)


def new_context(browser):
    context = browser.new_context(locale="en-US", service_workers="block")
    context.route("**/*", lambda route: route.continue_()
                  if route.request.url.startswith(APP + "/") else route.abort())
    return context


def open_app(page):
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            page.goto(APP + "/", timeout=5000)
            return
        except Exception:
            time.sleep(2)
    require(False)


def setup(page, username, password):
    open_app(page)
    page.locator('label[for="btnradio1"]').click(timeout=60000)
    page.get_by_role("button", name="Next", exact=True).click()
    page.locator('[data-cy="username-input"]').fill(username)
    page.locator('[data-cy="password-input"]').fill(password)
    page.locator('[data-cy="password-repeat-input"]').fill(password)
    page.locator('[data-cy="submit-setup-form"]').click()
    # Uptime Kuma 2.5.13 Setup.vue creates the user over Socket.IO and
    # navigates to "/" only after the nested login callback. A hard
    # navigation here can abandon authentication before token persistence.
    page.locator('[data-cy="setup-form"]').wait_for(state="hidden", timeout=60000)
    wait_for_authenticated_dashboard(page)
    page.goto(APP + "/settings/about")
    # About.vue renders separate backend and frontend versions; assert
    # the actual backend "Version" field, not a substring of either.
    page.get_by_text("Version: 2.5.13", exact=True).wait_for(timeout=60000)


def wait_for_authenticated_dashboard(page):
    # Entry.vue redirects the fresh/default setup to /dashboard.
    # Layout.vue renders <router-view> only when loggedIn is true;
    # Dashboard.vue's Add New Monitor link lives inside that view.
    page.wait_for_url(APP + "/dashboard", timeout=60000)
    page.get_by_role("link", name="Add New Monitor", exact=True).wait_for(
        state="visible", timeout=60000
    )


def login(page, username, password):
    open_app(page)
    form = page.locator('form[aria-label="Login Form"]')
    form.locator("#floatingInput").fill(username, timeout=60000)
    form.locator("#floatingPassword").fill(password)
    form.locator('button[type="submit"]').click()
    form.wait_for(state="hidden", timeout=60000)
    wait_for_authenticated_dashboard(page)


def add_monitor(page, marker):
    page.goto(APP + "/add")
    page.locator('[data-testid="monitor-type-select"]').select_option("http")
    page.locator('[data-testid="friendly-name-input"]').fill(marker)
    page.locator('[data-testid="url-input"]').fill(f"http://{PEER}:{PEER_PORT}/{marker}")
    page.get_by_role("button", name="Save", exact=True).click()
    page.get_by_text(marker, exact=True).first.wait_for(timeout=60000)


def check_monitor(page, first, absent=None):
    page.goto(APP + "/dashboard")
    page.get_by_text(first, exact=True).first.wait_for(timeout=60000)
    if absent:
        require(page.get_by_text(absent, exact=True).count() == 0)


def run():
    global STAGE, API_TOKEN
    guarded()
    API_TOKEN = load_api_token()
    empty_inventory()
    item = request()
    username = secrets.token_hex(12)
    password = secrets.token_urlsafe(24)
    first, second = "kuma-" + secrets.token_hex(8), "kuma-" + secrets.token_hex(8)
    from playwright.sync_api import sync_playwright
    with Peer((first, second)) as peer, sync_playwright() as pw:
        browser = pw.chromium.launch(
            headless=True, executable_path=os.environ["IRONCELL_KVM_CANDIDATE_BROWSER"],
            chromium_sandbox=False, args=["--disable-background-networking"],
        )
        try:
            STAGE = "checked initial deployment"
            catalog_checked_create(item)
            inventory(item)
            assert_private_publication()
            STAGE = "private first-admin setup and monitor"
            with new_context(browser) as context:
                page = context.new_page()
                setup(page, username, password)
                add_monitor(page, first)
                peer.wait(first)
            STAGE = "stopped snapshot and nonroot disk ownership"
            api("POST", CELL_PATH + "/stop", statuses=(200, 204))
            api("POST", SNAPSHOT, statuses=(200, 201))
            check_snapshot_ownership()
            api("POST", CELL_PATH + "/start", statuses=(200, 204))
            STAGE = "fresh-context login and stop/start persistence"
            count = peer.count(first)
            with new_context(browser) as context:
                page = context.new_page()
                login(page, username, password)
                check_monitor(page, first)
                peer.wait(first, count)
                add_monitor(page, second)
                peer.wait(second)
            STAGE = "same-cell snapshot restore"
            api("POST", CELL_PATH + "/stop", statuses=(200, 204))
            api("POST", SNAPSHOT + "/restore", statuses=(200, 204))
            api("POST", CELL_PATH + "/start", statuses=(200, 204))
            count = peer.count(first)
            with new_context(browser) as context:
                page = context.new_page()
                login(page, username, password)
                check_monitor(page, first, second)
                peer.wait(first, count)
            api("DELETE", SNAPSHOT, statuses=(204,))
            STAGE = "delete/recreate owner pin and volume persistence"
            api("DELETE", "/v1/containers/" + NAME, statuses=(200, 204))
            inventory(item, workload=False)
            catalog_retained_rejected(item)
            inventory(item, workload=False)
            # Do not mutate using the other owner. Preview proves registry denial.
            other = {**item, "name": "unrelated-kuma", "placement": {"named": CELL}, "volumes": [], "ports": []}
            plan = api("POST", "/v1/containers/plan", {"containers": [other]})
            require(len(plan["entries"]) == 1 and plan["entries"][0]["action"] == "conflict")
            checked_create(item, False)
            inventory(item)
            assert_private_publication()
            count = peer.count(first)
            with new_context(browser) as context:
                page = context.new_page()
                login(page, username, password)
                check_monitor(page, first, second)
                peer.wait(first, count)
            STAGE = "disposable teardown"
            api("POST", CELL_PATH + "/stop", statuses=(200, 204))
            api("DELETE", CELL_PATH, statuses=(200, 204))
            empty_inventory()
        finally:
            browser.close()


if __name__ == "__main__":
    try:
        run()
    except Exception:
        # Playwright exceptions may echo filled credentials. Never print them.
        print(f"HOLD: Uptime Kuma acceptance failed at {STAGE}", flush=True)
        raise SystemExit(1) from None
    print("Uptime Kuma dedicated KVM acceptance completed")

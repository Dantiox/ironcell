"""Actual Chromium browser smoke for the opt-in admin panel.

Called only from the isolated daemon smoke. The DevTools socket and browser
profile are disposable, local and never exposed to the host network.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import time
from urllib.parse import urlparse
from urllib.request import urlopen


class DevTools:
    """Minimal WebSocket client for Chromium's local CDP text messages."""
    def __init__(self, url):
        uri = urlparse(url)
        assert uri.scheme == "ws" and uri.hostname == "127.0.0.1"
        self.sock = socket.create_connection((uri.hostname, uri.port), timeout=10)
        self.stream = self.sock.makefile("rb")
        key = base64.b64encode(os.urandom(16)).decode()
        request = (f"GET {uri.path} HTTP/1.1\r\nHost: {uri.netloc}\r\n"
                   "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                   f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n")
        self.sock.sendall(request.encode())
        assert b" 101 " in self.stream.readline(), "CDP WebSocket handshake rejected"
        headers = {}
        while (line := self.stream.readline()) not in (b"\r\n", b""):
            name, value = line.decode().split(":", 1)
            headers[name.lower()] = value.strip()
        expected = base64.b64encode(hashlib.sha1(
            (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        assert headers.get("sec-websocket-accept") == expected
        self.sequence = 0

    def close(self):
        self.stream.close()
        self.sock.close()

    def send(self, payload, opcode=1):
        mask = os.urandom(4)
        size = len(payload)
        header = bytes([0x80 | opcode])
        if size < 126:
            header += bytes([0x80 | size])
        elif size < 65536:
            header += bytes([0x80 | 126]) + struct.pack("!H", size)
        else:
            header += bytes([0x80 | 127]) + struct.pack("!Q", size)
        self.sock.sendall(header + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))

    def receive(self):
        chunks = []
        while True:
            first, second = self.stream.read(2)
            size = second & 0x7f
            if size == 126:
                size, = struct.unpack("!H", self.stream.read(2))
            elif size == 127:
                size, = struct.unpack("!Q", self.stream.read(8))
            assert not second & 0x80 and size <= 16 * 1024 * 1024
            chunk = self.stream.read(size)
            assert len(chunk) == size, "short CDP frame"
            opcode = first & 0xf
            if opcode == 9:
                self.send(chunk, 10)
                continue
            if opcode == 10:
                continue
            assert opcode in (0, 1), "unexpected CDP frame"
            chunks.append(chunk)
            if first & 0x80:
                return json.loads(b"".join(chunks))

    def call(self, method, **params):
        self.sequence += 1
        self.send(json.dumps({"id": self.sequence, "method": method, "params": params}).encode())
        while True:
            result = self.receive()
            if result.get("id") == self.sequence:
                assert "error" not in result, f"CDP call failed: {method}"
                return result["result"]

    def evaluate(self, expression):
        result = self.call("Runtime.evaluate", expression=expression,
                           awaitPromise=True, returnByValue=True)
        assert "exceptionDetails" not in result, "browser script evaluation raised an exception"
        return result["result"].get("value")

    def wait(self, expression, description):
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            try:
                if self.evaluate(expression):
                    return
            except AssertionError:
                pass
            time.sleep(.15)
        raise AssertionError(f"browser did not reach expected state: {description}")


def browser_smoke(browser, remote, admin_token, viewer_token, work):
    profile = Path(work) / "browser-profile"
    profile.mkdir()
    # Ignore only the generated test server's SPKI, never all certificates.
    cert = Path(work) / "etc/ironcell/tls/cert.pem"
    pubkey = subprocess.run(["openssl", "x509", "-in", str(cert), "-pubkey", "-noout"],
                            check=True, capture_output=True).stdout
    der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"],
                         input=pubkey, check=True, capture_output=True).stdout
    spki = base64.b64encode(hashlib.sha256(der).digest()).decode()
    args = [browser, "--headless=new", "--no-sandbox", "--disable-dev-shm-usage",
            "--disable-gpu", "--no-first-run", "--disable-background-networking",
            "--disable-component-update", "--disable-sync", "--no-default-browser-check",
            "--remote-debugging-address=127.0.0.1", "--remote-debugging-port=0",
            f"--ignore-certificate-errors-spki-list={spki}", f"--user-data-dir={profile}",
            "--window-size=1280,900", "about:blank"]
    with (Path(work) / "browser.log").open("wb") as log:
        process = subprocess.Popen(args, stdout=log, stderr=log)
        cdp = None
        try:
            active = profile / "DevToolsActivePort"
            for _ in range(100):
                assert process.poll() is None, "test browser exited"
                if active.exists():
                    break
                time.sleep(.1)
            else:
                raise AssertionError("test browser never started")
            port = int(active.read_text().splitlines()[0])
            targets = json.load(urlopen(f"http://127.0.0.1:{port}/json/list", timeout=5))
            page = next(target for target in targets if target["type"] == "page")
            cdp = DevTools(page["webSocketDebuggerUrl"])
            cdp.call("Page.enable")
            cdp.call("Page.navigate", url=remote + "/admin/")
            downloads = Path(work) / "browser-downloads"
            downloads.mkdir(mode=0o700)
            browser_info = json.load(urlopen(f"http://127.0.0.1:{port}/json/version", timeout=5))
            browser_cdp = DevTools(browser_info["webSocketDebuggerUrl"])
            try:
                browser_cdp.call("Browser.setDownloadBehavior", behavior="allow", downloadPath=str(downloads), eventsEnabled=True)
                exercise_panel(cdp, admin_token, viewer_token, downloads)
            finally:
                browser_cdp.close()
            print("Real Chromium web panel interactions passed")
        finally:
            if cdp is not None:
                cdp.close()
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def exercise_panel(cdp, admin_token, viewer_token, downloads):
    # Stable selectors are part of the panel's acceptance contract and are
    # asserted against the actual bundled HTML/JavaScript served by the daemon.
    def exists(selector):
        return "!!document.querySelector(" + json.dumps(selector) + ")"

    def click(selector):
        cdp.wait(exists(selector), selector)
        cdp.evaluate("document.querySelector(" + json.dumps(selector) + ").click()")

    def navigate(view, selector):
        click(f'[data-view="{view}"]')
        cdp.wait(exists(selector), view)

    def login(token):
        cdp.wait("document.readyState === 'complete' && typeof window.IC === 'object' && "
                 "document.querySelector('#login-screen')?.hidden === false", "sign-in initialized")
        cdp.evaluate("document.querySelector('#login-token').value = " + json.dumps(token))
        click("#login-submit")
        try:
            cdp.wait("document.querySelector('#console-shell')?.hidden === false && "
                     "document.querySelector('#sidebar-node')?.textContent.includes('ironcell-node')",
                     "authenticated node")
        except AssertionError as error:
            info = cdp.evaluate("({ready:document.readyState, initialized:typeof window.IC, "
                                "error:document.querySelector('#login-error')?.textContent, "
                                "node:document.querySelector('#sidebar-node')?.textContent, "
                                "hidden:document.querySelector('#console-shell')?.hidden})")
            raise AssertionError(f"browser sign-in failed: {info}") from error
        cdp.wait("document.querySelector('#login-token').value === ''", "credential field cleared")

    def accept():
        cdp.wait("document.querySelector('#confirm-dialog')?.open === true", "confirmation")
        click("#confirm-accept")

    login(viewer_token)
    navigate("metrics", "#metrics-allocation")
    cdp.wait(exists('[data-resource="cells"]'), "logical capacity rendered")
    cdp.wait(exists('#metrics-host [data-host-metric="memory_available_bytes"]'), "measured host telemetry rendered")
    cdp.wait(exists('#metrics-api-requests [data-api-counter="completed"]'), "API request telemetry rendered")
    cdp.wait(exists('#metrics-api-requests [data-api-latency="p95"]'), "latency bound rendered")
    navigate("diagnostics", "#diagnostics-checks")
    cdp.wait(exists("[data-check-id]"), "node preflight checks rendered")
    assert cdp.evaluate("document.querySelector('#support-download').disabled")
    click("#support-prepare")
    cdp.wait("!document.querySelector('#support-download')?.disabled && "
             "document.querySelector('#support-status')?.textContent.includes('Report prepared')",
             "redacted support report prepared")
    cdp.evaluate("document.querySelector('#support-download').scrollIntoView({block:'center'})")
    position = cdp.evaluate("(()=>{const r=document.querySelector('#support-download').getBoundingClientRect();return [r.x+r.width/2,r.y+r.height/2]})()")
    assert cdp.evaluate(f"document.elementFromPoint({position[0]},{position[1]})?.id === 'support-download'")
    cdp.call("Input.dispatchMouseEvent", type="mousePressed", x=position[0], y=position[1],
             button="left", clickCount=1)
    cdp.call("Input.dispatchMouseEvent", type="mouseReleased", x=position[0], y=position[1],
             button="left", clickCount=1)
    support = downloads / "ironcell-support.json"
    deadline = time.monotonic() + 15
    while not support.is_file() and time.monotonic() < deadline:
        time.sleep(.15)
    assert support.is_file(), "browser support JSON download absent"
    raw = support.read_text()
    assert len(raw.encode()) <= 16384 and admin_token not in raw and viewer_token not in raw
    assert "ironcell-node" not in raw and str(downloads.parent) not in raw
    report = json.loads(raw)
    assert set(report) == {"schema", "captured_at_utc", "metrics", "diagnostics", "omissions"}
    assert report["schema"] == 1
    assert set(report["metrics"]) == {"allocation", "cells", "containers", "ports", "uptime_secs",
                                      "persistence_healthy", "maintenance_enabled", "host"}
    assert len(report["diagnostics"]["checks"]) == 16
    assert all(set(check) == {"id", "status"} for check in report["diagnostics"]["checks"])
    navigate("credentials", "#view-content")
    cdp.wait("document.querySelector('#view-content')?.innerText.includes('requires an administrator credential')",
             "viewer denied credential administration")
    navigate("audit", "#audit-events")
    cdp.wait("document.querySelector('#audit-summary')?.innerText.includes('requires an administrator credential')",
             "viewer denied audit export")
    assert cdp.evaluate("document.querySelector('#audit-download').disabled && document.querySelector('#audit-older').disabled")
    navigate("maintenance", "#maintenance-toggle")
    click("#maintenance-toggle")
    accept()
    cdp.wait("document.querySelector('#maintenance-toggle')?.innerText.includes('Enable maintenance') && "
             "!document.querySelector('#maintenance-toggle')?.disabled", "viewer mutation denied")
    assert not cdp.evaluate("document.querySelector('#maintenance-panel').innerText.includes('Frozen')")
    navigate("cells", "#cell-create-form")
    cdp.evaluate("document.querySelector('#cell-create-form input[name=name]').value='web-denied'")
    click("#cell-create-form button[type=submit]")
    cdp.wait("document.querySelector('#notifications')?.innerText.includes('Permission denied')",
             "viewer denied cell creation")
    assert cdp.evaluate("IC.api('/v1/cells').then(cells=>!cells.some(cell=>cell.name==='web-denied'))")
    navigate("containers", "#stack-plan-form")
    preview = json.dumps({"containers": [{"name": "web-preview", "image": "docker.io/library/alpine:latest",
                                          "command": ["SMOKE_SECRET_COMMAND"], "env": {"SECRET": "SMOKE_SECRET_VALUE"}}]})
    def set_stack_manifest(value):
        cdp.evaluate("(()=>{const t=document.querySelector('#stack-plan-manifest');t.value=" +
                     json.dumps(value) + ";t.dispatchEvent(new Event('input',{bubbles:true}));})()")
    set_stack_manifest(preview)
    cdp.wait("!document.querySelector('[data-action=preview-stack-plan]')?.disabled", "valid stack plan input")
    click("[data-action=preview-stack-plan]")
    cdp.wait("document.querySelector('#stack-plan-status')?.textContent.includes('Permission denied')",
             "viewer denied stack plan")
    assert cdp.evaluate("document.querySelector('[data-action=preview-stack-plan]').disabled")
    assert cdp.evaluate("document.querySelector('#stack-plan-result').textContent === ''")
    click("#logout")
    login(admin_token)
    cdp.wait(exists("#status-node"), "dashboard data")
    cdp.call("Emulation.setDeviceMetricsOverride", width=390, height=844,
             deviceScaleFactor=1, mobile=True)
    cdp.wait("document.documentElement.scrollWidth <= window.innerWidth + 2",
             "mobile dashboard fits viewport")
    cdp.call("Emulation.clearDeviceMetricsOverride")
    navigate("maintenance", "#maintenance-toggle")
    click("#maintenance-toggle")
    accept()
    cdp.wait("document.querySelector('#maintenance-toggle')?.innerText.includes('Disable maintenance')",
             "admin maintenance enabled")
    click("#maintenance-toggle")
    accept()
    cdp.wait("document.querySelector('#maintenance-toggle')?.innerText.includes('Enable maintenance')",
             "admin maintenance disabled")

    # Actual UI routes and real API response rendering, without starting a
    # VMM: this smoke intentionally lacks guest assets. KVM exercises VMMs.
    navigate("cells", "#cell-create-form")
    cdp.wait(exists("#pending-deployments"), "cell deployment recovery panel")
    navigate("containers", "#container-deploy-form")
    cdp.wait(exists("#pending-deployments"), "container deployment recovery panel")
    cdp.wait(exists("#stack-plan-form"), "read-only stack preview form")
    assert cdp.evaluate("document.querySelector('[data-action=preview-stack-plan]').disabled")
    inventory = cdp.evaluate("Promise.all([IC.api('/v1/cells'),IC.api('/v1/containers')]).then(x=>x.map(v=>v.map(r=>r.name).sort()))")
    set_stack_manifest(preview)
    cdp.wait("!document.querySelector('[data-action=preview-stack-plan]')?.disabled", "stack preview ready")
    click("[data-action=preview-stack-plan]")
    cdp.wait("document.querySelector('#stack-plan-status')?.textContent === 'Preview complete.'",
             "live registered preview complete")
    result = cdp.evaluate("document.querySelector('#stack-plan-result').innerText")
    assert "web-preview" in result and "create" in result and "SMOKE_SECRET_" not in result
    assert "No resources were reserved or deployed" in result
    assert inventory == cdp.evaluate("Promise.all([IC.api('/v1/cells'),IC.api('/v1/containers')]).then(x=>x.map(v=>v.map(r=>r.name).sort()))")
    set_stack_manifest(json.dumps({"containers": [{"name": "duplicate", "image": "alpine"},
                                                  {"name": "duplicate", "image": "alpine"}]}))
    assert cdp.evaluate("document.querySelector('[data-action=preview-stack-plan]').disabled")
    assert cdp.evaluate("document.querySelector('#stack-plan-result').textContent === ''")
    assert cdp.evaluate("document.querySelector('#stack-plan-status').innerText.toLowerCase().includes('duplicate')")
    click("[data-action=clear-stack-plan]")
    assert cdp.evaluate("document.querySelector('#stack-plan-manifest').value === ''")
    navigate("ports", "#view-content")
    navigate("snapshots", "#snapshot-cell-select")
    navigate("cells", "#cell-create-form")
    # Earlier daemon smoke stopped shared-1 after a failed VMM startup.
    # This disposable cell has no actual guest disk or workloads.
    delete = '#cell-list [data-cell-name="shared-1"] button[data-action=delete]'
    click(delete)
    cdp.wait("document.querySelector('#confirm-dialog')?.open === true", "cell deletion confirmation")
    click("#confirm-cancel")
    cdp.wait(exists(delete), "cancel preserves cell")
    cdp.wait("!document.querySelector(" + json.dumps(delete) + ")?.disabled", "cell delete available")
    click(delete)
    accept()
    cdp.wait("!document.querySelector(" + json.dumps(delete) + ")", "cell deleted")

    navigate("credentials", "#credential-issue-form")
    cdp.evaluate("document.querySelector('#credential-label').value='browser-test';"
                 "document.querySelector('#credential-role').value='viewer';"
                 "document.querySelector('#credential-ttl').value='300'")
    click("#credential-issue")
    accept()
    cdp.wait("document.querySelector('#issued-token')?.textContent.length > 32",
             "one-time credential reveal")
    assert cdp.evaluate("localStorage.length === 0 && sessionStorage.length === 0 && document.cookie === ''")
    click("#credential-dismiss")
    cdp.wait("!document.querySelector('#issued-token')", "one-time credential cleared")
    cdp.wait("Array.from(document.querySelectorAll('#credential-list-body tr')).some("
             "r=>r.innerText.includes('browser-test'))", "issued metadata listed")
    cdp.evaluate("Array.from(document.querySelectorAll('#credential-list-body tr')).find("
                 "r=>r.innerText.includes('browser-test')).querySelector('button').click()")
    accept()
    cdp.wait("!Array.from(document.querySelectorAll('#credential-list-body tr')).some("
             "r=>r.innerText.includes('browser-test'))", "credential revoked")
    navigate("audit", "#audit-events")
    cdp.wait("document.querySelector('#audit-summary')?.textContent.startsWith('Page 1:')",
             "first authenticated audit page")
    cdp.evaluate("document.querySelector('#audit-limit').value='10';"
                 "document.querySelector('#audit-limit').dispatchEvent(new Event('change'))")
    cdp.wait("document.querySelector('#audit-summary')?.textContent.startsWith('Page 1:') && "
             "document.querySelectorAll('#audit-events tr').length === 10 && "
             "!document.querySelector('#audit-older').disabled", "bounded page with older events")
    newest_ids = cdp.evaluate("Array.from(document.querySelectorAll('#audit-events tr')).map(r=>r.cells[4].textContent)")
    click("#audit-older")
    cdp.wait("document.querySelector('#audit-summary')?.textContent.startsWith('Page 2:')",
             "older authenticated page")
    older_ids = cdp.evaluate("Array.from(document.querySelectorAll('#audit-events tr')).map(r=>r.cells[4].textContent)")
    assert newest_ids and older_ids and set(newest_ids).isdisjoint(older_ids), "audit pages overlap"
    # Filter only the visible page. Download intentionally includes all of it.
    cdp.evaluate("document.querySelector('#audit-search').value='never_match_8517035';"
                 "document.querySelector('#audit-search').dispatchEvent(new Event('input'))")
    cdp.wait("document.querySelector('#audit-summary')?.textContent.includes('showing 0 of ')",
             "page-local filter")
    # Chromium treats initiated downloads differently from script-generated
    # clicks; send a real DevTools pointer interaction for user activation.
    cdp.evaluate("document.querySelector('#audit-download').scrollIntoView({block:'center'})")
    position = cdp.evaluate("(()=>{const r=document.querySelector('#audit-download').getBoundingClientRect();return [r.x+r.width/2,r.y+r.height/2]})()")
    assert cdp.evaluate(f"document.elementFromPoint({position[0]},{position[1]})?.id === 'audit-download'"), "download click obstructed"
    cdp.call("Input.dispatchMouseEvent", type="mousePressed", x=position[0], y=position[1],
             button="left", clickCount=1)
    cdp.call("Input.dispatchMouseEvent", type="mouseReleased", x=position[0], y=position[1],
             button="left", clickCount=1)
    exported = downloads / "ironcell-audit-page.json"
    deadline = time.monotonic() + 15
    while not exported.is_file() and time.monotonic() < deadline:
        time.sleep(.15)
    assert exported.is_file(), ("browser audit JSON download absent", sorted(p.name for p in downloads.iterdir()),
                                cdp.evaluate("document.querySelector('#notifications')?.innerText"))
    raw = exported.read_text()
    assert admin_token not in raw and viewer_token not in raw
    envelope = json.loads(raw)
    assert set(envelope) == {"events", "next_cursor"}
    assert 0 < len(envelope["events"]) <= 10
    assert [str(entry["request_id"]) for entry in envelope["events"]] == older_ids
    click("#audit-reload")
    cdp.wait("document.querySelector('#audit-summary')?.textContent.startsWith('Page 1:')",
             "return to newest page")
    assert cdp.evaluate("localStorage.length === 0 && sessionStorage.length === 0 && document.cookie === ''")

    # Reload must require fresh login rather than revive the credential.
    cdp.call("Page.reload", ignoreCache=True)
    cdp.wait("document.querySelector('#login-screen')?.hidden === false && "
             "document.querySelector('#login-token')?.value === ''", "reload logged out")
    assert cdp.evaluate("localStorage.length === 0 && sessionStorage.length === 0 && document.cookie === ''")

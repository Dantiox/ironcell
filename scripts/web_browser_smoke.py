"""Actual Chromium browser smoke for the opt-in admin panel.

Called only from the isolated daemon smoke. The DevTools socket and browser
profile are disposable, local and never exposed to the host network.
"""
import base64
import hashlib
import json
import os
import re
import stat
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


# Chromium may need longer than ten seconds on a busy hosted runner. Only
# start-up readiness is extended; the existing page/assertion timeouts are
# unchanged and no failed browser interaction is retried.
BROWSER_STARTUP_TIMEOUT = 30.0
DEVTOOLS_PORT_FILE_LIMIT = 512
_DEVTOOLS_PATH = re.compile(rb"/devtools/browser/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def _read_devtools_port(active):
    """Missing/partial local startup file is pending; unsafe data fails closed."""
    try:
        fd = os.open(active, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError:
        raise AssertionError("browser startup failed: port-file-invalid") from None
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > DEVTOOLS_PORT_FILE_LIMIT:
            raise AssertionError("browser startup failed: port-file-invalid")
        raw = os.read(fd, DEVTOOLS_PORT_FILE_LIMIT + 1)
    except OSError:
        raise AssertionError("browser startup failed: port-file-invalid") from None
    finally:
        os.close(fd)
    if len(raw) > DEVTOOLS_PORT_FILE_LIMIT:
        raise AssertionError("browser startup failed: port-file-invalid")
    first, separator, path = raw.partition(b"\n")
    # Chromium writes the generated port and browser WebSocket path in the
    # same file. It can be observed before both writes have completed.
    if not separator:
        if not first or re.fullmatch(rb"[0-9]{1,5}", first):
            return None
        raise AssertionError("browser startup failed: port-file-invalid")
    if not re.fullmatch(rb"[0-9]{1,5}", first) or not 1 <= int(first) <= 65535:
        raise AssertionError("browser startup failed: port-file-invalid")
    # Last line may be newline-terminated or not. A short path prefix can
    # still be a partially-written file. It is not treated as ready.
    path = path.removesuffix(b"\n")
    if _DEVTOOLS_PATH.fullmatch(path):
        return int(first)
    if b"\n" not in path and len(path) < len(b"/devtools/browser/" + b"x" * 36) and (
            b"/devtools/browser/".startswith(path) or path.startswith(b"/devtools/browser/")):
        return None
    raise AssertionError("browser startup failed: port-file-invalid")


def wait_for_devtools_port(process, active, timeout=BROWSER_STARTUP_TIMEOUT):
    """One bounded readiness wait, never a browser/process retry."""
    deadline = time.monotonic() + timeout
    while True:
        if process.poll() is not None:
            raise AssertionError("browser startup failed: child-exited")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise AssertionError("browser startup failed: port-file-timeout")
        port = _read_devtools_port(active)
        if process.poll() is not None:
            raise AssertionError("browser startup failed: child-exited")
        if port is not None:
            return port
        time.sleep(min(.1, remaining))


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
            port = wait_for_devtools_port(process, active)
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
    screenshot_path = os.environ.get("IRONCELL_WEB_SCREENSHOT_DIR")
    screenshot_dir = Path(screenshot_path) if screenshot_path else None
    if screenshot_dir is not None:
        assert screenshot_dir.is_dir() and not screenshot_dir.is_symlink(), "provide an existing screenshot directory"
    captured = set()

    def screenshot(name):
        # Optional local visual acceptance evidence from this disposable
        # fixture only. Never capture a filled credential field or the
        # one-time token reveal; never overwrite caller files.
        if screenshot_dir is None or name in captured:
            return
        assert name in {"login", "dashboard", "store", "host-update"}
        assert cdp.evaluate("!document.querySelector('#issued-token') && "
                            "document.querySelector('#login-token')?.value === ''")
        cdp.evaluate("document.fonts.ready.then(()=>true)")
        payload = cdp.call("Page.captureScreenshot", format="png", captureBeyondViewport=False)["data"]
        data = base64.b64decode(payload, validate=True)
        assert data.startswith(b"\x89PNG\r\n\x1a\n") and len(data) <= 16 * 1024 * 1024
        fd = os.open(screenshot_dir / (name + ".png"),
                     os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
        captured.add(name)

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
        assert cdp.evaluate("document.documentElement.lang === 'ru'")
        localized("#login-title", "Russian sign-in")
        screenshot("login")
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

    # Observe the real authenticated fetches without mocking, changing, or
    # capturing any bearer, request body, response body or query string.
    # This proves the UI actually made (or did not make) a request, rather
    # than mistaking a translated label for a successful RBAC check.
    def observe_fetches():
        cdp.evaluate("""(() => {
            window.__smokeHttp = [];
            window.__smokeReadonlyChecks = [];
            window.__smokeReadonlyExpected = null;
            window.__smokeMemosExpected = null;
            window.__smokeMemosChecks = [];
            const original = window.fetch.bind(window);
            window.fetch = async (input, options) => {
                const route = new URL(typeof input === 'string' ? input : input.url, location.href);
                const entry = {method: (options?.method || input.method || 'GET').toUpperCase(),
                               path: route.pathname, status: null};
                window.__smokeHttp.push(entry);
                // Only a boolean for one synthetic explicit fixture; never
                // retain arbitrary request bodies, digests, tokens or secrets.
                if (window.__smokeReadonlyExpected &&
                    ['/v1/containers/plan','/v1/containers/apply'].includes(route.pathname)) {
                    let matched = false;
                    try {
                        const body = JSON.parse(options.body);
                        const want = window.__smokeReadonlyExpected;
                        const whoami = want.profile === 'whoami_readonly_v1';
                        const cyberchef = want.profile === 'cyberchef_readonly_v1';
                        const expectedKeys = ['name','image','placement','vcpus','memory_mib','ports','cap_add','runtime_profile',
                            ...(whoami ? ['identity_policy','user','command'] : cyberchef ? ['identity_policy','user'] : [])].sort();
                        const item = body.containers?.[0];
                        matched = body.containers?.length === 1 &&
                            JSON.stringify(Object.keys(item).sort()) === JSON.stringify(expectedKeys) &&
                            item.name === want.name &&
                            item.image === (whoami ? 'ghcr.io/traefik/whoami@sha256:4f90b33ddca9c4d4f06527070d6e503b16d71016edea036842be2a84e60c91cb' :
                                cyberchef ? 'ghcr.io/gchq/cyberchef@sha256:5b13e8c8bd766da40d9905987a6dc84059975535aa1f313bc82fe668ce3b9947' :
                                'docker.io/nginx/nginx-unprivileged@sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8') &&
                            item.runtime_profile === want.profile && item.placement === 'isolated' &&
                            (!cyberchef || (item.identity_policy === 'non_root_numeric' && item.user === '101:101')) &&
                            (!whoami || (item.identity_policy === 'non_root_numeric' && item.user === '65534:65534' &&
                                JSON.stringify(item.command) === '["--port=8080"]')) &&
                            item.vcpus === 1 && item.memory_mib === 128 &&
                            JSON.stringify(item.ports) === JSON.stringify(want.ports) &&
                            Array.isArray(item.cap_add) && item.cap_add.length === 0 &&
                            (route.pathname.endsWith('/plan') ? Object.keys(body).length === 1 :
                                Object.keys(body).length === 2 && /^[0-9a-f]{64}$/.test(body.plan_digest));
                    } catch (_) {}
                    window.__smokeReadonlyChecks.push(matched);
                }
                if (window.__smokeMemosExpected &&
                    ['/v1/catalog/memos/plan','/v1/catalog/memos/apply'].includes(route.pathname)) {
                    let matched = false;
                    try {
                        const body = JSON.parse(options.body);
                        const apply = route.pathname.endsWith('/apply');
                        matched = body.name === window.__smokeMemosExpected &&
                            body.trusted_host_access_acknowledged === true &&
                            Object.keys(body).length === (apply ? 3 : 2) &&
                            (!apply || /^[0-9a-f]{64}$/.test(body.plan_digest));
                    } catch (_) {}
                    window.__smokeMemosChecks.push(matched);
                }
                const response = await original(input, options);
                entry.status = response.status;
                return response;
            };
        })()""")

    def mark():
        return cdp.evaluate("window.__smokeHttp.length")

    def wait_http(start, method, path, status):
        cdp.wait(f"window.__smokeHttp.slice({start}).some(r=>r.method==={json.dumps(method)} && "
                 f"r.path==={json.dumps(path)} && r.status==={status})",
                 f"{method} {path} returned {status}")

    def writes_since(start):
        return cdp.evaluate(f"window.__smokeHttp.slice({start}).filter(r=>r.method!=='GET' && r.method!=='HEAD')")

    def localized(selector, description):
        cdp.wait("(/[А-Яа-яЁё]/u).test(document.querySelector(" + json.dumps(selector) + ")?.innerText || '')",
                 description)

    def store_inventory():
        return cdp.evaluate("""Promise.all([IC.api('/v1/cells'), IC.api('/v1/containers'),
                                            IC.api('/v1/ports'), IC.api('/v1/metrics')]).then(([cells, containers, ports, metrics]) => ({
            cells: cells.map(c => [c.name, c.state, c.vcpus, c.memory_mib, c.disk_gib]).sort(),
            containers: containers.map(c => [c.name, c.state, c.cell_name]).sort(),
            ports: ports.map(p => [p.host_port, p.container_port, p.active, p.cell_name, p.container_name]).sort(),
            allocation: metrics.allocation,
        }))""")

    def exercise_workload_navigation():
        # Synthetic rows augment only successful authenticated GET responses;
        # they never create a workload, mutate the daemon or fake a write.
        # Removing the selected row while retaining its substring sibling
        # demonstrates that stale navigation cannot select another object.
        cdp.evaluate("""(() => {
            const original=window.fetch;
            const image="docker.io/nginx/nginx-unprivileged:stable-alpine";
            const a={name:"nav-target",cell_name:"iso-nav-target",image,state:"stopped",vcpus:1,memory_mib:128,ports:[],stack:"home",placement:{reason:"explicit_isolated"}};
            const b={...a,name:"nav-target-other",cell_name:"iso-nav-other",stack:"other"};
            const fixture={original,drop:false};
            window.__navigationFixture=fixture;
            window.fetch=async (input,options) => {
                const path=new URL(typeof input==="string"?input:input.url,location.href).pathname;
                const method=(options?.method||input.method||"GET").toUpperCase();
                const res=await original(input,options);
                if(method!=="GET"||!res.ok||!["/v1/containers","/v1/projects"].includes(path))return res;
                let data=await res.json();
                if(path==="/v1/containers"){
                    if(!Array.isArray(data))throw Error("invalid fixture workload registry");
                    data=[...data,...(fixture.drop?[b]:[a,b])];
                }else{
                    const w={name:a.name,image:a.image,cell_name:a.cell_name,state:"stopped",vcpus:1,memory_mib:128,
                        volume_claim_count:0,publication:"none",port_count:0,has_error:false};
                    const c={name:a.cell_name,kind:"isolated",state:"stopped",other_registered_workloads:0};
                    data={...data,groups:[...data.groups,{stack:"home",workloads:[w],cells:[c],logical_vcpus:1,logical_memory_mib:128}]};
                }
                const headers=new Headers(res.headers);headers.delete("content-length");
                return new Response(JSON.stringify(data),{status:200,headers});
            };
        })()""")
        try:
            start=mark()
            navigate("store","#store-instances-refresh")
            click("#store-instances-refresh")
            wait_http(start,"GET","/v1/containers",200)
            cdp.wait(exists('[data-open-workload="nav-target"]'),"matching store instance navigation")
            start=mark()
            click('[data-open-workload="nav-target"]')
            cdp.wait(exists('#workload-filter-status[data-state="exact"]'),"exact store target")
            wait_http(start,"GET","/v1/containers",200)
            assert cdp.evaluate("!!document.querySelector('#workload-filter-results [data-container-name=nav-target]') && !document.querySelector('#workload-filter-results [data-container-name=nav-target-other]')")
            assert cdp.evaluate("document.querySelector('#workload-filter').disabled")
            click("#workload-filter-clear")
            cdp.wait(exists('#workload-filter-results [data-container-name="nav-target-other"]'),"explicit clear restores sibling")
            cdp.evaluate("document.querySelector('#workload-filter').value='iso-nav-other';document.querySelector('#workload-filter').dispatchEvent(new Event('input'))")
            assert cdp.evaluate("!!document.querySelector('#workload-filter-results [data-container-name=nav-target-other]') && !document.querySelector('#workload-filter-results [data-container-name=nav-target]')")
            assert writes_since(start)==[]
            assert cdp.evaluate(f"window.__smokeHttp.slice({start}).every(r=>!/(security|logs|volumes)$/.test(r.path))")
            start=mark()
            navigate("projects","#project-groups")
            cdp.wait(exists('#project-groups [data-open-workload="nav-target"]'),"project workload navigation")
            cdp.evaluate("window.__navigationFixture.drop=true")
            click('#project-groups [data-open-workload="nav-target"]')
            cdp.wait(exists('#workload-filter-status[data-state="missing"]'),"stale exact target does not broaden")
            assert cdp.evaluate("!document.querySelector('#workload-filter-results [data-container-name]')")
            assert writes_since(start)==[]
            assert cdp.evaluate(f"window.__smokeHttp.slice({start}).every(r=>!/(security|logs|volumes)$/.test(r.path))")
            invalid=mark()
            cdp.evaluate("IC.openWorkload('bad/name').then(()=>true)")
            assert mark()==invalid
        finally:
            cdp.evaluate("window.fetch=window.__navigationFixture.original;delete window.__navigationFixture")
            cdp.evaluate("IC.refresh().then(()=>true)")

    def exercise_store_instances():
        start=mark()
        navigate("store", "#store-instances-refresh")
        assert cdp.evaluate(f"window.__smokeHttp.slice({start}).filter(r=>r.path==='/v1/containers').length===0")
        start=mark()
        click("#store-instances-refresh")
        wait_http(start,"GET","/v1/containers",200)
        cdp.wait(exists('#store-instances-status[data-state="empty"]'),"empty registered catalog instance snapshot")
        localized("#store-instances-status","Russian instance lookup status")
        assert cdp.evaluate(f"window.__smokeHttp.slice({start}).filter(r=>r.path==='/v1/containers').length===1")
        assert writes_since(start)==[]

    def exercise_store(viewer):
        baseline = store_inventory()
        start = mark()
        navigate("store", "#store-catalog")
        localized("#store-catalog", "Russian store catalogue")
        if not viewer:
            screenshot("store")
        card = "[data-action='select-template'][data-template='nginx']"
        click(card)
        cdp.wait(exists("#store-deploy-form"), "selected catalog template")
        assert cdp.evaluate("document.querySelector('#store-publish').checked === false")
        localized("#store-persistence-notice", "persistent storage limitation")
        notice = cdp.evaluate("document.querySelector('#store-persistence-notice').innerText.toLowerCase()")
        assert any(word in notice for word in ("хранилищ", "данн", "том", "сохран")) and (
            "не поддерж" in notice or "не сохраня" in notice or "временн" in notice), notice
        assert cdp.evaluate("document.querySelector('[data-action=deploy-template]').disabled")
        assert writes_since(start) == [], "store browse or template selection issued a mutation"
        assert store_inventory() == baseline
        cdp.evaluate("""(() => {
            const field = document.querySelector('#store-instance-name');
            field.value = 'web-store-preview';
            field.dispatchEvent(new Event('input',{bubbles:true}));
            field.dispatchEvent(new Event('change',{bubbles:true}));
        })()""")
        assert cdp.evaluate("document.querySelector('#store-image-user-ack')?.checked === false && "
                            "document.querySelector('[data-action=review-template]').disabled")
        assert writes_since(start) == []
        click("#store-image-user-ack")
        cdp.wait("!document.querySelector('[data-action=review-template]')?.disabled", "acknowledged catalog identity")
        start = mark()
        click("[data-action=review-template]")
        wait_http(start, "POST", "/v1/containers/plan", 403 if viewer else 200)
        expected = "denied" if viewer else "ready"
        cdp.wait(exists(f'#store-deploy-form[data-state="{expected}"]'), "store review settled")
        localized("#store-status", "localized catalog review")
        assert cdp.evaluate("!Array.from(document.querySelector('#store-review').childNodes).some("
                            "n=>n.nodeType===Node.TEXT_NODE && n.textContent.trim()==='null')"), "ordinary review contains a null placeholder"
        writes = writes_since(start)
        assert len(writes) == 1 and writes[0]["path"] == "/v1/containers/plan", writes
        assert store_inventory() == baseline, "catalog review changed inventory"
        if viewer:
            assert cdp.evaluate("document.querySelector('[data-action=deploy-template]').disabled")
            assert not cdp.evaluate(exists('#store-deploy-form[data-state="ready"]'))
        else:
            cdp.wait("document.querySelector('#store-review')?.innerText.trim().length > 0 && "
                     "!document.querySelector('[data-action=deploy-template]')?.disabled", "advisory reviewed deployment")
            localized("#store-review", "localized catalog review result")
            start = mark()
            click("[data-action=deploy-template]")
            cdp.wait("document.querySelector('#confirm-dialog')?.open === true", "explicit store deploy confirmation")
            click("#confirm-cancel")
            cdp.wait("document.querySelector('#confirm-dialog')?.open === false", "store deployment cancelled")
            cdp.wait(exists('#store-deploy-form[data-state="ready"]'), "review preserved after cancellation")
            assert writes_since(start) == [], "cancelled catalog deployment issued a mutation"
            assert store_inventory() == baseline
            # Deliberately change the registered state of the existing
            # disposable cell after review. No guest assets are available;
            # only this existing cell changes, not a catalog deployment.
            assert len(baseline["cells"]) == 1 and baseline["cells"][0][0] == "stack-frontend", baseline
            original_state = baseline["cells"][0][1]
            assert original_state in ("stopped", "degraded")
            assert baseline["containers"] == [] and baseline["ports"] == []
            start = mark()
            if original_state == "stopped":
                assert cdp.evaluate("IC.api('/v1/cells/stack-frontend/start', {method:'POST'}).then(()=>false,e=>e.status===503)")
                wait_http(start, "POST", "/v1/cells/stack-frontend/start", 503)
                changed_state = "degraded"
            else:
                assert cdp.evaluate("IC.api('/v1/cells/stack-frontend/stop', {method:'POST'}).then(c=>c.name==='stack-frontend' && c.state==='stopped')")
                wait_http(start, "POST", "/v1/cells/stack-frontend/stop", 200)
                changed_state = "stopped"
            changed = store_inventory()
            assert changed == {**baseline, "cells": [["stack-frontend", changed_state, *baseline["cells"][0][2:]]]}, changed
            start = mark()
            click("[data-action=deploy-template]")
            accept()
            wait_http(start, "POST", "/v1/containers/apply", 409)
            cdp.wait(exists('#store-deploy-form[data-state="stale"]'), "stale checked catalog rejected")
            localized("#store-status", "localized stale catalog outcome")
            assert writes_since(start) == [{"method":"POST", "path":"/v1/containers/apply", "status":409}], writes_since(start)
            assert cdp.evaluate("document.querySelector('[data-action=deploy-template]').disabled && "
                                "!document.querySelector('[data-action=review-template]').disabled")
            assert store_inventory() == changed, "stale checked catalog changed inventory"
            cdp.call("Emulation.setDeviceMetricsOverride", width=390, height=844,
                     deviceScaleFactor=1, mobile=True)
            cdp.wait("document.documentElement.scrollWidth <= window.innerWidth + 2",
                     "mobile store fits viewport")
            cdp.call("Emulation.clearDeviceMetricsOverride")

    def exercise_readonly_store(viewer, template="nginx"):
        card = template + "-readonly"
        profile = template + "_readonly_v1"
        fence, policy, instance, host_port = {
            "nginx": ("схему v3", "16 МиБ", "web-readonly-preview", 8080),
            "whoami": ("схему v6", "псевдомонтирования", "web-whoami-preview", 8085),
            "cyberchef": ("схему v8", "cyberchef_readonly_profile:1", "web-cyberchef-preview", 8086),
        }[template]
        baseline = store_inventory()
        start = mark()
        navigate("store", "#store-catalog")
        click(f"[data-action='select-template'][data-template='{card}']")
        cdp.wait(exists("#store-readonly-schema"), "pinned readonly catalog selected")
        assert cdp.evaluate("document.querySelector('#store-vcpus').disabled && "
                            "document.querySelector('#store-memory').disabled && "
                            "document.querySelector('#store-vcpus').value==='1' && "
                            "document.querySelector('#store-memory').value==='128' && "
                            "!document.querySelector('#store-publish').checked")
        assert cdp.evaluate(f"document.querySelector('#store-readonly-policy').innerText.includes({json.dumps(policy)}) && "
                            f"document.querySelector('#store-readonly-schema').innerText.includes({json.dumps(fence)}) && "
                            "document.querySelector('#store-readonly-schema').innerText.includes('не перезагружайтесь')")
        assert writes_since(start) == [] and store_inventory() == baseline
        cdp.evaluate("(() => {"
                     "const field = document.querySelector('#store-instance-name');"
                     f"field.value = {json.dumps(instance)};"
                     "field.dispatchEvent(new Event('input',{bubbles:true}));"
                     "window.__smokeReadonlyChecks = [];"
                     f"window.__smokeReadonlyExpected = {json.dumps({'name':instance,'ports':[],'profile':profile})};"
                     "})()")
        try:
            start = mark()
            click("[data-action=review-template]")
            wait_http(start, "POST", "/v1/containers/plan", 403 if viewer else 200)
            cdp.wait(exists('#store-deploy-form[data-state="' + ("denied" if viewer else "ready") + '"]'), "readonly plan settled")
            assert cdp.evaluate("window.__smokeReadonlyChecks") == [True]
            assert writes_since(start) == [{"method":"POST","path":"/v1/containers/plan","status":403 if viewer else 200}]
            assert store_inventory() == baseline
            if viewer:
                assert cdp.evaluate("document.querySelector('[data-action=deploy-template]').disabled")
                return
            assert cdp.evaluate(f"document.querySelector('#store-review').innerText.includes({json.dumps(profile)}) && "
                                f"document.querySelector('#store-review').innerText.includes({json.dumps(fence)}) && "
                                "document.querySelector('#store-review').innerText.includes('Нет (не опубликован)')")
            start = mark()
            click("[data-action=deploy-template]")
            cdp.wait("document.querySelector('#confirm-dialog')?.open === true", "readonly explicit confirmation")
            assert cdp.evaluate(f"document.querySelector('#confirm-dialog').innerText.includes({json.dumps(fence)})")
            if template == "whoami":
                assert cdp.evaluate("document.querySelector('#confirm-dialog').innerText.includes('не отправляйте токены и пароли') && "
                                    "document.querySelector('#confirm-dialog').innerText.includes('не EROFS')")
            if template == "cyberchef":
                assert cdp.evaluate("document.querySelector('#confirm-dialog').innerText.includes('чувствительных данных') && "
                                    "document.querySelector('#confirm-dialog').innerText.includes('не EROFS') && "
                                    "document.querySelector('#confirm-dialog').innerText.includes('cyberchef_readonly_profile:1')")
            click("#confirm-cancel")
            cdp.wait(exists('#store-deploy-form[data-state="ready"]'), "readonly cancel")
            assert writes_since(start) == [] and store_inventory() == baseline
            click("#store-publish")
            cdp.wait(exists('#store-deploy-form[data-state="idle"]'), "readonly changed publication invalidates plan")
            assert cdp.evaluate("document.querySelector('[data-action=deploy-template]').disabled")
            cdp.evaluate("window.__smokeReadonlyExpected = " + json.dumps({"name":instance,"profile":profile,
                           "ports":[{"host_port":host_port,"container_port":8080,"protocol":"tcp"}]}))
            start = mark()
            click("[data-action=review-template]")
            wait_http(start, "POST", "/v1/containers/plan", 200)
            cdp.wait(exists('#store-deploy-form[data-state="ready"]'), "readonly published review")
            assert cdp.evaluate("window.__smokeReadonlyChecks") == [True, True]
            # Change only a pre-existing disposable fixture cell, not a workload.
            original_state = baseline["cells"][0][1]
            if original_state == "stopped":
                assert cdp.evaluate("IC.api('/v1/cells/stack-frontend/start',{method:'POST'}).then(()=>false,e=>e.status===503)")
            else:
                assert original_state == "degraded"
                assert cdp.evaluate("IC.api('/v1/cells/stack-frontend/stop',{method:'POST'}).then(c=>c.state==='stopped')")
            changed = store_inventory()
            assert changed != baseline
            start = mark()
            click("[data-action=deploy-template]")
            accept()
            wait_http(start, "POST", "/v1/containers/apply", 409)
            cdp.wait(exists('#store-deploy-form[data-state="stale"]'), "readonly stale plan rejected")
            assert cdp.evaluate("window.__smokeReadonlyChecks") == [True, True, True]
            assert writes_since(start) == [{"method":"POST","path":"/v1/containers/apply","status":409}]
            assert store_inventory() == changed
        finally:
            cdp.evaluate("window.__smokeReadonlyExpected = null; window.__smokeReadonlyChecks = []")

    def exercise_kuma_store(viewer):
        baseline = store_inventory()
        start = mark()
        navigate("store", "#store-catalog")
        click("[data-action='select-template'][data-template='uptime-kuma']")
        cdp.wait(exists("#store-private-setup-warning"), "stateful catalog selected")
        assert cdp.evaluate("document.querySelector('#store-vcpus').disabled && "
                            "document.querySelector('#store-memory').disabled && "
                            "document.querySelector('#store-vcpus').value==='1' && "
                            "document.querySelector('#store-memory').value==='1024'")
        assert cdp.evaluate("!document.querySelector('#store-publish').checked && "
                            "document.querySelector('#store-private-setup-ack').disabled")
        assert cdp.evaluate("document.querySelector('#store-config').innerText.includes("
                            "'095cd15bbd8cb5dee65bdfa52456eabbe0e6b8985341250d6632769b08ba30b2')")
        assert cdp.evaluate("document.querySelector('#store-stateful-retention').innerText.includes('удаление microVM уничтожает') && "
                            "document.querySelector('#store-stateful-retention').innerText.includes('схему v2')")
        assert cdp.evaluate("document.querySelector('#store-private-setup-warning').innerText.includes('открыта до создания первого администратора')")
        assert writes_since(start) == [] and store_inventory() == baseline
        start = mark()
        click("[data-action=review-template]")
        wait_http(start, "POST", "/v1/catalog/uptime-kuma/plan", 403 if viewer else 200)
        cdp.wait(exists('#store-deploy-form[data-state="' + ("denied" if viewer else "ready") + '"]'),
                 "stateful dedicated checked plan")
        assert writes_since(start) == [{"method":"POST", "path":"/v1/catalog/uptime-kuma/plan",
                                       "status":403 if viewer else 200}]
        if viewer:
            assert cdp.evaluate("document.querySelector('[data-action=deploy-template]').disabled")
            assert store_inventory() == baseline
            return
        assert cdp.evaluate("document.querySelector('#store-review').innerText.includes('data:/app/data') && "
                            "document.querySelector('#store-review').innerText.includes('1000:1000') && "
                            "document.querySelector('#store-review').innerText.includes('Нет (не опубликован)')")
        start = mark()
        click("[data-action=deploy-template]")
        cdp.wait("document.querySelector('#confirm-dialog')?.open === true", "stateful explicit deploy confirmation")
        assert cdp.evaluate("document.querySelector('#confirm-message').innerText.includes('первого администратора') && "
                            "document.querySelector('#confirm-message').innerText.includes('не восстанавливает удержанные данные')")
        click("#confirm-cancel")
        cdp.wait(exists('#store-deploy-form[data-state="ready"]'), "stateful deployment cancelled")
        assert writes_since(start) == [] and store_inventory() == baseline
        click("#store-publish")
        assert cdp.evaluate("document.querySelector('[data-action=deploy-template]').disabled && "
                            "document.querySelector('[data-action=review-template]').disabled && "
                            "!document.querySelector('#store-private-setup-ack').disabled")
        click("#store-private-setup-ack")
        cdp.wait("!document.querySelector('[data-action=review-template]').disabled", "private setup acknowledged")
        start = mark()
        click("[data-action=review-template]")
        wait_http(start, "POST", "/v1/catalog/uptime-kuma/plan", 200)
        cdp.wait(exists('#store-deploy-form[data-state="ready"]'), "stateful published plan")
        assert cdp.evaluate("document.querySelector('#store-review').innerText.includes('3001:3001/tcp')")
        assert writes_since(start) == [{"method":"POST", "path":"/v1/catalog/uptime-kuma/plan", "status":200}]
        start = mark()
        click("[data-action=deploy-template]")
        cdp.wait("document.querySelector('#confirm-dialog')?.open === true", "published stateful explicit confirmation")
        click("#confirm-cancel")
        cdp.wait(exists('#store-deploy-form[data-state="ready"]'), "published stateful deployment cancelled")
        click("#store-private-setup-ack")
        assert cdp.evaluate("document.querySelector('[data-action=review-template]').disabled && "
                            "document.querySelector('[data-action=deploy-template]').disabled")
        assert writes_since(start) == [] and store_inventory() == baseline

    def exercise_private_memos_store(viewer):
        baseline = store_inventory()
        start = mark()
        navigate("store", "#store-catalog")
        click("[data-action='select-template'][data-template='memos-private']")
        cdp.wait(exists("#memos-deploy-form"), "advanced Memos selected")
        assert cdp.evaluate("!document.querySelector('#memos-trusted-host-ack').checked && "
                            "document.querySelector('#memos-review-button').disabled && "
                            "document.querySelector('#memos-apply-button').disabled && "
                            "!document.querySelector('#store-publish') && "
                            "!document.querySelector('#memos-deploy-form a, #memos-deploy-form iframe')")
        assert cdp.evaluate("document.querySelector('#memos-access-warning').innerText.includes('сама по себе не даёт') && "
                            "document.querySelector('#memos-private-scope').innerText.includes('без публичного порта') && "
                            "document.querySelector('#memos-schema-warning').innerText.includes('схему v9')")
        assert writes_since(start) == [] and store_inventory() == baseline
        if viewer:
            assert cdp.evaluate("document.querySelector('#memos-deploy-form').dataset.state==='denied' && "
                                "document.querySelector('#memos-trusted-host-ack').disabled")
            return
        cdp.evaluate("(() => {"
                     "const field=document.querySelector('#memos-instance-name');"
                     "field.value='web-memos-private-preview';"
                     "field.dispatchEvent(new Event('input',{bubbles:true}));"
                     "window.__smokeMemosExpected='web-memos-private-preview';"
                     "window.__smokeMemosChecks=[]; })()")
        try:
            click("#memos-trusted-host-ack")
            start = mark()
            click("#memos-review-button")
            wait_http(start, "POST", "/v1/catalog/memos/plan", 200)
            cdp.wait(exists('#memos-deploy-form[data-state="ready"]'), "private Memos checked plan")
            assert writes_since(start) == [{"method":"POST","path":"/v1/catalog/memos/plan","status":200}]
            assert cdp.evaluate("window.__smokeMemosChecks") == [True]
            assert store_inventory() == baseline
            assert cdp.evaluate("document.querySelector('#memos-review').innerText.includes('10001:10001') && "
                                "document.querySelector('#memos-review').innerText.includes('data:/var/opt/memos') && "
                                "document.querySelector('#memos-review').innerText.includes('guest_only; нет DNAT')")
            start = mark()
            click("#memos-apply-button")
            cdp.wait("document.querySelector('#confirm-dialog')?.open === true", "Memos explicit confirmation")
            assert cdp.evaluate("document.querySelector('#confirm-message').innerText.includes('сама по себе не даёт') && "
                                "document.querySelector('#confirm-message').innerText.includes('схему v9')")
            click("#confirm-cancel")
            cdp.wait(exists('#memos-deploy-form[data-state="ready"]'), "Memos cancellation")
            assert writes_since(start) == [] and store_inventory() == baseline
            click("#memos-trusted-host-ack")
            assert cdp.evaluate("document.querySelector('#memos-review-button').disabled && "
                                "document.querySelector('#memos-apply-button').disabled")
            click("#memos-trusted-host-ack")
            start = mark()
            click("#memos-review-button")
            wait_http(start, "POST", "/v1/catalog/memos/plan", 200)
            cdp.wait(exists('#memos-deploy-form[data-state="ready"]'), "Memos re-reviewed private plan")
            assert cdp.evaluate("window.__smokeMemosChecks") == [True,True]
            # Change only a pre-existing disposable cell to invalidate the
            # plan. No workload is actually installed by browser smoke.
            original_state = baseline["cells"][0][1]
            if original_state == "stopped":
                assert cdp.evaluate("IC.api('/v1/cells/stack-frontend/start',{method:'POST'}).then(()=>false,e=>e.status===503)")
            else:
                assert original_state == "degraded"
                assert cdp.evaluate("IC.api('/v1/cells/stack-frontend/stop',{method:'POST'}).then(c=>c.state==='stopped')")
            changed = store_inventory()
            assert changed != baseline
            start = mark()
            click("#memos-apply-button")
            accept()
            wait_http(start, "POST", "/v1/catalog/memos/apply", 409)
            cdp.wait(exists('#memos-deploy-form[data-state="stale"]'), "Memos stale plan refused")
            assert cdp.evaluate("window.__smokeMemosChecks") == [True,True,True]
            assert writes_since(start) == [{"method":"POST","path":"/v1/catalog/memos/apply","status":409}]
            assert store_inventory() == changed and cdp.evaluate("document.querySelector('#memos-apply-button').disabled")
        finally:
            cdp.evaluate("window.__smokeMemosExpected=null;window.__smokeMemosChecks=[]")

    def exercise_stacks(viewer):
        baseline = store_inventory()
        start = mark()
        navigate("stacks", "#stack-batch-manifest")
        localized("#stack-batch-status", "localized independent stack workflow")
        assert cdp.evaluate("document.querySelector('#stack-batch-apply').disabled")
        # Actual visual draft and native File/UTF-8 import remain entirely
        # local; no API plan or mutation until the existing separate consent.
        local_start = mark()
        cdp.evaluate("""(() => {
            for(const [name,value] of Object.entries({name:'web-visual',image:'docker.io/library/alpine@sha256:'+'a'.repeat(64),
                user:'1000:1000',cpu:'1',memory:'128','guest-port':'18080','container-port':'8080'})) {
                document.querySelector('#stack-row-'+name).value=value;
            }
        })()""")
        click("#stack-row-save")
        assert cdp.evaluate("""(() => {
            const row=JSON.parse(document.querySelector('#stack-batch-manifest').value).containers[0];
            return row.name==='web-visual' && row.identity_policy==='non_root_numeric' && row.placement==='isolated' &&
                row.publication_scope==='guest_only' && row.ports[0].host_port===18080 && row.ports[0].container_port===8080 &&
                !('env' in row) && !('command' in row) && !('volumes' in row) && !('cap_add' in row);
        })()""")
        assert mark() == local_start
        # Native Chromium download of only the verified visual subset.
        # The disposable download directory is already private and isolated.
        dest = downloads / "ironcell-stack-draft.json"
        assert not dest.exists()
        cdp.evaluate("document.querySelector('#stack-draft-download').scrollIntoView({block:'center'})")
        position = cdp.evaluate("(()=>{const r=document.querySelector('#stack-draft-download').getBoundingClientRect();return [r.x+r.width/2,r.y+r.height/2]})()")
        assert cdp.evaluate(f"document.elementFromPoint({position[0]},{position[1]})?.id === 'stack-draft-download'")
        cdp.call("Input.dispatchMouseEvent",type="mousePressed",x=position[0],y=position[1],button="left",clickCount=1)
        cdp.call("Input.dispatchMouseEvent",type="mouseReleased",x=position[0],y=position[1],button="left",clickCount=1)
        deadline=time.monotonic()+15
        while not dest.is_file() and time.monotonic()<deadline: time.sleep(.1)
        assert dest.is_file() and 0<dest.stat().st_size<=256*1024
        saved=dest.read_text(encoding="utf-8")
        assert json.loads(saved)==json.loads(cdp.evaluate("document.querySelector('#stack-batch-manifest').value"))
        assert set(json.loads(saved))=={"containers"} and "plan_digest" not in saved
        dest.unlink()
        click("#stack-batch-clear")
        cdp.evaluate("""(() => {
            const file=document.querySelector('#stack-local-file');
            const dt=new DataTransfer();
            dt.items.add(new File(["""+json.dumps(saved)+"""],'ironcell-stack-draft.json',{type:'application/json'}));
            file.files=dt.files;file.dispatchEvent(new Event('change'));
        })()""")
        cdp.wait("document.querySelector('#stack-batch-manifest').value === "+json.dumps(saved),"downloaded stack draft round trips")
        assert mark()==local_start
        click("#stack-batch-clear")
        imported = '{"containers":[{"name":"web-import","image":"alpine","env":{"FIXTURE_ONLY":"value"}}]}'
        cdp.evaluate("""(() => {
            const file=document.querySelector('#stack-local-file');
            const dt=new DataTransfer();
            dt.items.add(new File(["""+json.dumps(imported)+"""],'local.json',{type:'application/json'}));
            file.files=dt.files;file.dispatchEvent(new Event('change'));
        })()""")
        cdp.wait("document.querySelector('#stack-batch-manifest').value === "+json.dumps(imported), "local JSON import")
        assert cdp.evaluate("document.querySelector('#stack-row-save').disabled && document.querySelector('#stack-draft-download').disabled")
        assert mark() == local_start
        cdp.evaluate("""(() => {
            const file=document.querySelector('#stack-local-file');
            const dt=new DataTransfer();
            dt.items.add(new File([new Uint8Array([0xc3,0x28])],'bad.json',{type:'application/json'}));
            file.files=dt.files;file.dispatchEvent(new Event('change'));
        })()""")
        cdp.wait("document.querySelector('#stack-composer-status').textContent.includes('Черновик не изменён')", "invalid UTF-8 refused")
        assert cdp.evaluate("document.querySelector('#stack-batch-manifest').value === "+json.dumps(imported))
        assert mark() == local_start
        click("#stack-batch-clear")
        manifest = json.dumps({"containers": [{
            "name": "web-stack-preview", "image": "docker.io/library/alpine:latest", "user": "1000:1000",
        }]})
        cdp.evaluate("""(() => {
            const field = document.querySelector('#stack-batch-manifest');
            field.value = """ + json.dumps(manifest) + """;
            field.dispatchEvent(new Event('input',{bubbles:true}));
        })()""")
        cdp.wait(exists('#stack-batch-status[data-state="ready-to-preview"]'), "valid separate stack manifest")
        assert writes_since(start) == [], "draft stack editing issued a mutation"
        assert store_inventory() == baseline
        # Preview itself requires an explicit confirmation; cancel first and
        # verify that not even the read-only plan POST has been sent.
        start = mark()
        click("#stack-batch-preview")
        cdp.wait("document.querySelector('#confirm-dialog')?.open === true", "explicit stack preview confirmation")
        click("#confirm-cancel")
        cdp.wait(exists('#stack-batch-status[data-state="ready-to-preview"]'), "stack preview cancelled")
        assert writes_since(start) == [], "cancelled stack preview issued a request"
        start = mark()
        click("#stack-batch-preview")
        accept()
        wait_http(start, "POST", "/v1/containers/plan", 403 if viewer else 200)
        expected = "denied" if viewer else "planned-ready"
        cdp.wait(exists(f'#stack-batch-status[data-state="{expected}"]'), "separate stack preview settled")
        localized("#stack-batch-status", "localized stack plan response")
        writes = writes_since(start)
        assert len(writes) == 1 and writes[0]["path"] == "/v1/containers/plan", writes
        assert store_inventory() == baseline, "stack preview modified inventory"
        if viewer:
            assert cdp.evaluate("document.querySelector('#stack-batch-apply').disabled && "
                                "document.querySelector('#stack-batch-preview').disabled")
        else:
            cdp.wait("document.querySelector('#stack-batch-result')?.innerText.includes('web-stack-preview') && "
                     "!document.querySelector('#stack-batch-apply')?.disabled", "explicit stack apply available")
            start = mark()
            click("#stack-batch-apply")
            cdp.wait("document.querySelector('#confirm-dialog')?.open === true", "explicit stack apply confirmation")
            click("#confirm-cancel")
            cdp.wait(exists('#stack-batch-status[data-state="planned-ready"]'), "stack apply cancelled")
            assert writes_since(start) == [], "cancelled stack apply issued a request"
            assert store_inventory() == baseline
            # The earlier API smoke deliberately retained exactly the first
            # failed checked-apply cell. Startup recovery may normalize it
            # to stopped. There is no guest disk/workload and fixture assets
            # are absent, so a failed start of that same cell is a safe,
            # real registered-state change without creating another cell.
            assert len(baseline["cells"]) == 1 and baseline["cells"][0][0] == "stack-frontend", baseline
            assert baseline["cells"][0][1] in ("stopped", "degraded")
            assert baseline["containers"] == [] and baseline["ports"] == []
            start = mark()
            if baseline["cells"][0][1] == "stopped":
                assert cdp.evaluate("IC.api('/v1/cells/stack-frontend/start', {method:'POST'}).then(()=>false,e=>e.status===503)")
                wait_http(start, "POST", "/v1/cells/stack-frontend/start", 503)
                changed_state = "degraded"
            else:
                assert cdp.evaluate("IC.api('/v1/cells/stack-frontend/stop', {method:'POST'}).then(c=>c.name==='stack-frontend' && c.state==='stopped')")
                wait_http(start, "POST", "/v1/cells/stack-frontend/stop", 200)
                changed_state = "stopped"
            changed = store_inventory()
            assert changed == {**baseline, "cells": [["stack-frontend", changed_state, *baseline["cells"][0][2:]]]}, changed
            start = mark()
            click("#stack-batch-apply")
            accept()
            wait_http(start, "POST", "/v1/containers/apply", 409)
            cdp.wait(exists('#stack-batch-status[data-state="plan-drift"]'), "stale checked stack rejected")
            localized("#stack-batch-status", "localized stale stack outcome")
            assert writes_since(start) == [{"method":"POST", "path":"/v1/containers/apply", "status":409}], writes_since(start)
            assert cdp.evaluate("document.querySelector('#stack-batch-apply').disabled && "
                                "!document.querySelector('#stack-batch-preview').disabled")
            assert store_inventory() == changed, "stale checked apply changed inventory"

    def exercise_private_vikunja_store(viewer):
        baseline = store_inventory()
        start = mark()
        navigate("store", "#store-catalog")
        click("[data-action='select-template'][data-template='vikunja-private']")
        cdp.wait(exists("#vikunja-deploy-form"), "private Vikunja selected")
        assert cdp.evaluate("!document.querySelector('#vikunja-trusted-host-ack').checked && "
                            "!document.querySelector('#vikunja-registration-ack').checked && "
                            "document.querySelector('#vikunja-review-button').disabled && "
                            "document.querySelector('#vikunja-apply-button').disabled && "
                            "!document.querySelector('#store-publish, #vikunja-deploy-form a, #vikunja-deploy-form iframe')")
        assert cdp.evaluate("document.querySelector('#vikunja-private-scope').innerText.includes('InternetOnly') && "
                            "document.querySelector('#vikunja-setup-warning').innerText.includes('ВКЛЮЧЕНА')")
        assert writes_since(start) == [] and store_inventory() == baseline
        if viewer:
            assert cdp.evaluate("document.querySelector('#vikunja-deploy-form').dataset.state==='denied' && "
                                "document.querySelector('#vikunja-registration-ack').disabled")
            return
        click("#vikunja-trusted-host-ack")
        assert cdp.evaluate("document.querySelector('#vikunja-review-button').disabled")
        click("#vikunja-registration-ack")
        start = mark()
        click("#vikunja-review-button")
        # This ordinary disposable daemon uses the default unrestricted
        # policy. Do not change policy just to pass the browser smoke.
        wait_http(start, "POST", "/v1/catalog/vikunja/plan", 409)
        cdp.wait(exists('#vikunja-deploy-form[data-state="failed"]'), "Vikunja InternetOnly requirement")
        assert writes_since(start) == [{"method":"POST","path":"/v1/catalog/vikunja/plan","status":409}]
        assert cdp.evaluate("document.querySelector('#vikunja-apply-button').disabled && "
                            "document.querySelector('#vikunja-status').innerText.includes('InternetOnly')")
        assert store_inventory() == baseline

    def exercise_projects():
        start = mark()
        navigate("projects", "#project-groups")
        wait_http(start, "GET", "/v1/projects", 200)
        localized("#project-groups", "localized empty registered project inventory")
        localized('[data-view="projects"]', "localized projects navigation")
        assert cdp.evaluate("!document.querySelector('#project-groups [data-project-stack]')")
        assert cdp.evaluate("document.querySelector('#project-filter')?.type === 'search'")
        assert writes_since(start) == []

        # Actual browser file, not just a synthetic Blob.
        cdp.evaluate("document.querySelector('#project-inventory-download').scrollIntoView({block:'center'})")
        position = cdp.evaluate("(()=>{const r=document.querySelector('#project-inventory-download').getBoundingClientRect();return [r.x+r.width/2,r.y+r.height/2]})()")
        assert cdp.evaluate(f"document.elementFromPoint({position[0]},{position[1]})?.id === 'project-inventory-download'")
        dest = downloads / "ironcell-project-inventory.json"
        assert not dest.exists()
        before_export = mark()
        cdp.call("Input.dispatchMouseEvent", type="mousePressed", x=position[0], y=position[1], button="left", clickCount=1)
        cdp.call("Input.dispatchMouseEvent", type="mouseReleased", x=position[0], y=position[1], button="left", clickCount=1)
        deadline = time.monotonic() + 15
        while not dest.is_file() and time.monotonic() < deadline:
            time.sleep(.15)
        assert dest.is_file(), "browser project inventory JSON download absent"
        raw = dest.read_text()
        assert len(raw.encode()) <= 1048832 and admin_token not in raw and viewer_token not in raw
        assert json.loads(raw) == {"schema_version":1,"kind":"ironcell_project_inventory_report","deployable":False,
            "inventory":{"version":1,"groups":[],"pending":[],"retained_volume_owners":[]}}
        assert mark() == before_export, "project export made an API request"
        dest.unlink()

    def exercise_access_map():
        # Browser-only registered fixture, real authorized GETs still hit the
        # disposable mock daemon. No VM, port, app request or mutation.
        cdp.evaluate("""(() => {
            const original=window.fetch, t="2026-01-01T00:00:00Z";
            const fixture={original,changed:false,mismatch:false,duplicate:false};
            window.__accessMapFixture=fixture;
            const port=(host_port,container_port)=>({host_port,container_port,protocol:"tcp"});
            const makeCell=(name,ip_address)=>({name,ip_address,created_at:t,kind:"isolated",state:"running",
                container_count:1,vcpus:1,memory_mib:128,pending_deployments:[]});
            const cells=[makeCell("iso-map-private","10.77.0.100"),makeCell("iso-map-web","10.77.0.101")];
            const make=(name,cell_name,ports,publication_scope)=>({name,cell_name,ports,publication_scope,
                created_at:t,image:"alpine",state:"running",stack:null,vcpus:1,memory_mib:128,placement:{reason:"explicit_isolated"}});
            const workloads=[make("map-private",cells[0].name,[port(5230,5230)],"guest_only"),
                make("map-web",cells[1].name,[port(8080,80)])];
            const projects={version:1,groups:[{stack:null,cells:cells.map(c=>({name:c.name,kind:c.kind,state:c.state,other_registered_workloads:0})),
                workloads:workloads.map(w=>({name:w.name,cell_name:w.cell_name,image:w.image,state:w.state,
                    publication:w.publication_scope||"host_intent",port_count:1,has_error:false})),logical_vcpus:2,logical_memory_mib:256}],
                pending:[],retained_volume_owners:[]};
            window.fetch=async (input,options) => {
                const path=new URL(typeof input==="string"?input:input.url,location.href).pathname;
                const method=(options?.method||input.method||"GET").toUpperCase();
                const res=await original(input,options);
                if(method!=="GET"||!res.ok||!["/v1/ports","/v1/cells","/v1/containers","/v1/projects"].includes(path))return res;
                const data=path==="/v1/ports"?[{...port(8080,80),container_name:"map-web",cell_name:cells[1].name,
                    target_ip:fixture.mismatch?cells[0].ip_address:cells[1].ip_address,active:true}]:
                    path==="/v1/cells"?(fixture.duplicate?[...cells,cells[0]]:cells):path==="/v1/projects"?projects:
                    workloads.map(w=>fixture.changed&&w.name==="map-private"?{...w,created_at:"2026-01-02T00:00:00Z"}:w);
                const headers=new Headers(res.headers);headers.delete("content-length");
                return new Response(JSON.stringify(data),{status:200,headers});
            };
        })()""")
        try:
            start=mark()
            navigate("ports",'#access-map-status[data-state="registered"]')
            for path in ("/v1/ports","/v1/cells","/v1/containers","/v1/projects"):
                wait_http(start,"GET",path,200)
            assert cdp.evaluate("document.querySelector('#access-map-results').textContent.includes('Только внутри гостя') && !document.querySelector('#access-map-results').textContent.includes('10.77.0.')")
            before=mark()
            cdp.evaluate("""document.querySelector('#access-map-filter').value='5230';
                document.querySelector('#access-map-filter').dispatchEvent(new Event('input'))""")
            assert cdp.evaluate("document.querySelectorAll('#access-map-results [data-open-access-workload]').length===1")
            assert mark()==before
            click('[data-open-access-workload="map-private"]')
            cdp.wait(exists('#workload-filter-status[data-state="exact"]'),"matching current registry incarnation")
            assert cdp.evaluate("!!document.querySelector('#workload-filter-results [data-container-name=map-private]') && !document.querySelector('#workload-filter-results [data-container-name=map-web]')")
            navigate("ports",'#access-map-status[data-state="registered"]')
            cdp.evaluate("window.__accessMapFixture.changed=true")
            click('[data-open-access-workload="map-private"]')
            cdp.wait(exists('#workload-filter-status[data-state="missing"]'),"replaced registry incarnation denied")
            assert cdp.evaluate("!document.querySelector('#workload-filter-results [data-container-name]')")
            cdp.evaluate("window.__accessMapFixture.changed=false")
            navigate("ports",'#access-map-status[data-state="registered"]')
            cdp.evaluate("window.__accessMapFixture.duplicate=true")
            click('[data-open-access-workload="map-private"]')
            cdp.wait(exists('#workload-filter-status[data-state="missing"]'),"duplicate current cell denied")
            assert cdp.evaluate("!document.querySelector('#workload-filter-results [data-container-name]')")
            cdp.evaluate("window.__accessMapFixture.duplicate=false;window.__accessMapFixture.mismatch=true")
            navigate("ports",'#access-map-status[data-state="unknown"]')
            assert cdp.evaluate("!document.querySelector('[data-open-access-workload]')")
            assert writes_since(start)==[]
        finally:
            cdp.evaluate("window.fetch=window.__accessMapFixture.original;delete window.__accessMapFixture")

    def exercise_cell_drilldown():
        # Browser-only typed registry fixtures; actual authorized GETs still
        # hit the disposable mock daemon. No guest, VM, log or mutation.
        cdp.evaluate("""(() => {
            const original=window.fetch, t="2026-01-01T00:00:00Z";
            const fixture={original,mode:"valid"};window.__cellDrilldownFixture=fixture;
            const makeCell=(name,count,ip_address)=>({name,kind:"isolated",state:"running",created_at:t,container_count:count,
                pending_deployments:[],vcpus:1,memory_mib:512,reserved_memory_mib:128,disk_gib:8,ip_address});
            const cells=[makeCell("drill-cell",2,"10.77.0.100"),makeCell("drill-cell-other",1,"10.77.0.101")];
            const make=(name,cell_name)=>({name,cell_name,created_at:t,image:"alpine",state:"running",vcpus:1,memory_mib:128,
                ports:[],stack:null,placement:{reason:"explicit_isolated"}});
            const workloads=[make("drill-one",cells[0].name),make("drill-two",cells[0].name),make("drill-other",cells[1].name)];
            window.fetch=async (input,options) => {
                const path=new URL(typeof input==="string"?input:input.url,location.href).pathname;
                const method=(options?.method||input.method||"GET").toUpperCase();
                const res=await original(input,options);
                if(method!=="GET"||!res.ok||!["/v1/cells","/v1/containers"].includes(path))return res;
                let data=path==="/v1/cells"?cells:workloads;
                if(path==="/v1/cells"&&fixture.mode==="replaced")data=[{...cells[0],created_at:"2026-01-02T00:00:00Z"},cells[1]];
                if(path==="/v1/cells"&&fixture.mode==="missing")data=[cells[1]];
                if(path==="/v1/cells"&&fixture.mode==="duplicate")data=[...cells,cells[0]];
                if(path==="/v1/cells"&&fixture.mode==="count")data=[{...cells[0],container_count:3},cells[1]];
                const headers=new Headers(res.headers);headers.delete("content-length");
                return new Response(JSON.stringify(data),{status:200,headers});
            };
        })()""")
        try:
            start=mark()
            navigate("cells",'[data-open-cell-workloads="drill-cell"]')
            click('[data-open-cell-workloads="drill-cell"]')
            cdp.wait(exists('#cell-drilldown-status[data-state="exact"]'),"exact selected cell members")
            assert cdp.evaluate("""!!document.querySelector('#cell-drilldown-results [data-container-name=drill-one]') &&
                !!document.querySelector('#cell-drilldown-results [data-container-name=drill-two]') &&
                !document.querySelector('#cell-drilldown-results [data-container-name=drill-other]') &&
                !document.querySelector('#container-deploy-form')""")
            for mode in ("replaced","missing"):
                cdp.evaluate("window.__cellDrilldownFixture.mode="+json.dumps(mode))
                click("#refresh-view")
                cdp.wait(exists('#cell-drilldown-status[data-state="unknown"]'),"shell refresh preserves exact selection")
                assert not cdp.evaluate("document.querySelector('[data-container-name=drill-other]')!==null")
            cdp.evaluate("window.__cellDrilldownFixture.mode='valid'")
            click("#refresh-view")
            cdp.wait(exists('#cell-drilldown-status[data-state="exact"]'),"shell refresh rebinds original selection")
            for mode in ("replaced","duplicate","count"):
                cdp.evaluate("window.__cellDrilldownFixture.mode='valid'")
                navigate("cells",'[data-open-cell-workloads="drill-cell"]')
                cdp.evaluate("window.__cellDrilldownFixture.mode="+json.dumps(mode))
                click('[data-open-cell-workloads="drill-cell"]')
                cdp.wait(exists('#cell-drilldown-status[data-state="unknown"]'),"uncertain selected cell registry refused")
                assert cdp.evaluate("!document.querySelector('#cell-drilldown-results [data-container-name]')")
            cdp.evaluate("window.__cellDrilldownFixture.mode='valid'")
            click("#cell-drilldown-clear")
            cdp.wait(exists('#workload-filter-results [data-container-name="drill-other"]'),"explicit clear restores ordinary inventory")
            assert writes_since(start)==[]
            assert cdp.evaluate(f"window.__smokeHttp.slice({start}).every(r=>!/(security|logs|volumes)$/.test(r.path))")
        finally:
            cdp.evaluate("window.fetch=window.__cellDrilldownFixture.original;delete window.__cellDrilldownFixture")

    def exercise_host_update(viewer):
        start = mark()
        navigate("host-update", "#host-update-status")
        wait_http(start, "GET", "/v1/os-update", 403 if viewer else 200)
        expected = "denied" if viewer else "unavailable"
        cdp.wait(exists(f'#host-update-status[data-state="{expected}"]'), "unavailable or denied OS update")
        localized("#host-update-status", "localized host update status")
        assert cdp.evaluate("""['check','stage','rollback'].every(
            action=>document.querySelector('#host-update-'+action)?.disabled === true)""")
        if viewer:
            assert cdp.evaluate("document.querySelector('#host-update-refresh').disabled")
        else:
            assert not cdp.evaluate("document.querySelector('#host-update-refresh').disabled")
            assert cdp.evaluate(exists('#host-update-summary [data-update-state]'))
            screenshot("host-update")
            click("#host-update-refresh")
            # When explicitly refreshing, expect a second read rather than
            # any hidden update command or automatic action.
            cdp.wait(f"window.__smokeHttp.slice({start}).filter(r=>r.method==='GET' && "
                     "r.path==='/v1/os-update' && r.status===200).length===2",
                     "explicit update status refresh")
            cdp.wait(exists('#host-update-status[data-state="unavailable"]'), "refresh remains unavailable")
        assert writes_since(start) == [], "reading OS update status triggered a mutation"

    login(viewer_token)
    cdp.wait(exists('#session-role[data-role="viewer"]'), "authenticated viewer role")
    cdp.wait(exists('#sidebar-role[data-role="viewer"]'), "viewer role in shell")
    assert cdp.evaluate("document.querySelector('#session-expiry').dataset.kind === 'scoped' && "
                        "Number.isFinite(Date.parse(document.querySelector('#session-expiry').textContent))")
    localized("#session-role", "localized viewer role")
    assert cdp.evaluate("document.documentElement.lang === 'ru'")
    localized('[data-view="dashboard"]', "localized dashboard navigation")
    observe_fetches()
    start = mark()
    navigate("backup-center", "#view-content")
    cdp.wait("document.querySelector('#view-content').innerText.includes('Только для администратора')", "viewer backup inventory blocked")
    assert cdp.evaluate(f"!window.__smokeHttp.slice({start}).some(r=>r.path==='/v1/snapshots/inventory')")
    assert not writes_since(start), "viewer backup inventory triggered a mutation"
    navigate("metrics", "#metrics-allocation")
    cdp.wait(exists('[data-resource="cells"]'), "logical capacity rendered")
    cdp.wait(exists('#metrics-host [data-host-metric="memory_available_bytes"]'), "measured host telemetry rendered")
    cdp.wait(exists('#metrics-api-requests [data-api-counter="completed"]'), "API request telemetry rendered")
    cdp.wait(exists('#metrics-api-requests [data-api-latency="p95"]'), "latency bound rendered")
    navigate("diagnostics", "#diagnostics-checks")
    cdp.wait(exists("[data-check-id]"), "node preflight checks rendered")
    assert cdp.evaluate("document.querySelector('#support-download').disabled")
    click("#support-prepare")
    cdp.wait(exists('#support-status[data-status="ready"]'), "redacted support report prepared")
    assert not cdp.evaluate("document.querySelector('#support-download').disabled")
    localized("#support-status", "localized support report status")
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
    # Real authorized diagnostics GET followed by bounded synthetic rows;
    # filtering and counts are only a client presentation test.
    cdp.evaluate("""(() => {
        const original=window.fetch;
        const fixture={original,invalid:false};window.__diagnosticFilterFixture=fixture;
        window.fetch=async (input,options) => {
            const response=await original(input,options);
            const path=new URL(typeof input==="string"?input:input.url,location.href).pathname;
            if(path!=="/v1/diagnostics"||!response.ok||(options?.method||"GET")!=="GET")return response;
            const checks=[{id:"kvm",status:"fail",summary:"Synthetic failure"},
                {id:"firmware",status:"warn",summary:"Synthetic warning"},
                {id:"future_check",status:"future",summary:"Synthetic unknown"}];
            if(fixture.invalid)checks.push(checks[0]);
            return new Response(JSON.stringify({ready_for_workloads:true,checks}),
                {status:200,headers:{"content-type":"application/json"}});
        };
    })()""")
    try:
        start=mark()
        cdp.evaluate("IC.refresh()")
        cdp.wait(exists('#diagnostics-filter-status[data-state="filtered"]') +
                 " && document.querySelectorAll('#diagnostics-check-rows tr').length===3", "synthetic diagnostic inventory")
        wait_http(start,"GET","/v1/diagnostics",200)
        before=mark()
        for state, count in (("fail",1),("warn",1),("unknown",1),("pass",0),("all",3)):
            cdp.evaluate("document.querySelector('#diagnostics-filter').value=" + json.dumps(state) +
                         ";document.querySelector('#diagnostics-filter').dispatchEvent(new Event('change'))")
            assert cdp.evaluate(f"document.querySelectorAll('#diagnostics-check-rows tr').length==={count}")
            assert cdp.evaluate("document.querySelector('#diagnostics-filter-status').textContent.includes('ошибок 1, предупреждений 1, неизвестных 1, пройденных 0')")
            assert cdp.evaluate("document.querySelector('#diagnostics-readiness [data-ready]').dataset.ready==='true'")
            assert cdp.evaluate(f"document.querySelector('#diagnostics-no-matches').hidden==={'true' if count else 'false'}")
        assert mark()==before and writes_since(start)==[]
        cdp.evaluate("window.__diagnosticFilterFixture.invalid=true;IC.refresh()")
        cdp.wait(exists('#diagnostics-filter-status[data-state="invalid"]'), "duplicate diagnostic record refuses totals")
        assert cdp.evaluate("!document.querySelector('#diagnostics-filter') && document.querySelector('#diagnostics-readiness [data-ready]').dataset.ready==='unknown'")
        assert writes_since(start)==[]
    finally:
        cdp.evaluate("window.fetch=window.__diagnosticFilterFixture.original;delete window.__diagnosticFilterFixture")
    start = mark()
    navigate("credentials", "#view-content")
    wait_http(start, "GET", "/v1/auth/credentials", 403)
    cdp.wait(exists('#view-content [data-status="denied"]'), "viewer denied credential administration")
    localized('#view-content [data-status="denied"]', "localized credential denial")
    assert not cdp.evaluate(exists("#credential-issue-form"))
    start = mark()
    navigate("audit", "#audit-events")
    wait_http(start, "GET", "/v1/audit/page", 403)
    cdp.wait(exists('#audit-summary[data-status="denied"]'), "viewer denied audit export")
    localized("#audit-summary", "localized audit denial")
    assert cdp.evaluate("document.querySelector('#audit-download').disabled && document.querySelector('#audit-older').disabled")
    navigate("maintenance", "#maintenance-toggle")
    start = mark()
    click("#maintenance-toggle")
    accept()
    wait_http(start, "POST", "/v1/maintenance", 403)
    cdp.wait("document.querySelector('#maintenance-toggle')?.dataset.enabled === 'false' && "
             "!document.querySelector('#maintenance-toggle')?.disabled", "viewer mutation denied")
    assert cdp.evaluate("IC.api('/v1/maintenance').then(m=>m.enabled===false)")
    navigate("cells", "#cell-create-form")
    cdp.wait(exists('#cell-vmm-metrics'), "viewer host VMM process metrics rendered")
    assert cdp.evaluate("document.querySelector('#cell-vmm-metrics').textContent.includes('RSS процесса VMM')")
    assert cdp.evaluate("IC.api('/v1/cell-metrics').then(rows=>Array.isArray(rows) && rows.every(r=>Object.keys(r).sort().join(',')==='name,vmm'))")
    cdp.evaluate("document.querySelector('#cell-create-form input[name=name]').value='web-denied'")
    start = mark()
    click("#cell-create-form button[type=submit]")
    wait_http(start, "POST", "/v1/cells", 403)
    localized("#notifications", "localized cell permission denial")
    assert cdp.evaluate("IC.api('/v1/cells').then(cells=>!cells.some(cell=>cell.name==='web-denied'))")
    navigate("containers", "#stack-plan-form")
    preview = json.dumps({"containers": [{"name": "web-preview", "image": "docker.io/library/alpine:latest", "user": "1000:1000",
                                          "command": ["SMOKE_SECRET_COMMAND"], "env": {"SECRET": "SMOKE_SECRET_VALUE"}}]})
    def set_stack_manifest(value):
        cdp.evaluate("(()=>{const t=document.querySelector('#stack-plan-manifest');t.value=" +
                     json.dumps(value) + ";t.dispatchEvent(new Event('input',{bubbles:true}));})()")
    set_stack_manifest(preview)
    cdp.wait("!document.querySelector('[data-action=preview-stack-plan]')?.disabled", "valid stack plan input")
    start = mark()
    click("[data-action=preview-stack-plan]")
    wait_http(start, "POST", "/v1/containers/plan", 403)
    cdp.wait(exists('#stack-plan-status[data-status="denied"]') + " && "
             "!document.querySelector('#stack-plan-form')?.hasAttribute('aria-busy')", "viewer denied stack plan")
    localized("#stack-plan-status", "localized stack plan denial")
    assert cdp.evaluate("document.querySelector('[data-action=preview-stack-plan]').disabled")
    assert cdp.evaluate("document.querySelector('#stack-plan-result').textContent === ''")
    from web_start_browser_smoke import exercise_individual_start
    exercise_individual_start(cdp,navigate,click,mark,writes_since,wait_http,viewer=True)
    from web_init_security_browser_smoke import exercise_init_security
    exercise_init_security(cdp,navigate,click,mark,writes_since)
    from web_workload_log_browser_smoke import exercise_workload_logs
    exercise_workload_logs(cdp,navigate,click,mark,writes_since,viewer=True)
    exercise_store_instances()
    exercise_workload_navigation()
    exercise_store(viewer=True)
    exercise_readonly_store(viewer=True)
    exercise_readonly_store(viewer=True, template="whoami")
    exercise_readonly_store(viewer=True, template="cyberchef")
    exercise_kuma_store(viewer=True)
    exercise_private_memos_store(viewer=True)
    exercise_private_vikunja_store(viewer=True)
    exercise_stacks(viewer=True)
    exercise_host_update(viewer=True)
    exercise_projects()
    exercise_access_map()
    exercise_cell_drilldown()
    click("#logout")
    cdp.wait("document.querySelector('#sidebar-role').dataset.role === 'unknown' && "
             "document.querySelector('#sidebar-role').textContent === '' && "
             "!document.querySelector('#session-expiry')", "viewer identity cleared on logout")
    # Combined viewer map/navigation and draft checks share the same loopback
    # source as subsequent admin tests. The disposable limiter has a fixed
    # 60-second window; start a fresh window after logout, not a retry.
    time.sleep(61)
    login(admin_token)
    cdp.wait(exists('#session-role[data-role="admin"]'), "authenticated administrator role")
    cdp.wait(exists('#sidebar-role[data-role="admin"]'), "admin role in shell")
    assert cdp.evaluate("document.querySelector('#session-expiry').dataset.kind === 'bootstrap'")
    cdp.wait(exists("#status-node"), "dashboard data")
    screenshot("dashboard")
    cdp.call("Emulation.setDeviceMetricsOverride", width=390, height=844,
             deviceScaleFactor=1, mobile=True)
    cdp.wait("document.documentElement.scrollWidth <= window.innerWidth + 2",
             "mobile dashboard fits viewport")
    cdp.call("Emulation.clearDeviceMetricsOverride")
    navigate("maintenance", "#maintenance-toggle")
    start = mark()
    click("#maintenance-toggle")
    accept()
    wait_http(start, "POST", "/v1/maintenance", 200)
    cdp.wait("document.querySelector('#maintenance-toggle')?.dataset.enabled === 'true' && "
             "(/[А-Яа-яЁё]/u).test(document.querySelector('#maintenance-toggle').innerText)",
             "admin maintenance enabled")
    assert cdp.evaluate("IC.api('/v1/maintenance').then(m=>m.enabled===true)")
    navigate("cells", "#cell-create-form")
    cdp.wait(exists('#workload-admission[data-state="frozen"]'), "cell admission visibly frozen")
    assert cdp.evaluate("document.querySelector('#cell-create-form button[type=submit]').disabled")
    navigate("containers", "#container-deploy-form")
    cdp.wait(exists('#workload-admission[data-state="frozen"]'), "container admission visibly frozen")
    assert cdp.evaluate("document.querySelector('#container-deploy-form button[type=submit]').disabled")
    navigate("maintenance", "#maintenance-toggle")
    start = mark()
    click("#maintenance-toggle")
    accept()
    wait_http(start, "POST", "/v1/maintenance", 200)
    cdp.wait("document.querySelector('#maintenance-toggle')?.dataset.enabled === 'false' && "
             "(/[А-Яа-яЁё]/u).test(document.querySelector('#maintenance-toggle').innerText)",
             "admin maintenance disabled")
    assert cdp.evaluate("IC.api('/v1/maintenance').then(m=>m.enabled===false)")
    from web_volume_browser_smoke import exercise_named_volume_panel
    exercise_named_volume_panel(cdp, navigate, click, mark, writes_since, wait_http)
    exercise_individual_start(cdp,navigate,click,mark,writes_since,wait_http,viewer=False)
    exercise_projects()
    exercise_store_instances()
    exercise_store(viewer=False)
    exercise_readonly_store(viewer=False)
    exercise_readonly_store(viewer=False, template="whoami")
    exercise_readonly_store(viewer=False, template="cyberchef")
    exercise_kuma_store(viewer=False)
    exercise_private_memos_store(viewer=False)
    # Added independent private-policy exercise consumes the disposable
    # fixed-minute loopback budget (confirmed 429 at request 435 later).
    # Wait once for a fresh window; never retry a rejected mutation.
    time.sleep(61)
    exercise_private_vikunja_store(viewer=False)
    from web_public_oci_browser_smoke import exercise_public_oci
    exercise_public_oci(cdp, navigate, click, mark, writes_since, wait_http)
    exercise_stacks(viewer=False)
    exercise_host_update(viewer=False)
    exercise_workload_logs(cdp,navigate,click,mark,writes_since,viewer=False)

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
    start = mark()
    click("[data-action=preview-stack-plan]")
    wait_http(start, "POST", "/v1/containers/plan", 200)
    cdp.wait(exists('#stack-plan-status[data-status="complete"]') + " && "
             "document.querySelector('#stack-plan-result')?.innerText.includes('web-preview')",
             "live registered preview complete")
    localized("#stack-plan-result", "localized stack preview output")
    result = cdp.evaluate("document.querySelector('#stack-plan-result').innerText")
    assert "web-preview" in result and "SMOKE_SECRET_" not in result
    assert cdp.evaluate(exists('#stack-plan-result [data-state="create"]'))
    assert len(writes_since(start)) == 1 and writes_since(start)[0]["path"] == "/v1/containers/plan"
    assert inventory == cdp.evaluate("Promise.all([IC.api('/v1/cells'),IC.api('/v1/containers')]).then(x=>x.map(v=>v.map(r=>r.name).sort()))")
    set_stack_manifest(json.dumps({"containers": [{"name": "duplicate", "image": "alpine"},
                                                  {"name": "duplicate", "image": "alpine"}]}))
    assert cdp.evaluate("document.querySelector('[data-action=preview-stack-plan]').disabled")
    assert cdp.evaluate("document.querySelector('#stack-plan-result').textContent === ''")
    cdp.wait(exists('#stack-plan-status[data-status="invalid"][data-error="duplicate"]'),
             "duplicate manifest validation")
    localized("#stack-plan-status", "localized duplicate manifest validation")
    click("[data-action=clear-stack-plan]")
    assert cdp.evaluate("document.querySelector('#stack-plan-manifest').value === ''")
    navigate("ports", "#view-content")
    navigate("snapshots", "#snapshot-cell-select")
    navigate("cells", "#cell-create-form")
    # The earlier guarded-stack smoke retained its first failed cell;
    # exercise_stacks changed that exact disposable cell above to invalidate
    # a reviewed plan. No actual guest disk/workload exists. Stop the
    # fixture via the real UI if that change left it degraded.
    assert cdp.evaluate("IC.api('/v1/cells').then(cells=>cells.length===1 && cells[0].name==='stack-frontend')")
    cdp.wait("document.querySelector('#cell-vmm-metrics [data-vmm-cell=stack-frontend]')?.closest('tr')?.textContent.includes('Неизвестно')",
             "unobserved VMM values shown as unknown, not zero")
    if cdp.evaluate("IC.api('/v1/cells').then(cells=>cells[0].state!=='stopped')"):
        stop = '#cell-list [data-cell-name="stack-frontend"] button[data-action=stop]'
        start = mark()
        click(stop)
        accept()
        wait_http(start, "POST", "/v1/cells/stack-frontend/stop", 200)
        cdp.wait("IC.api('/v1/cells').then(cells=>cells[0]?.state==='stopped')", "retained fixture cell stopped")
    # Real read-only Admin browser/API inventory over the retained fixture.
    start = mark()
    navigate("backup-center", "#backup-center-groups")
    wait_http(start, "GET", "/v1/snapshots/inventory", 200)
    cdp.wait(exists('[data-backup-cell="stack-frontend"]'), "registered cell in local snapshot inventory")
    assert cdp.evaluate("document.querySelector('[data-backup-cell=stack-frontend]').innerText.includes('нет именованных локальных снимков')")
    cdp.evaluate("document.querySelector('#backup-center-filter').value='missing-fixture'; document.querySelector('#backup-center-filter').dispatchEvent(new Event('input',{bubbles:true}))")
    cdp.wait("document.querySelector('#backup-center-groups').innerText.includes('Подходящих микроВМ и снимков нет')", "local backup inventory filter")
    assert cdp.evaluate(f"window.__smokeHttp.slice({start}).filter(r=>r.method==='GET' && r.path==='/v1/snapshots/inventory').length===1")
    assert not writes_since(start), "backup inventory triggered a mutation"
    cdp.evaluate("document.querySelector('#backup-center-filter').value=''; document.querySelector('#backup-center-filter').dispatchEvent(new Event('input',{bubbles:true}))")
    open_snapshot = '[data-backup-cell="stack-frontend"] [data-action="open-snapshot-cell"]'
    start = mark()
    click(open_snapshot)
    wait_http(start, "GET", "/v1/cells/stack-frontend/snapshots", 200)
    cdp.wait("document.querySelector('#snapshot-cell-select')?.value==='stack-frontend' && document.querySelector('#snapshot-import-form')", "exact backup navigation")
    assert not writes_since(start), "backup navigation triggered a mutation"
    # Synthetic read-only replacement of the selected cell's creation time,
    # after genuine inventory, before targeted view. Never read a sibling.
    navigate("backup-center", "#backup-center-groups")
    cdp.evaluate("""
        (()=>{window.__backupPreviousFetch=window.fetch;
        window.fetch=async (input,options)=>{
            const r=await window.__backupPreviousFetch(input,options);
            if(new URL(typeof input==='string'?input:input.url,location.href).pathname!=='/v1/cells') return r;
            const cells=await r.json();
            return new Response(JSON.stringify(cells.map(c=>c.name==='stack-frontend'?{...c,created_at:'2000-01-01T00:00:00Z'}:c)),
                {status:r.status,headers:r.headers});
        };})()
    """)
    start = mark()
    click(open_snapshot)
    cdp.wait(exists('[data-snapshot-target="unavailable"]'), "changed snapshot incarnation refused")
    assert cdp.evaluate(f"!window.__smokeHttp.slice({start}).some(r=>r.path.endsWith('/snapshots'))")
    assert not writes_since(start), "stale backup navigation triggered a mutation"
    cdp.evaluate("window.fetch=window.__backupPreviousFetch; delete window.__backupPreviousFetch")
    click('[data-action="show-all-snapshot-cells"]')
    cdp.wait(exists("#snapshot-import-form"), "explicit all-cell navigation")
    # Real Admin browser/API contract: import only an already staged
    # same-incarnation backup. This synthetic stopped cell has no staged
    # disk; expected 409 is intentional and must never trigger restore.
    navigate("snapshots", "#snapshot-import-form")
    cdp.wait("!document.querySelector('[data-action=import-snapshot]')?.disabled", "stopped standard snapshot import available")
    # Synthetic Fetch transport only: exercise the exact public helper
    # with real Chromium Response/ReadableStream/TextDecoder objects. The
    # intercepted route never reaches the daemon or snapshot storage.
    start = mark()
    assert cdp.evaluate(r"""
        (async()=>{
          const path='/v1/cells/stack-frontend/snapshots/transport-fixture/import';
          const disk='a'.repeat(64), manifest='b'.repeat(64);
          const timestamp='2026-01-01T00:00:00Z';
          const receipt={schema_version:1,cell_name:'stack-frontend',snapshot_id:'transport-fixture',
            cell_created_at:timestamp,created_at:timestamp,disk_bytes:8589934592,
            sha256:disk,cell_config_sha256:'c'.repeat(64),workloads:[]};
          const raw=JSON.stringify(receipt), original=window.fetch;
          const json={'content-type':'application/json'};
          let calls=0, cancelled=false, chunks=0;
          const cases=[
            {status:201,headers:json,body:raw,ok:true},
            {status:200,headers:json,body:raw},
            {status:206,headers:json,body:raw},
            {status:201,headers:{'content-type':'text/plain'},body:raw},
            {status:201,headers:json,body:raw.replace('"schema_version":1','"schema_version":1,"schema_version":1')},
            {status:201,headers:json,body:'\ufeff'+raw},
            {status:201,headers:json,body:new Uint8Array([0x7b,0x22,0xc3,0x28,0x22,0x7d])},
            {status:201,headers:json,body:raw.replace('"disk_bytes":8589934592','"disk_bytes":1e9')},
            {status:201,headers:json,body:new ReadableStream({
              pull(controller){chunks++;controller.enqueue(new Uint8Array(65536));},
              cancel(){cancelled=true;}
            }), oversized:true}
          ];
          try {
            for(const test of cases){
              window.fetch=async (input,options)=>{
                if(input!==path) return original(input,options);
                calls++;
                if(options.method!=='POST'||options.cache!=='no-store'||options.redirect!=='error'||
                  options.credentials!=='omit'||options.mode!=='same-origin'||
                  options.headers['Content-Type']!=='application/json'||
                  options.body!==JSON.stringify({expected_sha256:disk,expected_manifest_sha256:manifest}))
                  throw new Error('fixture request mismatch');
                return new Response(test.body,{status:test.status,headers:test.headers});
              };
              let accepted=false, rejected=false;
              try {
                const value=await IC.importSnapshot('stack-frontend','transport-fixture',disk,manifest);
                accepted=JSON.stringify(value)===raw;
              } catch(error) {
                rejected=error?.name==='SnapshotImportResponseError';
              }
              if(test.ok?!accepted:!rejected) return false;
              if(test.oversized&&(!cancelled||chunks<5||chunks>7)) return false;
            }
            return calls===cases.length;
          } finally {
            window.fetch=original;
          }
        })()
    """), "snapshot import synthetic native Fetch transport contract"
    assert not writes_since(start), "synthetic import receipt reached daemon"
    cdp.evaluate("document.querySelector('#snapshot-import-id').value='web-import';"
                 "document.querySelector('#snapshot-import-disk').value='a'.repeat(64);"
                 "document.querySelector('#snapshot-import-manifest').value='b'.repeat(64)")
    start = mark()
    click("[data-action=import-snapshot]")
    cdp.wait("document.querySelector('#confirm-dialog')?.open === true", "snapshot import confirmation")
    click("#confirm-cancel")
    cdp.wait("!document.querySelector('[data-action=import-snapshot]')?.disabled", "cancel preserves import form")
    assert not writes_since(start), "cancel sent mutation"
    start = mark()
    click("[data-action=import-snapshot]")
    accept()
    wait_http(start,"POST","/v1/cells/stack-frontend/snapshots/web-import/import",409)
    cdp.wait(exists('#snapshot-import-status[data-state="uncertain"]')+
             " && document.querySelector('[data-action=import-snapshot]')?.disabled","missing staged import fails closed without retry")
    localized("#snapshot-import-status","localized import uncertainty")
    assert len(writes_since(start))==1 and writes_since(start)[0]["path"]=="/v1/cells/stack-frontend/snapshots/web-import/import"
    assert cdp.evaluate("IC.api('/v1/cells/stack-frontend/snapshots').then(x=>Array.isArray(x)&&x.length===0)")
    navigate("cells","#cell-create-form")
    delete = '#cell-list [data-cell-name="stack-frontend"] button[data-action=delete]'
    cdp.wait(exists(delete) + " && !document.querySelector(" + json.dumps(delete) + ")?.disabled", "retained stopped cell delete available")
    click(delete)
    cdp.wait("document.querySelector('#confirm-dialog')?.open === true", "cell deletion confirmation")
    click("#confirm-cancel")
    cdp.wait(exists(delete), "cancel preserves cell")
    cdp.wait("!document.querySelector(" + json.dumps(delete) + ")?.disabled", "cell delete available")
    start = mark()
    click(delete)
    accept()
    wait_http(start, "DELETE", "/v1/cells/stack-frontend", 200)
    cdp.wait("!document.querySelector(" + json.dumps(delete) + ")", "cell deleted")
    assert cdp.evaluate("IC.api('/v1/cells').then(cells=>cells.length===0)")

    navigate("credentials", "#credential-issue-form")
    cdp.evaluate("document.querySelector('#credential-label').value='browser-test';"
                 "document.querySelector('#credential-role').value='viewer';"
                 "document.querySelector('#credential-ttl').value='300'")
    click("#credential-issue")
    accept()
    try:
        cdp.wait("document.querySelector('#issued-token')?.textContent.length > 32",
                 "one-time credential reveal")
    except AssertionError as error:
        # Status-only diagnostics; never include credential content.
        raise AssertionError(f"{error}; request count: {cdp.evaluate('window.__smokeHttp.length')}; trailing statuses: {cdp.evaluate('window.__smokeHttp.slice(-8).map(r=>r.status)')}") from error
    assert cdp.evaluate("localStorage.length === 0 && sessionStorage.length === 0 && document.cookie === ''")
    click("#credential-dismiss")
    cdp.wait("!document.querySelector('#issued-token')", "one-time credential cleared")
    cdp.wait("Array.from(document.querySelectorAll('#credential-list-body tr')).some("
             "r=>r.innerText.includes('browser-test'))", "issued metadata listed")
    cdp.evaluate("Array.from(document.querySelectorAll('#credential-list-body tr')).find("
                 "r=>r.innerText.includes('browser-test')).querySelector('button').click()")
    accept()
    try:
        cdp.wait("!Array.from(document.querySelectorAll('#credential-list-body tr')).some("
                 "r=>r.innerText.includes('browser-test'))", "credential revoked")
    except AssertionError as error:
        # Status-only diagnostics; never include credential content.
        raise AssertionError(f"{error}; request count: {cdp.evaluate('window.__smokeHttp.length')}; trailing statuses: {cdp.evaluate('window.__smokeHttp.slice(-8).map(r=>r.status)')}") from error
    navigate("audit", "#audit-events")
    try:
        cdp.wait(exists('#audit-summary[data-status="ready"][data-page="1"]'), "first authenticated audit page")
    except AssertionError as error:
        # Status-only diagnostics: no request paths, data or credentials.
        raise AssertionError(f"{error}; request count: {cdp.evaluate('window.__smokeHttp.length')}; trailing statuses: {cdp.evaluate('window.__smokeHttp.slice(-8).map(r=>r.status)')}") from error
    localized("#audit-summary", "localized audit page")
    cdp.evaluate("document.querySelector('#audit-limit').value='10';"
                 "document.querySelector('#audit-limit').dispatchEvent(new Event('change'))")
    cdp.wait(exists('#audit-summary[data-status="ready"][data-page="1"][data-count="10"]') + " && "
             "document.querySelectorAll('#audit-events tr').length === 10 && "
             "!document.querySelector('#audit-older').disabled", "bounded page with older events")
    newest_ids = cdp.evaluate("Array.from(document.querySelectorAll('#audit-events tr')).map(r=>r.cells[4].textContent)")
    click("#audit-older")
    cdp.wait(exists('#audit-summary[data-status="ready"][data-page="2"]'), "older authenticated page")
    older_ids = cdp.evaluate("Array.from(document.querySelectorAll('#audit-events tr')).map(r=>r.cells[4].textContent)")
    assert newest_ids and older_ids and set(newest_ids).isdisjoint(older_ids), "audit pages overlap"
    # Filter only the visible page. Download intentionally includes all of it.
    cdp.evaluate("document.querySelector('#audit-search').value='never_match_8517035';"
                 "document.querySelector('#audit-search').dispatchEvent(new Event('input'))")
    cdp.wait(exists('#audit-summary[data-status="ready"][data-filtered="0"]'), "page-local filter")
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
    cdp.wait(exists('#audit-summary[data-status="ready"][data-page="1"]'), "return to newest page")
    # Real authorized audit GET, then bounded synthetic page for exact local
    # action/outcome/search combinations; prior actual export remains intact.
    cdp.evaluate("""(() => {
        const original=window.fetch;window.__auditActionFixture=original;
        const entry={ts:"2027-01-01T00:00:00Z",actor:"synthetic",source:"unix",
            target:"fixture",request_id:"fixture",detail:"details omitted"};
        window.fetch=async (input,options) => {
            const response=await original(input,options);
            const path=new URL(typeof input==="string"?input:input.url,location.href).pathname;
            if(path!=="/v1/audit/page"||!response.ok||(options?.method||"GET")!=="GET")return response;
            const events=[{...entry,action:"container.deploy",outcome:"success"},
                {...entry,action:"container.deploy",outcome:"failure"},
                {...entry,action:"cell.stop",outcome:"success"},
                {...entry,action:"future.action",outcome:"denied"},
                {...entry,action:"unknown",outcome:"failure"}];
            return new Response(JSON.stringify({events,next_cursor:null}),{status:200,headers:{"content-type":"application/json"}});
        };
    })()""")
    try:
        start=mark()
        click("#audit-reload")
        cdp.wait(exists('#audit-summary[data-status="ready"][data-count="5"]'),"synthetic authorized audit page")
        wait_http(start,"GET","/v1/audit/page",200)
        before=mark()
        click("#audit-clear-filters")
        assert cdp.evaluate("document.querySelector('#audit-summary').dataset.filtered==='5'")
        for control,value,event,count in (("action","container.deploy","change",2),
                                          ("outcome","failure","change",1),
                                          ("search","Развёртывание","input",1),
                                          ("search","not present","input",0)):
            cdp.evaluate("document.querySelector('#audit-"+control+"').value="+json.dumps(value)+
                         ";document.querySelector('#audit-"+control+"').dispatchEvent(new Event("+json.dumps(event)+"))")
            assert cdp.evaluate(f"document.querySelector('#audit-summary').dataset.filtered==='{count}'")
        click("#audit-clear-filters")
        assert cdp.evaluate("document.querySelector('#audit-summary').dataset.filtered==='5'")
        cdp.evaluate("document.querySelector('#audit-action').value='__other__';"
                     "document.querySelector('#audit-action').dispatchEvent(new Event('change'))")
        assert cdp.evaluate("document.querySelector('#audit-summary').dataset.filtered==='2' && !document.querySelector('#audit-action option[value=\"future.action\"]')")
        assert mark()==before and writes_since(start)==[]
    finally:
        cdp.evaluate("window.fetch=window.__auditActionFixture;delete window.__auditActionFixture")
    assert cdp.evaluate("localStorage.length === 0 && sessionStorage.length === 0 && document.cookie === ''")

    # Reload must require fresh login rather than revive the credential.
    cdp.call("Page.reload", ignoreCache=True)
    cdp.wait("document.querySelector('#login-screen')?.hidden === false && "
             "document.querySelector('#login-token')?.value === ''", "reload logged out")
    assert cdp.evaluate("localStorage.length === 0 && sessionStorage.length === 0 && document.cookie === ''")

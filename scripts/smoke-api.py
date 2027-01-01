"""Run after cargo build --workspace. Uses temporary state and an isolated network namespace."""
import hashlib
import http.client
import json
import shutil
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import tomllib

# The production daemon requires real nftables. Never test it in the
# caller's network namespace or silently substitute fake networking.
outer = os.environ.get("IRONCELL_OUTER_NETNS")
current = os.readlink("/proc/self/ns/net")
if not outer:
    os.execvp("unshare", ["unshare", "-Urn", "env", f"IRONCELL_OUTER_NETNS={current}", sys.executable, __file__])
assert current != outer, "refusing to alter host networking"
subprocess.run(["ip", "link", "set", "lo", "up"], check=True)

root = Path(__file__).resolve().parents[1]
bins = Path(os.environ.get("CARGO_TARGET_DIR", root / "target")) / "debug"
with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    config = (root / "config/config.toml").read_text()
    # The helper's fixed host Unix socket is not isolated by a network
    # namespace. Explicitly keep all test daemon updater calls disabled,
    # even if packaged defaults later enable the real installed service.
    api_config = tomllib.loads(config)["api"]
    if "host_update_enabled" not in api_config:
        config = config.replace("[api]\n", "[api]\nhost_update_enabled = false\n", 1)
    else:
        config = config.replace("host_update_enabled = true", "host_update_enabled = false", 1)
    assert tomllib.loads(config)["api"]["host_update_enabled"] is False
    for prefix in ("/etc/", "/run/", "/var/", "/usr/"):
        config = config.replace('"' + prefix, '"' + tmp + prefix)
    config = config.replace("listen_tcp = false", "listen_tcp = true")
    config = config.replace("127.0.0.1:9443", f"127.0.0.1:{port}").replace("0.0.0.0:9443", f"127.0.0.1:{port}")
    path = work / "config.toml"
    path.write_text(config)
    daemon = subprocess.Popen([bins / "ironcelld", "--config", path],
                              env=os.environ.copy())
    try:
        local = f"unix://{tmp}/run/ironcell/api.sock"
        remote = f"https://127.0.0.1:{port}"
        for _ in range(100):
            if (work / "run/ironcell/api.sock").exists():
                break
            assert daemon.poll() is None, "daemon exited"
            time.sleep(0.05)
        token = (work / "etc/ironcell/auth/bootstrap-token").read_text().strip()
        pin = json.loads((work / "run/ironcell/api.info").read_text())["tls_fingerprint_sha256"]

        def cli(url, *args, secret=token, fingerprint=pin, success=True):
            result = subprocess.run(
                [bins / "ironcellctl", "--json", "--api-url", url, *args],
                env={"IRONCELL_TOKEN": secret, "IRONCELL_TLS_PIN": fingerprint},
                capture_output=True, text=True, timeout=10)
            assert (result.returncode == 0) == success, (result.stderr, result.stdout)
            return result.stdout if success else result.stderr

        assert "401" in cli(local, "status", secret="invalid", success=False)
        for url in (local, remote):
            assert json.loads(cli(url, "status"))["node_name"] == "ironcell-node"
        assert "pin mismatch" in cli(remote, "status", fingerprint="0"*64, success=False)
        class UnixHTTP(http.client.HTTPConnection):
            def connect(self):
                self.sock = socket.socket(socket.AF_UNIX)
                self.sock.settimeout(5)
                self.sock.connect(str(work / "run/ironcell/api.sock"))

        def credential_request(method, path, body=None, secret=token, expected=200):
            conn = UnixHTTP("localhost", timeout=5)
            try:
                conn.request(method, path, json.dumps(body) if body is not None else None,
                             {"Authorization": f"Bearer {secret}", "Content-Type": "application/json"})
                response = conn.getresponse()
                code, payload = response.status, response.read()
                assert code == expected, f"credential API returned {code}, expected {expected}"
                return json.loads(payload) if payload else None
            finally:
                conn.close()

        def unix_request(method, route, secret=None, body=None):
            conn = UnixHTTP("localhost", timeout=5)
            try:
                headers = {"Content-Type": "application/json"}
                if secret is not None:
                    headers["Authorization"] = f"Bearer {secret}"
                conn.request(method, route, json.dumps(body) if body is not None else None, headers)
                response = conn.getresponse()
                return response.status, {key.lower(): value for key, value in response.getheaders()}, response.read()
            finally:
                conn.close()

        def https_request(method, route, secret=None, identity=None, body=None):
            # Trust only the disposable daemon's actual certificate. Never
            # switch off TLS verification for the HTTP acceptance test.
            context = ssl.create_default_context(cafile=work / "etc/ironcell/tls/cert.pem")
            if identity is not None:
                context.load_cert_chain(*identity)
            conn = http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=5)
            try:
                headers = {"Content-Type": "application/json"}
                if secret is not None:
                    headers["Authorization"] = f"Bearer {secret}"
                conn.request(method, route, json.dumps(body) if body is not None else None, headers)
                response = conn.getresponse()
                return response.status, {key.lower(): value for key, value in response.getheaders()}, response.read()
            finally:
                conn.close()

        # Default configuration must not serve a browser console.
        assert https_request("GET", "/admin/")[0] == 404
        conn = UnixHTTP("localhost", timeout=5)
        try:
            conn.request("GET", "/admin/")
            assert conn.getresponse().status == 404
        finally:
            conn.close()

        issued = credential_request("POST", "/v1/auth/credentials",
                                    {"label": "smoke-viewer", "role": "viewer", "ttl_seconds": 300},
                                    expected=201)
        viewer = issued["token"]
        for url in (local, remote):
            assert json.loads(cli(url, "status", secret=viewer))["node_name"] == "ironcell-node"
            assert "403" in cli(url, "cell", "create", "denied", secret=viewer, success=False)
            assert "403" in cli(url, "audit", secret=viewer, success=False)
            assert "403" in cli(url, "audit", "--export", "--limit", "1",
                                secret=viewer, success=False)
        operator = credential_request("POST", "/v1/auth/credentials",
                                      {"label": "smoke-operator", "role": "operator", "ttl_seconds": 300},
                                      expected=201)["token"]
        # Real Unix and HTTPS listeners, no bootc fixture or host helper is
        # ever started. The opt-out above makes even a confirmed action a
        # disabled 503 rather than allowing a live update on the caller.
        update_routes = [
            ("GET", "/v1/os-update", None),
            ("POST", "/v1/os-update/check", {}),
            ("POST", "/v1/os-update/stage", {"confirm": True}),
            ("POST", "/v1/os-update/rollback", {"confirm": True}),
        ]
        for request in (unix_request, https_request):
            for method, route, body in update_routes:
                for secret, expected in ((None, 401), (viewer, 403), (operator, 403)):
                    assert request(method, route, secret=secret, body=body)[0] == expected, (method, route, expected)
            code, headers, raw = request("GET", "/v1/os-update", secret=token)
            assert code == 200 and "no-store" in headers["cache-control"]
            assert 0 < len(raw) <= 8192
            assert all(value.encode() not in raw for value in (token, viewer, operator, tmp))
            status = json.loads(raw)
            assert status["state"] == "unavailable" and status["reason"] == "disabled"
            assert all(status[field] is False for field in ("can_check", "can_stage", "can_rollback"))
            assert status["reboot_required"] is None
            assert all(status[field] is None for field in ("booted", "staged", "rollback", "update_candidate", "boot_order"))
            for method, route, body in update_routes[1:]:
                code, _, raw = request(method, route, secret=token, body=body)
                assert code == 503, (method, route, code)
                assert all(value.encode() not in raw for value in (token, viewer, operator, tmp))
            for route, body in (
                ("/v1/os-update/check", {"command": "upgrade"}),
                ("/v1/os-update/stage", {"confirm": False}),
                ("/v1/os-update/rollback", {"confirm": True, "target": "other"}),
            ):
                assert request("POST", route, secret=token, body=body)[0] == 400, route
            assert request("POST", "/v1/os-update/reboot", secret=token, body={})[0] == 404
        assert not json.loads(cli(remote, "maintenance", "status"))["enabled"]
        assert not json.loads(cli(local, "cell", "list"))
        print("Disabled OS update routes, admin-only roles and no reboot endpoint verified on Unix and HTTPS")
        stack = work / "preview.toml"
        stack.write_text("[[containers]]\nname='planned-app'\nimage='docker.io/library/alpine:latest'\nuser='1000:1000'\n"
                         "command=['SMOKE_PREVIEW_COMMAND']\n[containers.env]\nSECRET='SMOKE_PREVIEW_VALUE'\n")
        for url in (local, remote):
            raw = cli(url, "stack", stack, "--plan", secret=operator)
            assert "SMOKE_PREVIEW_" not in raw
            plan = json.loads(raw)
            assert plan["mode"] == "live_registered_preview" and not plan["live_guest_checked"]
            assert len(plan["plan_digest"]) == 64 and all(c in "0123456789abcdef" for c in plan["plan_digest"])
            assert plan["persistence_healthy"] and not plan["maintenance_enabled"]
            assert plan["entries"][0]["action"] == "create" and plan["entries"][0]["name"] == "planned-app"
            assert "operator credentials" in cli(url, "stack", stack, "--plan", secret=viewer, success=False)
            assert json.loads(cli(url, "cell", "list", secret=viewer)) == []
        preview = {"containers": [{"name": "planned-app", "image": "docker.io/library/alpine:latest", "user": "1000:1000"}]}
        code, plan_headers, plan_bytes = https_request("POST", "/v1/containers/plan", operator, body=preview)
        assert code == 200 and "no-store" in plan_headers["cache-control"]
        assert https_request("POST", "/v1/containers/plan", viewer, body=preview)[0] == 403
        credential_request("POST", "/v1/containers/plan", preview, viewer, 403)
        # Exact guarded API: every negative check must precede any guest
        # operation, and the operator's reviewed digest cannot be reused
        # by a different actor or altered manifest.
        checked = {**preview, "plan_digest": json.loads(plan_bytes)["plan_digest"]}
        changed = {**checked, "containers": [{"name": "planned-app", "image": "docker.io/library/busybox:latest", "user": "1000:1000"}]}
        for request in (unix_request, https_request):
            assert request("POST", "/v1/containers/apply", body=checked)[0] == 401
            assert request("POST", "/v1/containers/apply", viewer, body=checked)[0] == 403
            assert request("POST", "/v1/containers/apply", token, body=checked)[0] == 409
            assert request("POST", "/v1/containers/apply", operator, body=changed)[0] == 409
            changed_identity = {**checked, "containers": [{
                **preview["containers"][0], "identity_policy": "non_root_numeric"}]}
            assert request("POST", "/v1/containers/apply", operator, body=changed_identity)[0] == 409
        assert "no deployment sent" in cli(local, "stack", stack, success=False)
        assert not json.loads(cli(local, "cell", "list"))
        assert not json.loads(cli(local, "container", "list"))
        print("Checked stack actor, role, changed manifest and bare CLI rejected without side effects")
        audit_page = json.loads(cli(remote, "audit", "--export", "--limit", "1"))
        assert set(audit_page) == {"events", "next_cursor"} and len(audit_page["events"]) == 1
        assert isinstance(audit_page["next_cursor"], str)
        older_page = json.loads(cli(remote, "audit", "--page", "--limit", "1",
                                    "--before", audit_page["next_cursor"]))
        assert len(older_page["events"]) == 1
        assert audit_page["events"][0]["request_id"] != older_page["events"][0]["request_id"]
        assert token not in json.dumps(audit_page) and viewer not in json.dumps(older_page)
        code, audit_headers, audit_bytes = https_request("GET", "/v1/audit/page?limit=1", token)
        assert code == 200 and "no-store" in audit_headers["cache-control"]
        assert token.encode() not in audit_bytes and viewer.encode() not in audit_bytes
        assert https_request("GET", "/v1/audit/page?limit=1", viewer)[0] == 403
        # Viewer may read logical quotas and health, never change storage or
        # bypass authentication. These are actual Unix and HTTPS listeners.
        for url in (local, remote):
            assert json.loads(cli(url, "cell", "metrics", secret=viewer)) == []
            assert "401" in cli(url, "cell", "metrics", secret="invalid", success=False)
            metrics = json.loads(cli(url, "metrics", secret=viewer))
            assert metrics["allocation"]["cells"] == {"used": 0, "limit": 32}
            assert metrics["cells"]["total"] == 0 and metrics["ports"]["active"] == 0
            assert metrics["persistence_healthy"] and not metrics["maintenance_enabled"]
            host = metrics["host"]
            assert set(host) == {"load_1m", "load_5m", "load_15m", "memory_total_bytes", "memory_available_bytes",
                                 "state_filesystem_total_bytes", "state_filesystem_available_bytes"}
            for load in ("load_1m", "load_5m", "load_15m"):
                assert host[load] is None or (isinstance(host[load], (int, float)) and host[load] >= 0)
            for total, available in (("memory_total_bytes", "memory_available_bytes"),
                                     ("state_filesystem_total_bytes", "state_filesystem_available_bytes")):
                assert (host[total] is None and host[available] is None) or (
                    isinstance(host[total], int) and isinstance(host[available], int)
                    and 0 <= host[available] <= host[total])
            diagnostics = json.loads(cli(url, "diagnostics", secret=viewer))
            assert diagnostics["ready_for_workloads"] is False
            checks = diagnostics["checks"]
            assert checks and len({c["id"] for c in checks}) == len(checks)
            assert all(c["status"] in ("pass", "warn", "fail", "unknown") and c["summary"] for c in checks)
            assert tmp not in json.dumps(diagnostics) and viewer not in json.dumps(diagnostics)
            raw = cli(url, "support-bundle", secret=viewer)
            assert len(raw.encode()) <= 16384 and tmp not in raw and viewer not in raw and token not in raw
            report = json.loads(raw)
            assert set(report) == {"schema", "captured_at_utc", "metrics", "diagnostics", "omissions"}
            assert report["schema"] == 1 and len(report["diagnostics"]["checks"]) == 16
            assert set(report["metrics"]) == {"allocation", "cells", "containers", "ports", "uptime_secs",
                                              "persistence_healthy", "maintenance_enabled", "host"}
            assert all(set(check) == {"id", "status"} for check in report["diagnostics"]["checks"])
            assert "401" in cli(url, "support-bundle", secret="invalid", success=False)
            assert "401" in cli(url, "metrics", secret="invalid", success=False)
            assert "401" in cli(url, "diagnostics", secret="invalid", success=False)
            assert "403" in cli(url, "snapshot", "delete", "nonexistent", "snapshot", "--confirm",
                                secret=viewer, success=False)
        code, headers, payload = https_request("GET", "/v1/metrics/prometheus", viewer)
        assert code == 200 and b"ironcell_" in payload and viewer.encode() not in payload
        assert "no-store" in headers["cache-control"]
        assert https_request("GET", "/v1/metrics/prometheus")[0] == 401
        code, headers, payload = https_request("GET", "/v1/cell-metrics", viewer)
        assert code == 200 and json.loads(payload) == [] and "no-store" in headers["cache-control"]
        assert https_request("GET", "/v1/cell-metrics")[0] == 401
        assert "--confirm" in cli(local, "snapshot", "delete", "nonexistent", "snapshot", success=False)
        print("Authenticated metrics, diagnostics and snapshot role checks passed")
        assert not json.loads(cli(remote, "maintenance", "status", secret=viewer))["enabled"]
        assert "403" in cli(remote, "maintenance", "enable", secret=viewer, success=False)
        assert json.loads(cli(remote, "maintenance", "enable"))["enabled"]
        assert json.loads(cli(local, "maintenance", "status", secret=viewer))["enabled"]
        code, _, raw = https_request("POST", "/v1/containers/plan", operator, body=preview)
        assert code == 200 and json.loads(raw)["maintenance_enabled"]
        frozen_apply = {**preview, "plan_digest": json.loads(raw)["plan_digest"]}
        assert https_request("POST", "/v1/containers/apply", operator, body=frozen_apply)[0] == 503

        assert json.loads(cli(local, "metrics", secret=viewer))["maintenance_enabled"]
        assert json.loads(cli(local, "diagnostics", secret=viewer))["ready_for_workloads"] is False
        assert "503" in cli(local, "cell", "create", "frozen", success=False)
        assert "503" in cli(local, "container", "deploy", "--name", "frozen",
                            "--image", "nginx", "--user", "1000:1000", success=False)
        assert not json.loads(cli(local, "cell", "list"))
        assert not json.loads(cli(local, "maintenance", "disable"))["enabled"]
        print("Maintenance freeze verified on Unix and HTTPS")
        metadata = credential_request("GET", "/v1/auth/credentials")
        assert viewer not in json.dumps(metadata)
        credential_request("DELETE", f"/v1/auth/credentials/{issued['credential']['id']}", expected=204)
        assert "401" in cli(remote, "status", secret=viewer, success=False)
        assert "401" in cli(local, "status", secret=viewer, success=False)
        cli_issued = json.loads(cli(remote, "token", "issue", "--label", "cli-viewer",
                                    "--role", "viewer", "--ttl-seconds", "300"))
        cli_viewer, cli_id = cli_issued["token"], cli_issued["credential"]["id"]
        assert cli_viewer not in cli(local, "token", "list")
        assert any(c["id"] == cli_id for c in json.loads(cli(local, "token", "list")))
        assert json.loads(cli(remote, "status", secret=cli_viewer))["node_name"] == "ironcell-node"
        assert json.loads(cli(local, "token", "revoke", cli_id))["revoked"]
        assert "401" in cli(remote, "status", secret=cli_viewer, success=False)
        print("Scoped credential API and real CLI role checks passed")
        # Direct Auto must not pack a workload just because it has stack
        # metadata, even when its explicit non-root identity is low-risk.
        code, _, _ = unix_request("POST", "/v1/containers", secret=token, body={
            "name": "direct-safe", "image": "nginx", "stack": "frontend",
            "user": "101:101"})
        assert code == 503
        direct_cells = json.loads(cli(local, "cell", "list"))
        assert len(direct_cells) == 1 and direct_cells[0]["name"] == "iso-direct-safe"
        assert direct_cells[0]["kind"] == "isolated"
        cli(local, "cell", "delete", "iso-direct-safe")
        assert not json.loads(cli(local, "cell", "list"))
        # Missing identity and compatibility without a literal isolated mode
        # are prospective policy denials, before any reservation or Podman.
        for policy in ({}, {"user": "0:0"}, {"identity_policy": "image_user_acknowledged"},
                       {"user": "0:0", "identity_policy": "explicit_user_acknowledged"},
                       {"user": "1000:0"}):
            code, _, _ = unix_request("POST", "/v1/containers", secret=token, body={
                "name": "identity-denied", "image": "nginx", **policy})
            assert code == 400
            assert not json.loads(cli(local, "cell", "list"))
        # Explicit shared admission must not bypass the numeric non-root gate.
        code, _, _ = unix_request("POST", "/v1/containers", secret=token, body={
            "name": "direct-unsafe", "image": "nginx", "placement": "shared"})
        assert code == 400
        assert not json.loads(cli(local, "cell", "list"))
        # The configured guest asset paths are under this disposable
        # temporary directory and deliberately absent. Checked apply should
        # reserve only the first failed cell, then skip the remaining entries.
        example = root / "config/stack.example.toml"
        offline_example = json.loads(cli(local, "stack", example, "--check"))
        assert offline_example["valid"] and not offline_example["live_inventory_checked"]
        assert all(item["identity_ready_for_new_admission"] and item["identity_policy_note"] is None
                   for item in offline_example["containers"])
        legacy_stack = work / "identity-legacy.toml"
        legacy_stack.write_text("[[containers]]\nname='legacy'\nimage='alpine'\n")
        offline_legacy = json.loads(cli(local, "stack", legacy_stack, "--check"))
        assert offline_legacy["valid"] and not offline_legacy["containers"][0]["identity_ready_for_new_admission"]
        assert "live --plan" in offline_legacy["containers"][0]["identity_policy_note"]
        invalid_identity = work / "identity-invalid.toml"
        invalid_identity.write_text("[[containers]]\nname='invalid'\nimage='alpine'\nidentity_policy='invalid-enum'\n")
        assert "invalid field types" in cli(local, "stack", invalid_identity, "--check", success=False)
        code, _, _ = unix_request("POST", "/v1/containers/plan", secret=token, body={"containers": [
            {"name": "invalid", "image": "alpine", "identity_policy": "invalid-enum"}]})
        assert code == 400
        assert not json.loads(cli(local, "cell", "list"))
        example_plan = json.loads(cli(local, "stack", example, "--plan"))
        assert all(entry["action"] == "create" for entry in example_plan["entries"])
        assert len(example_plan["entries"]) == 4
        first_cell = example_plan["entries"][0]["proposed_cell"]
        assert first_cell == "stack-frontend" and example_plan["entries"][0]["creates_cell"] is True
        assert [entry["proposed_cell"] for entry in example_plan["entries"]] == [
            "stack-frontend", "stack-frontend", "iso-cache", "iso-db"]
        assert example_plan["entries"][1]["creates_cell"] is False
        digest = example_plan["plan_digest"]
        assert len(digest) == 64
        result = subprocess.run(
            [bins / "ironcellctl", "--json", "--api-url", local,
             "stack", example, "--apply-plan", digest],
            env={"IRONCELL_TOKEN": token, "IRONCELL_TLS_PIN": pin},
            capture_output=True, text=True, timeout=10)
        assert result.returncode != 0 and "checked apply incomplete" in result.stderr
        receipt = json.loads(result.stdout)
        assert receipt["mode"] == "checked_registered_apply" and receipt["complete"] is False
        assert receipt["live_guest_checked"] is False
        assert [entry["action"] for entry in receipt["entries"]] == ["failed", "skipped", "skipped", "skipped"]
        assert receipt["entries"][0]["reason"] == "deployment_failed_or_uncertain"
        assert receipt["entries"][0]["failure_status"] == 503
        assert [entry["name"] for entry in receipt["entries"]] == [entry["name"] for entry in example_plan["entries"]]
        assert tmp not in result.stdout and token not in result.stdout
        cells = json.loads(cli(local, "cell", "list"))
        assert len(cells) == 1 and cells[0]["name"] == first_cell and cells[0]["state"] == "degraded"
        assert "no entry attempted" in cli(local, "stack", example, "--apply-plan", digest, success=False)
        assert len(json.loads(cli(local, "cell", "list"))) == 1
        assert "503" in cli(local, "cell", "start", first_cell, success=False)
        cli(local, "cell", "stop", first_cell)
        # Reuse the same stopped fixture cell, not a second reservation.
        assert "503" in cli(local, "container", "deploy", "--name", "retry",
                            "--image", "nginx", "--user", "101:101", "--placement", f"named:{first_cell}", success=False)
        assert len(json.loads(cli(local, "cell", "list"))) == 1
        assert not json.loads(cli(local, "container", "list"))
        metrics = json.loads(cli(local, "metrics"))
        assert metrics["allocation"]["cells"]["used"] == len(json.loads(cli(local, "cell", "list")))
        assert metrics["allocation"]["cells"]["used"] > 0
        assert metrics["containers"]["total"] == 0
        cell_metrics = json.loads(cli(local, "cell", "metrics"))
        assert cell_metrics == [{"name": first_cell, "vmm": None}]
        assert "400" in cli(local, "container", "deploy", "--name", "web",
                            "--image", "nginx", "--user", "1000:1000", "--placement", "named:invalid_name", success=False)
        assert "HTTPS" in cli(f"http://127.0.0.1:{port}", "status", success=False)
        assert not json.loads(cli(local, "ports"))
        replacement = cli(local, "token", "rotate").splitlines()[0].split()[-1]
        assert "401" in cli(remote, "status", success=False)
        assert json.loads(cli(remote, "status", secret=replacement))["containers_total"] == 0
        print("API smoke test passed")
    finally:
        daemon.terminate()
        daemon.wait(timeout=5)

    # Real mTLS: create disposable trust roots and client certificates; no
    # credentials or certificates are taken from the host. Exercise the
    # same ironcelld HTTPS listener and ironcellctl binary as production.
    def openssl(*args):
        subprocess.run(["openssl", *map(str, args)], check=True,
                       capture_output=True, timeout=15)

    def make_ca(name):
        cert = work / f"{name}.pem"
        key = work / f"{name}.key"
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                "-subj", f"/CN={name}", "-keyout", key, "-out", cert,
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        return cert, key

    def make_client(name, ca, usage="clientAuth"):
        cert = work / f"{name}.pem"
        key = work / f"{name}.key"
        csr = work / f"{name}.csr"
        extensions = work / f"{name}.ext"
        extensions.write_text("basicConstraints=critical,CA:FALSE\n"
                              "keyUsage=critical,digitalSignature\n"
                              f"extendedKeyUsage={usage}\n")
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={name}",
                "-keyout", key, "-out", csr)
        openssl("x509", "-req", "-in", csr, "-CA", ca[0], "-CAkey", ca[1],
                "-CAcreateserial", "-days", "1", "-sha256", "-extfile", extensions, "-out", cert)
        return cert, key

    trusted = make_ca("trusted-client-ca")
    untrusted = make_ca("untrusted-client-ca")
    good_client = make_client("good-client", trusted)
    bad_client = make_client("untrusted-client", untrusted)
    wrong_eku = make_client("wrong-server-usage", trusted, "serverAuth")
    web_config = config.replace("web_ui_enabled = false", "web_ui_enabled = true")
    assert web_config != config, "web panel must be opt-in"
    mtls_config = web_config.replace("[api]\n", f'[api]\nclient_ca_cert = "{trusted[0]}"\n', 1)
    path.write_text(mtls_config)
    daemon = subprocess.Popen([bins / "ironcelld", "--config", path], env=os.environ.copy())
    try:
        for _ in range(100):
            assert daemon.poll() is None, "mTLS daemon exited"
            try:
                info = json.loads((work / "run/ironcell/api.info").read_text())
                if info.get("tls_client_cert_required"):
                    with socket.create_connection(("127.0.0.1", port), timeout=.1):
                        break
            except (OSError, ValueError):
                pass
            time.sleep(.05)
        else:
            raise AssertionError("mTLS daemon never started")
        assert info["tls_fingerprint_sha256"] == pin, "unexpected server identity rotation"

        def mtls_cli(url=remote, identity=None, secret=replacement, fingerprint=pin, success=True):
            argv = [bins / "ironcellctl", "--json", "--api-url", url]
            if identity is not None:
                if identity[0] is not None:
                    argv += ["--client-cert", identity[0]]
                if identity[1] is not None:
                    argv += ["--client-key", identity[1]]
            env = {}
            if secret is not None:
                env["IRONCELL_TOKEN"] = secret
            if fingerprint is not None:
                env["IRONCELL_TLS_PIN"] = fingerprint
            result = subprocess.run(argv + ["status"], env=env, capture_output=True,
                                    text=True, timeout=10)
            assert (result.returncode == 0) == success, (result.stderr, result.stdout)
            return result.stdout if success else result.stderr

        # A certificate grants neither an API role nor a bearer token.
        assert json.loads(mtls_cli(identity=good_client))["node_name"] == "ironcell-node"
        assert "401" in mtls_cli(identity=good_client, secret="invalid", success=False)
        assert "401" in mtls_cli(identity=good_client, secret=None, success=False)
        # Missing/untrusted or inappropriate-EKU certs must fail at transport,
        # not reach HTTP authentication with otherwise valid admin credentials.
        for identity in (None, bad_client, wrong_eku):
            assert "API returned HTTP" not in mtls_cli(identity=identity, success=False)
        assert "pin mismatch" in mtls_cli(identity=good_client, fingerprint="0"*64, success=False)
        assert "explicit --tls-pin" in mtls_cli(identity=good_client, fingerprint=None, success=False)
        assert "both --client-cert" in mtls_cli(identity=(good_client[0], None), success=False)
        wrong_key = mtls_cli(identity=(good_client[0], bad_client[1]), success=False)
        assert "configure TLS client identity" in wrong_key
        double_key = work / "double-key.pem"
        double_key.write_bytes(good_client[1].read_bytes() * 2)
        assert "exactly one private key" in mtls_cli(identity=(good_client[0], double_key), success=False)
        # Unix socket authentication stays unchanged, with no TLS identity.
        assert json.loads(mtls_cli(url=local))["node_name"] == "ironcell-node"
        assert "401" in mtls_cli(url=local, secret="invalid", success=False)
        assert "requires HTTPS" in mtls_cli(url=local, identity=good_client, success=False)
        for identity in (None, bad_client, wrong_eku):
            try:
                https_request("GET", "/admin/", identity=identity)
            except (ssl.SSLError, ConnectionError):
                pass
            else:
                raise AssertionError("web panel bypassed required client TLS certificate")
        assert https_request("GET", "/admin/", identity=good_client)[0] == 200
        assert https_request("GET", "/v1/status", identity=good_client)[0] == 401
        print("Mutual TLS and bearer authentication smoke test passed")
    finally:
        daemon.terminate()
        daemon.wait(timeout=5)

    # Enable the HTTPS browser UI on a separate disposable listener startup.
    # The full Chromium suite deliberately exercises many independent views
    # and role-denial paths from one loopback source in seconds. Give only
    # this disposable listener a bounded test budget; the production config
    # and dedicated rate-limit regression tests retain their existing limits.
    if os.environ.get("IRONCELL_WEB_BROWSER"):
        assert tomllib.loads(web_config)["api"]["rate_limit_per_min"] == 180
        # Combined private Memos review/cancel/stale paths exhaust the
        # disposable 400/min budget at credential revoke (395 observed
        # browser requests; 429 confirmed; earlier setup consumes the rest).
        # Only this disposable listener gets 440/min; production remains 180.
        web_config = web_config.replace("rate_limit_per_min = 180", "rate_limit_per_min = 440", 1)
        assert tomllib.loads(web_config)["api"]["rate_limit_per_min"] == 440
    path.write_text(web_config)
    daemon = subprocess.Popen([bins / "ironcelld", "--config", path], env=os.environ.copy())
    try:
        for _ in range(100):
            assert daemon.poll() is None, "web admin daemon exited"
            try:
                if https_request("GET", "/admin/")[0] == 200:
                    break
            except (OSError, ssl.SSLError):
                pass
            time.sleep(.05)
        else:
            raise AssertionError("web admin did not become ready")
        for route, mime in (("/admin", "text/html"), ("/admin/", "text/html"),
                            ("/admin/style.css", "text/css"), ("/admin/app.js", "javascript"),
                            ("/admin/workloads.js", "javascript"), ("/admin/settings.js", "javascript"),
                            ("/admin/store.js", "javascript"), ("/admin/stacks.js", "javascript"),
                            ("/admin/projects.js", "javascript"), ("/admin/backups.js", "javascript")):
            code, headers, payload = https_request("GET", route)
            assert code == 200 and mime in headers["content-type"] and payload
            assert headers["x-content-type-options"].lower() == "nosniff"
            assert "no-store" in headers["cache-control"].lower()
            assert headers["referrer-policy"].lower() == "no-referrer"
            assert "frame-ancestors 'none'" in headers["content-security-policy"]
            assert "'unsafe-inline'" not in headers["content-security-policy"]
            assert "'unsafe-eval'" not in headers["content-security-policy"]
            assert "access-control-allow-origin" not in headers and "set-cookie" not in headers
            assert replacement.encode() not in payload
        assert https_request("GET", "/admin/missing.js")[0] == 404
        assert https_request("GET", "/admin/../v1/status")[0] in (401, 404)
        assert https_request("GET", "/v1/status")[0] == 401
        assert https_request("GET", "/v1/status", replacement)[0] == 200
        assert https_request("POST", "/v1/maintenance", body={"enabled": True})[0] == 401
        conn = UnixHTTP("localhost", timeout=5)
        try:
            conn.request("GET", "/admin/")
            assert conn.getresponse().status == 404
        finally:
            conn.close()
        browser = os.environ.get("IRONCELL_WEB_BROWSER")
        if browser:
            from web_browser_smoke import browser_smoke
            web_viewer = credential_request("POST", "/v1/auth/credentials",
                                             {"label": "web-smoke-viewer", "role": "viewer", "ttl_seconds": 300},
                                             secret=replacement, expected=201)
            browser_smoke(browser, remote, replacement, web_viewer["token"], work)
            credential_request("DELETE", f"/v1/auth/credentials/{web_viewer['credential']['id']}",
                               secret=replacement, expected=204)
        print("Opt-in HTTPS web panel, CSP, mTLS and API isolation smoke test passed")
    finally:
        daemon.terminate()
        daemon.wait(timeout=5)

    # A configured missing/malformed CA must fail closed instead of silently
    # enabling ordinary HTTPS. Check separate startup attempts only.
    malformed_ca = work / "malformed-ca.pem"
    malformed_ca.write_text(trusted[0].read_text() + "\nunexpected data\n")
    for ca in (work / "missing-ca.pem", malformed_ca):
        path.write_text(config.replace("[api]\n", f'[api]\nclient_ca_cert = "{ca}"\n', 1))
        denied = subprocess.run([bins / "ironcelld", "--config", path], env=os.environ.copy(),
                                capture_output=True, text=True, timeout=5)
        assert denied.returncode != 0 and "load configured TLS client CA bundle" in denied.stderr
    path.write_text(config)
    print("Invalid client CA configuration fails closed")

    # Keep systemctl and podman isolated from the host, even on a privileged runner.
    def fake_command(name):
        script = work / name
        script.write_text(f"#!{shutil.which('sh')}\n" + 'printf "%s\\n" "$@" >> "$TRACE"\n')
        if name == "podman":
            # Use a real child process to check procfd transport, without
            # launching any host containers or changing host configuration.
            script.write_text(f"#!{sys.executable}\n" + """
import json
import os
from pathlib import Path
import stat
import sys
args = sys.argv[1:]
with open(os.environ["TRACE"], "a") as trace:
    trace.write("\\n".join(args) + "\\n")
mock_state = Path(os.environ["TRACE"] + ".inventory")
residents = json.loads(mock_state.read_text()) if mock_state.exists() else []
if args == ["ps", "-a", "--format", "json"]:
    print(json.dumps([{"Names": [name], "Image": "nginx", "State": "running"} for name in residents]))
if args[:2] == ["rm", "-f"]:
    residents.remove(args[-1])
    mock_state.write_text(json.dumps(residents))
if args[:1] == ["pull"]:
    assert args[:4] == ["pull", "--policy=missing", "--quiet", "--"]
    assert args[-1] in ("nginx", "redis")
    # Use distinct fixed identities; the inspect call must target exactly the
    # local image object returned by pull and not repeat a mutable tag.
    print("a" * 64 if args[-1] == "nginx" else "c" * 64)
if args[:2] == ["image", "inspect"]:
    assert args[-1] in ("sha256:" + "a" * 64, "sha256:" + "c" * 64)
    assert args[2] == "--format"
    assert args[3] == '{"id":{{json .ID}},"digest":{{json .Digest}},"repo_digests":{{json .RepoDigests}},"volumes":{{json .Config.Volumes}}}'
    print(json.dumps({"id": args[-1], "digest": "sha256:" + "b" * 64,
                      "repo_digests": [], "volumes": None if args[-1].endswith("a")
                      else {"/data": {}}}))
if args[:1] == ["run"]:
    assert "--pull=never" in args and "--image-volume=ignore" in args
    assert args[-1] == "sha256:" + "a" * 64
    path = Path(args[args.index("--env-file") + 1])
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert path.read_text() == "DEMO=  sample-secret=with-spaces  \\nLD_PRELOAD=#workload-only\\n"
    assert "LD_PRELOAD" not in os.environ and "DEMO" not in os.environ
    if "broken" in args:
        print("sample-secret=with-spaces", file=sys.stderr)
        sys.exit(42)
    residents.append(args[args.index("--name") + 1])
    mock_state.write_text(json.dumps(residents))
if args[:2] == ["container", "inspect"]:
    if args[3] == '{"id":{{json .Image}},"digest":{{json .ImageDigest}}}':
        print(json.dumps({"id": "sha256:" + "a" * 64, "digest": "sha256:" + "b" * 64}))
    elif args[3] == "{{json .Mounts}}":
        print("[]")
    else:
        print("running")
""")
        script.chmod(0o700)

    trace = work / "args"
    env = dict(os.environ, PATH=tmp, TRACE=str(trace))
    for key in ("DEMO", "LD_PRELOAD"):
        env.pop(key, None)
    fake_command("systemctl")
    subprocess.run([bins / "ironcell-setup", "--import", path, "--config", work / "import.toml"],
                   check=True, env=env, capture_output=True, timeout=5)
    assert trace.read_text().splitlines() == [
        "enable", "ironcelld.service", "reload-or-restart", "ironcell-network.service",
        "restart", "ironcelld.service",
    ]
    # Simulate both firewalld views independently. Never touch the host's firewall.
    firewall = work / "firewall-cmd"
    firewall.write_text(f"#!{sys.executable}\n" + """
import sys
from pathlib import Path
if sys.argv[1:] == ["--get-default-zone"]:
    print("testzone")
    sys.exit(0)
assert "--zone=testzone" in sys.argv
view = "permanent" if "--permanent" in sys.argv else "runtime"
action, port = sys.argv[-1].split("=")
rule = Path(__file__).parent / (view + "-" + port.replace("/", "-"))
if action == "--query-port":
    sys.exit(0 if rule.exists() else 1)
elif action == "--add-port":
    rule.touch(exist_ok=False)
elif action == "--remove-port":
    rule.unlink()
else:
    raise ValueError(action)
""")
    firewall.chmod(0o700)

    def sync(addr, enabled=True, success=True):
        path.write_text(f'[api]\nlisten_tcp = {str(enabled).lower()}\ntcp_addr = "{addr}"\n')
        result = subprocess.run([bins / "ironcell-setup", "--config", path, "--sync-firewall"],
                                env=env, capture_output=True, timeout=10)
        assert (result.returncode == 0) == success, result.stderr

    def rules():
        return {p.name for p in work.glob("*-tcp")}

    sync("0.0.0.0:9443")
    assert rules() == {"runtime-9443-tcp", "permanent-9443-tcp"}
    sync("0.0.0.0:9443")  # repeated boot
    sync("0.0.0.0:10443")
    assert rules() == {"runtime-10443-tcp", "permanent-10443-tcp"}
    sync("0.0.0.0:0", success=False)
    assert rules() == {"runtime-10443-tcp", "permanent-10443-tcp"}
    sync("127.0.0.1:9443")
    assert not rules()
    (work / "permanent-8443-tcp").touch()
    sync("[::]:8443")
    assert rules() == {"runtime-8443-tcp", "permanent-8443-tcp"}
    sync("[::]:8443", enabled=False)
    assert rules() == {"permanent-8443-tcp"}
    sync("[::1]:9443")
    assert rules() == {"permanent-8443-tcp"}
    print("API firewall synchronization smoke test passed")
    trace.unlink()
    fake_command("podman")
    digest = work / "guest.sha256"
    digest.write_text(hashlib.sha256(b"guest-test").hexdigest())
    guest = subprocess.Popen([bins / "ironcell-guestd", "--listen", f"127.0.0.1:{port}",
                              "--token-hash-file", digest], env=env)
    try:
        for _ in range(100):
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.connect()
                break
            except ConnectionRefusedError:
                assert guest.poll() is None
                time.sleep(0.05)
        # This smoke process runs on the CI host, not the Fedora guest.
        # Its fixed vendor profile or delegated PID controller may be
        # absent. Assert the real fail-closed guest path in that case;
        # never install/override a host profile or fake capability health.
        auth = {"Authorization": "Bearer guest-test"}
        conn.request("GET", "/guest/v1/health", headers=auth)
        response = conn.getresponse()
        assert response.status == 200
        health = json.loads(response.read())
        assert health["status"] == "ok" and health["admission_inventory"] == 1
        assert health["managed_image_volume_policy"] == 1
        assert health["explicit_identity_policy"] == 1
        for field, expected in (("vendor_seccomp_policy", 1), ("fixed_pids_limit", 512)):
            if field in health:
                assert type(health[field]) is int and health[field] == expected, field
        seccomp_ready = "vendor_seccomp_policy" in health
        pids_ready = "fixed_pids_limit" in health
        capable = seccomp_ready and pids_ready
        if not capable:
            expected_denial = (b"guest vendor seccomp policy unavailable for new workload"
                               if not seccomp_ready else b"guest pids controller unavailable for new workload")
        for host_port in (8080, 8081):
            if capable and host_port == 8081:
                # A root compatibility request cannot enter an occupied
                # guest. Assert only the inventory check occurred.
                occupied = json.dumps(dict(name="occupied", image="nginx", user="0:0",
                                           identity_policy="explicit_user_acknowledged"))
                previous_trace = trace.read_text().splitlines()
                conn.request("POST", "/guest/v1/containers", occupied,
                             {"Content-Type": "application/json", **auth})
                denied = conn.getresponse()
                assert denied.status == 409 and b"empty guest inventory" in denied.read()
                assert trace.read_text().splitlines()[len(previous_trace):] == ["ps", "-a", "--format", "json"]
                conn.request("DELETE", "/guest/v1/containers/web-8080", headers=auth)
                removed = conn.getresponse()
                assert removed.status == 200 and json.loads(removed.read())["status"] == "deleted"
            body = json.dumps(dict(name=f"web-{host_port}", image="nginx",
                                   env={"DEMO": "  sample-secret=with-spaces  ", "LD_PRELOAD": "#workload-only"},
                                   ports=[dict(host_port=host_port, container_port=80)],
                                   **({"cap_add": ["NET_BIND_SERVICE"], "user": "0:0", "identity_policy": "explicit_user_acknowledged"} if host_port == 8081 else {"user": "1000:1000"})))
            conn.request("POST", "/guest/v1/containers", body,
                         {"Content-Type": "application/json", "Authorization": "Bearer guest-test"})
            response = conn.getresponse()
            payload = response.read()
            if capable:
                assert response.status == 201, payload
            else:
                assert response.status == 503 and expected_denial in payload, payload
                assert not trace.exists(), "denied workload invoked Podman"
        if capable:
            args = trace.read_text().splitlines()
            assert "8080:80/tcp" in args and "8081:80/tcp" in args
            assert args.count("--network=pasta") == 2
            assert args.count("--security-opt=no-new-privileges") == 2
            assert args.count("--security-opt=seccomp=/usr/share/containers/seccomp.json") == 2
            assert args.count("--systemd=false") == 2
            assert args.count("--pids-limit=512") == 2
            assert args.count("--pull=never") == 2
            assert args.count("--image-volume=ignore") == 2
            assert args.count("--cap-drop=ALL") == 2
            assert [arg for arg in args if arg.startswith("--cap-add=")] == ["--cap-add=NET_BIND_SERVICE"]
            assert [arg for arg in args if arg.startswith("--user=")] == ["--user=1000:1000", "--user=0:0"]
            # Explicit permissions belong only to the second actual guest child.
            assert args.index("--cap-add=NET_BIND_SERVICE") > args.index("web-8081")
            assert args.index("--user=0:0") > args.index("web-8081")

            assert args.count("--env-file") == 2
            assert all("sample-secret" not in arg and "LD_PRELOAD" not in arg for arg in args)
        else:
            print("Host guest preflight absent; verified exact 503 and no Podman call (positive argv fixture is in Rust tests)")
        if capable:
            conn.request("DELETE", "/guest/v1/containers/web-8081", headers=auth)
            removed = conn.getresponse()
            assert removed.status == 200 and json.loads(removed.read())["status"] == "deleted"
            before_volume = trace.read_text().splitlines()
            body = json.dumps(dict(name="unclaimed", image="redis", identity_policy="image_user_acknowledged"))
            conn.request("POST", "/guest/v1/containers", body,
                         {"Content-Type": "application/json", "Authorization": "Bearer guest-test"})
            response = conn.getresponse()
            denied = response.read()
            assert response.status == 502
            assert b"image selection or declared volume policy not verified; no workload created" in denied
            assert b"/data" not in denied
            extra = trace.read_text().splitlines()[len(before_volume):]
            assert extra[:5] == ["ps", "-a", "--format", "json", "pull"] and "inspect" in extra
            assert "run" not in extra and "volume" not in extra
        before = trace.read_text() if trace.exists() else None
        def unchanged_trace():
            return (trace.read_text() if trace.exists() else None) == before
        # Invalid multiline values must be rejected before invoking Podman.
        body = json.dumps(dict(name="invalid", image="nginx", user="1000:1000", env={"DEMO": "sample-secret\nINJECT=true"}))
        conn.request("POST", "/guest/v1/containers", body,
                     {"Content-Type": "application/json", "Authorization": "Bearer guest-test"})
        response = conn.getresponse()
        assert response.status == 400
        assert b"sample-secret" not in response.read()
        assert unchanged_trace()
        for fields in ({"user":"private invalid"}, {"cap_add":["NET_BIND_SERVICE","NET_BIND_SERVICE"]},
                       {"cap_add":["SYS_ADMIN"]}, {"security_opt":"private"}, {"host_network":True}):
            body = json.dumps({"name": "invalid", "image": "nginx", "user": "1000:1000", **fields})
            conn.request("POST", "/guest/v1/containers", body,
                         {"Content-Type": "application/json", "Authorization": "Bearer guest-test"})
            response = conn.getresponse()
            assert response.status == 400
            assert b"private" not in response.read()
            assert unchanged_trace()
        for fields in ({}, {"user": "0:0"}, {"user": "1000:0"},
                       {"user": "1000:1000", "identity_policy": "image_user_acknowledged"},
                       {"user": "1000:1000", "cap_add": ["SETUID"]}):
            body = json.dumps({"name": "identity-invalid", "image": "nginx", **fields})
            conn.request("POST", "/guest/v1/containers", body,
                         {"Content-Type": "application/json", "Authorization": "Bearer guest-test"})
            response = conn.getresponse()
            assert response.status == 400
            response.read()
            assert unchanged_trace()
        # A subprocess can echo a secret on failure; never expose that output
        # to host API responses or audit logs.
        body = json.dumps(dict(name="broken", image="nginx", user="1000:1000",
                               env={"DEMO": "  sample-secret=with-spaces  ", "LD_PRELOAD": "#workload-only"}))
        conn.request("POST", "/guest/v1/containers", body,
                     {"Content-Type": "application/json", "Authorization": "Bearer guest-test"})
        response = conn.getresponse()
        error = response.read()
        if capable:
            assert response.status == 500
            assert b"sample-secret" not in error and b"output withheld" in error and b"exit status: 42" in error
        else:
            assert response.status == 503 and expected_denial in error
            assert unchanged_trace()
        conn.close()
        print("Setup and guest command smoke tests passed")
    finally:
        guest.terminate()
        guest.wait(timeout=5)

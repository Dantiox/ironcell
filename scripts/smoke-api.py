"""Run after cargo build --workspace. Uses temporary state and an isolated network namespace."""
import hashlib
import http.client
import json
import shutil
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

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

        issued = credential_request("POST", "/v1/auth/credentials",
                                    {"label": "smoke-viewer", "role": "viewer", "ttl_seconds": 300},
                                    expected=201)
        viewer = issued["token"]
        for url in (local, remote):
            assert json.loads(cli(url, "status", secret=viewer))["node_name"] == "ironcell-node"
            assert "403" in cli(url, "cell", "create", "denied", secret=viewer, success=False)
            assert "403" in cli(url, "audit", secret=viewer, success=False)
        assert not json.loads(cli(remote, "maintenance", "status", secret=viewer))["enabled"]
        assert "403" in cli(remote, "maintenance", "enable", secret=viewer, success=False)
        assert json.loads(cli(remote, "maintenance", "enable"))["enabled"]
        assert json.loads(cli(local, "maintenance", "status", secret=viewer))["enabled"]
        assert "503" in cli(local, "cell", "create", "frozen", success=False)
        assert "503" in cli(local, "container", "deploy", "--name", "frozen",
                            "--image", "nginx", success=False)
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
        result = cli(local, "stack", root / "config/stack.example.toml", success=False)
        assert "4 stack entries failed" in result
        assert "503" in cli(local, "cell", "start", "shared-1", success=False)
        cli(local, "cell", "stop", "shared-1")
        assert "503" in cli(local, "container", "deploy", "--name", "retry",
                            "--image", "nginx", success=False)
        assert not json.loads(cli(local, "container", "list"))
        assert "400" in cli(local, "container", "deploy", "--name", "web",
                            "--image", "nginx", "--placement", "named:invalid_name", success=False)
        assert "HTTPS" in cli(f"http://127.0.0.1:{port}", "status", success=False)
        assert not json.loads(cli(local, "ports"))
        replacement = cli(local, "token", "rotate").splitlines()[0].split()[-1]
        assert "401" in cli(remote, "status", success=False)
        assert json.loads(cli(remote, "status", secret=replacement))["containers_total"] == 0
        print("API smoke test passed")
    finally:
        daemon.terminate()
        daemon.wait(timeout=5)

    # Keep systemctl and podman isolated from the host, even on a privileged runner.
    def fake_command(name):
        script = work / name
        script.write_text(f"#!{shutil.which('sh')}\n" + 'printf "%s\\n" "$@" >> "$TRACE"\n')
        if name == "podman":
            # Use a real child process to check procfd transport, without
            # launching any host containers or changing host configuration.
            script.write_text(f"#!{sys.executable}\n" + """
import os
from pathlib import Path
import stat
import sys
args = sys.argv[1:]
with open(os.environ["TRACE"], "a") as trace:
    trace.write("\\n".join(args) + "\\n")
if args[:1] == ["run"]:
    path = Path(args[args.index("--env-file") + 1])
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert path.read_text() == "DEMO=  sample-secret=with-spaces  \\nLD_PRELOAD=#workload-only\\n"
    assert "LD_PRELOAD" not in os.environ and "DEMO" not in os.environ
    if "broken" in args:
        print("sample-secret=with-spaces", file=sys.stderr)
        sys.exit(42)
if args[:2] == ["container", "inspect"]:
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
        for host_port in (8080, 8081):
            body = json.dumps(dict(name=f"web-{host_port}", image="nginx",
                                   env={"DEMO": "  sample-secret=with-spaces  ", "LD_PRELOAD": "#workload-only"},
                                   ports=[dict(host_port=host_port, container_port=80)]))
            conn.request("POST", "/guest/v1/containers", body,
                         {"Content-Type": "application/json", "Authorization": "Bearer guest-test"})
            response = conn.getresponse()
            assert response.status == 201, response.read()
            response.read()
        args = trace.read_text().splitlines()
        assert "8080:80/tcp" in args and "8081:80/tcp" in args
        assert args.count("--network=pasta") == 2
        assert args.count("--env-file") == 2
        assert all("sample-secret" not in arg and "LD_PRELOAD" not in arg for arg in args)
        before = trace.read_text()
        # Invalid multiline values must be rejected before invoking Podman.
        body = json.dumps(dict(name="invalid", image="nginx", env={"DEMO": "sample-secret\nINJECT=true"}))
        conn.request("POST", "/guest/v1/containers", body,
                     {"Content-Type": "application/json", "Authorization": "Bearer guest-test"})
        response = conn.getresponse()
        assert response.status == 400
        assert b"sample-secret" not in response.read()
        assert trace.read_text() == before
        # A subprocess can echo a secret on failure; never expose that output
        # to host API responses or audit logs.
        body = json.dumps(dict(name="broken", image="nginx",
                               env={"DEMO": "  sample-secret=with-spaces  ", "LD_PRELOAD": "#workload-only"}))
        conn.request("POST", "/guest/v1/containers", body,
                     {"Content-Type": "application/json", "Authorization": "Bearer guest-test"})
        response = conn.getresponse()
        assert response.status == 500
        error = response.read()
        assert b"sample-secret" not in error and b"output withheld" in error and b"exit status: 42" in error
        conn.close()
        print("Setup and guest command smoke tests passed")
    finally:
        guest.terminate()
        guest.wait(timeout=5)

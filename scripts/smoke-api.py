"""Run after cargo build --workspace. Uses temporary state and no host network tools."""
import hashlib
import http.client
import json
import shutil
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time

root = Path(__file__).resolve().parents[1]
bins = root / "target/debug"
with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    config = (root / "config/config.toml").read_text()
    for prefix in ("/etc/", "/run/", "/var/", "/usr/"):
        config = config.replace('"' + prefix, '"' + tmp + prefix)
    config = config.replace("0.0.0.0:9443", f"127.0.0.1:{port}")
    path = work / "config.toml"
    path.write_text(config)
    daemon = subprocess.Popen([bins / "ironcelld", "--config", path],
                              env=dict(os.environ, PATH=tmp))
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
            with script.open("a") as out:
                out.write('if [ "$2" = inspect ]; then echo running; fi\n')
        script.chmod(0o700)

    trace = work / "args"
    env = dict(os.environ, PATH=tmp, TRACE=str(trace))
    fake_command("systemctl")
    subprocess.run([bins / "ironcell-setup", "--import", path, "--config", work / "import.toml"],
                   check=True, env=env, capture_output=True, timeout=5)
    assert trace.read_text().splitlines() == ["enable", "ironcelld.service", "restart", "ironcelld.service"]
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
                                   ports=[dict(host_port=host_port, container_port=80)]))
            conn.request("POST", "/guest/v1/containers", body,
                         {"Content-Type": "application/json", "Authorization": "Bearer guest-test"})
            response = conn.getresponse()
            assert response.status == 201, response.read()
            response.read()
        conn.close()
        args = trace.read_text().splitlines()
        assert "8080:80/tcp" in args and "8081:80/tcp" in args
        assert args.count("--network=slirp4netns:port_handler=slirp4netns") == 2
        print("Setup and guest command smoke tests passed")
    finally:
        guest.terminate()
        guest.wait(timeout=5)

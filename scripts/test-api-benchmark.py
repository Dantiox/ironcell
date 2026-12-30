#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the API latency benchmark CLI over disposable local HTTP transports."""
from collections import deque
from contextlib import contextmanager
import http.server
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest


SOURCE = Path(__file__).with_name("benchmark-api.py")
spec = importlib.util.spec_from_file_location("benchmark", SOURCE)
benchmark = importlib.util.module_from_spec(spec)
spec.loader.exec_module(benchmark)

TOKEN = "fixture-test-credential-never-printed"
PRIVATE = "fixture-private-node-name-never-printed"
STATUS = json.dumps({"node_name": PRIVATE, "version": "fixture",
                     "checks": {"kvm": True}}).encode()
METRICS = b'{"allocation":{},"cells":{},"containers":{}}'


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        self.connection.settimeout(3)

    def log_message(self, *_args):
        pass

    def do_GET(self):  # noqa: N802
        self.server.requests.append((self.path, self.headers.get("Authorization") == "Bearer " + TOKEN,
                                     self.headers.get("Connection"), time.monotonic()))
        mode = self.server.modes.popleft() if self.server.modes else "ok"
        body = STATUS if self.path == "/v1/status" else METRICS
        content_type = "application/json"
        status = 200
        declared_length = None
        if mode in (401, 403, 429, 503):
            status = mode
            body = json.dumps({"message": PRIVATE, "token": TOKEN}).encode()
        elif mode == "redirect":
            status = 302
        elif mode == "nonjson":
            content_type = "text/html"
        elif mode == "bad_shape":
            body = b'{}'
        elif mode == "nonstandard_json":
            body = b'{"version":"fixture","checks":{},"bad":NaN}'
        elif mode == "oversized":
            declared_length = benchmark.MAX_BODY_BYTES + 1
        elif mode == "truncated":
            declared_length = len(body) + 10
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(declared_length or len(body)))
            self.send_header("Connection", "close")
            if mode == "redirect":
                self.send_header("Location", "/must-not-follow")
            self.end_headers()
            if mode == "slow_stream":
                for byte in body:
                    self.wfile.write(bytes([byte]))
                    self.wfile.flush()
                    time.sleep(0.06)
            else:
                self.wfile.write(body)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
            pass
        self.close_connection = True


class UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class TcpServer(http.server.ThreadingHTTPServer):
    daemon_threads = True


@contextmanager
def serve(server, modes):
    server.modes = deque(modes)
    server.requests = []
    worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    worker.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=3)


class BenchmarkTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.endpoint = self.directory / "api.sock"

    def cli(self, *args, token=TOKEN, expected=0, override_env=None):
        env = os.environ.copy()
        env["IRONCELL_TOKEN"] = token
        if override_env:
            env.update(override_env)
        result = subprocess.run([sys.executable, "-B", str(SOURCE), *args],
                                env=env, capture_output=True, text=True, timeout=15)
        self.assertEqual(expected, result.returncode, result.stderr)
        for secret in (TOKEN, PRIVATE, str(self.endpoint)):
            self.assertNotIn(secret, result.stdout)
            self.assertNotIn(secret, result.stderr)
        return json.loads(result.stdout) if result.stdout else None

    def run_unix(self, server, *args, **kwargs):
        return self.cli("--unix-socket", str(server.server_address), *args, **kwargs)

    def test_actual_unix_entrypoint_cooldown_warmup_and_quantiles(self):
        with serve(UnixServer(str(self.endpoint), Handler), ["ok"] * 4) as server:
            data = self.run_unix(server, "--samples", "3", "--warmup", "1")
            self.assertEqual(len(server.requests), 4)
            self.assertTrue(all(row[:3] == ("/v1/status", True, "close") for row in server.requests))
            self.assertTrue(all(b[3] - a[3] >= 0.49
                                for a, b in zip(server.requests, server.requests[1:])))
        self.assertEqual(data["endpoint"], "/v1/status")
        self.assertTrue(data["success"])
        self.assertTrue(data["complete"])
        self.assertEqual(data["warmup"], {"attempted": 1, "successful": 1, "failed": 0, "errors": {}})
        self.assertEqual(data["measured"]["successful"], 3)
        latency = data["measured"]["latency_ms"]
        self.assertTrue(0 <= latency["min"] <= latency["p50"] <= latency["p95"] <= latency["p99"] <= latency["max"])
        self.assertGreaterEqual(data["elapsed_seconds"], 1.49)
        self.assertEqual(data["transport"], "unix")

    def test_metrics_and_mixed_errors(self):
        with serve(UnixServer(str(self.endpoint), Handler), ["ok", 503, "ok"]) as server:
            data = self.run_unix(server, "--route", "metrics", "--samples", "3", "--warmup", "0", expected=1)
            self.assertEqual([x[0] for x in server.requests], ["/v1/metrics"] * 3)
        self.assertEqual(data["measured"]["successful"], 2)
        self.assertEqual(data["measured"]["errors"], {"http_503": 1})
        self.assertEqual(data["measured"]["failed"], 1)
        self.assertTrue(data["complete"])
        self.assertFalse(data["success"])

    def test_authorization_and_rate_limit_stop_immediately(self):
        for status, reason in [(401, "authorization_failed"), (403, "authorization_failed"), (429, "rate_limited")]:
            with self.subTest(status=status):
                if self.endpoint.exists():
                    self.endpoint.unlink()
                with serve(UnixServer(str(self.endpoint), Handler), [status]) as server:
                    data = self.run_unix(server, "--samples", "4", "--warmup", "0", expected=1)
                    self.assertEqual(len(server.requests), 1)
                self.assertEqual(data["stop_reason"], reason)
                self.assertEqual(data["measured"]["errors"], {f"http_{status}": 1})
                self.assertIsNone(data["measured"]["latency_ms"])
                self.assertFalse(data["complete"])

    def test_redirect_never_followed(self):
        with serve(UnixServer(str(self.endpoint), Handler), ["redirect"]) as server:
            data = self.run_unix(server, "--samples", "4", "--warmup", "0", expected=1)
            self.assertEqual(len(server.requests), 1)
        self.assertEqual(data["stop_reason"], "redirect_refused")
        self.assertEqual(data["measured"]["errors"], {"http_302": 1})

    def test_warmup_failure_has_no_measured_statistics(self):
        with serve(UnixServer(str(self.endpoint), Handler), [503]) as server:
            data = self.run_unix(server, "--samples", "4", "--warmup", "1", expected=1)
            self.assertEqual(len(server.requests), 1)
        self.assertEqual(data["stop_reason"], "warmup_failed")
        self.assertEqual(data["measured"]["attempted"], 0)
        self.assertEqual(data["warmup"]["errors"], {"http_503": 1})

    def test_invalid_or_oversized_body_is_not_success(self):
        for mode, error in [("nonjson", "invalid_response"), ("bad_shape", "invalid_response"),
                            ("nonstandard_json", "invalid_response"), ("oversized", "body_too_large"),
                            ("truncated", "invalid_response")]:
            with self.subTest(mode=mode):
                if self.endpoint.exists():
                    self.endpoint.unlink()
                with serve(UnixServer(str(self.endpoint), Handler), [mode]) as server:
                    data = self.run_unix(server, "--samples", "1", "--warmup", "0", expected=1)
                self.assertEqual(data["measured"]["errors"], {error: 1})
                self.assertIsNone(data["measured"]["latency_ms"])

    def test_slow_stream_is_bounded_even_when_bytes_arrive(self):
        with serve(UnixServer(str(self.endpoint), Handler), ["slow_stream"]) as server:
            data = self.run_unix(server, "--samples", "1", "--warmup", "0",
                                 "--timeout-ms", "200", expected=1)
        self.assertEqual(data["measured"]["errors"], {"timeout": 1})
        self.assertLess(data["elapsed_seconds"], 1.5)

    def test_budget_and_consecutive_errors(self):
        with serve(UnixServer(str(self.endpoint), Handler), ["ok"]) as server:
            data = self.run_unix(server, "--samples", "5", "--warmup", "0",
                                 "--delay-ms", "1000", "--budget-seconds", "1", expected=1)
            self.assertEqual(len(server.requests), 1)
        self.assertEqual(data["stop_reason"], "time_budget")
        self.endpoint.unlink()
        with serve(UnixServer(str(self.endpoint), Handler), [503] * 4) as server:
            data = self.run_unix(server, "--samples", "4", "--warmup", "0", expected=1)
            self.assertEqual(len(server.requests), 3)
        self.assertEqual(data["stop_reason"], "consecutive_errors")

    def test_configuration_rejects_non_read_only_and_insecure_arguments(self):
        for args in [
            ("--samples", "501"), ("--samples", "-1"), ("--warmup", "21"),
            ("--delay-ms", "499"), ("--timeout-ms", "5001"), ("--budget-seconds", "601"),
            ("--route", "audit"), ("--unix-socket", "relative.sock"),
            ("--https-url", "http://localhost:9000"),
            ("--https-url", f"https://{TOKEN}@localhost:9000"),
            ("--https-url", f"https://localhost:9000/?token={TOKEN}"),
            ("--https-url", "https://localhost:9000/unsafe"),
            ("--https-url", "https://localhost:0"), ("--client-key", "key.pem"),
            ("--unix-socket", str(self.endpoint), "--ca-file", "ca.pem"),
        ]:
            with self.subTest(args=args):
                self.assertIsNone(self.cli(*args, expected=2))
        self.assertIsNone(self.cli(token="", expected=2))
        self.assertIsNone(self.cli(token="bad\nheader", expected=2))
        fifo = self.directory / "ca.fifo"
        os.mkfifo(fifo)
        self.assertIsNone(self.cli("--https-url", "https://127.0.0.1:9443",
                                   "--ca-file", str(fifo), expected=2))
        huge = self.directory / "ca.huge"
        with huge.open("wb") as stream:
            stream.truncate(benchmark.MAX_TLS_FILE_BYTES + 1)
        self.assertIsNone(self.cli("--https-url", "https://127.0.0.1:9443",
                                   "--ca-file", str(huge), expected=2))

    def test_nearest_rank_known_samples(self):
        values = [number * 1000000 for number in range(1, 101)]
        self.assertEqual(benchmark.nearest_rank(values, 50), 50)
        self.assertEqual(benchmark.nearest_rank(values, 95), 95)
        self.assertEqual(benchmark.nearest_rank(values, 99), 99)
        self.assertEqual(benchmark.nearest_rank([1000000], 99), 1)

    @unittest.skipUnless(shutil.which("openssl"), "requires openssl for disposable TLS fixture")
    def test_verified_https_and_failed_hostname_or_trust(self):
        # Ephemeral test-only certificate, never installed as system trust.
        key = self.directory / "fixture.key"
        cert = self.directory / "fixture.crt"
        subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048",
                        "-days", "1", "-subj", "/CN=fixture-api",
                        "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", str(key), "-out", str(cert)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        server = TcpServer(("127.0.0.1", 0), Handler)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        origin = f"https://127.0.0.1:{server.server_port}"
        keylog = self.directory / "must-not-create.keylog"
        with serve(server, ["ok"]) as server:
            data = self.cli("--https-url", origin, "--ca-file", str(cert), "--samples", "1", "--warmup", "0",
                            override_env={"HTTPS_PROXY": "http://127.0.0.1:1", "SSLKEYLOGFILE": str(keylog)})
            self.assertTrue(data["success"])
            self.assertEqual(data["transport"], "https")
            self.assertEqual(len(server.requests), 1)
            self.assertEqual(server.requests[0][:3], ("/v1/status", True, "close"))
            self.assertFalse(keylog.exists())

            data = self.cli("--https-url", origin.replace("127.0.0.1", "localhost"),
                            "--ca-file", str(cert), "--samples", "2", "--warmup", "0", expected=1)
            self.assertEqual(data["stop_reason"], "tls_verification")
            data = self.cli("--https-url", origin, "--samples", "2", "--warmup", "0", expected=1)
            self.assertEqual(data["stop_reason"], "tls_verification")
            self.assertEqual(len(server.requests), 1)


    @unittest.skipUnless(shutil.which("openssl"), "requires openssl for disposable TLS fixture")
    def test_https_with_required_client_identity(self):
        def certificate(name, extension):
            key = self.directory / (name + ".key")
            cert = self.directory / (name + ".crt")
            subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048",
                            "-days", "1", "-subj", "/CN=" + name, "-addext", extension,
                            "-keyout", str(key), "-out", str(cert)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
            return cert, key

        server_cert, server_key = certificate("fixture-server", "subjectAltName=IP:127.0.0.1")
        client_cert, client_key = certificate("fixture-client", "extendedKeyUsage=clientAuth")
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.maximum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(server_cert, server_key)
        tls.load_verify_locations(cafile=client_cert)
        tls.verify_mode = ssl.CERT_REQUIRED
        server = TcpServer(("127.0.0.1", 0), Handler)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        origin = f"https://127.0.0.1:{server.server_port}"
        opts = ["--https-url", origin, "--ca-file", str(server_cert), "--samples", "1", "--warmup", "0"]
        with serve(server, ["ok"]) as server:
            data = self.cli(*opts, expected=1)
            self.assertEqual(data["stop_reason"], "tls_error")
            self.assertEqual(server.requests, [])
            data = self.cli(*opts, "--client-cert", str(client_cert), "--client-key", str(client_key))
            self.assertTrue(data["success"])
            self.assertEqual(len(server.requests), 1)
            self.assertTrue(server.requests[0][1])


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Bounded read-only management API latency sampling. No response data is exported."""
import argparse
from collections import Counter
import http.client
import json
import math
import os
import re
import signal
import socket
import ssl
import stat
import sys
import time
from urllib.parse import urlsplit


ROUTES = {"status": "/v1/status", "metrics": "/v1/metrics"}
MAX_BODY_BYTES = 128 * 1024
MAX_TLS_FILE_BYTES = 4 * 1024 * 1024
TOKEN_PATTERN = re.compile(r"[!-~]{1,1024}", re.ASCII)


class InvalidConfig(ValueError):
    """Fixed diagnostic only; never includes operator input."""


class DeadlineExceeded(Exception):
    pass


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        # argparse's default error interpolates arbitrary argument values.
        # Avoid echoing an accidentally pasted token or endpoint.
        self.print_usage(sys.stderr)
        self.exit(2, "benchmark: invalid arguments; use --help for allowed values\n")


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def parse_args(argv):
    parser = Parser(description=__doc__, allow_abbrev=False)
    transports = parser.add_mutually_exclusive_group()
    transports.add_argument("--unix-socket", metavar="PATH",
                            help="trusted local management socket (default /run/ironcell/api.sock)")
    transports.add_argument("--https-url", metavar="ORIGIN",
                            help="HTTPS management origin, e.g. https://node.example:9443")
    parser.add_argument("--ca-file", metavar="PEM", help="explicit server CA/certificate; otherwise system trust")
    parser.add_argument("--client-cert", metavar="PEM", help="optional mTLS client certificate")
    parser.add_argument("--client-key", metavar="PEM", help="optional matching unencrypted client private key")
    parser.add_argument("--route", choices=ROUTES, default="status")
    parser.add_argument("--samples", type=int, default=100, metavar="N", help="1–500 (default 100)")
    parser.add_argument("--warmup", type=int, default=5, metavar="N", help="0–20 (default 5)")
    parser.add_argument("--delay-ms", type=int, default=500, metavar="N",
                        help="500–10000 ms between requests (default 500)")
    parser.add_argument("--timeout-ms", type=int, default=3000, metavar="N",
                        help="100–5000 ms per request (default 3000)")
    parser.add_argument("--budget-seconds", type=int, default=180, metavar="N",
                        help="1–600 seconds for warm-up and measurement (default 180)")
    args = parser.parse_args(argv)
    for name, low, high in [
        ("samples", 1, 500), ("warmup", 0, 20), ("delay_ms", 500, 10000),
        ("timeout_ms", 100, 5000), ("budget_seconds", 1, 600),
    ]:
        if not low <= getattr(args, name) <= high:
            raise InvalidConfig(f"{name.replace('_', '-')} is outside its permitted range")
    if bool(args.client_cert) != bool(args.client_key):
        raise InvalidConfig("both client certificate and client key are required for mTLS")
    return args


def validate_tls_file(path):
    if path is not None:
        metadata = os.stat(path)
        # Reject FIFOs/devices and accidentally huge files before OpenSSL
        # reads them. Operators must select trusted local credential paths.
        if (not stat.S_ISREG(metadata.st_mode)
                or not 1 <= metadata.st_size <= MAX_TLS_FILE_BYTES):
            raise InvalidConfig("TLS inputs must be regular files of at most 4 MiB")


def connection_factory(args):
    if args.https_url is None:
        if args.ca_file is not None or args.client_cert is not None or args.client_key is not None:
            raise InvalidConfig("TLS options require --https-url")
        path = args.unix_socket if args.unix_socket is not None else "/run/ironcell/api.sock"
        if (not os.path.isabs(path) or len(os.fsencode(path)) > 107
                or any(ord(char) < 32 or ord(char) == 127 for char in path)):
            raise InvalidConfig("expected an absolute Unix socket path of at most 107 bytes")
        return "unix", lambda timeout: UnixHTTPConnection(path, timeout)

    raw = args.https_url
    if (len(raw) > 1024 or not raw.startswith("https://")
            or any(ord(char) < 33 or ord(char) > 126 for char in raw)
            or any(char in raw for char in ("?", "#", "\\", "@", "%"))):
        raise InvalidConfig("expected a bare HTTPS origin with no URL credentials, query, or fragment")
    try:
        origin = urlsplit(raw)
        host = origin.hostname
        port = origin.port if origin.port is not None else 443
    except ValueError:
        raise InvalidConfig("invalid HTTPS origin") from None
    if (origin.scheme != "https" or not host or not origin.netloc
            or origin.path not in ("", "/") or origin.username is not None
            or origin.password is not None or not 1 <= port <= 65535
            or not re.fullmatch(r"[a-zA-Z0-9._:-]+", host)):
        raise InvalidConfig("invalid HTTPS origin")
    # PROTOCOL_TLS_CLIENT requires certificate verification and hostname/IP
    # verification. Remove the TLS session-key logging environment before
    # constructing the context: newer Python versions may honor it directly.
    os.environ.pop("SSLKEYLOGFILE", None)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.keylog_filename = None
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        for path in (args.ca_file, args.client_cert, args.client_key):
            validate_tls_file(path)
        if args.ca_file is None:
            context.load_default_certs(ssl.Purpose.SERVER_AUTH)
        else:
            context.load_verify_locations(cafile=args.ca_file)
        if args.client_cert is not None:
            # Empty password callback avoids an interactive private key prompt.
            context.load_cert_chain(args.client_cert, args.client_key, password=lambda: "")
    except InvalidConfig:
        raise
    except (OSError, ValueError):
        raise InvalidConfig("could not load the supplied TLS trust or client identity") from None
    return "https", lambda timeout: http.client.HTTPSConnection(
        host, port, timeout=timeout, context=context)


def validate_response(route, data):
    if not isinstance(data, dict):
        return False
    if route == "status":
        return isinstance(data.get("version"), str) and isinstance(data.get("checks"), dict)
    return (isinstance(data.get("allocation"), dict)
            and isinstance(data.get("cells"), dict)
            and isinstance(data.get("containers"), dict))


def on_deadline(_signum, _frame):
    raise DeadlineExceeded()


def reject_nonstandard_constant(_value):
    raise ValueError("nonstandard JSON constant")


def sample(factory, route, token, timeout):
    connection = None
    started = time.perf_counter_ns()
    # Socket timeouts alone reset after progress. An aggregate Linux process
    # timer also bounds a slow stream and JSON parsing in this serial harness.
    try:
        signal.setitimer(signal.ITIMER_REAL, timeout)
        connection = factory(timeout)
        connection.request("GET", ROUTES[route], headers={
            "Accept": "application/json",
            "Authorization": "Bearer " + token,
            "Connection": "close",
        })
        response = connection.getresponse()
        if response.status != 200:
            # Never follow redirects, parse error strings or export bodies.
            return None, f"http_{response.status}" if 100 <= response.status <= 599 else "invalid_response"
        content_type = response.getheader("Content-Type", "").split(";", 1)[0].strip().lower()
        encoding = response.getheader("Content-Encoding", "").strip().lower()
        if content_type != "application/json" or encoding not in ("", "identity"):
            return None, "invalid_response"
        length_header = response.getheader("Content-Length")
        transfer = response.getheader("Transfer-Encoding", "").strip().lower()
        if transfer not in ("", "chunked") or (transfer and length_header is not None):
            return None, "invalid_response"
        declared_length = None
        if length_header is not None:
            if len(length_header) > 20 or not re.fullmatch(r"[0-9]+", length_header):
                return None, "invalid_response"
            declared_length = int(length_header)
            if declared_length > MAX_BODY_BYTES:
                return None, "body_too_large"
        body = response.read(MAX_BODY_BYTES + 1)
        if len(body) > MAX_BODY_BYTES:
            return None, "body_too_large"
        if declared_length is not None and declared_length != len(body):
            return None, "invalid_response"
        try:
            data = json.loads(body.decode("utf-8"), parse_constant=reject_nonstandard_constant)
        except (ValueError, RecursionError):
            return None, "invalid_response"
        if not validate_response(route, data):
            return None, "invalid_response"
        return time.perf_counter_ns() - started, None
    except (DeadlineExceeded, TimeoutError):
        return None, "timeout"
    except ssl.SSLCertVerificationError:
        return None, "tls_verification"
    except ssl.SSLError:
        return None, "tls_error"
    except (OSError, http.client.HTTPException):
        return None, "transport_error"
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        if connection is not None:
            try:
                connection.close()
            except OSError:
                pass


def nearest_rank(values, percentile):
    """Nearest-rank quantile; input is a nonempty sorted list of ns samples."""
    return round(values[math.ceil(len(values) * percentile / 100) - 1] / 1e6, 3)


def summary(attempted, errors, values):
    sorted_values = sorted(values)
    latency = None
    if sorted_values:
        latency = {
            "min": round(sorted_values[0] / 1e6, 3),
            "p50": nearest_rank(sorted_values, 50),
            "p95": nearest_rank(sorted_values, 95),
            "p99": nearest_rank(sorted_values, 99),
            "max": round(sorted_values[-1] / 1e6, 3),
        }
    return {
        "attempted": attempted, "successful": len(values),
        "failed": attempted - len(values), "errors": dict(sorted(errors.items())),
        "latency_ms": latency,
    }


def stop_reason_for(error):
    if error in ("http_401", "http_403"):
        return "authorization_failed"
    if error == "http_429":
        return "rate_limited"
    if error in ("tls_verification", "tls_error"):
        return error
    if error and error.startswith("http_3"):
        return "redirect_refused"
    return None


def benchmark(args, factory, transport, token):
    t0 = time.monotonic()
    deadline = t0 + args.budget_seconds
    delay = args.delay_ms / 1000
    timeout = args.timeout_ms / 1000
    attempted = {"warmup": 0, "measured": 0}
    errors = {"warmup": Counter(), "measured": Counter()}
    values = {"warmup": [], "measured": []}
    stop = None
    consecutive_errors = 0

    # No parallel traffic or retries; enforce a minimum cooldown after
    # every request. This is a latency sampler, not a load generator.
    for phase, count in (("warmup", args.warmup), ("measured", args.samples)):
        if stop:
            break
        for _ in range(count):
            if attempted["warmup"] + attempted["measured"]:
                if deadline - time.monotonic() <= delay:
                    stop = "time_budget"
                    break
                time.sleep(delay)
            remaining = deadline - time.monotonic()
            if remaining < 0.001:
                stop = "time_budget"
                break
            latency_ns, error = sample(factory, args.route, token, min(timeout, remaining))
            attempted[phase] += 1
            if error is None:
                values[phase].append(latency_ns)
                consecutive_errors = 0
            else:
                errors[phase][error] += 1
                consecutive_errors += 1
                stop = stop_reason_for(error)
                if stop is None and phase == "warmup":
                    stop = "warmup_failed"
                if stop is None and consecutive_errors >= 3:
                    stop = "consecutive_errors"
                if stop:
                    break
    # Warm-up results are counted but deliberately excluded from quantiles.
    warmup = summary(attempted["warmup"], errors["warmup"], values["warmup"])
    warmup.pop("latency_ms")
    measured = summary(attempted["measured"], errors["measured"], values["measured"])
    complete = attempted["warmup"] == args.warmup and attempted["measured"] == args.samples
    success = complete and not warmup["failed"] and not measured["failed"]
    result = {
        "schema_version": 1,
        "endpoint": ROUTES[args.route],
        "transport": transport,
        "timing": "fresh_connection_through_validated_json",
        "quantile_method": "nearest_rank_successful_measured_only",
        "config": {
            "samples": args.samples, "warmup": args.warmup,
            "delay_ms": args.delay_ms, "timeout_ms": args.timeout_ms,
            "budget_seconds": args.budget_seconds,
        },
        "elapsed_seconds": round(time.monotonic() - t0, 3),
        "warmup": warmup,
        "measured": measured,
        "complete": complete,
        "success": success,
        "stop_reason": stop or ("completed" if complete else "time_budget"),
    }
    return result


def main(argv=None):
    try:
        args = parse_args(argv)
        token = os.environ.get("IRONCELL_TOKEN", "")
        if not TOKEN_PATTERN.fullmatch(token):
            raise InvalidConfig("set a valid IRONCELL_TOKEN in the process environment")
        transport, factory = connection_factory(args)
    except InvalidConfig as error:
        print(f"benchmark: {error}", file=sys.stderr)
        return 2

    previous_handler = signal.signal(signal.SIGALRM, on_deadline)
    try:
        result = benchmark(args, factory, transport, token)
    except KeyboardInterrupt:
        print("benchmark: interrupted", file=sys.stderr)
        return 130
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous_handler)
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0 if result["success"] else 1


if __name__ == "__main__":
    sys.exit(main())

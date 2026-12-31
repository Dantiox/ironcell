#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Hosted normal KVM selected-init Viewer observation, no raw data output."""
import hashlib
import http.client
import json
import os
import re
import socket
import stat
import subprocess
import sys
import uuid

MODES = {"zero": "cap-zero", "zero-stopped": "cap-zero",
         "zero-restarted": "cap-zero", "zero-missing": "cap-zero",
         "bind": "cap-bind"}
FIELDS = {"version", "configured_numeric_identity", "guest_uid_nonzero",
          "guest_gid_nonzero", "root_supplementary_group",
          "all_capability_sets_zero", "no_new_privileges", "seccomp_filter",
          "pids_limit_512"}
UNKNOWN_REASONS = {"node_busy", "persistence_unhealthy", "pending_deployment",
                   "invalid_registry", "unsupported_guest_variant", "workload_not_running",
                   "vmm_unverified", "guest_unavailable", "guest_capability_unavailable",
                   "observation_unverified"}
FAILURES = {"preflight", "credentials", "anonymous", "transport", "headers",
            "receipt", "state", "revoke"} | {"unknown_" + x for x in UNKNOWN_REASONS}
LIMIT = 4096


class FixtureError(Exception):
    pass


def require(condition, reason="receipt"):
    if not condition:
        raise FixtureError(reason)


def strict_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def decode(raw):
    require(len(raw) <= LIMIT)
    return json.loads(raw, object_pairs_hook=strict_object)


def verify_receipt(mode, status, raw):
    name = MODES[mode]
    result = decode(raw)
    require(isinstance(result, dict))
    if mode == "zero-missing":
        require(status == 404 and set(result) == {"error", "request_id"}
                and result["error"] == "container not found"
                and isinstance(result["request_id"], str) and 0 < len(result["request_id"]) <= 128)
        return
    require(status == 200 and set(result) == {"name", "status", "reason", "observation"}
            and result["name"] == name)
    if mode == "zero-stopped":
        require(result == {"name": name, "status": "unknown", "reason": "workload_not_running", "observation": None})
        return
    if result["status"] == "unknown":
        require(result["reason"] in UNKNOWN_REASONS and result["observation"] is None)
        raise FixtureError("unknown_" + result["reason"])
    require(result["status"] == "observed" and result["reason"] == "init_process_observed")
    observed = result["observation"]
    require(isinstance(observed, dict) and set(observed) == FIELDS)
    require(type(observed["version"]) is int and observed["version"] == 1
            and observed["configured_numeric_identity"] == "matches")
    for field in FIELDS - {"version", "configured_numeric_identity"}:
        require(type(observed[field]) is bool)
    expected_nonroot = mode != "bind"
    require(observed["guest_uid_nonzero"] is expected_nonroot
            and observed["guest_gid_nonzero"] is expected_nonroot
            and observed["all_capability_sets_zero"] is expected_nonroot
            and observed["no_new_privileges"] is True
            and observed["seccomp_filter"] is True
            and observed["pids_limit_512"] is True)
    # Supplementary root group is a real separate boolean observation, not
    # a universal expectation for either fixture. Exact live cap masks are
    # not exposed by this API; the bind sample is a negative zero-cap fact.


class UnixConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect("/run/ironcell/api.sock")


def request(name, token=None):
    require(name in MODES.values(), "preflight")
    headers = {"Accept": "application/json", "Connection": "close"}
    if token is not None:
        require(re.fullmatch(r"ic_[0-9a-f]{64}", token), "credentials")
        headers["Authorization"] = "Bearer " + token
    connection = UnixConnection("localhost", timeout=10)
    try:
        connection.request("GET", "/v1/containers/" + name + "/security", headers=headers)
        reply = connection.getresponse()
        cache = [v.strip().lower() for k, v in reply.getheaders() if k.lower() == "cache-control"]
        require(cache == ["no-store"], "headers")
        require(reply.getheader("Content-Type", "").split(";", 1)[0].strip() == "application/json", "headers")
        raw = reply.read(LIMIT + 1)
        require(len(raw) <= LIMIT)
        return reply.status, raw
    except FixtureError:
        raise
    except Exception:
        raise FixtureError("transport") from None
    finally:
        connection.close()


def state_digest():
    with open(os.open("/var/lib/ironcell/state.json", os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        metadata = os.fstat(stream.fileno())
        require(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == 0, "state")
        raw = stream.read((4 << 20) + 1)
    require(len(raw) <= 4 << 20, "state")
    return hashlib.sha256(raw).digest()


def cli(*args):
    try:
        result = subprocess.run(["target/debug/ironcellctl", "--json", *args], stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, check=True, timeout=15)
        return decode(result.stdout)
    except Exception:
        raise FixtureError("credentials") from None


def run(mode, *, call=cli, get=request, digest=state_digest):
    credential = None
    try:
        issued = call("token", "issue", "--label", "kvm-init-security", "--role", "viewer", "--ttl-seconds", "120")
        require(isinstance(issued, dict) and isinstance(issued.get("credential"), dict), "credentials")
        credential = issued["credential"].get("id")
        require(isinstance(credential, str) and str(uuid.UUID(credential)) == credential, "credentials")
        token = issued.get("token")
        require(issued["credential"].get("role") == "viewer" and isinstance(token, str)
                and re.fullmatch(r"ic_[0-9a-f]{64}", token), "credentials")
        before = digest()
        status, _ = get(MODES[mode])
        require(status == 401, "anonymous")
        status, body = get(MODES[mode], token)
        verify_receipt(mode, status, body)
        require(digest() == before, "state")
    finally:
        if isinstance(credential, str) and re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", credential):
            try:
                result = call("token", "revoke", credential)
                require(result == {"id": credential, "revoked": True}, "revoke")
            except Exception:
                raise FixtureError("revoke") from None


def main():
    mode = ""
    try:
        require(os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
                and os.environ.get("GITHUB_EVENT_NAME") in ("push", "workflow_dispatch")
                and os.getuid() == 0 and len(sys.argv) == 2 and sys.argv[1] in MODES, "preflight")
        mode = sys.argv[1]
        run(mode)
    except Exception as error:
        # Only closed stage labels, never an exception, owner ID, raw body,
        # token, address, PID, capability mask or process path.
        reason = error.args[0] if isinstance(error, FixtureError) and len(error.args) == 1 else "receipt"
        print("Init security KVM acceptance failed at " + (mode if mode in MODES else "preflight")
              + " " + (reason if reason in FAILURES else "receipt"))
        return 1
    print("Init security KVM " + mode + " verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())

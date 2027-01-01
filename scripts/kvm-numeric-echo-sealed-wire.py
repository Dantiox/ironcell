#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure schema5 receipt/ordering model, no network, KVM or kernel operations.

The future disposable driver must independently bind the actual VMM/session
and obtain actual kernel revocation/readback/probe evidence. This module
checks their exact ordering and shape; a synthetic callback cannot prove
anything about a live kernel or serve as host production authorization.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import importlib.util
import io
import math
from pathlib import Path
import re
import time

_ROOT = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("sealed_prior_wire", _ROOT / "kvm-numeric-echo-release.py")
_prior = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_prior)
require = _prior.require
NAME = _prior.NAME
IMAGE = _prior.IMAGE
CONFIG = _prior.CONFIG
MANIFEST = IMAGE.rsplit("@", 1)[1]
BASE = _prior.BASE
PREFIX = BASE + "/" + NAME
QUIESCE = _prior.QUIESCE
ERROR = _prior.ERROR
PROFILE = "http_echo_numeric_sealed_v1"
VARIANT = "disjoint_numeric_echo_sealed_v1"
HEALTH = {"status": "ok", "agent": "ironcell-guestd", "guest_variant": VARIANT,
          "numeric_echo_sealed_profile": 1}
HEALTH_PATH = "/guest/v1/health"
HEALTH_TIMEOUT = 5
OP_TIMEOUT = 65
ACQUIRE_TIMEOUT = 110
RUN_TIMEOUT = 125
LEASE_MAX = 120
MAX_WIRE = 4096
MAX_BODY = 4096

# Fixed isolated namespace fixture, not user/guest input or a general lease API.
BRIDGE = "icnumbr0"
TAP = "irtap-57957a82"
GUEST_IP = "10.77.0.100"
GUEST_MAC = "02:49:43:57:95:7a"
UPLINK = "icnumup0"
MARK = 93
CHAIN_TAG = "ra_57957a827bb7c196"


def parse_wire(raw):
    """Parse one complete bounded HTTP/1.1 wire response, no trailing bytes."""
    require(type(raw) is bytes and 0 < len(raw) <= MAX_WIRE, "wire bound")
    parts = raw.split(b"\r\n\r\n", 1)
    require(len(parts) == 2, "HTTP header framing")
    connection = []
    for line in parts[0].split(b"\r\n")[1:]:
        key, sep, value = line.partition(b":")
        require(sep and key.lower() not in (b"content-encoding", b"trailer", b"upgrade", b"proxy-connection"),
                "unsupported HTTP header")
        if key.lower() == b"connection":
            connection.append(value.strip().lower())
    require(connection in ([], [b"close"]), "unsupported HTTP connection")
    stream = io.BytesIO(raw)
    result = _prior.parse_wire(stream)
    require(not stream.read(1) and result[1] == ["no-store"], "ambiguous wire or cache policy")
    return result


def _reply(reply, status):
    require(type(reply) is tuple and len(reply) == 3, "response shape")
    code, cache, body = reply
    require(type(code) is int and code == status and type(cache) is list
            and cache == ["no-store"] and type(body) is bytes and len(body) <= MAX_BODY,
            "response mismatch")
    return body


def exact(reply, status, expected):
    value = _prior.health.decode(_reply(reply, status))
    require(_prior.health.canonical_equal(value, expected), "response mismatch")


def exact_health(reply):
    exact(reply, 200, HEALTH)


def exact_denial(reply, status):
    require(type(status) is int and status in (400, 401, 404, 405, 409, 413, 503),
            "unsupported denial status")
    if status == 503:
        exact(reply, 503, ERROR)
    else:
        _reply(reply, status)


# Authenticated acquire-only failure categories. This mapping never
# authorizes a request, and only exact closed JSON may refine the generic
# HTTP503 diagnostic. No raw response field crosses the marker boundary.
ACQUIRE_FAILURE_STAGES = {
    "readiness": "acquire-guest-readiness",
    "session": "acquire-guest-session",
    "journal_read": "acquire-guest-journal-read",
    "journal_begin": "acquire-guest-journal-begin",
    "fresh_inventory": "acquire-guest-fresh-inventory",
    "credential_guard": "acquire-guest-credential-guard",
    "pull_command": "acquire-guest-pull-command",
    "pull_timeout": "acquire-guest-pull-timeout",
    "pull_spawn": "acquire-guest-pull-spawn",
    "pull_io": "acquire-guest-pull-io",
    "pull_output_limit": "acquire-guest-pull-output-limit",
    "pull_exit_nonzero": "acquire-guest-pull-exit-nonzero",
    "pull_signaled": "acquire-guest-pull-signaled",
    "pull_id": "acquire-guest-pull-id",
    "inspect_command": "acquire-guest-inspect-command",
    "inspect_metadata": "acquire-guest-inspect-metadata",
    "pinned_identity": "acquire-guest-pinned-identity",
    "post_inventory": "acquire-guest-post-inventory",
    "journal_persist": "acquire-guest-journal-persist",
    "deadline": "acquire-guest-deadline",
}

def acquire_failure_stage(reply):
    generic = "acquire-post-503"
    try:
        body = _reply(reply, 503)
        require(len(body) <= 512, "diagnostic response bound")
        value = _prior.health.decode(body)
        if type(value) is not dict or set(value) != {"error", "category"}:
            return generic
        category = value["category"]
        if type(category) is not str or value["error"] != ERROR["error"]:
            return generic
        return ACQUIRE_FAILURE_STAGES.get(category, generic)
    except (ValueError, TypeError, UnicodeError):
        return generic


def _digest(value):
    require(type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value)
            and value != "0"*64, "invalid fixed digest")
    return value


def _acquire_expected(digest):
    return {"name": NAME, "profile": PROFILE, "version": 1,
            "manifest_digest": MANIFEST, "config_digest": CONFIG,
            "cache_receipt_sha256": _digest(digest), "containers_empty": True,
            "volumes_empty": True, "image_mounts_empty": True, "sole_pinned_image": True}


def acquire_receipt(reply):
    value = _prior.health.decode(_reply(reply, 200))
    require(type(value) is dict, "acquisition schema")
    digest = _digest(value.get("cache_receipt_sha256"))
    exact(reply, 200, _acquire_expected(digest))
    return digest


def cache_proof(reply, expected_hash):
    digest = _digest(expected_hash)
    exact(reply, 200, _acquire_expected(digest))


def proof(reply, expected_hash=None):
    value = _prior.health.decode(_reply(reply, 200))
    require(type(value) is dict, "proof schema")
    digest = _digest(value.get("container_id_sha256"))
    require(expected_hash is None or digest == _digest(expected_hash), "object identity mismatch")
    exact(reply, 200, {
        "name": NAME, "image": IMAGE, "status": "running", "profile": PROFILE,
        "version": 1, "container_id_sha256": digest, "manifest_digest": MANIFEST,
        "config_digest": CONFIG, "outer_uid_count": 131072, "outer_gid_count": 131072,
        "child_uid_base": 65536, "child_gid_base": 65536, "child_uid_count": 65536,
        "child_gid_count": 65536, "guest_uid": 66536, "guest_gid": 66536,
        "distinct_user_namespace": True, "zero_capabilities": True,
        "no_new_privileges": True, "seccomp_filter": True, "pids_limit": 512,
        "no_ports": True,
    })
    return digest


def inventory(digest, status):
    require(status in ("running", "stopped"), "inventory status")
    return [{"name": NAME, "image": IMAGE, "status": status, "container_id_sha256": _digest(digest)}]


def lifecycle(digest, status):
    require(status in ("stopped", "deleted"), "lifecycle status")
    return {"name": NAME, "status": status, "container_id_sha256": _digest(digest)}


@dataclass(frozen=True, slots=True)
class GuardBinding:
    tap_ifindex: int
    uplink_ifindex: int
    vmm_pid: int
    vmm_start_ticks: int

    def valid(self):
        return all(type(x) is int and 0 < x <= (1 << 64)-1 for x in
                   (self.tap_ifindex, self.uplink_ifindex, self.vmm_pid, self.vmm_start_ticks)) and (
                   self.tap_ifindex <= (1 << 31)-1 and self.uplink_ifindex <= (1 << 31)-1
                   and self.vmm_pid <= (1 << 31)-1 and self.tap_ifindex != self.uplink_ifindex)


@dataclass(frozen=True, slots=True)
class ClosedGuardObservation:
    binding: GuardBinding
    observed_at: float
    lease_sets_empty: bool
    forwarding_disabled: bool
    uplink_down: bool
    default_route_absent: bool
    terminal_drop_verified: bool
    # Current kernel rules and empty sets prohibit established-flow bypass.
    # This is NOT a packet observation from the VM. Separate hosted packet
    # fixture must establish actual synthetic marked-flow behavior.
    established_marked_flow_fence_verified: bool
    input_guard_verified: bool

    def valid(self, binding, began, completed):
        return (type(self.binding) is GuardBinding and self.binding.valid()
                and self.binding == binding and _time_value(self.observed_at)
                and began <= self.observed_at <= completed
                and all(getattr(self, flag) is True for flag in (
                    "lease_sets_empty", "forwarding_disabled", "uplink_down",
                    "default_route_absent", "terminal_drop_verified",
                    "established_marked_flow_fence_verified", "input_guard_verified")))


def _time_value(value):
    return type(value) in (float, int) and math.isfinite(value) and value >= 0



def conservative_lease_deadline(start):
    """Round toward a shorter monotonic window; never extend the kernel TTL."""
    require(_time_value(start), "invalid lease start")
    deadline = math.nextafter(start + LEASE_MAX, start)
    require(_time_value(deadline) and 0 < deadline - start <= LEASE_MAX,
            "lease window invalid")
    return deadline


class SealedSequence:
    """One disposable guest-session transaction. No recovery or replay API.

    Driver calls preflight before opening lease. It must independently verify
    the lease opener and bind the actual session/VMM. A closed callback must
    acquire current actual kernel evidence, not pass a cached boolean or an
    expiry timestamp. The callback is a trusted driver seam, not a proof
    generated by this class. Any exception (including cancellation) fences
    the sequence. External cleanup must explicitly revoke even on failure.
    """

    def __init__(self, session, binding, clock=time.monotonic):
        require(type(session) is object and type(binding) is GuardBinding and binding.valid(),
                "invalid fixture identity")
        self.__session = session
        self.__binding = binding
        self.__clock = clock
        self.__phase = "fresh"
        self.__deadline = None
        self.__cache = None
        self.__acquire_stage = "acquire-window"

    @property
    def acquire_stage(self):
        """Fixed local diagnostic only; not a receipt or authorization."""
        return self.__acquire_stage

    @property
    def phase(self):
        return self.__phase

    def cancel(self):
        self.__phase = "failed"
        self.__cache = None

    @contextmanager
    def _guard(self, session, expected):
        try:
            require(session is self.__session and self.__phase == expected,
                    "invalid sealed sequence")
            yield
        except Exception:
            self.cancel()
            raise ValueError("sealed runtime sequence failed") from None
        except BaseException:
            self.cancel()
            raise

    def _still(self, phase):
        require(self.__phase == phase, "sealed sequence cancelled or changed")

    def _now(self):
        value = self.__clock()
        require(_time_value(value), "invalid monotonic observation")
        return value

    def preflight(self, call, session):
        with self._guard(session, "fresh"):
            self.__phase = "preflighting"
            exact_health(call("GET", HEALTH_PATH, timeout=HEALTH_TIMEOUT))
            self._still("preflighting")
            exact(call("GET", BASE, timeout=OP_TIMEOUT), 200, [])
            self._still("preflighting")
            self.__phase = "preflight"

    def acquire(self, call, session, lease_opened_at, lease_deadline):
        self.__acquire_stage = "acquire-window"
        with self._guard(session, "preflight"):
            now = self._now()
            require(_time_value(lease_opened_at) and _time_value(lease_deadline)
                    and lease_opened_at <= now < lease_deadline
                    and 0 < lease_deadline - lease_opened_at <= LEASE_MAX, "lease window invalid")
            self.__deadline = lease_deadline
            # Single posted attempt before any guest request; no receipt
            # recovered from a subsequent cache GET if this call is lost.
            self.__phase = "acquiring"
            self.__acquire_stage = "acquire-health-transport"
            health_reply = call("GET", HEALTH_PATH, timeout=min(HEALTH_TIMEOUT, lease_deadline - now))
            self.__acquire_stage = "acquire-health-response"
            exact_health(health_reply)
            self._still("acquiring")
            self.__acquire_stage = "acquire-window"
            remaining = lease_deadline - self._now()
            require(remaining > 0, "lease expired before acquire")
            self.__acquire_stage = "acquire-post-transport"
            reply = call("POST", BASE + "/acquire", {"name": NAME},
                         timeout=min(ACQUIRE_TIMEOUT, remaining))
            # Classify only closed status categories. The original strict
            # receipt check remains authoritative and rejects every non-200.
            self.__acquire_stage = "acquire-receipt"
            if type(reply) is tuple and len(reply) == 3 and type(reply[0]) is int:
                if reply[0] == 503:
                    self.__acquire_stage = acquire_failure_stage(reply)
                elif reply[0] != 200:
                    self.__acquire_stage = "acquire-post-non200"
            digest = acquire_receipt(reply)
            self._still("acquiring")
            self.__acquire_stage = "acquire-deadline"
            require(self._now() < lease_deadline, "acquisition response after lease expiry")
            self.__cache = digest
            self.__phase = "acquired"

    def _read_closed(self, read_closed):
        began = self._now()
        observation = read_closed(self.__binding)
        completed = self._now()
        require(type(observation) is ClosedGuardObservation
                and observation.valid(self.__binding, began, completed),
                "current closed kernel guard unverified")

    def revoke_and_cache(self, call, session, revoke, read_closed):
        with self._guard(session, "acquired"):
            require(self._now() < self.__deadline, "lease expired without explicit revoke")
            self.__phase = "revoking"
            # None is the callback's success type; no guest field, cached
            # observation or timeout itself can authorize a run.
            require(revoke(self.__binding) is None, "explicit revoke failed")
            self._still("revoking")
            self._read_closed(read_closed)
            self._still("revoking")
            self.__phase = "revoked"
            cache_proof(call("GET", PREFIX + "/cache-proof", timeout=OP_TIMEOUT), self.__cache)
            self._still("revoked")
            self.__phase = "cache_verified"

    def run(self, call, session, read_closed):
        with self._guard(session, "cache_verified"):
            self.__phase = "run_checking"
            exact_health(call("GET", HEALTH_PATH, timeout=HEALTH_TIMEOUT))
            self._still("run_checking")
            # Independent current guard readback immediately before effect;
            # never rely on the earlier revoke/readback alone.
            self._read_closed(read_closed)
            self._still("run_checking")
            self.__phase = "run_posted"
            digest = proof(call("POST", PREFIX + "/run",
                                {"cache_receipt_sha256": self.__cache}, timeout=RUN_TIMEOUT))
            self._still("run_posted")
            exact(call("GET", BASE, timeout=OP_TIMEOUT), 200, inventory(digest, "running"))
            self._still("run_posted")
            proof(call("GET", PREFIX + "/proof", timeout=OP_TIMEOUT), digest)
            self._still("run_posted")
            self.__cache = None
            self.__phase = "registered"
            return digest


# Alias for driver readability; no alternate API semantics.
SealedExercise = SealedSequence

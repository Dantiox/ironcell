#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Fixed root socket helper for IronCell's bootc status/check/stage/rollback.
No client-provided path, argument, image ref, environment or shell command.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import socket
import struct
import stat
import subprocess
import sys
import time

BOOTC = Path("/usr/bin/bootc")
SYSTEMCTL = Path("/usr/bin/systemctl")
STATE = Path("/var/lib/ironcell-host-updater")
POLICY = Path("/etc/containers/policy.json")
SYSTEM_POLICY = Path("/usr/share/containers/policy.json")
USER_POLICY = Path("/root/.config/containers/policy.json")
KEY = Path("/usr/share/pki/containers/ironcell-home.pub")
KEY_SHA = "e61e8df2d5143599ef09de216d9dc86b09098fe11de42054d0d9d7b6d89bf793"
REPO = "ghcr.io/dantiox/ironcell"
SOURCES = {REPO + ":home-beta", REPO + ":latest"}
VERBS = {"status", "check", "stage", "rollback"}
HEX = re.compile(r"sha256:[0-9a-f]{64}")
READ_LIMIT = 256 * 1024
ENV = {"PATH": "/usr/sbin:/usr/bin", "HOME": "/root", "LC_ALL": "C"}
COMMANDS = {"status": ("status", "--format", "json", "--format-version", "1"), "check": ("upgrade", "--check"),
            "stage": ("upgrade",), "rollback": ("rollback",)}
TIMEOUTS = {"status": 12, "check": 120, "stage": 1200, "rollback": 120}
TIMERS = ("bootc-fetch-apply-updates.timer", "bootc-upgrade.timer", "rpm-ostreed-automatic.timer", "uupd.timer")
SERVICES = ("bootc-fetch-apply-updates.service", "bootc-upgrade.service", "rpm-ostreed-automatic.service", "uupd.service", "upgrade-on-boot.service")


class Refusal(Exception):
    pass


def strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def decode(raw):
    return json.loads(raw, object_pairs_hook=strict_object)


def run_absolute(executable, args, timeout, capture=False):
    """Bound time/output, kill and reap process group on error; never log raw output."""
    with subprocess.Popen([str(executable), *args], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, env=ENV, start_new_session=True) as proc:
        try:
            if not capture:
                if proc.wait(timeout=timeout) != 0:
                    raise Refusal("operation_failed")
                return b""
            deadline = time.monotonic() + timeout
            data = bytearray()
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not selector.select(remaining):
                        raise Refusal("operation_failed")
                    chunk = os.read(proc.stdout.fileno(), min(65536, READ_LIMIT + 1 - len(data)))
                    if not chunk:
                        break
                    data.extend(chunk)
                    if len(data) > READ_LIMIT:
                        raise Refusal("operation_failed")
            if proc.wait(timeout=max(0.01, deadline - time.monotonic())) != 0:
                raise Refusal("operation_failed")
            return bytes(data)
        except (OSError, ValueError, subprocess.TimeoutExpired, Refusal):
            # Descendant processes must not keep running after an ambiguous
            # controller timeout. Also retain the durable operation marker.
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
            raise Refusal("operation_failed") from None


def read_private(path, max_size, owner=0):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_mode & 0o022:
            raise ValueError("unsafe policy input")
        raw = stream.read(max_size + 1)
        if not raw or len(raw) > max_size or len(raw) != info.st_size:
            raise ValueError("invalid policy input")
        return raw


def policy_ok(policy=POLICY, key=KEY, user_policy=USER_POLICY, owner=0, fallback=SYSTEM_POLICY):
    try:
        # A per-root policy can override /etc policy. Never use or modify it.
        try:
            user_policy.lstat()
        except FileNotFoundError:
            pass
        else:
            return False
        if hashlib.sha256(read_private(key, 16384, owner)).hexdigest() != KEY_SHA:
            return False
        # Unreadable/unsafe overrides are errors, never ignored in favor of
        # the vendor fallback. Only a genuinely absent /etc policy falls back.
        try:
            policy.lstat()
        except FileNotFoundError:
            policy = fallback
        value = decode(read_private(policy, READ_LIMIT, owner))
        docker = value["transports"]["docker"]
        if docker.get("", value.get("default")) != [{"type": "reject"}]:
            return False
        expected = [{"type": "sigstoreSigned", "keyPath": str(KEY),
                     "signedIdentity": {"type": "matchRepository"}}]
        if docker.get(REPO) != expected:
            return False
        # More-specific tag/digest/child scopes could replace the intended
        # rule and bypass repository signing. Fail rather than rewrite them.
        if any(name.startswith((REPO + ":", REPO + "@", REPO + "/")) for name in docker):
            return False
        return True
    except (OSError, ValueError, TypeError, KeyError):
        return False


def source_ok(value):
    return isinstance(value, dict) and value.get("image") in SOURCES and \
        value.get("transport") == "registry" and value.get("signature") == "containerPolicy"


def digest(value):
    result = value.get("imageDigest") if isinstance(value, dict) else None
    return result if isinstance(result, str) and HEX.fullmatch(result) else None


def version(value):
    candidate = value.get("version") if isinstance(value, dict) else None
    return candidate if isinstance(candidate, str) and re.fullmatch(r"[A-Za-z0-9._+:-]{1,96}", candidate) else None


def entry(value):
    if value is None:
        return None
    if not isinstance(value, dict) or value.get("incompatible") is not False or \
            value.get("store", "ostreeContainer") != "ostreeContainer":
        raise Refusal("unsupported_status")
    image = value.get("image")
    if not isinstance(image, dict) or not source_ok(image.get("image")) or not digest(image):
        raise Refusal("unsupported_source")
    if not isinstance(value.get("downloadOnly", False), bool):
        raise Refusal("unsupported_status")
    return {"digest": digest(image), "version": version(image), "download_only": value.get("downloadOnly", False)}


def base(state="unavailable", reason="helper_unavailable"):
    return {"state": state, "reason": reason, "booted": None, "staged": None,
            "rollback": None, "update_candidate": None, "boot_order": None,
            "can_check": False, "can_stage": False, "can_rollback": False,
            "reboot_required": None, "operation_performed": False,
            "tracked_channel": None, "next_boot_state": None,
            "candidate_evidence": None, "release_signature_verified_here": False}


def parse_status(value):
    if not isinstance(value, dict) or value.get("kind") != "BootcHost" or \
            value.get("apiVersion") != "org.containers.bootc/v1":
        raise Refusal("unsupported_status")
    spec, status = value.get("spec"), value.get("status")
    if not isinstance(spec, dict) or not isinstance(status, dict):
        raise Refusal("unsupported_status")
    if not source_ok(spec.get("image")):
        raise Refusal("unsupported_source")
    order = spec.get("bootOrder")
    if order not in ("default", "rollback") or status.get("rollbackQueued") is not (order == "rollback"):
        raise Refusal("unsupported_status")
    if not all(name in status for name in ("booted", "staged", "rollback")):
        raise Refusal("unsupported_status")
    booted = entry(status.get("booted"))
    if booted is None:
        raise Refusal("not_bootc")
    if status["booted"]["image"]["image"] != spec["image"]:
        raise Refusal("unsupported_source")
    staged, rollback = entry(status.get("staged")), entry(status.get("rollback"))
    if staged and status["staged"]["image"]["image"] != spec["image"]:
        raise Refusal("unsupported_source")
    if order == "rollback":
        if rollback is None or staged is not None:
            raise Refusal("unsupported_status")
        if status["rollback"]["image"]["image"] != spec["image"]:
            raise Refusal("unsupported_source")
    cached = status["booted"].get("cachedUpdate")
    # Cache is advisory and versions differ in its shape. Report only
    # a well-formed known digest; never infer no-update from a missing cache.
    candidate = digest(cached)
    if candidate == booted["digest"]:
        candidate = None
    project = lambda item: {"digest": item["digest"], "version": item["version"]} if item else None
    available = staged is None and order == "default"
    # Local status is not a registry verification. In particular, a locked
    # download-only slot is not scheduled to boot. An older bootc status
    # without the explicit downloadOnly field leaves that distinction unknown;
    # preserve the legacy reboot_required projection for old clients.
    next_boot = ("queued_rollback" if order == "rollback" else
                 "none" if staged is None else
                 None if "downloadOnly" not in status["staged"] else
                 "download_only" if staged["download_only"] else "queued_update")
    result = base("ready", "ok" if available else "staged_or_rollback_queued")
    result.update(booted=project(booted), staged=project(staged), rollback=project(rollback),
                  update_candidate={"digest": candidate, "version": version(cached)} if candidate else None,
                  boot_order=order, can_check=True, can_stage=available,
                  can_rollback=available and rollback is not None and rollback["digest"] != booted["digest"]
                  and status["rollback"]["image"]["image"] == spec["image"],
                  reboot_required=order == "rollback" or bool(staged and not staged["download_only"]),
                  tracked_channel="home-beta" if spec["image"]["image"] == REPO + ":home-beta" else "latest",
                  next_boot_state=next_boot,
                  candidate_evidence="advisory_local_cache" if candidate else "not_observed")
    return result


def timers_safe(run):
    for unit in (*TIMERS, *SERVICES):
        try:
            output = run(SYSTEMCTL, ("show", "--property=LoadState,ActiveState,UnitFileState", unit),
                         5, True).decode("ascii")
            info = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
        except (OSError, ValueError, Refusal):
            return False
        if info.get("ActiveState") != "inactive":
            return False
        # The installed image persistently masks known native automatic
        # updaters. An absent unit is acceptable; merely disabled or a
        # runtime-only mask does not establish this persistent interlock.
        if info.get("LoadState") == "not-found":
            continue
        if unit not in {"uupd.timer", "uupd.service"}:
            if info.get("UnitFileState") != "masked":
                return False
        elif unit == "uupd.timer" and info.get("UnitFileState") not in {"masked", "disabled"}:
            return False
        elif unit == "uupd.service" and info.get("UnitFileState") not in {"masked", "disabled", "static"}:
            return False
    return True


def fsync_dir(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def create_marker(path, action):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as out:
        out.write(action + "\n")
        out.flush()
        os.fsync(out.fileno())
    fsync_dir(path.parent)


def clear_marker(path):
    path.unlink()
    fsync_dir(path.parent)


def exists_marker(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def invoke(action, *, directory=STATE, bootc=BOOTC, run=run_absolute,
           trusted=policy_ok, automatic_safe=timers_safe, owner=0):
    marker = directory / "operation.pending"
    if action not in VERBS:
        return base("unavailable", "unsupported_status")
    try:
        directory_info = directory.lstat()
        if not stat.S_ISDIR(directory_info.st_mode) or directory_info.st_uid != owner or directory_info.st_mode & 0o077:
            return base("recovery_required", "recovery_required")
        lock = os.open(directory / "operation.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with os.fdopen(lock, "wb") as stream:
            try:
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return base("busy", "operation_busy")
            if exists_marker(marker):
                # Status can still report visible deployments when possible,
                # but no new operation is permitted until manual reconciliation.
                try:
                    result = parse_status(decode(run(bootc, COMMANDS["status"], TIMEOUTS["status"], True)))
                except (Refusal, ValueError, OSError, TypeError):
                    result = base()
                result.update(state="recovery_required", reason="recovery_required",
                              can_check=False, can_stage=False, can_rollback=False)
                return result
            if not trusted():
                return base("unavailable", "untrusted_policy")
            try:
                before = parse_status(decode(run(bootc, COMMANDS["status"], TIMEOUTS["status"], True)))
            except Refusal as error:
                return base("unavailable", str(error) if str(error) != "operation_failed" else "not_bootc")
            except (OSError, ValueError, TypeError):
                return base("unavailable", "unsupported_status")
            if not automatic_safe(run):
                before.update(state="unavailable", reason="native_updates_enabled",
                              can_check=False, can_stage=False, can_rollback=False)
                return before
            if action == "status":
                return before
            if not before["can_" + action]:
                before["reason"] = "no_rollback" if action == "rollback" and before["rollback"] is None else "staged_or_rollback_queued"
                return before
            # Metadata check does not stage or alter boot order; a refused
            # registry check can be retried after resolving network/signing.
            # Only actual boot-order mutations retain interruption markers.
            if action != "check":
                create_marker(marker, action)
            try:
                run(bootc, COMMANDS[action], TIMEOUTS[action], False)
                after = parse_status(decode(run(bootc, COMMANDS["status"], TIMEOUTS["status"], True)))
                same_boot = before["booted"] == after["booted"]
                if not same_boot or before["tracked_channel"] != after["tracked_channel"]:
                    raise Refusal("outcome_unconfirmed")
                if action == "check":
                    if (before["staged"] != after["staged"] or before["boot_order"] != after["boot_order"]
                            or before["next_boot_state"] != after["next_boot_state"]):
                        raise Refusal("outcome_unconfirmed")
                elif action == "stage":
                    if after["boot_order"] != "default" or (after["staged"] is not None and not after["reboot_required"]):
                        raise Refusal("outcome_unconfirmed")
                    if after["staged"] is None:
                        after["reason"] = "no_update"
                elif action == "rollback":
                    if after["boot_order"] != "rollback" or after["rollback"] != before["rollback"] or after["reboot_required"] is not True:
                        raise Refusal("outcome_unconfirmed")
                if action != "check":
                    clear_marker(marker)
                after["operation_performed"] = True
                return after
            except (Refusal, ValueError, OSError, TypeError):
                if action == "check":
                    return base("unavailable", "operation_failed")
                return base("recovery_required", "outcome_unconfirmed")
    except (OSError, ValueError):
        return base("recovery_required", "recovery_required")


def peer_uid(fd):
    # systemd Accept=yes passes the accepted Unix stream on stdin. Check
    # its actual kernel-recorded peer as well as the socket's root-only mode.
    try:
        with socket.fromfd(fd, socket.AF_UNIX, socket.SOCK_STREAM) as peer:
            if peer.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM:
                return None
            raw = peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            _, uid, _ = struct.unpack("3i", raw)
            return uid
    except (OSError, ValueError, struct.error):
        return None


def main():
    try:
        if os.geteuid() != 0 or peer_uid(sys.stdin.fileno()) != 0:
            return 1
        # Socket-activated StandardInput=socket. Read one tiny fixed request;
        # never accept additional arguments from a caller.
        signal.alarm(5)
        line = sys.stdin.buffer.readline(33)
        signal.alarm(0)
        if not line.endswith(b"\n") or len(line) > 32:
            return 1
        action = line[:-1].decode("ascii")
        if action not in VERBS:
            return 1
        result = invoke(action)
        sys.stdout.write(json.dumps(result, separators=(",", ":"), ensure_ascii=True) + "\n")
        sys.stdout.flush()
        return 0
    except (OSError, UnicodeError):
        return 1


if __name__ == "__main__":
    sys.exit(main())

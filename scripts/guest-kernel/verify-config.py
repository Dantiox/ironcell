#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Verify the resolved guest-only Linux Kconfig, not an unmerged fragment."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import stat
import sys

MAX_BYTES = 2 * 1024 * 1024
FRAGMENT = pathlib.Path(__file__).with_name("ironcell.fragment")
SYMBOL = r"CONFIG_[A-Za-z0-9_]+"
ASSIGN = re.compile(rf"({SYMBOL})=(y|m|n|-?[0-9]+|0[xX][0-9a-fA-F]+|\"(?:[^\"\\\r\n]|\\.)*\")")
UNSET = re.compile(rf"# ({SYMBOL}) is not set")
HEADER = "# Automatically generated file; DO NOT EDIT."

class InvalidConfig(ValueError):
    """No untrusted config values are included in diagnostic messages."""

def read_bounded(path: pathlib.Path) -> bytes:
    # The build input is an ordinary local output, not a device/FIFO/symlink.
    # Open with O_NOFOLLOW + O_NONBLOCK to avoid replacement with a FIFO
    # between metadata checks; do not read non-regular files.
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or not 1 <= before.st_size <= MAX_BYTES:
            raise InvalidConfig("not a bounded regular config file")
        data = stream.read(MAX_BYTES + 1)
        after = os.fstat(stream.fileno())
        if len(data) != before.st_size or len(data) > MAX_BYTES or (
            before.st_size, before.st_mtime_ns, before.st_ctime_ns
        ) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise InvalidConfig("config changed or exceeds bound")
        return data

def parse(data: bytes, *, generated: bool) -> dict[str, str]:
    if not data or len(data) > MAX_BYTES or not data.endswith(b"\n") or b"\x00" in data or b"\r" in data:
        raise InvalidConfig("invalid config byte framing")
    try:
        lines = data.decode("utf-8").split("\n")
    except UnicodeError as exc:
        raise InvalidConfig("invalid config encoding") from exc
    if generated and HEADER not in lines[:5]:
        raise InvalidConfig("expected generated post-olddefconfig configuration")
    values: dict[str, str] = {}
    for number, line in enumerate(lines, start=1):
        set_match = ASSIGN.fullmatch(line)
        unset_match = UNSET.fullmatch(line)
        if set_match:
            symbol, value = set_match.groups()
        elif unset_match:
            symbol, value = unset_match.group(1), "n"
        elif not line or line.startswith("#") and not line.startswith("# CONFIG_"):
            continue
        else:
            raise InvalidConfig(f"malformed config line {number}")
        if symbol in values:
            raise InvalidConfig(f"duplicate config symbol {symbol}")
        values[symbol] = value
    return values

def verify(data: bytes, policy: dict[str, str]) -> tuple[str, int, int]:
    values = parse(data, generated=True)
    enabled = 0
    disabled = 0
    mismatches = []
    for symbol, expected in policy.items():
        # Kconfig omits symbols whose parent dependencies are disabled.
        # An absent OFF symbol is effectively off; every requested ON
        # symbol must be explicitly present as built-in, never as a module.
        actual = values.get(symbol, "n")
        if actual != expected:
            # Report every requested mismatch at once; no config values or
            # arbitrary external text beyond parsed symbol names.
            observed = actual if actual in ("y", "m", "n") else "other"
            if symbol not in values:
                observed = "absent"
            mismatches.append(f"{symbol} ({observed})")
        if expected == "y":
            enabled += 1
        elif expected == "n":
            disabled += 1
        elif expected != '""':
            raise InvalidConfig("unsupported policy value")
    if any(value == "m" for value in values.values()):
        mismatches.append("loadable modules are forbidden in guest config")
    if mismatches:
        raise InvalidConfig("required config policy not satisfied: " + ", ".join(mismatches))
    # Keep Fedora's existing default LSM order rather than replacing it.
    # Require the selected compiled security hooks to be represented;
    # SELinux enforcement needs a separate policy/runtime acceptance.
    lsm = values.get("CONFIG_LSM", "")
    if not re.fullmatch(r'"[a-z][a-z0-9_]*(?:,[a-z][a-z0-9_]*)*"', lsm):
        raise InvalidConfig("missing or malformed built-in LSM selection")
    lsm_names = lsm[1:-1].split(",")
    if len(set(lsm_names)) != len(lsm_names) or not {"selinux","yama","landlock","lockdown"}.issubset(lsm_names):
        raise InvalidConfig("required LSM hooks missing from default selection")
    # The VMM supplies a fixed command line. Reject a built-in forcing or
    # extending command line that can override hardening or boot root.
    if values.get("CONFIG_CMDLINE_BOOL","n") != "n" or values.get("CONFIG_CMDLINE_OVERRIDE","n") != "n":
        raise InvalidConfig("built-in command line override forbidden")
    return hashlib.sha256(data).hexdigest(), enabled, disabled

def normalize_modules(data: bytes) -> tuple[bytes, int]:
    """Turn only explicit modules off before merge; preserve every other byte."""
    before = parse(data, generated=False)
    lines = data.decode("utf-8").split("\n")
    count = 0
    for i, line in enumerate(lines):
        match = ASSIGN.fullmatch(line)
        if match and match.group(2) == "m":
            lines[i] = f"# {match.group(1)} is not set"
            count += 1
    normalized = "\n".join(lines).encode("utf-8")
    after = parse(normalized, generated=False)
    expected = {name: "n" if value == "m" else value for name, value in before.items()}
    if not count or after != expected or count != sum(value == "m" for value in before.values()):
        raise InvalidConfig("module normalization did not preserve the exact base config")
    return normalized, count

def normalize_signed_base(source: pathlib.Path, destination: pathlib.Path) -> tuple[str, int]:
    # The source pins file is the same reviewed input used by the signed
    # SRPM verifier. No caller-supplied digest or unsigned fallback.
    pins = json.loads(read_bounded(FRAGMENT.with_name("source-pins.json")))
    expected = pins.get("base_config_sha256") if isinstance(pins, dict) else None
    data = read_bounded(source)
    if not isinstance(expected, str) or not re.fullmatch(r"[a-f0-9]{64}", expected) or hashlib.sha256(data).hexdigest() != expected:
        raise InvalidConfig("signed Fedora base config digest mismatch")
    normalized, count = normalize_modules(data)
    # The builder must start from a fresh source tree; never overwrite a
    # prior config, symlink, device or another candidate's scratch file.
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
    with os.fdopen(fd, "wb") as stream:
        stream.write(normalized)
        stream.flush()
        os.fsync(stream.fileno())
    return hashlib.sha256(normalized).hexdigest(), count

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=pathlib.Path)
    parser.add_argument("--normalize-signed-base", type=pathlib.Path, metavar="OUTPUT",
                        help="write a new module-disabled baseline from the exact signed Fedora config")
    args = parser.parse_args()
    try:
        if args.normalize_signed_base is not None:
            digest, count = normalize_signed_base(args.config, args.normalize_signed_base)
            print(f"guest kernel normalized signed base: sha256={digest} modules_disabled={count}")
            return 0
        policy = parse(read_bounded(FRAGMENT), generated=False)
        if not policy:
            raise InvalidConfig("empty reviewed config policy")
        digest, enabled, disabled = verify(read_bounded(args.config), policy)
    except (OSError, InvalidConfig, json.JSONDecodeError, UnicodeError) as exc:
        # External paths and contents are not needed by CI to diagnose failures.
        detail = str(exc) if isinstance(exc, InvalidConfig) else "cannot read/write bounded config input"
        print(f"guest kernel config refused: {detail}", file=sys.stderr)
        return 2
    print(f"guest kernel config verified: sha256={digest} builtins={enabled} disabled={disabled}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

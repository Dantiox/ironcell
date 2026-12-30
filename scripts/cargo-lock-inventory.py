#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Generate/verify deterministic locked Rust package evidence, offline."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import tomllib

MAX_LOCK_BYTES = 4 * 1024 * 1024
MAX_INVENTORY_BYTES = 4 * 1024 * 1024
MAX_PACKAGES = 4096
MAX_DEPENDENCIES = 4096
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
NAME = re.compile(r"[A-Za-z0-9_-]{1,128}")
VERSION = re.compile(
    r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
PACKAGE_FIELDS = {"name", "version", "source", "checksum", "dependencies"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_regular(path, limit):
    """Bound even growing files; never follow a final-component symlink."""
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit,
                "expected a nonempty regular file within the size bound")
        data = stream.read(limit + 1)
        require(0 < len(data) <= limit and len(data) == info.st_size,
                "input size changed or exceeded the bound")
        after = os.fstat(stream.fileno())
        require((info.st_size, info.st_mtime_ns, info.st_ctime_ns) ==
                (after.st_size, after.st_mtime_ns, after.st_ctime_ns),
                "input changed while read")
        return data


def is_hex(value, length):
    return isinstance(value, str) and re.fullmatch(rf"[0-9a-f]{{{length}}}", value) is not None


def version_valid(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 128:
        return False
    match = VERSION.fullmatch(value)
    if not match:
        return False
    # Cargo uses SemVer; purely numeric prerelease identifiers cannot have
    # leading zeros. Build metadata identifiers may have them.
    return not any(part.isdecimal() and len(part) > 1 and part.startswith("0")
                   for part in (match.group(1) or "").split("."))


def validate_dependencies(deps):
    # This evidence is an inventory, not a dependency-graph parser. Validate
    # the list's shape and bounds instead of pretending to resolve edges.
    require(isinstance(deps, list) and len(deps) <= MAX_DEPENDENCIES,
            "invalid dependency list")
    require(all(isinstance(item, str) and 0 < len(item) <= 512 and
                all(32 <= ord(char) <= 126 for char in item)
                for item in deps), "malformed dependency reference")
    require(len(deps) == len(set(deps)), "duplicate dependency reference")


def inventory(lock_bytes, commit):
    require(is_hex(commit, 40), "source commit must be a lowercase 40-hex revision")
    require(0 < len(lock_bytes) <= MAX_LOCK_BYTES, "Cargo.lock exceeds its size bound")
    lock = tomllib.loads(lock_bytes.decode("utf-8"))
    require(set(lock) == {"version", "package"} and
            type(lock["version"]) is int and lock["version"] == 4,
            "unsupported Cargo.lock schema; review the new format deliberately")
    packages = lock["package"]
    require(isinstance(packages, list) and 0 < len(packages) <= MAX_PACKAGES,
            "invalid locked package count")

    records = []
    seen = set()
    counts = {"local": 0, "registry": 0}
    for package in packages:
        require(isinstance(package, dict) and
                {"name", "version"} <= package.keys() <= PACKAGE_FIELDS,
                "malformed or unsupported locked package fields")
        name, version = package["name"], package["version"]
        require(isinstance(name, str) and NAME.fullmatch(name) is not None,
                "invalid locked package name")
        require(version_valid(version), "invalid locked package version")
        validate_dependencies(package.get("dependencies", []))
        if "source" in package:
            # The IronCell lock currently uses crates.io only. Never fetch
            # arbitrary registries/Git or echo an unreviewed source URL.
            require(package["source"] == CRATES_IO,
                    "unsupported locked package source; explicit policy review required")
            source_kind = "registry"
            source = CRATES_IO
            checksum = package.get("checksum")
            require(is_hex(checksum, 64), "registry package is missing a valid SHA-256 checksum")
        else:
            require("checksum" not in package,
                    "local package must not claim a registry checksum")
            source_kind = "local"
            source = checksum = None
        identity = (name, version, source_kind, source or "")
        require(identity not in seen, "duplicate locked package identity")
        seen.add(identity)
        counts[source_kind] += 1
        records.append({
            "name": name, "version": version, "source_kind": source_kind,
            "source": source, "checksum_sha256": checksum,
        })

    records.sort(key=lambda package: (
        package["name"], package["version"], package["source_kind"],
        package["source"] or ""))
    return {
        "schema": 1,
        "source_commit": commit,
        "lock_format": 4,
        "cargo_lock_sha256": hashlib.sha256(lock_bytes).hexdigest(),
        "package_count": len(records),
        "source_counts": counts,
        "packages": records,
    }


def render(lock_bytes, commit):
    data = (json.dumps(inventory(lock_bytes, commit), sort_keys=True,
                       indent=2, ensure_ascii=True) + "\n").encode("ascii")
    require(len(data) <= MAX_INVENTORY_BYTES, "inventory exceeds its size bound")
    return data


def generate(lock_path, commit, dest):
    expected = render(read_regular(lock_path, MAX_LOCK_BYTES), commit)
    # Write a complete result or keep the previous one; never advertise
    # a partial document after interruption. Caller creates private parent.
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(expected)
            stream.flush()
            os.fsync(stream.fileno())
            os.fchmod(stream.fileno(), 0o644)
        temporary.replace(dest)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def verify(lock_path, commit, dest):
    actual = read_regular(dest, MAX_INVENTORY_BYTES)
    expected = render(read_regular(lock_path, MAX_LOCK_BYTES), commit)
    # Exact canonical comparison verifies every key, value, count, record
    # and order without trusting arbitrary JSON schemas or extra fields.
    require(actual == expected, "inventory differs from the exact lock/commit projection")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["generate", "verify"])
    parser.add_argument("--lock", required=True, type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--inventory", required=True, type=Path)
    args = parser.parse_args()
    try:
        require(args.lock.resolve() != args.inventory.resolve(),
                "lock input and inventory output must be distinct")
        if args.command == "generate":
            generate(args.lock, args.commit, args.inventory)
        else:
            verify(args.lock, args.commit, args.inventory)
    except (OSError, UnicodeError, ValueError, RuntimeError):
        # Generic fixed failure for malformed or unreviewed source data; never
        # print lock contents or arbitrary URLs from parse/IO errors.
        parser.exit(1, "cargo lock inventory: malformed, unsupported, changed or unverifiable evidence\n")
    print(f"Cargo lock inventory {args.command} succeeded")


if __name__ == "__main__":
    main()

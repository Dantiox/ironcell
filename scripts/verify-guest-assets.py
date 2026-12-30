#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Create or verify an exact SHA-256 manifest for the guest build inputs."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import stat
import tempfile

ARTIFACTS = ("vmlinux", "rootfs.ext4", "GUEST-BUILD.txt", "GUEST-RPMS.txt")
MANIFEST = "SHA256SUMS.txt"


def require_regular(path: Path) -> None:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size == 0:
        raise ValueError(f"{path.name}: expected a nonempty regular file")


def digest(path: Path) -> str:
    require_regular(path)
    hasher = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            hasher.update(chunk)
    return hasher.hexdigest()


def write_manifest(directory: Path) -> None:
    lines = [f"{digest(directory / name)}  {name}\n" for name in ARTIFACTS]
    # Do not advertise a new manifest until all artifact hashes exist.
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="ascii", dir=directory, delete=False
    ) as stream:
        temporary = Path(stream.name)
        try:
            stream.writelines(lines)
            stream.flush()
            os.fsync(stream.fileno())
            os.fchmod(stream.fileno(), 0o644)
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
    try:
        temporary.replace(directory / MANIFEST)
    finally:
        temporary.unlink(missing_ok=True)


def verify(directory: Path) -> None:
    manifest = directory / MANIFEST
    require_regular(manifest)
    if manifest.stat().st_size > 4096:
        raise ValueError("manifest is unexpectedly large")
    entries = {}
    for line in manifest.read_text(encoding="ascii").splitlines():
        # Never hash a path selected by untrusted manifest text.
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9.-]+)", line)
        if not match:
            raise ValueError("malformed checksum entry")
        expected, name = match.groups()
        if name not in ARTIFACTS or name in entries:
            raise ValueError(f"unexpected or duplicate manifest entry: {name}")
        entries[name] = expected
    if entries.keys() != set(ARTIFACTS):
        raise ValueError("manifest does not include every required guest artifact")
    for name in ARTIFACTS:
        if digest(directory / name) != entries[name]:
            raise ValueError(f"SHA-256 mismatch: {name}")
    print("Verified guest kernel, rootfs and build evidence SHA-256 checksums")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--write", action="store_true", help="create the manifest")
    args = parser.parse_args()
    try:
        if args.write:
            write_manifest(args.directory)
        verify(args.directory)
    except (OSError, ValueError) as error:
        parser.exit(1, f"guest assets: {error}\n")


if __name__ == "__main__":
    main()

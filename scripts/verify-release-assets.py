#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Verify an exact IronCell installer bundle without reassembling or writing files.

This proves SHA-256 consistency with a supplied manifest. An optional digest
pin must come from an independently trusted source; the bundled manifest
cannot authenticate itself. No signatures or keys are used; optional CI
release lookup is read-only and requires explicit repository/tag and token.
"""
import argparse
import contextlib
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import urllib.error
import urllib.parse
import urllib.request

ISO = "ironcell-beta-x86_64.iso"
MANIFEST = "SHA256SUMS.txt"
PART = re.compile(re.escape(ISO) + r"\.part\.([0-9]{2})\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
ENTRY = re.compile(r"([0-9a-f]{64})  ([A-Za-z0-9._-]+)\Z")
MAX_PARTS = 100
MAX_MANIFEST_BYTES = 16 * 1024
MAX_ISO_BYTES = 64 * 1024**3
# GitHub Release parts are limited to less than the 2 GB asset cap.
MAX_PART_BYTES = 2_000_000_000
CHUNK_BYTES = 1024 * 1024


class VerificationError(ValueError):
    """Malformed, unexpected, or inconsistent installer bundle."""


def stamp(info: os.stat_result) -> tuple:
    # ctime detects changes even when mtime is restored. Inode and device
    # bind the open descriptor to the directory entry inspected earlier.
    return (
        info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size,
        info.st_mtime_ns, info.st_ctime_ns,
    )


def inspect_regular(directory: int, name: str, limit: int) -> os.stat_result:
    try:
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except OSError as error:
        raise VerificationError(f"{name}: required file unavailable") from error
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise VerificationError(f"{name}: expected a regular file, not a link")
    if not 0 < info.st_size <= limit:
        raise VerificationError(f"{name}: empty file or size exceeds verification limit")
    return info


def unchanged(directory: int, name: str, before: os.stat_result) -> None:
    try:
        after = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except OSError as error:
        raise VerificationError(f"{name}: file disappeared during verification") from error
    if stamp(before) != stamp(after):
        raise VerificationError(f"{name}: directory entry changed during verification")


@contextlib.contextmanager
def open_regular(directory: int, name: str, before: os.stat_result):
    # Descriptor-relative open cannot escape through a manifest path or a
    # replaced symlink. Nonblocking avoids waiting on a raced-in FIFO.
    try:
        fd = os.open(
            name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=directory,
        )
    except OSError as error:
        raise VerificationError(f"{name}: unable to open required file safely") from error
    with os.fdopen(fd, "rb") as stream:
        if stamp(os.fstat(stream.fileno())) != stamp(before):
            raise VerificationError(f"{name}: file changed before verification")
        yield stream
        if stamp(os.fstat(stream.fileno())) != stamp(before):
            raise VerificationError(f"{name}: file changed during verification")
        unchanged(directory, name, before)


def list_bundle(directory: int) -> set[str]:
    names = set()
    # Do not materialize an arbitrarily large, hostile directory listing.
    with os.scandir(directory) as entries:
        for entry in entries:
            if len(names) >= MAX_PARTS + 2:
                raise VerificationError("too many bundle entries")
            if entry.name not in (ISO, MANIFEST) and not PART.fullmatch(entry.name):
                raise VerificationError("unexpected file in installer bundle")
            names.add(entry.name)
    return names


def parse_manifest(raw: bytes) -> dict[str, str]:
    if len(raw) > MAX_MANIFEST_BYTES or not raw.endswith(b"\n"):
        raise VerificationError("invalid checksum manifest size or missing newline")
    try:
        lines = raw.decode("ascii").split("\n")[:-1]
    except UnicodeDecodeError as error:
        raise VerificationError("checksum manifest must contain ASCII entries") from error
    if not 1 <= len(lines) <= MAX_PARTS + 1:
        raise VerificationError("unexpected checksum entry count")
    entries = {}
    for line in lines:
        match = ENTRY.fullmatch(line)
        if not match:
            raise VerificationError("malformed checksum entry")
        expected, name = match.groups()
        if name != ISO and not PART.fullmatch(name):
            # Do not echo arbitrary manifest text to logs/terminals.
            raise VerificationError("unexpected checksum filename")
        if name in entries:
            raise VerificationError("duplicate checksum filename")
        entries[name] = expected
    if ISO not in entries:
        raise VerificationError("manifest lacks the complete ISO digest")
    return entries


def ordered_assets(entries: dict[str, str], names: set[str]) -> list[str]:
    parts = sorted(name for name in entries if name != ISO)
    if not parts:
        if names != {ISO, MANIFEST}:
            raise VerificationError("whole ISO bundle does not exactly match manifest")
        return [ISO]
    expected_parts = [f"{ISO}.part.{index:02d}" for index in range(len(parts))]
    if parts != expected_parts:
        raise VerificationError("split parts must be contiguous starting at .00")
    if names != set(parts) | {MANIFEST}:
        raise VerificationError("split ISO bundle does not exactly match manifest")
    return parts


def digest_asset(directory: int, name: str, info: os.stat_result, combined) -> str:
    hasher = hashlib.sha256()
    remaining = info.st_size
    with open_regular(directory, name, info) as stream:
        while remaining:
            chunk = stream.read(min(CHUNK_BYTES, remaining))
            if not chunk:
                raise VerificationError(f"{name}: file truncated during verification")
            remaining -= len(chunk)
            hasher.update(chunk)
            if combined is not None:
                combined.update(chunk)
        if stream.read(1):
            raise VerificationError(f"{name}: file grew during verification")
    return hasher.hexdigest()


def verify(directory_path: Path, expected_manifest_sha256: str | None = None, source_manifest_sha256: str | None = None) -> tuple[str, int, int, set[str]]:
    if expected_manifest_sha256 is not None and not SHA256.fullmatch(expected_manifest_sha256):
        raise VerificationError("trusted manifest pin must be 64 lowercase hexadecimal characters")
    # Open only the selected directory, never paths named by a checksum line.
    directory = os.open(
        directory_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
    )
    try:
        names = list_bundle(directory)
        manifest_info = inspect_regular(directory, MANIFEST, MAX_MANIFEST_BYTES)
        with open_regular(directory, MANIFEST, manifest_info) as stream:
            raw = stream.read(MAX_MANIFEST_BYTES + 1)
        if len(raw) != manifest_info.st_size:
            raise VerificationError("checksum manifest size changed during verification")
        manifest_digest = hashlib.sha256(raw).hexdigest()
        if expected_manifest_sha256 is not None and not hmac.compare_digest(
            manifest_digest, expected_manifest_sha256
        ):
            raise VerificationError("manifest SHA-256 does not match the independently supplied pin")
        entries = parse_manifest(raw)
        if source_manifest_sha256 is not None:
            # Release packaging appends part digests to the exact original
            # one-line manifest. Bind that combined ISO entry to the build pin.
            original = f"{entries[ISO]}  {ISO}\n".encode("ascii")
            if (not SHA256.fullmatch(source_manifest_sha256)
                    or not raw.startswith(original)
                    or not hmac.compare_digest(hashlib.sha256(original).hexdigest(), source_manifest_sha256)):
                raise VerificationError("combined ISO manifest entry does not match the pinned original")
        assets = ordered_assets(entries, names)
        split = assets != [ISO]
        limit = MAX_PART_BYTES if split else MAX_ISO_BYTES
        planned = [(name, inspect_regular(directory, name, limit)) for name in assets]
        total = sum(info.st_size for _, info in planned)
        if total > MAX_ISO_BYTES:
            raise VerificationError("combined ISO exceeds verification size limit")
        if split:
            first_size = planned[0][1].st_size
            if len(planned) < 2 or any(
                info.st_size != first_size for _, info in planned[:-1]
            ) or planned[-1][1].st_size > first_size:
                raise VerificationError("split ISO parts must use a consistent non-final part size")
        combined = hashlib.sha256() if split else None
        for name, info in planned:
            actual = digest_asset(directory, name, info, combined)
            if not hmac.compare_digest(actual, entries[name]):
                raise VerificationError(f"SHA-256 mismatch: {name}")
        if combined is not None and not hmac.compare_digest(combined.hexdigest(), entries[ISO]):
            raise VerificationError("combined ISO SHA-256 mismatch")
        if list_bundle(directory) != names:
            raise VerificationError("bundle entry list changed during verification")
        unchanged(directory, MANIFEST, manifest_info)
        for name, info in planned:
            unchanged(directory, name, info)
        # Ensure the caller's selected directory was not replaced mid-check.
        selected = os.stat(directory_path, follow_symlinks=False)
        opened = os.fstat(directory)
        if (selected.st_dev, selected.st_ino) != (opened.st_dev, opened.st_ino):
            raise VerificationError("bundle directory changed during verification")
        return manifest_digest, total, len(assets) if split else 0, names
    finally:
        os.close(directory)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # Never forward the workflow token to another URL.


def github_get(path: str, token: str):
    request = urllib.request.Request(
        "https://api.github.com" + path,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "IronCell-release-verifier",
        },
    )
    try:
        with urllib.request.build_opener(NoRedirect()).open(request, timeout=10) as response:
            if response.status != 200:
                raise VerificationError("unexpected GitHub API response")
            raw = response.read(2 * 1024 * 1024 + 1)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return 404, None
        raise VerificationError("GitHub release lookup failed") from None
    except (OSError, ValueError):
        raise VerificationError("GitHub release lookup unavailable") from None
    if len(raw) > 2 * 1024 * 1024:
        raise VerificationError("GitHub API response exceeds verification limit")
    try:
        return 200, json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        raise VerificationError("invalid GitHub API response") from None


def check_release_assets(repository: str, tag: str, local_names: set[str], get) -> None:
    if (not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository)
            or any(part in (".", "..") for part in repository.split("/"))
            or not 1 <= len(tag) <= 256 or any(ord(char) < 32 for char in tag)):
        raise VerificationError("invalid repository or release tag")
    base = f"/repos/{repository}"
    # A missing repository or inaccessible API must not be mistaken for an
    # absent release. Confirm repository access before accepting tag 404.
    status, repo = get(base)
    if status != 200 or not isinstance(repo, dict) or str(repo.get("full_name", "")).lower() != repository.lower():
        raise VerificationError("could not verify repository access")
    status, release = get(base + "/releases/tags/" + urllib.parse.quote(tag, safe=""))
    if status == 404:
        print("No existing release at this tag; no stale assets detected.")
        return
    if (status != 200 or not isinstance(release, dict) or release.get("tag_name") != tag
            or type(release.get("id")) is not int or not 0 < release["id"] < 2**63):
        raise VerificationError("could not verify existing release identity")
    seen = set()
    for page in range(1, 11):
        status, assets = get(base + f"/releases/{release['id']}/assets?per_page=100&page={page}")
        if status != 200 or not isinstance(assets, list) or len(assets) > 100:
            raise VerificationError("could not verify existing release assets")
        for asset in assets:
            name = asset.get("name") if isinstance(asset, dict) else None
            if not isinstance(name, str) or not name or len(name) > 255 or name in seen:
                raise VerificationError("invalid or duplicate existing release asset")
            seen.add(name)
            if (name == ISO or name == MANIFEST or name.startswith(ISO + ".part.")) and name not in local_names:
                raise VerificationError("existing release contains stale installer bundle assets; refusing publication")
        if len(assets) < 100:
            print("Existing release has no stale installer bundle asset names.")
            return
    raise VerificationError("existing release asset lookup exceeds verification limit")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="directory containing only the installer bundle")
    parser.add_argument(
        "--manifest-sha256",
        help="optional SHA-256 pin acquired independently from a trusted source (lowercase hex)",
    )
    parser.add_argument("--source-manifest-sha256", help="pin of the original complete-ISO one-line manifest before split packaging")
    parser.add_argument("--release-repository", help="optional GitHub owner/repository for read-only stale-release check")
    parser.add_argument("--release-tag", help="optional exact GitHub release tag")
    args = parser.parse_args()
    try:
        if bool(args.release_repository) != bool(args.release_tag):
            raise VerificationError("repository and release tag must be supplied together")
        digest, size, parts, names = verify(args.directory, args.manifest_sha256, args.source_manifest_sha256)
        if args.release_repository:
            token = os.environ.get("GITHUB_TOKEN")
            if not token or not args.source_manifest_sha256:
                raise VerificationError("release lookup requires workflow token and pinned source manifest")
            check_release_assets(args.release_repository, args.release_tag, names,
                                 lambda path: github_get(path, token))
    except VerificationError as error:
        parser.exit(1, f"installer integrity: {error}\n")
    except OSError:
        # Host paths and arbitrary raw OS error text are unnecessary here.
        parser.exit(1, "installer integrity: unable to inspect or read bundle safely\n")
    label = f"{parts} contiguous parts and combined ISO" if parts else "complete ISO"
    print(f"Verified SHA-256 integrity: {label} ({size} bytes)")
    print(f"Manifest SHA-256: {digest}")
    if args.source_manifest_sha256 is not None:
        print("Original combined ISO manifest entry matches the build digest pin.")
    if args.manifest_sha256 is None:
        print("No independent manifest pin supplied; authenticity is not established.")
    else:
        print("Supplied manifest digest pin matched; authenticity depends on its trusted source.")


if __name__ == "__main__":
    main()

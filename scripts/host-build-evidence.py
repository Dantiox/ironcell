#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Normalize and verify observed host image build evidence (not attestation)."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat

BUILD = "HOST-BUILD.json"
RPMS = "HOST-RPMS.txt"
MANIFEST = "SHA256SUMS.txt"
FILES = (BUILD, RPMS)
MAX_RPMS = 8 * 1024 * 1024
MAX_PACKAGES = 100_000
DIGEST = r"[0-9a-f]{64}"
COMMIT = r"[0-9a-f]{40}"
BINARIES = {
    "/usr/bin/ironcelld": "ironcelld",
    "/usr/bin/ironcellctl": "ironcellctl",
    "/usr/bin/ironcell-tui": "ironcell-tui",
    "/usr/bin/ironcell-setup": "ironcell-setup",
}
PINS = {
    "/usr/bin/cloud-hypervisor": "CH_SHA256",
    "/usr/bin/ch-remote": "CH_REMOTE_SHA256",
    "/usr/share/ironcell/firmware/hypervisor-fw": "HVF_SHA256",
    "/usr/share/ironcell/firmware/CLOUDHV.fd": "EDK2_SHA256",
}
PAYLOADS = set(BINARIES) | set(PINS)


def read(path, limit, encoding="ascii"):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
        raise ValueError(f"{path.name}: expected bounded regular file")
    with path.open("rb") as stream:
        result = stream.read(limit + 1)
    if len(result) != info.st_size or len(result) > limit:
        raise ValueError(f"{path.name}: changed while reading")
    return result.decode(encoding)


def sha(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= 512 * 1024 * 1024:
        raise ValueError(f"{path.name}: expected bounded regular payload")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def rpm_inventory(raw):
    lines = raw[:-1].split("\n")
    if not raw.endswith("\n") or not 0 < len(lines) <= MAX_PACKAGES:
        raise ValueError("invalid RPM inventory length")
    component = r"[A-Za-z0-9_.+~^%-]{1,256}"
    pattern = rf"{component}\t(?:0|[1-9][0-9]{{0,9}})\t{component}\t{component}\t{component}"
    # rpm -qa includes imported OpenPGP public keys as pseudo-packages.
    # RPM 4 records an 8-hex short key ID; RPM 6 records a 40-hex
    # fingerprint. Both can report ARCH as the literal "(none)" because
    # a key is not a native package. Keep the exact observed row, but
    # never admit an absent architecture for an ordinary RPM package.
    key_pattern = r"gpg-pubkey\t0\t(?:[0-9a-f]{8}|[0-9a-f]{40})\t[0-9a-f]{8}\t\(none\)"
    for index, line in enumerate(lines, start=1):
        if not (re.fullmatch(pattern, line) or re.fullmatch(key_pattern, line)):
            raise ValueError(f"malformed RPM NEVRA inventory at row {index}")
    if len(set(lines)) != len(lines):
        raise ValueError("duplicate RPM NEVRA inventory entry")
    return "\n".join(sorted(lines)) + "\n"


def canonical(value):
    return json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n"


def metadata(value):
    exact = {"schema", "kind", "source_commit", "platform", "base_tag",
             "base_digest", "base_image_id", "image_id", "payload_sha256"}
    if not isinstance(value, dict) or set(value) != exact:
        raise ValueError("invalid host evidence fields")
    if type(value["schema"]) is not int or value["schema"] != 1:
        raise ValueError("unsupported schema")
    if value["kind"] != "local-build-observation" or value["platform"] != "linux/amd64":
        raise ValueError("unsupported evidence kind/platform")
    if not isinstance(value["source_commit"], str) or not re.fullmatch(COMMIT, value["source_commit"]):
        raise ValueError("invalid source commit")
    tag = value["base_tag"]
    if not isinstance(tag, str) or not re.fullmatch(r"ghcr\.io/secureblue/[a-z0-9_.-]+:[A-Za-z0-9_.-]+", tag):
        raise ValueError("invalid base source tag")
    for field in ("base_digest", "base_image_id", "image_id"):
        if not isinstance(value[field], str) or not re.fullmatch("sha256:" + DIGEST, value[field]):
            raise ValueError(f"invalid {field}")
    if value["base_image_id"] == value["image_id"]:
        raise ValueError("base and output image identities are identical")
    payloads = value["payload_sha256"]
    if not isinstance(payloads, dict) or set(payloads) != PAYLOADS:
        raise ValueError("unexpected or incomplete host payload names")
    if any(not isinstance(item, str) or not re.fullmatch(DIGEST, item) for item in payloads.values()):
        raise ValueError("invalid host payload digest")
    return value


def parse_payloads(raw):
    payloads = {}
    if not raw.endswith("\n"):
        raise ValueError("missing final checksum newline")
    for line in raw.splitlines():
        match = re.fullmatch(rf"({DIGEST})  (/[^ ]+)", line)
        if not match or match[2] not in PAYLOADS or match[2] in payloads:
            raise ValueError("invalid or duplicate host payload checksum")
        payloads[match[2]] = match[1]
    if set(payloads) != PAYLOADS:
        raise ValueError("missing host payload checksum")
    return payloads


def source_args(containerfile):
    raw = read(containerfile, 128 * 1024, "utf-8")
    values = {}
    for arg in ("BASE_IMAGE", *PINS.values()):
        matches = re.findall(rf"^ARG {arg}=([^\n]+)$", raw, re.MULTILINE)
        if len(matches) != 1:
            raise ValueError(f"expected exactly one source argument {arg}")
        values[arg] = matches[0]
    return values


def expected_payloads(containerfile, bins):
    args = source_args(containerfile)
    return ({path: sha(bins / filename) for path, filename in BINARIES.items()}
            | {path: args[arg] for path, arg in PINS.items()})


def verify(directory, commit=None, containerfile=None, bins=None):
    if set(item.name for item in directory.iterdir()) != {*FILES, MANIFEST}:
        raise ValueError("unexpected or incomplete host evidence directory")
    build = read(directory / BUILD, 32 * 1024)
    value = metadata(json.loads(build))
    if canonical(value) != build:
        raise ValueError("host metadata is not canonical")
    inventory = read(directory / RPMS, MAX_RPMS)
    if rpm_inventory(inventory) != inventory:
        raise ValueError("RPM inventory is not canonical")
    expected = "".join(f"{sha(directory / item)}  {item}\n" for item in FILES)
    if read(directory / MANIFEST, 4096) != expected:
        raise ValueError("host evidence checksum mismatch")
    if commit is not None and value["source_commit"] != commit:
        raise ValueError("source commit mismatch")
    if containerfile is not None:
        if value["base_tag"] != source_args(containerfile)["BASE_IMAGE"]:
            raise ValueError("base tag differs from build source")
        if value["payload_sha256"] != expected_payloads(containerfile, bins):
            raise ValueError("installed payload differs from build input or source pin")
    return value


def write(args):
    build = metadata({
        "schema": 1, "kind": "local-build-observation",
        "source_commit": args.commit, "platform": "linux/amd64",
        "base_tag": args.base_tag, "base_digest": args.base_digest,
        "base_image_id": args.base_image_id, "image_id": args.image_id,
        "payload_sha256": parse_payloads(read(args.payloads, 4096)),
    })
    if build["base_tag"] != source_args(args.containerfile)["BASE_IMAGE"]:
        raise ValueError("base tag differs from build source")
    if build["payload_sha256"] != expected_payloads(args.containerfile, args.bins):
        raise ValueError("installed payload differs from build input or source pin")
    inventory = rpm_inventory(read(args.rpms, MAX_RPMS))
    args.directory.mkdir(mode=0o755)
    (args.directory / BUILD).write_text(canonical(build), encoding="ascii")
    (args.directory / RPMS).write_text(inventory, encoding="ascii")
    (args.directory / MANIFEST).write_text(
        "".join(f"{sha(args.directory / item)}  {item}\n" for item in FILES),
        encoding="ascii")
    verify(args.directory, args.commit, args.containerfile, args.bins)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("write")
    check = sub.add_parser("verify")
    for child in (create, check):
        child.add_argument("directory", type=Path)
        child.add_argument("--commit")
        child.add_argument("--containerfile", type=Path)
        child.add_argument("--bins", type=Path)
    for field in ("base-tag", "base-digest", "base-image-id", "image-id"):
        create.add_argument("--" + field, required=True)
    create.add_argument("--rpms", type=Path, required=True)
    create.add_argument("--payloads", type=Path, required=True)
    args = parser.parse_args()
    try:
        if bool(args.containerfile) != bool(args.bins):
            raise ValueError("provide --containerfile and --bins together")
        if args.command == "write":
            if not args.commit or not args.containerfile:
                raise ValueError("write requires source and build inputs")
            write(args)
        else:
            verify(args.directory, args.commit, args.containerfile, args.bins)
        print("Verified host build observation and package evidence (not attestation)")
    except (OSError, ValueError, UnicodeError) as error:
        parser.exit(1, f"host evidence: {error}\n")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Create or verify an exact SHA-256 manifest for the guest build inputs."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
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


ORDINARY_FIELDS = {"schema", "source_commit", "guest_base", "guest_base_original_tag",
                   "guest_arch", "kernel_release", "kernel_sha256", "guestd_sha256", "rootfs_size_mib"}
REMAP_FIELDS = {"guest_variant", "outer_uid_count", "outer_gid_count", "init_sha256"}
KERNEL = "e9ddc7a90e57e9b193b8b00c9ab2d4df979f161277db9a912104f2e4c6330cdf"
MARKER = b"workload_root_remap_v1"
NUMERIC_MARKER = b"disjoint_numeric_v1"
NUMERIC_VARIANT = "disjoint_numeric_v1"
NUMERIC_DIRECTORY = "guest-remap-numeric-v1"
ECHO_MARKER = b"disjoint_numeric_echo_release_v1"
ECHO_VARIANT = "disjoint_numeric_echo_release_v1"
ECHO_DIRECTORY = "guest-remap-numeric-echo-v1"
SEALED_MARKER = b"disjoint_numeric_echo_sealed_v1"
SEALED_VARIANT = "disjoint_numeric_echo_sealed_v1"
SEALED_DIRECTORY = "guest-remap-numeric-echo-sealed-v1"
SEALED_INIT_SHA256 = "49147ec58b244b29c2aa00509035a9d2f3bd2a973b947210546f1c3f90696685"
SEALED_REQUIRED_MARKERS = (SEALED_MARKER, b"numeric_echo_sealed_profile", b"http_echo_numeric_sealed_v1",
                           b"/guest/v1/health", b"/guest/v1/numeric-echo/acquire",
                           b"/guest/v1/numeric-echo/{name}/cache-proof", b"/guest/v1/numeric-echo/{name}/run",
                           b"/guest/v1/quiesce")
# Health/quiesce are shared permitted literal routes; all other sealed markers are exclusive.
SEALED_EXCLUSIVE_MARKERS = tuple(m for m in SEALED_REQUIRED_MARKERS if m not in (b"/guest/v1/health", b"/guest/v1/quiesce"))
SCHEMAS = {"standard": "1", "workload_root_remap_v1": "2", NUMERIC_VARIANT: "3", ECHO_VARIANT: "4", SEALED_VARIANT: "5"}
EXPLICIT_DIRECTORIES = {NUMERIC_VARIANT: NUMERIC_DIRECTORY, ECHO_VARIANT: ECHO_DIRECTORY, SEALED_VARIANT: SEALED_DIRECTORY}
ECHO_REQUIRED_MARKERS = (ECHO_MARKER, b"numeric_echo_profile", b"/guest/v1/numeric-echo/admit", b"/guest/v1/quiesce")
MEMOS_FIXTURE_MARKERS = (b"memos_object_binding_fixture_v1", b"/guest/v1/kvm/memos-object-binding",
                         b"Memos object binding fixture unavailable: hosted guard not connected")
ECHO_FIXTURE_MARKERS = (b"numeric_echo_proof_fixture_v1", b"/guest/v1/kvm/numeric-echo-proof")
ECHO_FORBIDDEN_MARKERS = (b"/guest/v1/containers", b"/guest/v1/debug/", b"/guest/v1/kvm/", b"io.ironcell.kvm.",
                          b"/var/lib/ironcell-fixture", b"http-echo-dir", b"/usr/bin/skopeo",
                          b"offline_content_verified", b"numeric-echo-proof.attempted", b"containers-storage:[vfs@")
ECHO_FORBIDDEN_PATHS = ("/usr/bin/skopeo", "/var/lib/ironcell-fixture",
                        "/run/ironcell-guest/numeric-echo-proof.attempted")
OBSERVERS = (b"/guest/v1/kvm/remap-observe", b"/guest/v1/kvm/readonly-observe",
             b"/guest/v1/debug/whoami-readonly", b"io.ironcell.kvm.whoami-readonly",
             b"/guest/v1/debug/cyberchef-readonly", b"io.ironcell.kvm.cyberchef-readonly",
             b"/guest/v1/kvm/app-prefetch", b"paired_app_prefetch_v1", b"paired_app_prefetch_halt_v1")


def production_evidence(directory: Path, variant: str, expected_source: str | None) -> None:
    if variant not in SCHEMAS:
        raise ValueError("unsupported production guest variant")
    numeric = variant == NUMERIC_VARIANT
    echo = variant == ECHO_VARIANT
    sealed = variant == SEALED_VARIANT
    strict_numeric = numeric or echo or sealed
    expected_directory = EXPLICIT_DIRECTORIES.get(variant)
    if (expected_directory is not None and
        (directory.name != expected_directory or directory.is_symlink() or not directory.is_dir())
    ) or (expected_directory is None and directory.name in EXPLICIT_DIRECTORIES.values()):
        raise ValueError("guest numeric variant asset directory mismatch")
    if (echo or sealed) and not expected_source:
        raise ValueError("numeric Echo guest requires explicit source commit")
    if sealed:
        if not re.fullmatch(r"[0-9a-f]{40}", expected_source or "") or expected_source == "0" * 40:
            raise ValueError("invalid sealed numeric guest source commit")
        # No fixture or receipt files in the closed asset directory. Bound
        # expensive hashing/extraction before opening the ext4 payload.
        limits = {"vmlinux": 128 << 20, "rootfs.ext4": 8 << 30,
                  "GUEST-BUILD.txt": 16384, "GUEST-RPMS.txt": 2 << 20, MANIFEST: 4096}
        from itertools import islice
        names = {path.name for path in islice(directory.iterdir(), len(limits) + 1)}
        if not set(ARTIFACTS) <= names or not names <= set(limits):
            raise ValueError("unexpected sealed numeric guest asset files")
        for name in names:
            path = directory / name
            require_regular(path)
            st = path.lstat()
            if st.st_nlink != 1 or st.st_mode & 0o022 or st.st_size > limits[name]:
                raise ValueError("unsafe sealed numeric guest asset file")
    with (directory / "GUEST-BUILD.txt").open("rb") as stream:
        raw = stream.read(16385)
    if not raw or len(raw) > 16384 or not raw.endswith(b"\n"):
        raise ValueError("invalid guest build evidence size/framing")
    fields = {}
    for line in raw.decode("ascii").splitlines():
        key, sep, value = line.partition("=")
        if not sep or not value or key in fields:
            raise ValueError("malformed or duplicate guest build field")
        fields[key] = value
    remap = variant != "standard"
    if fields.keys() != ORDINARY_FIELDS | (REMAP_FIELDS if remap else set()):
        raise ValueError("unexpected guest build evidence fields")
    if fields["schema"] != SCHEMAS[variant]:
        raise ValueError("guest build evidence variant/schema mismatch")
    if not re.fullmatch(r"[0-9a-f]{40}", fields["source_commit"]) or (
        expected_source is not None and fields["source_commit"] != expected_source
    ):
        raise ValueError("guest source commit mismatch")
    if (fields["guest_arch"] != "amd64" or fields["guest_base_original_tag"] != "quay.io/fedora/fedora-minimal:45"
        or not re.fullmatch(r"quay.io/fedora/fedora-minimal@sha256:[0-9a-f]{64}", fields["guest_base"])
        or fields["kernel_release"] != "ch-release-v7.2.8-20261223"
        or fields["kernel_sha256"] != KERNEL or digest(directory / "vmlinux") != KERNEL
        or not re.fullmatch(r"[0-9a-f]{64}", fields["guestd_sha256"])
        or not re.fullmatch(r"[1-9][0-9]{0,4}", fields["rootfs_size_mib"])
        or int(fields["rootfs_size_mib"]) * 1048576 != (directory / "rootfs.ext4").stat().st_size):
        raise ValueError("guest build identity mismatch")
    if remap and (fields["guest_variant"] != variant or fields["outer_uid_count"] != "131072"
                  or fields["outer_gid_count"] != "131072" or not re.fullmatch(r"[0-9a-f]{64}", fields["init_sha256"])):
        raise ValueError("guest remap build identity mismatch")
    # Read-only ext4 extraction, never mount or execute either artifact.
    with tempfile.TemporaryDirectory(prefix="ironcell-guest-evidence-") as work:
        paths = {"/sbin/init": Path(work) / "init", "/usr/local/bin/ironcell-guestd": Path(work) / "guestd"}
        for source, target in paths.items():
            # debugfs without -w is read-only. Private temp path is fixed here.
            result = subprocess.run(["debugfs", "-R", f"dump {source} {target}", str(directory / "rootfs.ext4")],
                                    stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=False)
            if result.returncode != 0:
                raise ValueError("failed read-only ext4 evidence extraction")
            require_regular(target)
        with paths["/sbin/init"].open("rb") as stream:
            init = stream.read(65537)
        if len(init) > 65536:
            raise ValueError("guest init unexpectedly large")
        count = b"131072" if remap else b"65536"
        expected = b"exec unshare --user --map-users=0:0:" + count + b" --map-groups=0:0:" + count + b" --mount --propagation private /usr/local/bin/ironcell-guestd "
        if len([line for line in init.splitlines() if b"--map-users=" in line or b"--map-groups=" in line]) != 1 or not any(line.startswith(expected) for line in init.splitlines()):
            raise ValueError("guest init map policy mismatch")
        if strict_numeric and init.splitlines()[-3:] != [
            expected + bytes((92,)), b'  --listen "0.0.0.0:$AGENT_PORT" ' + bytes((92,)),
            b"  --token-hash-file /run/ironcell-guest/token.sha256",
        ]:
            raise ValueError("numeric guest init invocation mismatch")
        if remap and digest(paths["/sbin/init"]) != fields["init_sha256"]:
            raise ValueError("guest init digest mismatch")
        agent = paths["/usr/local/bin/ironcell-guestd"]
        if sealed and fields["init_sha256"] != SEALED_INIT_SHA256:
            raise ValueError("sealed numeric guest exact init digest mismatch")
        if agent.stat().st_size > 128 * 1048576 or digest(agent) != fields["guestd_sha256"]:
            raise ValueError("guest agent digest mismatch")
        binary = agent.read_bytes()
        if (MARKER in binary) != (variant == "workload_root_remap_v1") or (
            (NUMERIC_MARKER in binary) != numeric
        ) or ((ECHO_MARKER in binary) != echo) or ((SEALED_MARKER in binary) != sealed) or (not sealed and any(
            marker in binary for marker in SEALED_EXCLUSIVE_MARKERS
        )) or (not echo and any(
            marker in binary for marker in ECHO_REQUIRED_MARKERS[:-1]
        )) or any(marker in binary for marker in OBSERVERS + ECHO_FIXTURE_MARKERS + MEMOS_FIXTURE_MARKERS) or (
            numeric and any(marker in binary for marker in
                            (b"/guest/v1/debug/", b"/guest/v1/kvm/", b"io.ironcell.kvm."))
        ) or (echo and (not all(marker in binary for marker in ECHO_REQUIRED_MARKERS)
                       or any(marker in binary for marker in ECHO_FORBIDDEN_MARKERS))) or (sealed and (
            not all(marker in binary for marker in SEALED_REQUIRED_MARKERS)
            or any(marker in binary for marker in ECHO_FORBIDDEN_MARKERS))):
            raise ValueError("guest binary variant marker/observer mismatch")
        if echo or sealed:
            with (directory / "GUEST-RPMS.txt").open("rb") as stream:
                rpm_inventory = stream.read(8388609)
            if not rpm_inventory or len(rpm_inventory) > 8388608 or any(
                line.startswith(b"skopeo\t") for line in rpm_inventory.splitlines()
            ):
                raise ValueError("numeric Echo guest fixture RPM present or unverified")
            if sealed:
                try:
                    rows = rpm_inventory.decode("ascii").splitlines()
                except UnicodeDecodeError as error:
                    raise ValueError("invalid sealed numeric guest RPM inventory") from error
                if (not rpm_inventory.endswith(b"\n") or rows != sorted(set(rows))
                    or not any(row.startswith("podman\t") for row in rows)
                    or any(not (re.fullmatch(r"gpg-pubkey\t0:[0-9a-f]{40}-[0-9a-f]{8}\.\(none\)", row)
                        if row.startswith("gpg-pubkey\t") else
                        re.fullmatch(r"[A-Za-z0-9+._-]+\t[A-Za-z0-9+.:_~^-]+", row))
                           or re.match(r"(?i)^(skopeo(?:-|\t)|qemu|libvirt-daemon-driver-qemu)", row)
                           for row in rows)):
                    raise ValueError("invalid sealed numeric guest RPM inventory")
            # The release bundle must not carry fixture tool, image seed or
            # attempt marker. debugfs absent path errors are checked explicitly;
            # a successful stat or unknown diagnostic is a refusal.
            for forbidden in ECHO_FORBIDDEN_PATHS:
                result = subprocess.run(["debugfs", "-R", f"stat {forbidden}", str(directory / "rootfs.ext4")],
                                        stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=False)
                raw = result.stdout + result.stderr
                if result.returncode != 0 or len(raw) > 8192 or b"File not found by ext2_lookup" not in raw or b"Inode:" in raw:
                    raise ValueError("numeric Echo guest fixture path present or unverified")
    print(f"Verified production guest variant {variant}: exact evidence and ext4 init/agent")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--write", action="store_true", help="create the manifest")
    parser.add_argument("--production-variant", choices=tuple(SCHEMAS))
    parser.add_argument("--expected-source")
    args = parser.parse_args()
    try:
        # Do not advertise a new numeric manifest until its independent
        # variant proof has succeeded. Ordinary checksum-only use is unchanged.
        numeric = args.directory.name in EXPLICIT_DIRECTORIES.values() or args.production_variant in EXPLICIT_DIRECTORIES
        if numeric:
            if (args.production_variant not in EXPLICIT_DIRECTORIES or
                args.directory.name != EXPLICIT_DIRECTORIES[args.production_variant] or not args.expected_source):
                raise ValueError("numeric guest requires an explicit variant and source commit")
            for name in ARTIFACTS:
                require_regular(args.directory / name)
            production_evidence(args.directory, args.production_variant, args.expected_source)
        if args.write:
            write_manifest(args.directory)
        verify(args.directory)
        if args.production_variant and not numeric:
            production_evidence(args.directory, args.production_variant, args.expected_source)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"guest assets: {error}\n")


if __name__ == "__main__":
    main()

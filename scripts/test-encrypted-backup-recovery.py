#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Actual synthetic IronCell encrypt/decrypt acceptance; never extracts or restores.

All keys are disposable and generated inside a uniquely owned private test
directory. This test takes no key, backup, target-state or output arguments.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import tarfile
import tempfile

GPG = "/usr/bin/gpg"
GPGCONF = "/usr/bin/gpgconf"
DISK = "rootfs.ext4"
MANIFEST = "manifest.json"
DISK_SIZE = 2 * 1024 * 1024
MAX_ARCHIVE = 8 * 1024 * 1024
UID = "IronCell disposable recovery fixture <acceptance@example.invalid>"
FPR = re.compile(r"[0-9A-F]{40,64}")


def need(condition, reason):
    if not condition:
        raise AssertionError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def strict_object(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "duplicate manifest field")
        result[key] = value
    return result


def file_digest(path):
    digest = hashlib.sha256()
    count = 0
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(65536), b""):
            count += len(chunk)
            digest.update(chunk)
    return count, digest.hexdigest()


def private_directory(path):
    path.mkdir(mode=0o700)
    path.chmod(0o700)
    return path


def private_file(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)


def safe_env(home):
    # Do not inherit GPG_AGENT_INFO, XDG user paths, options, or bearer tokens.
    return {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": str(home), "GNUPGHOME": str(home),
            "LANG": "C", "LC_ALL": "C"}


def run(argv, home, timeout=90):
    # Every subprocess input here is either fixed or synthesized in the test.
    # No shell, no real home, no stdin and no arbitrary key or archive.
    with subprocess.Popen([str(x) for x in argv], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, env=safe_env(home), start_new_session=True) as process:
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            # Only this test-owned process group, never another GnuPG agent.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.communicate()
            raise AssertionError("synthetic subprocess exceeded its deadline") from None
        return subprocess.CompletedProcess(argv, process.returncode, stdout, stderr)


def gpg(home, *args):
    return run([GPG, "--no-options", "--homedir", home, "--batch", "--no-tty",
                "--no-auto-key-retrieve", "--no-auto-key-import", *args], home)


def checked(result, reason):
    need(result.returncode == 0, reason)
    return result.stdout


def make_key(home):
    checked(gpg(home, "--pinentry-mode", "loopback", "--passphrase", "",
                "--quick-generate-key", UID, "rsa2048", "cert", "1d"), "could not generate disposable primary key")
    secret = checked(gpg(home, "--with-colons", "--list-secret-keys"), "could not inspect disposable key")
    primary = [line.split(":")[9] for line in secret.decode("ascii").splitlines() if line.startswith("fpr:")]
    need(len(primary) == 1 and FPR.fullmatch(primary[0]), "unexpected disposable primary key identity")
    checked(gpg(home, "--pinentry-mode", "loopback", "--passphrase", "",
                "--quick-add-key", primary[0], "rsa2048", "encr", "1d"), "could not generate disposable encryption subkey")
    secret = checked(gpg(home, "--with-colons", "--list-secret-keys"), "could not inspect disposable encryption subkey")
    fingerprints = [line.split(":")[9] for line in secret.decode("ascii").splitlines() if line.startswith("fpr:")]
    need(len(fingerprints) == 2 and fingerprints[0] == primary[0] and FPR.fullmatch(fingerprints[1]),
         "unexpected disposable encryption key identities")
    public = checked(gpg(home, "--export", primary[0]), "could not export disposable public recipient")
    need(public and len(public) < 256 * 1024, "unexpected public export size")
    return primary[0], fingerprints[1], public


def status_lines(result):
    return [line[len(b"[GNUPG:] "):].split() for line in result.stderr.splitlines() if line.startswith(b"[GNUPG:] ")]


def decrypt(home, ciphertext):
    return gpg(home, "--status-fd", "2", "--pinentry-mode", "loopback", "--passphrase", "",
               "--output", "-", "--decrypt", ciphertext)


def aead_authentication_failure(result, lines):
    # GnuPG 2.4.4 can emit DECRYPTION_OKAY/GOODMDC even after an OCB
    # tag checksum error (upstream T7042). The correction shipped in
    # 2.4.6. Require the process result AND real tag-failure evidence,
    # never merely an arbitrary failure or the absence of a success token.
    # Older builds may only emit the specific C-locale diagnostic; newer
    # ones also use BADMDC and ERROR aead_checktag.
    return (any(line == [b"BADMDC"] or line[:2] == [b"ERROR", b"aead_checktag"]
                for line in lines)
            or any(re.fullmatch(rb"gpg: gcry_cipher_checktag(?: \(final\))? failed: Checksum error", line)
                   for line in result.stderr.splitlines()))


def authenticated_success(result, lines):
    failed = {b"BADMDC", b"DECRYPTION_FAILED", b"ERROR", b"FAILURE", b"NO_SECKEY",
              b"BAD_PASSPHRASE", b"NODATA", b"UNEXPECTED", b"BADSIG", b"ERRSIG", b"NO_PUBKEY"}
    return (result.returncode == 0 and [b"DECRYPTION_OKAY"] in lines
            and not any(line and line[0] in failed for line in lines)
            and not aead_authentication_failure(result, lines))


def intended_aead(lines, encryption_key, primary):
    intended_key = any(line[:3] == [b"DECRYPTION_KEY", encryption_key.encode(), primary.encode()]
                       for line in lines)
    # AES-256 = 9 and OCB = 2. Require the actual GnuPG-reported context
    # for success and corruption failures, not only the untrusted header.
    intended_cipher = any(len(line) >= 4 and line[0] == b"DECRYPTION_INFO"
                          and line[2:4] == [b"9", b"2"] for line in lines)
    return intended_key and intended_cipher


def packet_length(data, offset):
    need(offset < len(data), "synthetic packet length missing")
    first = data[offset]
    offset += 1
    if first < 192:
        return first, False, offset
    if first < 224:
        need(offset < len(data), "synthetic packet length truncated")
        return ((first - 192) << 8) + data[offset] + 192, False, offset + 1
    if first == 255:
        need(offset + 4 <= len(data), "synthetic packet length truncated")
        return int.from_bytes(data[offset:offset + 4], "big"), False, offset + 4
    return 1 << (first & 31), True, offset


def packet_head(data, offset):
    need(offset < len(data) and data[offset] & 128, "synthetic packet header missing")
    first = data[offset]
    offset += 1
    if first & 64:
        size, partial, offset = packet_length(data, offset)
        return first & 63, size, partial, offset
    code = first & 3
    need(code != 3, "synthetic old-format packet length is indeterminate")
    width = 1 << code
    need(offset + width <= len(data), "synthetic packet length truncated")
    return (first >> 2) & 15, int.from_bytes(data[offset:offset + width], "big"), False, offset + width


def corruption_offsets(data):
    """Locate actual first-chunk ciphertext and the final OCB tag byte.

    Test-only bounded parser for IronCell's two-packet envelope. Account
    for partial-body length octets: a zero-length terminating octet is not
    a tag byte. Never corrupt a PKESK, packet header, clear IV/salt or length.
    """
    need(0 < len(data) <= MAX_ARCHIVE, "synthetic ciphertext exceeds bound")
    tag, size, partial, start = packet_head(data, 0)
    need(tag == 1 and not partial and 11 <= size <= 256 * 1024 and start + size < len(data),
         "synthetic recipient packet has unexpected framing")
    tag, size, partial, start = packet_head(data, start + size)
    need(size >= 4 and start + size <= len(data), "synthetic AEAD packet header truncated")
    prefix = data[start:start + 4]
    if tag == 20 and prefix[:3] == b"\x01\x09\x02":
        form, header_size = "tag20-v1", 4 + 15  # version/cipher/AEAD/chunk + OCB IV
    elif tag == 18 and prefix[:3] == b"\x02\x09\x02":
        form, header_size = "tag18-v2", 4 + 32  # version/cipher/AEAD/chunk + salt
    else:
        raise AssertionError("unexpected synthetic AES-256 OCB packet form")
    need(prefix[3] <= (56 if tag == 20 else 16), "invalid synthetic AEAD chunk size")
    # Stay inside the first ciphertext chunk beyond its clear prefix;
    # enough bytes from its beginning to avoid changing a plaintext
    # literal-packet header if an old utility streams the damaged chunk.
    chunk_size = 1 << (prefix[3] + 6)
    first = start + header_size + min(64, chunk_size // 2)
    need(first < start + size, "first encrypted chunk byte is outside the first body")

    total = 0
    last = None
    while True:
        need(start + size <= len(data) and (not partial or size >= 512),
             "invalid synthetic encrypted partial body")
        total += size
        if size:
            last = start + size - 1
        start += size
        if not partial:
            break
        size, partial, start = packet_length(data, start)
    need(start == len(data) and total >= header_size + 32 and last is not None
         and last > first, "synthetic encrypted packet lacks a separate final tag")
    return form, first, last


def test_decryption_status_guard():
    # A regression for GnuPG T7042's contradictory status stream, not a
    # substitute for the real encrypted-byte mutations below.
    contradictory = (b"[GNUPG:] DECRYPTION_OKAY\n[GNUPG:] GOODMDC\n"
                     b"gpg: gcry_cipher_checktag (final) failed: Checksum error\n")
    for exit_code in (0, 2):
        result = subprocess.CompletedProcess([], exit_code, b"untrusted bytes", contradictory)
        lines = status_lines(result)
        need(aead_authentication_failure(result, lines)
             and not authenticated_success(result, lines),
             "contradictory status must never authorize plaintext")
    arbitrary_error = subprocess.CompletedProcess([], 2, b"", b"[GNUPG:] NODATA 1\n")
    need(not aead_authentication_failure(arbitrary_error, status_lines(arbitrary_error)),
         "unrelated parse failure must not count as an AEAD rejection")


def test_corruption_offsets():
    # Definite body and a partial body ending in a zero-length terminal
    # octet. Both are synthetic framing-only checks, never auth claims.
    pkesk = b"\x84\x0b" + bytes([3]) + bytes(10)
    definite = pkesk + b"\xd2\x96" + b"\x02\x09\x02\x00" + bytes(146)
    form, first, last = corruption_offsets(definite)
    need(form == "tag18-v2" and first == len(pkesk) + 2 + 36 + 32
         and last == len(definite) - 1, "wrong synthetic definite corruption offsets")
    partial = pkesk + b"\xd4\xe9" + b"\x01\x09\x02\x00" + bytes(508) + b"\x00"
    form, first, last = corruption_offsets(partial)
    need(form == "tag20-v1" and first == len(pkesk) + 2 + 19 + 32
         and last == len(partial) - 2, "wrong synthetic partial corruption offsets")


def validate_archive(data, expected_manifest, expected_disk_size, expected_disk_sha):
    """Independently verify logical tar members in memory; no extraction.

    The test uses bounded synthetic plaintext. Do not repurpose this helper
    as a general production backup importer or private-key operation.
    """
    need(isinstance(data, bytes) and 1024 <= len(data) <= MAX_ARCHIVE and len(data) % 512 == 0,
         "unexpected tar stream size")
    seen = set()
    observed_manifest = None
    observed_disk = None
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        for member in archive:
            # tarfile resolves PAX/sparse path metadata into member.name;
            # exact allowlist prevents absolute paths, traversal, aliases,
            # symlinks, hardlinks, directories, devices and extra members.
            need(member.name in {MANIFEST, DISK} and member.name not in seen,
                 "unexpected or duplicate archive member")
            need(member.isfile() and not member.issym() and not member.islnk(),
                 "non-regular archive member")
            seen.add(member.name)
            expected_size = len(expected_manifest) if member.name == MANIFEST else expected_disk_size
            need(member.size == expected_size, "unexpected logical archive member size")
            with archive.extractfile(member) as payload:  # file object, never extract()/extractall()
                if member.name == MANIFEST:
                    observed_manifest = payload.read(expected_size + 1)
                    need(observed_manifest == expected_manifest, "manifest bytes differ from independent fixture")
                else:
                    hasher = hashlib.sha256()
                    count = 0
                    for chunk in iter(lambda: payload.read(65536), b""):
                        count += len(chunk)
                        need(count <= expected_disk_size, "logical disk size exceeded")
                        hasher.update(chunk)
                    observed_disk = count, hasher.hexdigest()
        # Prevent ignored appended tar members/garbage after first EOF block.
        # GNU tar pads to a blocking factor with zero bytes; no other trailing
        # records are accepted. offset is the next expected member header.
        tail = data[archive.offset:]
        need(len(tail) >= 1024 and not any(tail), "tar end-of-archive padding is missing or nonzero")
    need(seen == {MANIFEST, DISK} and observed_manifest is not None, "required archive members missing")
    manifest = json.loads(observed_manifest, object_pairs_hook=strict_object)
    need(manifest.get("schema_version") == 1 and manifest.get("disk_bytes") == expected_disk_size
         and manifest.get("sha256") == expected_disk_sha, "manifest does not match independent disk expectation")
    need(observed_disk == (expected_disk_size, expected_disk_sha), "recovered logical disk digest differs")
    return {"members": 2, "disk_bytes": observed_disk[0], "disk_sha256": observed_disk[1]}


def synthetic_tar(members):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for name, kind, data in members:
            entry = tarfile.TarInfo(name)
            entry.type = kind
            if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                entry.linkname = "../outside"
            else:
                entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    return output.getvalue()


def reject_archive(data, manifest, disk_bytes, digest):
    try:
        validate_archive(data, manifest, disk_bytes, digest)
    except (AssertionError, tarfile.TarError, ValueError, OSError):
        return
    raise AssertionError("unsafe/corrupted tar was accepted")


def exercise(cli, root):
    key_home = private_directory(root / "recipient-home")
    wrong_home = private_directory(root / "empty-wrong-home")
    decoy_home = private_directory(root / "cli-decoy-home")
    bundle = private_directory(root / "bundle")
    destination = private_directory(root / "encrypted")
    disk = bundle / DISK
    # Sparse synthetic fixture checks logical zero gaps and exact bytes.
    fd = os.open(disk, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(b"IRONCELL SYNTHETIC RECOVERY FIXTURE\n")
        stream.seek(DISK_SIZE - 64)
        stream.write(b"END OF SYNTHETIC DISK")
        stream.truncate(DISK_SIZE)
    disk_size, disk_sha = file_digest(disk)
    need(disk_size == DISK_SIZE, "synthetic disk length mismatch")
    manifest = json.dumps({
        "schema_version": 1, "cell_name": "recovery-fixture", "snapshot_id": "first",
        "cell_created_at": "2026-01-01T00:00:00Z", "created_at": "2026-01-02T00:00:00Z",
        "disk_bytes": disk_size, "sha256": disk_sha, "workloads": [], "cell_config_sha256": "a" * 64,
    }, separators=(",", ":")).encode()
    private_file(bundle / MANIFEST, manifest)
    try:
        primary, encryption_key, public = make_key(key_home)
        recipient = root / "recipient-public.gpg"
        private_file(recipient, public)
        encrypted = checked(run([cli, "--api-url", "http://127.0.0.1:1", "snapshot", "encrypt", bundle,
                                 "--recipient-file", recipient, "--destination", destination,
                                 "--max-bytes", str(DISK_SIZE), "--confirm"], decoy_home),
                            "real CLI encryption failed")
        receipt = json.loads(encrypted)
        ciphertext_path = destination / "recovery-fixture__first.tar.gpg"
        need(0 < ciphertext_path.stat().st_size <= MAX_ARCHIVE, "synthetic ciphertext exceeded test bound")
        ciphertext = ciphertext_path.read_bytes()
        cipher_sha = sha(ciphertext)
        need(receipt["encrypted"] is True and receipt["source_verified"] is True
             and receipt["source_sha256"] == disk_sha and receipt["recipient_file_sha256"] == sha(public)
             and receipt["ciphertext_sha256"] == cipher_sha and receipt["ciphertext_bytes"] == len(ciphertext),
             "encryption receipt differs from independent fixture")
        need(list(destination.iterdir()) == [ciphertext_path], "unexpected plaintext stage or extra encrypted file")
        need(not any(decoy_home.iterdir()), "CLI accessed caller keyring")
        need(file_digest(disk) == (disk_size, disk_sha) and (bundle / MANIFEST).read_bytes() == manifest,
             "source fixture changed")

        def verify_transport(path, expected):
            result = checked(run([cli, "--api-url", "http://127.0.0.1:1", "snapshot", "verify-encrypted", path,
                                  "--expected-sha256", expected, "--max-bytes", str(MAX_ARCHIVE)], decoy_home),
                             "ciphertext framing/digest CLI verification failed")
            report = json.loads(result)
            need(report["ciphertext_sha256"] == expected and report["packet_framing_checked"] is True
                 and report["aead_authentication_verified"] is False and report["plaintext_verified"] is False,
                 "transport verifier incorrectly claims decryption")
        verify_transport(ciphertext_path, cipher_sha)

        recovered = decrypt(key_home, ciphertext_path)
        lines = status_lines(recovered)
        need(authenticated_success(recovered, lines),
             "disposable recipient authentication failed or GnuPG reported a contradictory failure")
        need(intended_aead(lines, encryption_key, primary),
             "GnuPG did not confirm the intended disposable encryption key and AES-256 OCB mode")
        validated = validate_archive(recovered.stdout, manifest, disk_size, disk_sha)

        # No private recipient key in an isolated empty recovery home.
        wrong = decrypt(wrong_home, ciphertext_path)
        wrong_lines = status_lines(wrong)
        need(wrong.returncode != 0 and not authenticated_success(wrong, wrong_lines)
             and any(line and line[0] == b"NO_SECKEY" for line in wrong_lines),
             "decryption unexpectedly succeeded without the private recipient key")

        # Correct OpenPGP framing and a recomputed attacker-supplied digest
        # cannot establish recipient authentication. Mutate independently
        # located bytes in the first encrypted chunk and final tag; neither
        # mutation can be mistaken for an altered framing/recipient header.
        form, first, final_tag = corruption_offsets(ciphertext)
        for label, offset in (("first-chunk", first), ("final-tag", final_tag)):
            altered = bytearray(ciphertext)
            altered[offset] ^= 1
            tamper = destination / ("tamper-" + label + ".gpg")
            private_file(tamper, altered)
            verify_transport(tamper, sha(altered))
            corrupted = decrypt(key_home, tamper)
            corrupt_lines = status_lines(corrupted)
            need(corrupted.returncode != 0 and aead_authentication_failure(corrupted, corrupt_lines)
                 and intended_aead(corrupt_lines, encryption_key, primary)
                 and not authenticated_success(corrupted, corrupt_lines),
                 "altered " + label + " did not produce an actual OCB authentication failure")
            # Never pass unauthenticated stdout into any parser even if an
            # old GnuPG emitted partial plaintext or DECRYPTION_OKAY.
            del corrupted

        data = disk.read_bytes()
        good_members = [(MANIFEST, tarfile.REGTYPE, manifest), (DISK, tarfile.REGTYPE, data)]
        need(validate_archive(synthetic_tar(good_members), manifest, disk_size, disk_sha) == validated,
             "independent synthetic regular archive disagrees with sparse recovery")
        for extra in [("../outside", tarfile.REGTYPE, b"x"), ("/absolute", tarfile.REGTYPE, b"x"),
                      ("other", tarfile.REGTYPE, b"x"), (MANIFEST, tarfile.REGTYPE, manifest)]:
            reject_archive(synthetic_tar(good_members + [extra]), manifest, disk_size, disk_sha)
        for link in (tarfile.SYMTYPE, tarfile.LNKTYPE):
            reject_archive(synthetic_tar([(MANIFEST, tarfile.REGTYPE, manifest), (DISK, link, b"")]),
                           manifest, disk_size, disk_sha)
        bad_disk = bytearray(data)
        bad_disk[-1] ^= 1
        reject_archive(synthetic_tar([(MANIFEST, tarfile.REGTYPE, manifest), (DISK, tarfile.REGTYPE, bad_disk)]),
                       manifest, disk_size, disk_sha)
        reject_archive(synthetic_tar(good_members) + synthetic_tar([("../outside", tarfile.REGTYPE, b"x")]),
                       manifest, disk_size, disk_sha)
        need(not (root / "outside").exists(), "unexpected extraction occurred")
        need(not any(decoy_home.iterdir()), "CLI accessed caller keyring")
        print("PASS synthetic recipient AES-256 OCB decrypt, exact sparse disk/manifest digest, "
              f"first-chunk/final-tag/no-key/traversal rejection ({form}; offsets {first}/{final_tag})")
    finally:
        # gpgconf scope is the exact test-owned home; never signal a user's
        # default GnuPG agent or remove anything outside this temp directory.
        for home in (key_home, wrong_home):
            checked(run([GPGCONF, "--homedir", home, "--kill", "gpg-agent"], home, timeout=10),
                    "could not stop disposable recovery key agent")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True, help="trusted locally built ironcellctl executable")
    args = parser.parse_args()
    test_corruption_offsets()
    test_decryption_status_guard()
    cli = args.cli.resolve(strict=True)
    need(cli.is_file() and os.access(cli, os.X_OK), "local ironcellctl executable required")
    with tempfile.TemporaryDirectory(prefix="ironcell-recovery-acceptance-") as directory:
        root = Path(directory)
        root.chmod(0o700)
        exercise(cli, root)


if __name__ == "__main__":
    main()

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
        need(recovered.returncode == 0, "disposable recipient authenticated decryption failed")
        lines = status_lines(recovered)
        need([b"DECRYPTION_OKAY"] in lines, "GnuPG did not confirm successful decryption")
        need(any(line[:3] == [b"DECRYPTION_KEY", encryption_key.encode(), primary.encode()] for line in lines),
             "GnuPG did not confirm intended disposable encryption key")
        # GnuPG DETAILS: DECRYPTION_INFO <mdc_method> <sym_algo> [<aead_algo>];
        # AES-256 = 9 and OCB = 2. Require the actual AEAD mode, not the header alone.
        need(any(len(line) >= 4 and line[0] == b"DECRYPTION_INFO" and line[2:4] == [b"9", b"2"] for line in lines),
             "decryption did not report AES-256 OCB authenticated mode")
        validated = validate_archive(recovered.stdout, manifest, disk_size, disk_sha)

        # No private recipient key in an isolated empty recovery home.
        wrong = decrypt(wrong_home, ciphertext_path)
        need(wrong.returncode != 0 and [b"DECRYPTION_OKAY"] not in status_lines(wrong),
             "decryption unexpectedly succeeded without the private recipient key")

        # Correct OpenPGP framing and a recomputed attacker-supplied digest
        # cannot establish recipient authentication. Flip the final AEAD tag.
        altered = bytearray(ciphertext)
        altered[-1] ^= 1
        tamper = destination / "tamper.gpg"
        private_file(tamper, altered)
        verify_transport(tamper, sha(altered))
        corrupted = decrypt(key_home, tamper)
        need(corrupted.returncode != 0 and [b"DECRYPTION_OKAY"] not in status_lines(corrupted),
             "altered ciphertext unexpectedly authenticated")
        # Never pass unauthenticated stdout into a parser even if GnuPG
        # streamed partial plaintext before discovering a final tag failure.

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
        print("PASS synthetic recipient AES-256 OCB decrypt, exact sparse disk/manifest digest, corrupt/no-key/traversal rejection")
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
    cli = args.cli.resolve(strict=True)
    need(cli.is_file() and os.access(cli, os.X_OK), "local ironcellctl executable required")
    with tempfile.TemporaryDirectory(prefix="ironcell-recovery-acceptance-") as directory:
        root = Path(directory)
        root.chmod(0o700)
        exercise(cli, root)


if __name__ == "__main__":
    main()

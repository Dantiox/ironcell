#!/usr/bin/env python3
"""Verify a public, immutable IronCell OCI release using its shipped trust root.

This downloads the image into a disposable local directory. It never writes to
a registry, installs or runs an image, or changes the host's container policy.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

REPOSITORY = "ghcr.io/dantiox/ironcell"
KEY = Path(__file__).resolve().parents[1] / "rootfs/usr/share/pki/containers/ironcell-home.pub"
SKOPEO = "/usr/bin/skopeo"
PRLIMIT = "/usr/bin/prlimit"
MIB = 1024 * 1024
GIB = 1024 * MIB
MAX_IMAGE_BYTES = 24 * GIB
MAX_LAYER_BYTES = 12 * GIB
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
MANIFEST = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}
CONFIG = {
    "application/vnd.oci.image.config.v1+json",
    "application/vnd.docker.container.image.v1+json",
}


class VerificationError(Exception):
    pass


def strict_json(data):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise VerificationError("duplicate JSON member")
            result[key] = value
        return result

    try:
        value = json.loads(data, object_pairs_hook=unique)
    except (ValueError, UnicodeError) as exc:
        raise VerificationError("invalid JSON") from exc
    if not isinstance(value, dict):
        raise VerificationError("expected JSON object")
    return value


def sha256(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def read_regular(path, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
            raise VerificationError("unexpected verifier input file")
        data = source.read(limit + 1)
        if not data or len(data) > limit or len(data) != info.st_size:
            raise VerificationError("empty, oversized or changed verifier input")
        return data


def write_json(path, value):
    path.write_text(json.dumps(value) + "\n", encoding="utf-8")


def validated_manifest(manifest_bytes, expected):
    if sha256(manifest_bytes) != expected:
        raise VerificationError("downloaded manifest digest differs from the requested digest")

    manifest = strict_json(manifest_bytes)
    if manifest.get("schemaVersion") != 2 or manifest.get("mediaType") not in MANIFEST:
        raise VerificationError("expected one OCI/Docker image manifest, not an image index")
    layers = manifest.get("layers")
    if not isinstance(layers, list) or not 1 <= len(layers) <= 1024:
        raise VerificationError("expected bounded image layer count")
    descriptor = manifest.get("config")
    if not isinstance(descriptor, dict) or descriptor.get("mediaType") not in CONFIG:
        raise VerificationError("missing image config descriptor")
    config_digest = descriptor.get("digest")
    size = descriptor.get("size")
    if (not isinstance(config_digest, str) or not DIGEST.fullmatch(config_digest)
            or type(size) is not int or not 1 <= size <= 4 * MIB):
        raise VerificationError("invalid image config descriptor")
    total = size
    largest = size
    for layer in layers:
        if not isinstance(layer, dict):
            raise VerificationError("invalid image layer descriptor")
        layer_size = layer.get("size")
        layer_digest = layer.get("digest")
        if (type(layer_size) is not int or not 1 <= layer_size <= MAX_LAYER_BYTES
                or not isinstance(layer_digest, str) or not DIGEST.fullmatch(layer_digest)
                or "urls" in layer):
            raise VerificationError("invalid or external image layer descriptor")
        total += layer_size
        largest = max(largest, layer_size)
    if total > MAX_IMAGE_BYTES:
        raise VerificationError("image exceeds 24 GiB verification budget")
    return config_digest, size, total, largest


def verify_local_image(directory, expected):
    manifest_bytes = read_regular(directory / "manifest.json", MIB)
    config_digest, size, _, _ = validated_manifest(manifest_bytes, expected)
    # dir: transport names blobs by their unprefixed hexadecimal digest.
    config_bytes = read_regular(directory / config_digest.removeprefix("sha256:"), size)
    if len(config_bytes) != size or sha256(config_bytes) != config_digest:
        raise VerificationError("image config digest/size mismatch")
    config = strict_json(config_bytes)
    if config.get("os") != "linux" or config.get("architecture") != "amd64":
        raise VerificationError("expected linux/amd64 image")
    settings = config.get("config")
    labels = settings.get("Labels") if isinstance(settings, dict) else None
    if not isinstance(labels, dict) or labels.get("containers.bootc") != "1":
        raise VerificationError("candidate is not marked as a bootc image")
    return config_digest


def verify_release(digest, runner=subprocess.run):
    if not DIGEST.fullmatch(digest):
        raise VerificationError("provide an immutable lowercase sha256 registry manifest digest")
    key_bytes = read_regular(KEY, 16 * 1024)
    if not key_bytes.startswith(b"-----BEGIN PUBLIC KEY-----\n") or not key_bytes.endswith(
        b"-----END PUBLIC KEY-----\n"
    ):
        raise VerificationError("invalid shipped public key")

    with tempfile.TemporaryDirectory(prefix="ironcell-release-verification-") as work:
        root = Path(work)
        public_key = root / "ironcell-home.pub"
        public_key.write_bytes(key_bytes)

        # Match the installed repository rule, independently of any locally
        # weakened policy. The temporary file is not the installed policy.
        policy = root / "policy.json"
        write_json(policy, {
            "default": [{"type": "reject"}],
            "transports": {"docker": {REPOSITORY: [{
                "type": "sigstoreSigned",
                "keyPath": str(public_key),
                "signedIdentity": {"type": "matchRepository"},
            }]}},
        })
        registries_d = root / "registries.d"
        registries_d.mkdir()
        (registries_d / "ironcell.yaml").write_text(
            "docker:\n  " + REPOSITORY + ":\n    use-sigstore-attachments: true\n",
            encoding="utf-8",
        )
        registries_conf = root / "registries.conf"
        registries_conf.write_text(
            "unqualified-search-registries = []\n"
            'credential-helpers = ["containers-auth.json"]\n',
            encoding="utf-8",
        )
        auth = root / "auth.json"
        write_json(auth, {"auths": {}})
        home = root / "home"
        home.mkdir()
        runtime = root / "runtime"
        runtime.mkdir(mode=0o700)
        image_dir = root / "image"
        image_dir.mkdir()

        # Public, unauthenticated remote read only. Explicit TLS verification
        # and a standalone config prevent reuse of host mirrors or credentials.
        # Removing signatures from the LOCAL COPY does not disable the source
        # policy check; dir: need not support writing registry attachments.
        common = [
            SKOPEO, "--policy", str(policy), "--registries.d", str(registries_d),
            "--registries-conf", str(registries_conf),
            "--tmpdir", work, "--override-os", "linux", "--override-arch", "amd64",
        ]
        source = "docker://" + REPOSITORY + "@" + digest
        env = {
            "PATH": "/usr/bin:/bin", "HOME": str(home), "XDG_CONFIG_HOME": str(home / ".config"),
            "XDG_RUNTIME_DIR": str(runtime), "TMPDIR": work, "LC_ALL": "C",
            "CONTAINERS_REGISTRIES_CONF": str(registries_conf),
        }
        try:
            # First read and independently hash the immutable manifest. Inspect
            # alone is NOT signature verification; it only enforces bounds and
            # rejects an index before downloading blobs. prlimit caps the raw
            # file even if a misbehaving registry supplies excessive data.
            raw_manifest = root / "raw-manifest"
            with raw_manifest.open("wb") as output:
                runner([PRLIMIT, "--fsize=" + str(MIB) + ":" + str(MIB), "--", *common,
                        "--command-timeout", "2m", "inspect", "--raw",
                        "--tls-verify=true", "--authfile", str(auth), source],
                       env=env, stdin=subprocess.DEVNULL, stdout=output,
                       stderr=subprocess.DEVNULL, check=True, timeout=130)
            _, _, image_bytes, largest = validated_manifest(
                read_regular(raw_manifest, MIB), digest)
            # Bound total expected blob bytes; keep space for metadata and an
            # extra largest-layer temporary copy. Skopeo verifies blob digests.
            if shutil.disk_usage(work).free < image_bytes + largest + 2 * GIB:
                raise VerificationError("insufficient free disk space for verification")
            file_limit = max(largest, 16 * MIB)
            command = [
                PRLIMIT, "--fsize=" + str(file_limit) + ":" + str(file_limit), "--", *common,
                "--command-timeout", "35m", "copy", "--preserve-digests",
                "--remove-signatures", "--src-tls-verify=true", "--src-authfile", str(auth),
                source, "dir:" + str(image_dir),
            ]
            runner(command, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, check=True, timeout=2110)
        except (OSError, subprocess.SubprocessError) as exc:
            raise VerificationError("signed image copy or manifest preflight failed or timed out") from exc

        config_digest = verify_local_image(image_dir, digest)
        return {
            "schema": 1,
            "repository": REPOSITORY,
            "manifest_digest": digest,
            "config_digest": config_digest,
            "public_key_file_sha256": sha256(key_bytes),
            "platform": "linux/amd64",
            "verification": "containers-image-sigstore-signed-copy",
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("digest", help="immutable registry manifest digest (sha256:...)")
    args = parser.parse_args()
    try:
        result = verify_release(args.digest)
    except (VerificationError, OSError) as exc:
        print("Signed update verification failed: " + str(exc), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

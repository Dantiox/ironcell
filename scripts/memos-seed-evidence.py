#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only verifier for one fixed Memos OCI dir transport; never imports or extracts."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import zlib

IMAGE = "docker.io/neosmemo/memos@sha256:5466b9cc0b652b7f93bba3a3e5f4d77fd8552420c6e98ea07508a04d4bcef86a"
MANIFEST = IMAGE.rsplit("@", 1)[1]
MANIFEST_SIZE = 1240
CONFIG = "sha256:a950c1e80f4f9df9baf7f65a21590b076bab594045b588e2b92aea8e155a3eb3"
CONFIG_SIZE = 2672
# (advertised compressed bytes, compressed SHA-256, expanded SHA-256), source order.
LAYERS = (
    (3625402, "871d48e9bf6b789a439a4a19c1e152009924d818e60f7c51e498573223cd7cda", "42cc7504d9d5f918d6ca52d96706e7b602c8ffca5b80b1cad44e004e1c69fb70"),
    (414832, "b0a26e82fc9c645c0b843f9cd28f8a6612144bca2ff2e40ccb29fa04d858056d", "20ad2b85b389f474c6c0451ac90e2fd4f60891f5c69b6648cbd20661c7e9bd85"),
    (26585075, "346346137a261dc1892c5d5f6aaa3e81ed434fbd0b27f7406ec36584f38334bc", "b08d0686934332a5171565816ca5961a5770b2b0cae823f014583495e5890ad4"),
    (964, "a219a520b0c1978af8b4991d05bef401851606b5af2f1a8b037bda0dc826b95d", "022ee9cfc4cdd218f29f1be3200ad84f7c317203886349dcb3d4b4a1ad717030"),
    (32, "4f4fb700ef54461cfa02571ae0db9a0dc1e0cdb5577484a6d75e68dc38e8acc1", "5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef"),
)
COMPRESSED_BYTES = 30626305
MAX_COMPRESSED = 32 << 20
MAX_EXPANDED = 512 << 20
CHUNK = 1 << 20
VERSION = b"Directory Transport Version: 1.1\n"
MEDIA = "application/vnd.oci.image.manifest.v1+json"
CONFIG_MEDIA = "application/vnd.oci.image.config.v1+json"
LAYER_MEDIA = "application/vnd.oci.image.layer.v1.tar+gzip"
DIR_NAME = "memos-dir"
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def require(condition):
    if not condition:
        raise ValueError("fixed Memos seed evidence mismatch")


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                      parse_constant=lambda _: require(False))


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


@contextmanager
def private_directory(directory):
    # Walk every component with nofollow; never resolve through a symlink.
    require(directory.is_absolute() and directory.name == DIR_NAME
            and directory.anchor == "/" and ".." not in directory.parts)
    fd = os.open("/", DIR_FLAGS)
    try:
        for component in directory.parts[1:]:
            next_fd = os.open(component, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        info = os.fstat(fd)
        require(stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.geteuid())
        yield fd
        require(stamp(info) == stamp(os.fstat(fd)))
    finally:
        os.close(fd)


@contextmanager
def checked_file(directory, name, size):
    require(name in {"manifest.json", "version", CONFIG[7:], *(item[1] for item in LAYERS)})
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                 dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) & 0o022 == 0
                and 0 < size <= MAX_COMPRESSED and info.st_size == size)
        yield stream
        require(stamp(info) == stamp(os.fstat(stream.fileno()))
                == stamp(os.stat(name, dir_fd=directory, follow_symlinks=False)))


def read_small(directory, name, size, expected):
    with checked_file(directory, name, size) as stream:
        raw = stream.read(size + 1)
        require(len(raw) == size and digest(raw) == expected)
    return raw


def descriptor(media, size, sha):
    return {"mediaType": media, "size": size, "digest": sha}


def verify_metadata(manifest, config):
    require(len(manifest) == MANIFEST_SIZE and digest(manifest) == MANIFEST
            and len(config) == CONFIG_SIZE and digest(config) == CONFIG)
    meta = decode(manifest)
    require(type(meta) is dict and type(meta.get("schemaVersion")) is int
            and type(meta.get("config")) is dict and type(meta["config"].get("size")) is int
            and type(meta.get("layers")) is list
            and all(type(layer) is dict and type(layer.get("size")) is int for layer in meta["layers"]))
    require(meta == {"schemaVersion": 2, "mediaType": MEDIA,
                     "config": descriptor(CONFIG_MEDIA, CONFIG_SIZE, CONFIG),
                     "layers": [descriptor(LAYER_MEDIA, n, "sha256:" + sha) for n, sha, _ in LAYERS]})
    cfg = decode(config)
    require(type(cfg) is dict and set(cfg) == {"architecture", "config", "created", "history", "os", "rootfs"}
            and cfg["architecture"] == "amd64" and cfg["os"] == "linux"
            and type(cfg["created"]) is str
            and cfg["rootfs"] == {"type": "layers", "diff_ids": ["sha256:" + diff for _, _, diff in LAYERS]})
    runtime = cfg["config"]
    require(type(runtime) is dict
            and set(runtime) == {"Entrypoint", "Env", "ExposedPorts", "User", "Volumes", "WorkingDir"}
            and runtime["User"] == "root" and runtime["Volumes"] == {"/var/opt/memos": {}}
            and runtime["ExposedPorts"] == {"5230/tcp": {}}
            and runtime["Entrypoint"] == ["/usr/local/memos/entrypoint.sh", "/usr/local/memos/memos"]
            and type(runtime["WorkingDir"]) is str and type(runtime["Env"]) is list
            and all(type(value) is str for value in runtime["Env"]))
    require(type(cfg["history"]) is list and len(cfg["history"]) == 11)
    for entry in cfg["history"]:
        require(type(entry) is dict and set(entry) in (
            {"comment", "created", "created_by"}, {"comment", "created", "created_by", "empty_layer"})
            and all(type(entry[key]) is str for key in ("comment", "created", "created_by"))
            and ("empty_layer" not in entry or type(entry["empty_layer"]) is bool))


def verify_layer(directory, size, sha, diff, remaining):
    compressed_hash = hashlib.sha256()
    expanded_hash = hashlib.sha256()
    # gzip wrapper validates CRC/ISIZE. Exactly one complete member; refuse
    # concatenated members, trailing bytes (including zeros), and truncation.
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    consumed = expanded = 0
    with checked_file(directory, sha, size) as stream:
        while chunk := stream.read(CHUNK):
            require(not decoder.eof)
            consumed += len(chunk)
            require(consumed <= size)
            compressed_hash.update(chunk)
            while chunk:
                data = decoder.decompress(chunk, min(CHUNK, remaining - expanded + 1))
                expanded += len(data)
                require(expanded <= remaining and not decoder.unused_data)
                expanded_hash.update(data)
                chunk = decoder.unconsumed_tail
        require(consumed == size and decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail)
    require(compressed_hash.hexdigest() == sha and expanded_hash.hexdigest() == diff)
    return expanded


def verify(directory):
    names = {"version", "manifest.json", CONFIG[7:], *(sha for _, sha, _ in LAYERS)}
    require(len(LAYERS) == 5 and len(names) == 8
            and sum(size for size, _, _ in LAYERS) == COMPRESSED_BYTES <= MAX_COMPRESSED)
    with private_directory(directory) as fd:
        with os.scandir(fd) as entries:
            seen = set()
            for entry in entries:
                require(entry.name in names and entry.name not in seen)
                seen.add(entry.name)
        require(seen == names)
        manifest = read_small(fd, "manifest.json", MANIFEST_SIZE, MANIFEST)
        config = read_small(fd, CONFIG[7:], CONFIG_SIZE, CONFIG)
        require(read_small(fd, "version", len(VERSION), digest(VERSION)) == VERSION)
        verify_metadata(manifest, config)
        expanded = 0
        files = {"manifest.json": MANIFEST, CONFIG[7:]: CONFIG, "version": digest(VERSION)}
        for size, sha, diff in LAYERS:
            expanded += verify_layer(fd, size, sha, diff, MAX_EXPANDED - expanded)
            files[sha] = "sha256:" + sha
    return {"schema": 1, "image": IMAGE, "manifest_digest": MANIFEST, "config_digest": CONFIG,
            "layer_count": len(LAYERS), "compressed_layer_bytes": COMPRESSED_BYTES,
            "uncompressed_layer_bytes": expanded, "declared_volumes": ["/var/opt/memos"], "files": files}


def main():
    try:
        require(len(sys.argv) == 2)
        print(json.dumps(verify(Path(sys.argv[1])), sort_keys=True, separators=(",", ":"), allow_nan=False))
    except (OSError, ValueError, TypeError, KeyError, OverflowError, zlib.error):
        print("Memos seed evidence refused", file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()

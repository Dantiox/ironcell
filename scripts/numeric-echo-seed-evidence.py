#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only validation of the sole fixed numeric Echo candidate's dir transport.

No registry calls, image import, storage mutation, extraction or host execution.
The original Docker schema2 bytes are required; OCI conversion is forbidden.
"""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import sys

IMAGE = "docker.io/hashicorp/http-echo@sha256:2c213d6c05a0f68adfe9c7fe1a78a314e5c4fee783e2ee8592d49f10d0c4513f"
MANIFEST = IMAGE.rsplit("@", 1)[1]
CONFIG = "sha256:04fa556e62bddac2a783622a3cccc35d6d5c599199eecf75b6b4f2bc76c8c825"
CONFIG_SIZE = 3087
LAYERS = 10
COMPRESSED_BYTES = 4625474
MAX_BLOB = 8 << 20
MAX_UNCOMPRESSED = 128 << 20
VERSION = b"Directory Transport Version: 1.1\n"
MEDIA = "application/vnd.docker.distribution.manifest.v2+json"
CONFIG_MEDIA = "application/vnd.docker.container.image.v1+json"
LAYER_MEDIA = "application/vnd.docker.image.rootfs.diff.tar.gzip"
DIR_NAME = "http-echo-dir"


def require(condition):
    if not condition:
        raise ValueError("fixed numeric Echo seed identity mismatch")


def unique(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out)
        out[key] = value
    return out


def decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                      parse_constant=lambda _: require(False))


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def exact_digest(value):
    return isinstance(value, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", value) is not None


def read(directory, name, cap):
    require(re.fullmatch(r"[a-z0-9.]+", name) is not None)
    path = directory / name
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= cap)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        require((opened.st_dev, opened.st_ino, opened.st_size, opened.st_nlink) ==
                (info.st_dev, info.st_ino, info.st_size, 1))
        raw = stream.read(cap + 1)
    require(len(raw) == info.st_size)
    return raw


def descriptor(value, media):
    require(type(value) is dict and set(value) == {"mediaType", "size", "digest"}
            and value["mediaType"] == media and type(value["size"]) is int
            and 0 < value["size"] <= MAX_BLOB and exact_digest(value["digest"]))
    return value["digest"][7:]


def verify(directory):
    require(directory.name == DIR_NAME and directory.is_dir() and not directory.is_symlink())
    manifest = read(directory, "manifest.json", 65536)
    require(digest(manifest) == MANIFEST)
    meta = decode(manifest)
    require(type(meta) is dict and set(meta) == {"schemaVersion", "mediaType", "config", "layers"}
            and type(meta["schemaVersion"]) is int and meta["schemaVersion"] == 2 and meta["mediaType"] == MEDIA
            and type(meta["layers"]) is list and len(meta["layers"]) == LAYERS)
    config_name = descriptor(meta["config"], CONFIG_MEDIA)
    require(meta["config"]["digest"] == CONFIG and meta["config"]["size"] == CONFIG_SIZE)
    layers = [descriptor(layer, LAYER_MEDIA) for layer in meta["layers"]]
    require(len(set(layers)) == LAYERS and config_name not in layers
            and sum(layer["size"] for layer in meta["layers"]) == COMPRESSED_BYTES)
    names = {"manifest.json", "version", config_name, *layers}
    require({p.name for p in directory.iterdir()} == names)
    version = read(directory, "version", 256)
    require(version == VERSION)
    config = read(directory, config_name, 65536)
    require(len(config) == CONFIG_SIZE and digest(config) == CONFIG)
    cfg = decode(config)
    require(type(cfg) is dict and cfg.get("architecture") == "amd64" and cfg.get("os") == "linux"
            and type(cfg.get("config")) is dict and cfg["config"].get("Volumes") in (None, {}))
    rootfs = cfg.get("rootfs")
    require(type(rootfs) is dict and set(rootfs) == {"type", "diff_ids"} and rootfs["type"] == "layers"
            and type(rootfs["diff_ids"]) is list and len(rootfs["diff_ids"]) == LAYERS
            and all(exact_digest(x) for x in rootfs["diff_ids"]))
    files = {"manifest.json": MANIFEST, "version": digest(version), config_name: CONFIG}
    expanded = 0
    for name, layer, diff in zip(layers, meta["layers"], rootfs["diff_ids"], strict=True):
        raw = read(directory, name, MAX_BLOB)
        require(len(raw) == layer["size"] and digest(raw) == layer["digest"])
        h = hashlib.sha256()
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
            while chunk := stream.read(1024 * 1024):
                expanded += len(chunk)
                require(expanded <= MAX_UNCOMPRESSED)
                h.update(chunk)
        require("sha256:" + h.hexdigest() == diff)
        files[name] = layer["digest"]
    return {"schema": 1, "image": IMAGE, "manifest_digest": MANIFEST, "config_digest": CONFIG,
            "layer_count": LAYERS, "compressed_layer_bytes": COMPRESSED_BYTES,
            "uncompressed_layer_bytes": expanded, "declared_volumes": 0, "files": files}


def main():
    try:
        require(len(sys.argv) == 2)
        print(json.dumps(verify(Path(sys.argv[1])), sort_keys=True, separators=(",", ":"), allow_nan=False))
    except (OSError, ValueError, EOFError, TypeError, KeyError):
        print("Numeric Echo seed evidence refused", file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()

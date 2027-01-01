#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Hosted-only acquisition of one fixed Memos OCI dir seed; no import or extraction."""
import hashlib
import http.client
import importlib.util
import os
from pathlib import Path
import platform
import re
import signal
import ssl
import stat
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import zlib

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("seed", ROOT / "scripts/memos-seed-evidence.py")
seed = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(seed)

REGISTRY = "https://registry-1.docker.io/v2/neosmemo/memos"
TOKEN_URL = "https://auth.docker.io/token?service=registry.docker.io&scope=repository%3Aneosmemo%2Fmemos%3Apull"
CDN = "production.cloudfront.docker.com"
REPO = "Dantiox/ironcell"
REF = "refs/heads/feat/ironcell-roadmap"
WORKFLOW_REF = REPO + "/.github/workflows/build.yml@" + REF
# Exact same closed environment contract as the hosted generation guard.
COMPETITORS = ("NUMERIC_BUILD_ONLY", "NUMERIC_HEALTH_ONLY", "NUMERIC_ECHO_PROOF_ONLY",
               "NUMERIC_ECHO_RELEASE_BUILD_ONLY", "NUMERIC_ECHO_RELEASE_ONLY", "REGISTRY_PACKET_ONLY",
               "NUMERIC_ECHO_SEALED_BUILD_ONLY", "NUMERIC_ECHO_SEALED_RUNTIME_ONLY",
               "NUMERIC_ECHO_SEALED_PINNED_HOSTS_ONLY", "VIKUNJA_ONLY")
OUT_NAME = "ironcell-memos-seed"
TOKEN_CAP = 16384
TOTAL_TIMEOUT = 180
SOCKET_TIMEOUT = 15
FILE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC


def require(condition):
    if not condition:
        raise ValueError("fixed Memos seed acquisition refused")


def hosted(env):
    source = env.get("GITHUB_SHA", "")
    require(env.get("GITHUB_ACTIONS") == "true" and env.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and env.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and env.get("GITHUB_REPOSITORY") == REPO and env.get("GITHUB_REF") == REF
            and env.get("GITHUB_REF_TYPE") == "branch" and env.get("GITHUB_WORKFLOW_REF") == WORKFLOW_REF
            and env.get("MEMOS_OBJECT_BINDING_ONLY") == "true"
            and re.fullmatch(r"[0-9a-f]{40}", source) is not None and source != "0"*40
            and env.get("EXPECTED_MEMOS_SOURCE") == source and env.get("GITHUB_WORKFLOW_SHA") == source
            and all(env.get(key) == "false" for key in COMPETITORS)
            and env.get("GITHUB_RUN_ATTEMPT") == "1"
            and re.fullmatch(r"[1-9][0-9]{0,19}", env.get("GITHUB_RUN_ID", "")) is not None
            and platform.system() == "Linux" and platform.machine() == "x86_64" and os.geteuid() != 0
            and env.get("GITHUB_WORKSPACE") == str(ROOT) and Path.cwd() == ROOT)
    # Exact same closed prerequisite modes as the receipt producer.
    # No parent-only, dual, omitted or alternative/ambient mode.
    require((env.get("MEMOS_SEED_PREREQUISITE_ONLY"), env.get("MEMOS_RUNTIME_ONLY"))
            in (("true", "false"), ("false", "true")))
    # No inherited credential helper or git/transport override; these are local reads.
    def git(*args):
        return subprocess.run(["/usr/bin/git", "-C", str(ROOT), *args], check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
                                   "GIT_CONFIG_GLOBAL": "/dev/null"}, timeout=5).stdout
    require(git("rev-parse","HEAD") == source.encode() + b"\n"
            and git("status","--porcelain","--untracked-files=normal") == b"")
    temp = Path(env.get("RUNNER_TEMP", ""))
    require(temp.is_absolute() and ".." not in temp.parts and temp.anchor == "/"
            and temp != Path("/") and temp.resolve(strict=True) == temp)
    return temp


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def opener():
    # Ignore ambient proxies/netrc/custom trust; fixed Ubuntu hosted TLS roots.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile="/etc/ssl/certs/ca-certificates.crt")
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                      urllib.request.HTTPSHandler(context=context))


def redirect_url(headers):
    values = headers.get_all("Location", [])
    require(len(values) == 1 and len(values[0]) <= 8192
            and all(32 < ord(c) < 127 for c in values[0]))
    parsed = urllib.parse.urlsplit(values[0])
    require(parsed.scheme == "https" and parsed.netloc == CDN and parsed.hostname == CDN
            and parsed.path.startswith("/") and not parsed.fragment
            and not parsed.username and not parsed.password)
    return values[0]


def response(client, url, token=None, allow_redirect=False, accept=None):
    headers = {"User-Agent": "ironcell-memos-fixture/1", "Accept-Encoding": "identity"}
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    if accept is not None:
        headers["Accept"] = accept
    try:
        return client.open(urllib.request.Request(url, headers=headers), timeout=SOCKET_TIMEOUT)
    except urllib.error.HTTPError as error:
        with error:
            require(allow_redirect and error.code in (301, 302, 307, 308))
            location = redirect_url(error.headers)
        # One exact CDN redirect only; never forwards bearer or registry headers.
        return client.open(urllib.request.Request(location, headers={
            "User-Agent": headers["User-Agent"], "Accept-Encoding": "identity"
        }), timeout=SOCKET_TIMEOUT)


def stream(reply, cap, exact=None, consumer=None):
    require(reply.status == 200 and not reply.headers.get_all("Location", []))
    encoding = reply.headers.get_all("Content-Encoding", [])
    length = reply.headers.get_all("Content-Length", [])
    transfer = reply.headers.get_all("Transfer-Encoding", [])
    require(encoding in ([], ["identity"]) and
            ((len(length) == 1 and not transfer and re.fullmatch(r"0|[1-9][0-9]{0,8}", length[0])
              and 0 < int(length[0]) <= cap and (exact is None or int(length[0]) == exact))
             or (not length and transfer == ["chunked"])))
    count = 0
    digest = hashlib.sha256()
    data = bytearray() if consumer is None else None
    while True:
        chunk = reply.read1(min(seed.CHUNK, cap-count+1))
        if not chunk:
            break
        count += len(chunk)
        require(count <= cap)
        digest.update(chunk)
        if consumer is None:
            data.extend(chunk)
        else:
            consumer(chunk)
    require(count > 0 and (exact is None or count == exact)
            and (not length or count == int(length[0])))
    return bytes(data) if consumer is None else "sha256:" + digest.hexdigest()


def anonymous_token(client):
    with response(client, TOKEN_URL) as reply:
        raw = stream(reply, TOKEN_CAP)
    cfg = seed.decode(raw)
    require(type(cfg) is dict and type(cfg.get("token")) is str
            and re.fullmatch(r"[A-Za-z0-9._~-]{1,12000}", cfg["token"]) is not None
            and ("access_token" not in cfg or cfg["access_token"] == cfg["token"]))
    return cfg["token"]


def fixed_metadata(client, token):
    with response(client, REGISTRY+"/manifests/"+seed.MANIFEST, token, accept=seed.MEDIA) as reply:
        require(reply.headers.get_all("Content-Type", []) == [seed.MEDIA])
        manifest = stream(reply, seed.MANIFEST_SIZE, exact=seed.MANIFEST_SIZE)
    with response(client, REGISTRY+"/blobs/"+seed.CONFIG, token, allow_redirect=True) as reply:
        config = stream(reply, seed.CONFIG_SIZE, exact=seed.CONFIG_SIZE)
    seed.verify_metadata(manifest, config)
    return manifest, config


def private_dirfd(path):
    fd = os.open("/", seed.DIR_FLAGS)
    try:
        for component in path.parts[1:]:
            next_fd = os.open(component, seed.DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        info = os.fstat(fd)
        require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) & 0o022 == 0)
        return fd
    except BaseException:
        os.close(fd)
        raise


def put(fd, name, data):
    with os.fdopen(os.open(name, FILE_FLAGS, 0o600, dir_fd=fd), "wb") as file:
        file.write(data)
        file.flush()
        os.fsync(file.fileno())


def acquire(temp, client):
    # Exclusive durable claim before any network. All failures leave the
    # parent directory spent; never resume, repair or delete it here.
    temp_fd = private_dirfd(temp)
    try:
        os.mkdir(OUT_NAME, mode=0o700, dir_fd=temp_fd)
        os.fsync(temp_fd)
        out_fd = os.open(OUT_NAME, seed.DIR_FLAGS, dir_fd=temp_fd)
        try:
            os.mkdir("pending", mode=0o700, dir_fd=out_fd)
            pending_fd = os.open("pending", seed.DIR_FLAGS, dir_fd=out_fd)
            try:
                os.mkdir(seed.DIR_NAME, mode=0o700, dir_fd=pending_fd)
                fd = os.open(seed.DIR_NAME, seed.DIR_FLAGS, dir_fd=pending_fd)
                try:
                    token = anonymous_token(client)
                    manifest, config = fixed_metadata(client, token)
                    put(fd, "manifest.json", manifest)
                    put(fd, seed.CONFIG[7:], config)
                    put(fd, "version", seed.VERSION)
                    require(sum(n for n, _, _ in seed.LAYERS) == seed.COMPRESSED_BYTES <= seed.MAX_COMPRESSED)
                    for size, sha, _ in seed.LAYERS:
                        require(0 < size <= seed.MAX_COMPRESSED)
                        with response(client, REGISTRY+"/blobs/sha256:"+sha, token, allow_redirect=True) as reply:
                            with os.fdopen(os.open(sha, FILE_FLAGS, 0o600, dir_fd=fd), "wb") as file:
                                observed = stream(reply, size, exact=size, consumer=file.write)
                                require(observed == "sha256:"+sha)
                                file.flush()
                                os.fsync(file.fileno())
                    del token
                    os.fsync(fd)
                    # Verify every expanded layer and metadata before the only
                    # publication rename in the newly claimed private directory.
                    pending = temp / OUT_NAME / "pending" / seed.DIR_NAME
                    receipt = seed.verify(pending)
                    os.rename(seed.DIR_NAME, seed.DIR_NAME, src_dir_fd=pending_fd, dst_dir_fd=out_fd)
                    os.fsync(pending_fd)
                    os.fsync(out_fd)
                    return receipt
                finally:
                    os.close(fd)
            finally:
                os.close(pending_fd)
        finally:
            os.close(out_fd)
    finally:
        os.close(temp_fd)


def timeout(*_):
    raise TimeoutError("fixed total acquisition deadline")


def main():
    try:
        require(len(sys.argv) == 1)
        temp = hosted(os.environ)
        os.umask(0o077)
        signal.signal(signal.SIGALRM, timeout)
        signal.alarm(TOTAL_TIMEOUT)
        acquire(temp, opener())
        signal.alarm(0)
        print("Fixed Memos offline seed acquired and verified")
    except (OSError, ValueError, TypeError, KeyError, OverflowError, zlib.error, subprocess.SubprocessError,
            urllib.error.URLError, http.client.HTTPException, EOFError):
        print("Fixed Memos offline seed acquisition refused", file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()

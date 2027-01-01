#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Held hosted Memos fixture: one generation, one clone, one POST permit.

No VM operations, injection, network, cleanup or production authority here.
The caller must validate the stock artifact evidence independently first.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SPENT = "ironcell-memos-object-binding-spent"
MAX_DISK = 2 << 30
HOSTED = {
    "GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
    "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REPOSITORY": "Dantiox/ironcell",
    "GITHUB_REF": "refs/heads/feat/ironcell-roadmap", "GITHUB_REF_TYPE": "branch",
    "MEMOS_OBJECT_BINDING_ONLY": "true", "GITHUB_RUN_ATTEMPT": "1",
    "GITHUB_WORKFLOW_REF": "Dantiox/ironcell/.github/workflows/build.yml@refs/heads/feat/ironcell-roadmap",
}
COMPETITORS = ("NUMERIC_BUILD_ONLY", "NUMERIC_HEALTH_ONLY", "NUMERIC_ECHO_PROOF_ONLY",
               "NUMERIC_ECHO_RELEASE_BUILD_ONLY", "NUMERIC_ECHO_RELEASE_ONLY", "REGISTRY_PACKET_ONLY",
               "NUMERIC_ECHO_SEALED_BUILD_ONLY", "NUMERIC_ECHO_SEALED_RUNTIME_ONLY",
               "NUMERIC_ECHO_SEALED_PINNED_HOSTS_ONLY", "VIKUNJA_ONLY")



def require(condition):
    if not condition:
        raise ValueError("fixed Memos generation guard rejected")


def sha(value):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def canonical(path):
    path = Path(path)
    require(path.is_absolute() and path == Path(os.path.normpath(path)) and ".." not in path.parts)
    return path


def open_dir(path):
    """Walk every component without following symlinks."""
    path = canonical(path)
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for name in path.parts[1:]:
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def identity(st):
    return st.st_dev, st.st_ino


def require_dir(fd, private):
    st = os.fstat(fd)
    require(stat.S_ISDIR(st.st_mode) and not st.st_mode & 0o022)
    if private:
        require(st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o700)
    return identity(st)


def entry_matches(parent, name, fd):
    st = os.stat(name, dir_fd=parent, follow_symlinks=False)
    require(identity(st) == identity(os.fstat(fd)))


def require_absent(parent, name):
    try:
        os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return
    require(False)


def regular(fd, private, max_size):
    st = os.fstat(fd)
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and 0 < st.st_size <= max_size)
    require(not st.st_mode & 0o022)
    if private:
        require(st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o600)
    return st


def file_stamp(st):
    return identity(st), st.st_size, st.st_mode, st.st_uid, st.st_gid, st.st_mtime_ns, st.st_ctime_ns


def hash_file(fd, private):
    before = regular(fd, private, MAX_DISK)
    os.lseek(fd, 0, os.SEEK_SET)
    h = hashlib.sha256()
    remaining = before.st_size
    while remaining:
        data = os.read(fd, min(remaining, 1 << 20))
        require(data)
        h.update(data)
        remaining -= len(data)
    require(not os.read(fd, 1))
    after = regular(fd, private, MAX_DISK)
    require(file_stamp(before) == file_stamp(after))
    return h.hexdigest(), before


def open_regular(path, private):
    parent = open_dir(path.parent)
    try:
        require_dir(parent, private)
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
        try:
            regular(fd, private, MAX_DISK)
            entry_matches(parent, path.name, fd)
        except BaseException:
            os.close(fd)
            raise
        return parent, fd
    except BaseException:
        os.close(parent)
        raise


class Spent:
    """No destructor unlinks paths; explicit close only releases held FDs."""

    def __init__(self, source, run_id, temp, root):
        require(re.fullmatch(r"[a-f0-9]{40}", source) and source != "0"*40)
        require(re.fullmatch(r"[1-9][0-9]{0,19}", run_id))
        self.source = source
        self.temp = canonical(temp)
        self.root = canonical(root)
        self.work = self.temp / ("ironcell-memos-object-binding-" + run_id)
        self.clone = self.work / "rootfs.ext4"
        self.bundle = self.root / "dist/guest/rootfs.ext4"
        require(self.root != self.temp and self.work not in self.root.parents and self.root != self.work)
        self.marker = "run-" + run_id + "-attempt-1.spent"
        self._fds = []
        self._failed = True
        self._generation = None
        self._posted = False
        self._bound = False
        try:
            self._temp = self._own(open_dir(self.temp))
            self._temp_id = require_dir(self._temp, False)
            # Fixed sibling, outside the private work tree. A missing marker
            # parent is created exactly once; a symlink is never accepted.
            try:
                os.mkdir(SPENT, 0o700, dir_fd=self._temp)
            except FileExistsError:
                pass
            self._spent = self._own(os.open(SPENT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=self._temp))
            self._spent_id = require_dir(self._spent, True)
            entry_matches(self._temp, SPENT, self._spent)
            require_absent(self._temp, self.work.name)
            # File is created before entropy or any staged clone. On every
            # subsequent failure it stays spent, even if empty or partial.
            self._mark = self._own(os.open(self.marker, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                                          0o600, dir_fd=self._spent))
            self._generation = secrets.token_hex(32).encode("ascii")
            require(re.fullmatch(rb"[a-f0-9]{64}", self._generation))
            self.generation_sha256 = hashlib.sha256(self._generation).hexdigest()
            self._record = (json.dumps({"schema": 1, "source_commit": source, "run_id": run_id,
                                       "run_attempt": "1", "generation_sha256": self.generation_sha256},
                                      sort_keys=True, separators=(",", ":")) + "\n").encode()
            view = memoryview(self._record)
            while view:
                written = os.write(self._mark, view)
                require(written > 0)
                view = view[written:]
            os.fsync(self._mark)
            os.fsync(self._spent)
            os.fsync(self._temp)
            self._mark_stamp = file_stamp(regular(self._mark, True, 512))
            self._check_marker()
            self._failed = False
        except BaseException:
            self.close()
            raise

    def _own(self, fd):
        self._fds.append(fd)
        return fd

    def close(self):
        self._failed = True
        self._generation = None
        while self._fds:
            os.close(self._fds.pop())

    def _check_marker(self):
        fd = open_dir(self.temp)
        try:
            require(require_dir(fd, False) == self._temp_id)
        finally:
            os.close(fd)
        require(require_dir(self._spent, True) == self._spent_id)
        entry_matches(self._temp, SPENT, self._spent)
        entry_matches(self._spent, self.marker, self._mark)
        before = regular(self._mark, True, 512)
        require(file_stamp(before) == self._mark_stamp)
        require(os.pread(self._mark, 513, 0) == self._record)
        require(file_stamp(regular(self._mark, True, 512)) == self._mark_stamp)

    def take_generation(self):
        """One private 64-byte lowercase ASCII hex generation for launch injection."""
        try:
            require(not self._failed and self._generation is not None)
            self._check_marker()
            generation, self._generation = self._generation, None
            return generation
        except BaseException:
            self._failed = True
            raise

    def bind_clone(self, expected_bundle_sha256, expected_clone_sha256):
        """After injection and before boot: pin source/clone descriptors and bytes."""
        try:
            require(not self._failed and not self._bound and self._generation is None)
            require(sha(expected_bundle_sha256) and sha(expected_clone_sha256))
            self._check_marker()
            self._source_parent, self._source_fd = open_regular(self.bundle, False)
            self._own(self._source_parent); self._own(self._source_fd)
            self._clone_parent, self._clone_fd = open_regular(self.clone, True)
            self._own(self._clone_parent); self._own(self._clone_fd)
            source_hash, source_stat = hash_file(self._source_fd, False)
            clone_hash, clone_stat = hash_file(self._clone_fd, True)
            require(source_hash == expected_bundle_sha256 and clone_hash == expected_clone_sha256)
            require(identity(source_stat) != identity(clone_stat))
            self._source_stamp = file_stamp(source_stat)
            self._clone_identity = identity(clone_stat)
            self._clone_size = clone_stat.st_size
            self._parent_ids = (identity(os.fstat(self._source_parent)), identity(os.fstat(self._clone_parent)))
            self._bound = True
            self.recheck()
        except BaseException:
            self._failed = True
            raise

    def recheck(self):
        """Current path/inode boundary only; running clone content can change."""
        try:
            require(not self._failed and self._bound)
            self._check_marker()
            for path, parent, fd, parent_id, private in (
                (self.bundle, self._source_parent, self._source_fd, self._parent_ids[0], False),
                (self.clone, self._clone_parent, self._clone_fd, self._parent_ids[1], True),
            ):
                check = open_dir(path.parent)
                try:
                    require(require_dir(check, private) == parent_id)
                finally:
                    os.close(check)
                entry_matches(parent, path.name, fd)
            require(file_stamp(regular(self._source_fd, False, MAX_DISK)) == self._source_stamp)
            clone = regular(self._clone_fd, True, MAX_DISK)
            require(identity(clone) == self._clone_identity and clone.st_size == self._clone_size)
        except BaseException:
            self._failed = True
            raise

    def consume_post(self):
        """Call before the first POST; any ambiguity permanently fences it."""
        try:
            require(not self._posted)
            self._posted = True
            self.recheck()
        except BaseException:
            self._failed = True
            raise


def hosted_identity(env):
    require(all(env.get(k) == v for k, v in HOSTED.items()))
    require(all(env.get(k) == "false" for k in COMPETITORS))
    source = env.get("GITHUB_SHA", "")
    run_id = env.get("GITHUB_RUN_ID", "")
    require(re.fullmatch(r"[a-f0-9]{40}", source) and source != "0"*40 and env.get("EXPECTED_MEMOS_SOURCE") == source and env.get("GITHUB_WORKFLOW_SHA") == source)
    require(re.fullmatch(r"[1-9][0-9]{0,19}", run_id))
    return source, run_id


SOURCE_PREREQUISITE_SCOPE = "offline_memos_seed_prerequisites_only"
RUNTIME_PREREQUISITE_SCOPE = "offline_memos_runtime_prerequisites_only"


def prerequisite_scope(env):
    # The same immutable hosted identity is required for either stage.
    # No missing/default flag, dual mode, or source-only impersonation.
    hosted_identity(env)
    modes=(env.get("MEMOS_SEED_PREREQUISITE_ONLY"),env.get("MEMOS_RUNTIME_ONLY"))
    require(modes in (("true","false"),("false","true")))
    return SOURCE_PREREQUISITE_SCOPE if modes==("true","false") else RUNTIME_PREREQUISITE_SCOPE


def reserve(env):
    """Only hosted exact-source feature branch, first attempt, root fixture."""
    require(os.geteuid() == 0)
    source, run_id = hosted_identity(env)
    require(canonical(env.get("GITHUB_WORKSPACE", "")) == ROOT and Path.cwd() == ROOT)
    head = subprocess.run(["git", "-c", "safe.directory=" + str(ROOT), "rev-parse", "HEAD"],
                          cwd=ROOT, check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5).stdout
    require(head == source.encode() + b"\n")
    return Spent(source, run_id, canonical(env.get("RUNNER_TEMP", "")), ROOT)

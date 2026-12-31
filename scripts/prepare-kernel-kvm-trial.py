#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Retarget exact pins only in a disposable, detached hosted KVM trial checkout."""
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

STOCK_RELEASE = "ch-release-v7.2.8-20261223"
STOCK_SHA = "e9ddc7a90e57e9b193b8b00c9ab2d4df979f161277db9a912104f2e4c6330cdf"
CANDIDATE_RELEASE = "7.3.11-ironcell-hardened-min-v1"
RUST = "crates/ironcelld/src/guest_assets.rs"
PYTHON = "scripts/verify-guest-assets.py"
LIMIT = 128 * 1024 * 1024
HEX = re.compile(r"[0-9a-f]{64}\Z")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def replace_once(text, old, new):
    require(text.count(old) == 1, "stock kernel pin anchor missing or ambiguous")
    return text.replace(old, new, 1)


def retarget(rust, python, release, sha):
    require(release == CANDIDATE_RELEASE and HEX.fullmatch(sha) and sha != STOCK_SHA,
            "unsupported candidate kernel identity")
    rust = replace_once(rust, f'const KERNEL_RELEASE: &str = "{STOCK_RELEASE}";',
                        f'const KERNEL_RELEASE: &str = "{release}";')
    rust = replace_once(rust, f'const KERNEL_SHA256: &str = "{STOCK_SHA}";',
                        f'const KERNEL_SHA256: &str = "{sha}";')
    python = replace_once(python, f'KERNEL = "{STOCK_SHA}"', f'KERNEL = "{sha}"')
    python = replace_once(python, f'fields["kernel_release"] != "{STOCK_RELEASE}"',
                          f'fields["kernel_release"] != "{release}"')
    return rust, python


def regular(path, cap):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= cap, "invalid candidate input file")
        return os.fdopen(fd, "rb"), info.st_size
    except BaseException:
        os.close(fd)
        raise


def candidate_identity(directory, commit):
    stream, size = regular(directory / "KERNEL-BUILD.txt", 16 * 1024)
    with stream:
        raw = stream.read(size + 1)
    require(len(raw) == size and raw.endswith(b"\n"), "invalid kernel build evidence")
    fields = {}
    for line in raw.decode("ascii").splitlines():
        key, sep, value = line.partition("=")
        require(sep and key and value and key not in fields, "invalid kernel build evidence")
        fields[key] = value
    require(fields.get("ironcell_source_commit") == commit
            and fields.get("kernel_release") == CANDIDATE_RELEASE
            and HEX.fullmatch(fields.get("kernel_sha256", "")), "candidate evidence identity mismatch")
    stream, size = regular(directory / "bzImage", LIMIT)
    digest = hashlib.sha256()
    observed = 0
    with stream:
        while chunk := stream.read(1024 * 1024):
            observed += len(chunk)
            require(observed <= size, "candidate kernel changed during verification")
            digest.update(chunk)
    sha = digest.hexdigest()
    require(observed == size and sha == fields["kernel_sha256"] and sha != STOCK_SHA,
            "candidate kernel digest mismatch")
    return CANDIDATE_RELEASE, sha


def run(root, *args):
    return subprocess.check_output(args, cwd=root, text=True, timeout=30, stderr=subprocess.DEVNULL).strip()


def main():
    try:
        require(os.environ.get("GITHUB_ACTIONS") == "true"
                and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
                and os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch", "requires hosted manual CI")
        commit = os.environ.get("GITHUB_SHA", "")
        require(re.fullmatch(r"[0-9a-f]{40}", commit) is not None, "invalid CI source commit")
        root = Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)
        trial = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True) / "ironcell-kernel-trial"
        require(Path.cwd().resolve() == root and trial.is_dir() and not trial.is_symlink()
                and trial.resolve(strict=True) == trial and root != trial, "wrong trial worktree")
        require(run(root, "git", "rev-parse", "HEAD") == commit
                and run(trial, "git", "rev-parse", "HEAD") == commit
                and run(trial, "git", "rev-parse", "--show-toplevel") == str(trial)
                and run(trial, "git", "status", "--porcelain") == ""
                and run(trial, "git", "rev-parse", "--abbrev-ref", "HEAD") == "HEAD"
                and run(root, "git", "status", "--porcelain", "--untracked-files=no") == "", "source/trial identity mismatch")
        # Full provenance/config/hash verification is separate and mandatory.
        subprocess.run([sys.executable, "-B", "scripts/verify-hardened-kernel.py", "verify",
                        "--source-commit", commit], cwd=root, check=True, timeout=120)
        version, sha = candidate_identity(root / "dist/guest-kernel-hardened", commit)
        paths = (trial / RUST, trial / PYTHON)
        original = []
        for path in paths:
            require(path.is_file() and not path.is_symlink(), "invalid trial source path")
            content = path.read_text(encoding="utf-8")
            require(content == (root / path.relative_to(trial)).read_text(encoding="utf-8"),
                    "trial source differs from stock checkout")
            original.append(content)
        updated = retarget(*original, version, sha)
        for path, content in zip(paths, updated):
            path.write_text(content, encoding="utf-8")
        require(set(run(trial, "git", "diff", "--name-only").splitlines()) == {RUST, PYTHON},
                "unexpected trial source modifications")
        print("Prepared exact candidate-only compile-time kernel pins in detached trial")
    except (OSError, KeyError, ValueError, UnicodeError, subprocess.SubprocessError):
        print("kernel trial: candidate verification or detached source preparation failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

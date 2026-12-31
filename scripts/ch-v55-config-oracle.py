#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Offline, test-only CLI/API VmConfig oracle against trusted pinned CH source."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import tarfile
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
TAG = "564250bc9e4844dee555c2d022c9cb81992a3c82"
COMMIT = "96bd3afd6d618102dcd4ca4782276468bb62f3ab"
PINS = {
    "Cargo.lock": "c1f4091f94fc2521efb0debce841fa754efb65a22e32bc9f9a5b8af304858edf",
    "cloud-hypervisor/src/main.rs": "ead0b444561a4257a2bc7ea9900146cc6e9d9cdfb59df7535e01193c1052f0db",
    ".github/workflows/release.yaml": "76e5cce7162a9d3a260e1fa129958dcab29735f4adf2ba387365f9537dea3c58",
}
TARGET = "x86_64-unknown-linux-musl"
TEST = "ironcell_config_oracle::exact_cli_vs_manually_typed_api_json"
MARKER = b"IRONCELL_CH_V55_CONFIG_ORACLE_PASS_V1"
MAX_ARCHIVE = 128 * 1024 * 1024
MAX_CONFIG = 256 * 1024


class Refused(Exception):
    """Fixed refusal; never output upstream error detail or credentials."""


def need(condition, reason):
    if not condition:
        raise Refused(reason)


def git(repo, *args):
    try:
        result = subprocess.run(
            ["/usr/bin/git", "-C", str(repo), *args], check=True,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=30,
            env={"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1",
                 "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_NO_REPLACE_OBJECTS": "1",
                 "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0",
                 "LC_ALL": "C"},
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise Refused("local pinned source unavailable") from exc
    return result.stdout


def check_pins(tree):
    for rel, expected in PINS.items():
        path = tree / rel
        need(path.is_file() and not path.is_symlink(), "pinned source file missing")
        need(hashlib.sha256(path.read_bytes()).hexdigest() == expected,
             "pinned source file hash mismatch")


def prepare_source(repo, private):
    need(git(repo, "rev-parse", "--verify", "refs/tags/v55.0").strip() == TAG.encode(),
         "official annotated tag mismatch")
    need(git(repo, "rev-parse", "--verify", "refs/tags/v55.0^{}").strip() == COMMIT.encode(),
         "official source commit mismatch")
    tree = git(repo, "ls-tree", "-r", COMMIT)
    need(not any(line.startswith(b"160000 ") for line in tree.splitlines()),
         "unresolved source submodule")
    archive = private / "source.tar"
    try:
        # git archive reads pinned committed objects, ignores working changes.
        with archive.open("xb") as output:
            subprocess.run(
                ["/usr/bin/git", "-C", str(repo), "archive", "--format=tar", COMMIT],
                check=True, stdout=output, stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL, timeout=60,
                env={"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1",
                     "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_NO_REPLACE_OBJECTS": "1",
                     "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0",
                     "LC_ALL": "C"},
            )
        need(0 < archive.stat().st_size <= MAX_ARCHIVE, "source archive exceeds bound")
        source = private / "source"
        source.mkdir(mode=0o700)
        with tarfile.open(archive, "r:") as tar:
            need(sum(member.size for member in tar.getmembers()) <= MAX_ARCHIVE,
                 "source expanded archive exceeds bound")
            tar.extractall(source, filter="data")
    except (OSError, subprocess.SubprocessError, tarfile.TarError) as exc:
        raise Refused("cannot extract pinned local source") from exc
    check_pins(source)
    for ancestor in (source, *source.parents):
        need(not any((ancestor / ".cargo" / name).exists() or
                     (ancestor / ".cargo" / name).is_symlink()
                     for name in ("config.toml", "config")),
             "unexpected ancestor cargo configuration; review before execution")
    main = source / "cloud-hypervisor/src/main.rs"
    fixture = ROOT / "scripts/fixtures/ch-v55-config-oracle.rs"
    need(fixture.is_file() and not fixture.is_symlink(), "test fixture unavailable")
    data = fixture.read_bytes()
    need(0 < len(data) < 64 * 1024, "test fixture size invalid")
    with main.open("ab") as output:
        output.write(b"\n")
        output.write(data)
    return source


def vendor_text(raw, vendor):
    """Only Cargo-generated source replacements; no aliases, wrappers or scripts."""
    need(len(raw) <= MAX_CONFIG, "vendor config exceeds bound")
    try:
        parsed = tomllib.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeError) as exc:
        raise Refused("invalid vendor source config") from exc
    need(set(parsed) == {"source"} and isinstance(parsed["source"], dict),
         "vendor config must contain only source replacements")
    sources = parsed["source"]
    need(2 <= len(sources) <= 64 and "crates-io" in sources
         and "vendored-sources" in sources, "incomplete vendor source config")
    sink = sources["vendored-sources"]
    need(isinstance(sink, dict) and set(sink) == {"directory"}
         and isinstance(sink["directory"], str), "invalid vendor directory replacement")
    lines = []
    git_sources = 0
    for name in sorted(sources):
        value = sources[name]
        need(isinstance(value, dict) and 0 < len(name) <= 512,
             "invalid source replacement entry")
        lines.append("[source." + json.dumps(name) + "]")
        if name == "vendored-sources":
            lines.append("directory = " + json.dumps(str(vendor)))
        else:
            need(set(value) <= {"replace-with", "git", "registry", "branch", "rev", "tag"}
                 and value.get("replace-with") == "vendored-sources",
                 "source may bypass offline vendor replacement")
            need(all(isinstance(v, str) and 0 < len(v) <= 1024 for v in value.values()),
                 "invalid vendor source field")
            for key in ("git", "registry"):
                if key in value:
                    need(value[key].startswith("https://"), "unapproved source URL scheme")
            git_sources += int("git" in value)
            for key in sorted(value):
                lines.append(key + " = " + json.dumps(value[key]))
        lines.append("")
    need(git_sources > 0, "missing pinned git-source replacements")
    return "\n".join(lines)


def trusted_path(value, directory=False):
    path = Path(value)
    need(path.is_absolute() and not path.is_symlink(), "explicit absolute trusted path required")
    try:
        real = path.resolve(strict=True)
        mode = real.stat().st_mode
    except OSError as exc:
        raise Refused("trusted local input unavailable") from exc
    need(stat.S_ISDIR(mode) if directory else stat.S_ISREG(mode),
         "trusted local input has wrong type")
    return real


def version(path, name):
    need(path.name != "rustup" and os.access(path, os.X_OK), "direct toolchain binary required")
    try:
        result = subprocess.run([str(path), "--version"], check=True,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                stdin=subprocess.DEVNULL, timeout=10,
                                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError) as exc:
        raise Refused("exact existing release toolchain unavailable") from exc
    need(re.match(name.encode() + br" 1[.]89[.]0(?:\s|$)", result.stdout),
         "release toolchain must be existing exact 1.89.0")


def cargo_argv(cargo):
    # Same static target and feature selection as upstream release.yaml
    # (--all/--workspace, --release, --features mshv, default kvm/io_uring).
    # Run only one parser-only unit test, never any upstream KVM tests.
    return [str(cargo), "test", "--workspace", "--locked", "--offline",
            "--release", "--features", "mshv", "--target", TARGET,
            "--bin", "cloud-hypervisor", TEST, "--", "--exact", "--nocapture"]


def verify_receipt(status, receipt):
    need(status == 0, "offline oracle test failed or trusted dependencies unavailable")
    summaries = re.findall(br"(?m)^test result:.*$", receipt)
    need(receipt.count(MARKER) == 1 and len(summaries) == 1
         and summaries[0].startswith(b"test result: ok. 1 passed; 0 failed;")
         and len(re.findall(br"(?m)^running 1 test$", receipt)) == 1
         and TEST.encode() in receipt,
         "exact parser test receipt missing or ambiguous")


def run(args):
    repo = trusted_path(args.source_repo, directory=True)
    vendor = trusted_path(args.vendor_dir, directory=True)
    config = trusted_path(args.vendor_config)
    cargo, rustc, rustdoc, linker = [trusted_path(getattr(args, name)) for name in
                                     ("cargo", "rustc", "rustdoc", "linker")]
    for path, name in ((cargo, "cargo"), (rustc, "rustc"), (rustdoc, "rustdoc")):
        version(path, name)
    need(os.access(linker, os.X_OK), "existing trusted musl linker required")
    need(config.stat().st_size <= MAX_CONFIG, "vendor config exceeds bound")
    text = vendor_text(config.read_bytes(), vendor)
    # Modes 0700, private scratch within this isolated IronCell worktree only;
    # neither supplied source checkout, vendor directory nor host Cargo home
    # is modified by this fixture.
    with tempfile.TemporaryDirectory(prefix=".ch-v55-oracle-", dir=ROOT) as temp:
        private = Path(temp)
        source = prepare_source(repo, private)
        home = private / "cargo-home"
        home.mkdir(mode=0o700)
        (home / "config.toml").write_text(text, encoding="utf-8")
        tmp = private / "tmp"
        tmp.mkdir(mode=0o700)
        env = {
            "PATH": str(rustc.parent) + ":/usr/bin:/bin",
            "HOME": str(private), "TMPDIR": str(tmp), "LC_ALL": "C",
            "CARGO_HOME": str(home), "CARGO_NET_OFFLINE": "true",
            "CARGO_TARGET_DIR": str(private / "target"),
            "CARGO_BUILD_JOBS": "2", "CARGO_INCREMENTAL": "0",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER": str(linker),
            "RUSTC": str(rustc), "RUSTDOC": str(rustdoc),
            "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
        }
        log = private / "cargo.log"
        with log.open("xb") as output:
            child = subprocess.Popen(cargo_argv(cargo), cwd=source, env=env,
                                     stdout=output, stderr=subprocess.STDOUT,
                                     stdin=subprocess.DEVNULL, start_new_session=True)
            try:
                status = child.wait(timeout=1800)
            except subprocess.TimeoutExpired:
                # The only targeted process group is our owned test build.
                os.killpg(child.pid, signal.SIGKILL)
                child.wait()
                raise Refused("offline oracle build timed out")
        # Cargo's actual direct child status is checked, never a pipe status.
        need(log.stat().st_size <= 16 * 1024 * 1024, "oracle receipt exceeds bound")
        verify_receipt(status,log.read_bytes())
        need(hashlib.sha256((source / "Cargo.lock").read_bytes()).hexdigest() == PINS["Cargo.lock"],
             "pinned dependency lock changed")
    print("PASS: actual pinned source CLI/API normalization test (not VM/boot proof)")


class GuardTests(unittest.TestCase):
    CONFIG = b"""
[source.crates-io]
replace-with = "vendored-sources"
[source.git-example]
git = "https://github.com/example/example"
branch = "main"
replace-with = "vendored-sources"
[source.vendored-sources]
directory = "vendor"
"""

    def test_only_known_source_replacements(self):
        out = tomllib.loads(vendor_text(self.CONFIG, Path("/private/approved-vendor")))
        self.assertEqual(out["source"]["vendored-sources"]["directory"], "/private/approved-vendor")
        self.assertEqual(out["source"]["git-example"]["replace-with"], "vendored-sources")

    def test_refuse_network_or_config_injection(self):
        for bad in (self.CONFIG + b'\n[build]\nrustc-wrapper = "/tmp/wrapper"\n',
                    self.CONFIG.replace(b'branch = "main"', b'branch = "main"\nextra = "bad"'),
                    self.CONFIG.replace(b"vendored-sources", b"elsewhere", 1),
                    self.CONFIG.replace(b"https://", b"file://"),
                    self.CONFIG.replace(b'git = "https://github.com/example/example"', b''),
                    b"invalid toml \xff", b"x" * (MAX_CONFIG + 1)):
            with self.assertRaises(Refused):
                vendor_text(bad, Path("/private/vendor"))

    def test_only_exact_offline_test_command(self):
        command = cargo_argv(Path("/trusted/cargo"))
        self.assertIn("--locked", command)
        self.assertIn("--offline", command)
        self.assertIn("--release", command)
        self.assertEqual(command[command.index("--features") + 1], "mshv")
        self.assertEqual(command[command.index("--target") + 1], TARGET)
        self.assertEqual(command[-4:], [TEST, "--", "--exact", "--nocapture"])
        self.assertNotIn("--no-default-features", command)

    def test_refuse_missing_or_relative_input(self):
        with self.assertRaises(Refused):
            trusted_path("relative")
        with self.assertRaises(Refused):
            trusted_path("/ironcell-oracle-fixture-does-not-exist-" + COMMIT)

    def test_exact_receipt_refuses_zero_failed_duplicate(self):
        good = b"running 1 test\ntest " + TEST.encode() + b" ... " + MARKER + b"\nok\ntest result: ok. 1 passed; 0 failed; 0 ignored\n"
        verify_receipt(0,good)
        for status,receipt in [(1,good),(0,b"running 0 tests\ntest result: ok. 0 passed; 0 failed;"),
                               (0,good.replace(MARKER,b"no marker")),(0,good+good),
                               (0,good.replace(b"1 passed",b"0 passed")),(0,good.replace(TEST.encode(),b"other"))]:
            with self.assertRaises(Refused):
                verify_receipt(status,receipt)

    def test_exact_pins_required(self):
        with tempfile.TemporaryDirectory(prefix=".ch-v55-guard-", dir=ROOT) as tmp:
            tree = Path(tmp)
            with self.assertRaises(Refused):
                check_pins(tree)
            (tree / "Cargo.lock").write_text("wrong lock")
            with self.assertRaises(Refused):
                check_pins(tree)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    for option in ("source-repo", "vendor-dir", "vendor-config", "cargo", "rustc", "rustdoc", "linker"):
        parser.add_argument("--" + option)
    args = parser.parse_args()
    if args.self_test:
        if any(value for key, value in vars(args).items() if key != "self_test"):
            parser.error("--self-test does not take build inputs")
        result = unittest.TextTestRunner(verbosity=2).run(
            unittest.defaultTestLoader.loadTestsFromTestCase(GuardTests))
        return 0 if result.wasSuccessful() else 1
    if not all(value for key, value in vars(args).items() if key != "self_test"):
        parser.error("all explicit trusted local source, vendor and existing toolchain inputs are required")
    try:
        run(args)
    except (Refused, OSError) as exc:
        print("NOT VERIFIED:", str(exc) if isinstance(exc, Refused) else "local execution failed")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

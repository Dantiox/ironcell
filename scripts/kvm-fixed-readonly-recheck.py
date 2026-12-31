#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Closed min-kernel artifact reuse for a diagnostic readonly test, not release packaging."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
def module(name, filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/"scripts"/filename)
    result=importlib.util.module_from_spec(spec);spec.loader.exec_module(result);return result
reuse=module("readonly_reuse","kvm-fixed-kernel-reuse.py")
stock=module("readonly_stock","verify-guest-assets.py")
builder=module("readonly_builder","verify-hardened-kernel.py")
trial=module("readonly_trial","prepare-kernel-kvm-trial.py")
PIN=reuse.PINNED["min"]

def package(original, destination, kernel, commit, *, ordinary):
    if not stat.S_ISDIR(original.lstat().st_mode) or destination.exists() or destination.is_symlink():
        raise ValueError("invalid guest recheck paths")
    stock.verify(original)
    if ordinary:
        stock.production_evidence(original,"standard",commit)
    build=builder.fields(original/"GUEST-BUILD.txt")
    if (set(build)!=stock.ORDINARY_FIELDS or build["schema"]!="1" or build["source_commit"]!=commit
        or build["kernel_release"]!=trial.STOCK_RELEASE or build["kernel_sha256"]!=trial.STOCK_SHA
        or stock.digest(original/"vmlinux")!=trial.STOCK_SHA
        or stock.digest(kernel)!=PIN["kernel_sha256"] or kernel.stat().st_size!=PIN["kernel_bytes"]):
        raise ValueError("guest recheck identity mismatch")
    build["kernel_release"]=PIN["kernel_release"]
    build["kernel_sha256"]=PIN["kernel_sha256"]
    with tempfile.TemporaryDirectory(prefix="readonly-recheck-",dir=destination.parent) as temp:
        dest=Path(temp)/"bundle";dest.mkdir()
        shutil.copyfile(kernel,dest/"vmlinux")
        for file in ("rootfs.ext4","GUEST-RPMS.txt"):
            shutil.copyfile(original/file,dest/file)
        (dest/"GUEST-BUILD.txt").write_text("".join(f"{key}={value}\n" for key,value in build.items()),encoding="ascii")
        stock.write_manifest(dest);stock.verify(dest)
        if stock.digest(dest/"vmlinux")!=PIN["kernel_sha256"] or any(
                stock.digest(dest/file)!=stock.digest(original/file) for file in ("rootfs.ext4","GUEST-RPMS.txt")):
            raise ValueError("guest recheck payload changed")
        dest.rename(destination)

def run_git(root,*args):
    return subprocess.check_output(["git",*args],cwd=root,text=True,timeout=30,stderr=subprocess.DEVNULL).strip()

def prepare(commit,kernel,detached):
    if (run_git(ROOT,"rev-parse","HEAD")!=commit or run_git(detached,"rev-parse","HEAD")!=commit
        or run_git(detached,"rev-parse","--abbrev-ref","HEAD")!="HEAD"
        or run_git(detached,"rev-parse","--show-toplevel")!=str(detached)
        or run_git(detached,"status","--porcelain")!="" or run_git(ROOT,"status","--porcelain","--untracked-files=no")!=""):
        raise ValueError("recheck worktree identity mismatch")
    paths=(detached/trial.RUST,detached/trial.PYTHON)
    original=[]
    for path in paths:
        if path.is_symlink() or not path.is_file():
            raise ValueError("invalid detached file")
        text=path.read_text(encoding="utf-8")
        if text!=(ROOT/path.relative_to(detached)).read_text(encoding="utf-8"):
            raise ValueError("detached source mismatch")
        original.append(text)
    for path,text in zip(paths,trial.retarget(*original,PIN["kernel_release"],PIN["kernel_sha256"])):
        path.write_text(text,encoding="utf-8")
    if set(run_git(detached,"diff","--name-only").splitlines())!={trial.RUST,trial.PYTHON}:
        raise ValueError("unexpected detached source changes")
    for name in ("guest","guest-readonly-fixture"):
        package(ROOT/"dist"/name,detached/"dist"/name,kernel,commit,ordinary=name=="guest")
    # Keep both identities explicitly separate. GUEST-BUILD source_commit is
    # the current rootfs/guestd source; historical KERNEL-BUILD is never rewritten.
    provenance={"schema":1,"kind":"readonly-fixed-min-diagnostic","current_guest_source":commit,
                "historical_kernel":PIN}
    out=detached/"dist"/"kernel-recheck-provenance.json"
    with out.open("x",encoding="ascii") as stream:
        json.dump(provenance,stream,sort_keys=True);stream.write("\n")

def main():
    try:
        if (os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("RUNNER_ENVIRONMENT")!="github-hosted"
            or os.environ.get("GITHUB_EVENT_NAME")!="workflow_dispatch"
            or os.environ.get("IRONCELL_KVM_READONLY_RECHECK")!="v1"
            or os.environ.get("KERNEL_TRIAL")!="hardened"):
            raise ValueError("requires fixed hosted readonly recheck")
        # Artifact authorization is only for the in-process download. Do
        # not inherit it into Git, historical verifiers or guest checks.
        token=os.environ.pop("GITHUB_TOKEN","")
        if not token:
            raise ValueError("invalid recheck authorization")
        reuse.validate_pins()
        commit=os.environ["GITHUB_SHA"];reuse.current_source(commit)
        if Path.cwd().resolve()!=ROOT or Path(os.environ["GITHUB_WORKSPACE"]).resolve()!=ROOT:
            raise ValueError("invalid recheck authorization or source")
        detached=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)/"ironcell-kernel-trial"
        if not detached.is_dir() or detached.is_symlink() or detached.resolve()!=detached:
            raise ValueError("invalid detached recheck directory")
        # Must run before creating build products inside the detached tree.
        (detached/"dist").mkdir()
        with tempfile.TemporaryDirectory(prefix="fixed-min-readonly-") as work:
            kernel=reuse.verify_archive(reuse.download_zip(PIN,token),"min",Path(work))
            # The current checkout does not pretend to have built the kernel.
            prepare(commit,kernel,detached)
            for name in ("KERNEL-BUILD.txt","KERNEL-CONFIG.txt","KERNEL-BUILDER-RPMS.txt","SECUREBLUE-PATCH-CHECK.txt","SHA256SUMS.txt"):
                shutil.copyfile(kernel.parent/name,detached/"dist"/("kernel-recheck-"+name))
        print("Verified historical min kernel and current guest bundles for diagnostic readonly recheck")
    except (OSError,ValueError,KeyError,UnicodeError,subprocess.SubprocessError):
        print("Fixed readonly recheck staging failed (details withheld)",file=sys.stderr)
        return 1
    return 0
if __name__=="__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Held hosted app experiment sequencing skeleton. No driver is supplied.

The source-fixed driver must independently perform real preparation, trial
and teardown; this skeleton is intentionally not wired to a workflow.
There is no arbitrary executor/module path or user-provided command.
"""
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[1]
DRIVER_NAME="kvm-paired-app-host-driver.py"  # not implemented or distributed
EV_PATH=ROOT/"scripts/kvm-paired-app-evidence.py"
SPEC=importlib.util.spec_from_file_location("paired_app_evidence",EV_PATH)
evidence=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(evidence)


def require(ok,category):
    if not ok:
        raise ValueError(category)


def hosted_inputs(env):
    require(env.get("GITHUB_ACTIONS")=="true" and env.get("RUNNER_ENVIRONMENT")=="github-hosted"
            and env.get("GITHUB_EVENT_NAME")=="workflow_dispatch"
            and env.get("IRONCELL_KVM_APP_PAIRED")=="v1","hosted-manual-only")
    ci={k:env.get(name,"") for k,name in
        (("source_commit","GITHUB_SHA"),("run_id","GITHUB_RUN_ID"),("run_attempt","GITHUB_RUN_ATTEMPT"))}
    evidence.validate_ci(ci)
    for name in ("RUNNER_TEMP","GITHUB_WORKSPACE"):
        path=Path(env.get(name,""))
        require(path.is_absolute() and path.is_dir() and not path.is_symlink()
                and path.resolve(strict=True)==path,"workspace-identity")
    require(Path(env["GITHUB_WORKSPACE"])==ROOT and Path.cwd().resolve()==ROOT,
            "workspace-identity")
    return ci,Path(env["RUNNER_TEMP"])


def git(*args):
    return subprocess.check_output(["git","-c","safe.directory="+str(ROOT),*args],cwd=ROOT,
                                   stdin=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                                   text=True,timeout=10).strip()


def reviewed_driver(ci):
    require(git("rev-parse","HEAD")==ci["source_commit"]
            and git("rev-parse","--show-toplevel")==str(ROOT)
            and not git("status","--porcelain","--untracked-files=no"),"source-identity")
    path=ROOT/"scripts"/DRIVER_NAME
    require(path.is_file() and not path.is_symlink() and path.resolve()==path,
            "fixed-host-driver-unavailable")
    # Only a tracked driver included in the exact checked source may be
    # loaded. No external plugin, command, path or auto-discovery.
    require(git("ls-files","--error-unmatch","scripts/"+DRIVER_NAME)=="scripts/"+DRIVER_NAME,
            "fixed-host-driver-unavailable")
    spec=importlib.util.spec_from_file_location("reviewed_paired_app_host_driver",path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module


def run_sequence(driver,ci,rest=time.sleep):
    """Fixed order, one driver call at a time; no retry or partial report.

    Driver API: prepare(ci)->preflight; trial(mode,pair_number)->actual record;
    finish()->True after final complete host+seed teardown; abort() on any
    failure. The driver owns actual VM identity, bounded commands, evidence
    capture and cleanup. No driver exists in this commit.
    """
    evidence.validate_ci(ci)
    clusters=set()
    completed=False
    try:
        pre=driver.prepare(ci)
        evidence.validate_preflight(pre,ci)
        def trial(mode,block):
            item=driver.trial(mode,block)
            cluster=evidence.validate_trial(item,mode,pre)
            require(cluster not in clusters,"db-fresh-cluster-reused")
            clusters.add(cluster)
            rest(evidence.CONDITIONS["rest_seconds"])
            return item
        warmups={mode:trial(mode,0) for mode in evidence.MODES}
        pairs=[]
        for i,order in enumerate(evidence.ORDERS):
            entry={"pair":i+1,"order":list(order)}
            for mode in order:
                entry[mode]=trial(mode,i+1)
            pairs.append(entry)
        report={"schema":1,"kind":evidence.KIND,"complete":True,"ci":ci,
                "conditions":evidence.CONDITIONS,"preflight":pre,"warmups":warmups,
                "pairs":pairs,"comparison":evidence.summarize(pairs)}
        evidence.validate_report(report,pre,ci)
        require(driver.finish() is True,"final-teardown-unverified")
        completed=True
        return pre,report
    finally:
        if not completed:
            # Never silently replace a failed pair, even after successful
            # cleanup. Private cleanup errors remain failures too.
            driver.abort()


def write_exclusive(path,value):
    raw=(json.dumps(value,ensure_ascii=True,allow_nan=False,sort_keys=True)+"\n").encode("ascii")
    require(0<len(raw)<=evidence.LIMIT,"output-size")
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(fd,"wb") as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())


def main():
    try:
        require(len(sys.argv)==1,"no-arguments")
        ci,temp=hosted_inputs(os.environ)
        # No local host execution path even if a fixture exists.
        require(os.geteuid()==0 and Path("/dev/kvm").is_char_device()
                and not Path("/var/lib/ironcell").exists(),"disposable-runner-required")
        out=temp/"ironcell-real-app-paired-evidence"
        require(not out.exists() and not out.is_symlink(),"output-path")
        module=reviewed_driver(ci)
        # The future driver receives only exact CI IDs and the source-fixed
        # runner temp, not arbitrary paths, modes, images or credentials.
        driver=module.Driver(ci,temp)
        pre,report=run_sequence(driver,ci)
        out.mkdir(mode=0o700)  # existing path is an error, never overwrite
        require(out.resolve(strict=True)==out and stat.S_ISDIR(out.stat().st_mode),"output-path")
        write_exclusive(out/"preflight.json",pre)
        write_exclusive(out/"report.json",report)
        # Publish only a complete pair. The workflow must never upload a
        # partial report if this process fails or the marker is absent.
        write_exclusive(out/"complete.json",{"schema":1,"ci":ci,"kind":evidence.KIND,"complete":True})
    except (Exception,KeyboardInterrupt):
        print("held app sequence: preparation, trial or teardown rejected",file=sys.stderr)
        return 1
    print("Completed fixed paired app sequence and exclusive evidence")
    return 0


if __name__=="__main__":
    raise SystemExit(main())

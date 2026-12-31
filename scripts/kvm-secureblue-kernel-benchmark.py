#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Separate fixed current-source Secureblue full-patch kernel comparison."""
import argparse
import importlib.util
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
paired=module("secureblue_paired_fixture",ROOT/"scripts/kvm-paired-kernel-benchmark.py")
bench=paired.bench
RELEASE="7.3.11-ironcell-secureblue-full-v1"
CANDIDATE=ROOT/"dist/guest-kernel-secureblue"
PATCH_POLICY="fedora-srpm-plus-secureblue-full-pinned"
CONDITIONS=dict(paired.CONDITIONS,
    scope="fixed full Secureblue five-patch candidate direct-boot microbenchmark; no guest init, Podman, installed, overlay, capacity or SLO; hosted noise uncontrolled",
    candidate_runtime_policy="unmodified fixed boot command line and kernel compile defaults; source defaults expect OpenPaX hard mode and compiled userns_restricted off, not runtime policy observations; no distribution sysctl profile or ELF xattr marking")
MODES=("stock","secureblue")
ORDERS=(("stock","secureblue"),("secureblue","stock"))*3

def require(ok,message):
    if not ok:raise ValueError(message)

def hosted():
    return (os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
            and os.environ.get("GITHUB_EVENT_NAME")=="workflow_dispatch"
            and os.environ.get("IRONCELL_KVM_SECUREBLUE_PERFORMANCE")=="v1")

def current_source(ci):
    workspace=os.environ.get("GITHUB_WORKSPACE","")
    require(hosted() and bool(workspace) and Path(workspace).is_absolute()
            and Path(workspace).resolve(strict=True)==ROOT and ROOT.resolve(strict=True)==ROOT,"harness source commit/workspace mismatch")
    require(os.environ.get("GITHUB_SHA")==ci["source_commit"]
            and os.environ.get("GITHUB_RUN_ID")==ci["run_id"]
            and os.environ.get("GITHUB_RUN_ATTEMPT")==ci["run_attempt"],"harness source commit/workspace mismatch")
    # Trust only the exact disposable hosted checkout for these invocations;
    # no persistent or wildcard safe.directory configuration.
    def git(*args):
        return subprocess.check_output(["git","-c","safe.directory="+str(ROOT),*args],cwd=ROOT,
               stderr=subprocess.DEVNULL,stdin=subprocess.DEVNULL,timeout=10,text=True).strip()
    require(git("rev-parse","HEAD")==ci["source_commit"] and Path(git("rev-parse","--show-toplevel")).resolve(strict=True)==ROOT,
            "harness source commit/workspace mismatch")

def inputs(commit):
    result=paired.stock_inputs(commit)
    with paired.diagnostic_phase("candidate-build"):
        verifier=module("secureblue_candidate_verify",ROOT/"scripts/verify-secureblue-kernel.py")
        evidence=verifier.verify(CANDIDATE,commit)
        candidate_sha,candidate_size=paired.digest(CANDIDATE/"bzImage",128<<20)
        config_sha,_=paired.digest(CANDIDATE/"KERNEL-CONFIG.txt",2<<20)
        patch_sha,_=paired.digest(CANDIDATE/"SECUREBLUE-PATCH-CHECK.txt",4096)
        manifest_sha,_=paired.digest(CANDIDATE/"SHA256SUMS.txt",4096)
        build_sha,_=paired.digest(CANDIDATE/"KERNEL-BUILD.txt",16384)
        require(evidence["ironcell_source_commit"]==commit and evidence["kernel_release"]==RELEASE
                and evidence["patch_policy"]==PATCH_POLICY and evidence["kernel_sha256"]==candidate_sha
                and int(evidence["kernel_size_bytes"])==candidate_size and evidence["final_config_sha256"]==config_sha
                and evidence["secureblue_patch_check_sha256"]==patch_sha
                and re.fullmatch(r"[0-9a-f]{64}",evidence["secureblue_fragment_sha256"])
                and candidate_sha!=result["stock_kernel"]["sha256"],"verified candidate kernel input mismatch")
        result["secureblue_kernel"]={"sha256":candidate_sha,"bytes":candidate_size,"config_sha256":config_sha,
            "source_commit":commit,"kernel_release":RELEASE,"patch_policy":PATCH_POLICY,
            "secureblue_fragment_sha256":evidence["secureblue_fragment_sha256"],
            "patch_report_sha256":patch_sha,"build_evidence_sha256":build_sha,"manifest_sha256":manifest_sha}
    return result

def validate_trial(sample,mode):
    if mode=="stock":paired.validate_sample(sample,"stock")
    elif mode=="secureblue":paired.validate_sample(sample,"hardened",RELEASE)
    else:raise ValueError("unknown fixed candidate")

def summarize(pairs):
    require(type(pairs) is list and len(pairs)==len(ORDERS),"incomplete fixed Secureblue pairs")
    for i,entry in enumerate(pairs):
        require(type(entry) is dict and set(entry)=={"pair","order",*MODES}
                and type(entry["pair"]) is int and entry["pair"]==i+1 and entry["order"]==list(ORDERS[i]),
                "fixed Secureblue pair order mismatch")
        for mode in MODES:validate_trial(entry[mode],mode)
    metrics=paired.summarize_metrics([(entry["stock"],entry["secureblue"]) for entry in pairs])
    for item in metrics.values():
        item["reference_median"]=item.pop("stock_median")
        item["trial_median"]=item.pop("hardened_median")
        if "stock_median_throughput" in item:
            item["reference_median_throughput"]=item.pop("stock_median_throughput")
            item["trial_median_throughput"]=item.pop("hardened_median_throughput")
    return {"reference_mode":"stock","trial_mode":"secureblue","metrics":metrics}

def validate_report(report,ci,expected):
    require(type(report) is dict and set(report)=={"schema","kind","complete","ci","inputs","host_environment",
                 "instrumented_rootfs","init_binary_sha256","conditions","warmups","pairs","comparison"}
            and type(report["schema"]) is int and report["schema"]==1
            and report["kind"]=="ironcell_secureblue_full_kernel_paired" and report["complete"] is True
            and bench.exact_equal(report["ci"],ci) and bench.exact_equal(report["inputs"],expected)
            and bench.exact_equal(report["conditions"],CONDITIONS),"fixed Secureblue report scope mismatch")
    bench.validate_environment(report["host_environment"])
    root=report["instrumented_rootfs"]
    require(type(root) is dict and set(root)=={"sha256","bytes"} and re.fullmatch(r"[0-9a-f]{64}",root["sha256"])
            and type(root["bytes"]) is int and root["bytes"]==expected["stock_rootfs"]["bytes"]
            and root["sha256"]!=expected["stock_rootfs"]["sha256"]
            and re.fullmatch(r"[0-9a-f]{64}",report["init_binary_sha256"]),"instrumented rootfs evidence mismatch")
    warm=report["warmups"]
    require(type(warm) is dict and set(warm)==set(MODES),"warmup scope mismatch")
    for mode in MODES:validate_trial(warm[mode],mode)
    require(bench.exact_equal(report["comparison"],summarize(report["pairs"])),"computed Secureblue metrics mismatch")
    for mode in MODES:
        require(all(entry[mode]["linux_release"]==warm[mode]["linux_release"] for entry in report["pairs"]),
                "same fixed kernel observed another release")

def run(ci,expected,output):
    require(hosted() and os.geteuid()==0 and Path("/dev/kvm").is_char_device()
            and not Path("/var/lib/ironcell").exists(),"requires disposable hosted manual KVM")
    affinity=sorted(os.sched_getaffinity(0))[:2];require(len(affinity)==2,"requires two available logical CPUs")
    paired.require_running()
    work=Path(tempfile.mkdtemp(prefix="ironcell-kernel-secureblue-paired-",dir="/tmp"))
    preserved=False
    try:
        image,identity,init_sha=paired.prepare(ROOT/"dist/guest/rootfs.ext4",work)
        def trial(mode,block):
            try:
                if mode=="stock":
                    result=paired.run_trial(work,image,identity,"stock",expected["stock_kernel"],affinity)
                else:
                    # Internal helper, exact candidate pin only. No fallback
                    # to the ordinary minimized image or alternate CLI path.
                    result=paired._run_verified_trial(work,image,identity,"hardened",expected["secureblue_kernel"],
                                                     affinity,CANDIDATE/"bzImage",RELEASE)
            except paired.PhaseFailure as error:raise error.attach(mode,block)
            time.sleep(1);return result
        warmups={mode:trial(mode,0) for mode in MODES}
        pairs=[]
        for i,order in enumerate(ORDERS):
            entry={"pair":i+1,"order":list(order)}
            for mode in order:entry[mode]=trial(mode,i+1)
            pairs.append(entry)
        with paired.diagnostic_phase("instrument-hash"):
            require(paired.digest(image,8<<30)==identity,"instrumented base changed")
    except paired.UnreapedVMM:
        preserved=True;raise
    finally:
        if not preserved:shutil.rmtree(work)
    paired.require_running()
    with paired.diagnostic_phase("report-verify"):
        report={"schema":1,"kind":"ironcell_secureblue_full_kernel_paired","complete":True,"ci":ci,
                "inputs":expected,"host_environment":bench.host_environment(),
                "instrumented_rootfs":{"sha256":identity[0],"bytes":identity[1]}, "init_binary_sha256":init_sha,
                "conditions":CONDITIONS,"warmups":warmups,"pairs":pairs,"comparison":summarize(pairs)}
        validate_report(report,ci,expected)
    with paired.diagnostic_phase("report-write"):bench.write_report(output,report)
    print("Completed six fixed stock/Secureblue full-patch pairs; no installed or workload SLO claim")

def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument("command",choices=("run","verify"))
    parser.add_argument("--source-commit",required=True);parser.add_argument("--run-id",required=True)
    parser.add_argument("--run-attempt",required=True);parser.add_argument("--report",required=True,type=Path)
    args=parser.parse_args()
    try:
        with paired.diagnostic_phase("root-source"):
            ci=bench.expected_ci(args.source_commit,args.run_id,args.run_attempt)
            current_source(ci)
        if args.command=="run":
            signal.signal(signal.SIGTERM,paired.cancel);signal.signal(signal.SIGINT,paired.cancel)
        expected=inputs(args.source_commit)
        if args.command=="run":run(ci,expected,args.report)
        else:
            with paired.diagnostic_phase("report-verify"):validate_report(bench.load_report(args.report),ci,expected)
            print("Verified complete exact current-source Secureblue paired report")
    except paired.CompileFailed as error:
        print(f"Secureblue guest-kernel benchmark: phase=instrument-compile cause={error.category}",file=sys.stderr)
        return 1
    except paired.PhaseFailure as error:
        print("Secureblue guest-kernel benchmark:",error.diagnostic(),file=sys.stderr)
        return 1
    except paired.UnreapedVMM:
        print("Secureblue guest-kernel benchmark: phase=trial-teardown cause=owned-child-unreaped",file=sys.stderr)
        return 1
    except (OSError,ValueError,TypeError,KeyError,UnicodeError,RuntimeError,subprocess.SubprocessError):
        print("Secureblue guest-kernel benchmark: fixed input, trial, teardown or report verification failed",file=sys.stderr)
        return 1
    return 0
if __name__=="__main__":raise SystemExit(main())

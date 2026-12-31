#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Closed same-stock-kernel allocator initialization A/B diagnostic."""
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
cpu=module("allocator_cpu_projection",ROOT/"scripts/kvm-secureblue-cpu128-benchmark.py")
paired=cpu.paired;bench=paired.bench
STOCK={"sha256":"e9ddc7a90e57e9b193b8b00c9ab2d4df979f161277db9a912104f2e4c6330cdf","bytes":8929792}
MODES=("stock-default","stock-wipe")
ORDERS=(("stock-default","stock-wipe"),("stock-wipe","stock-default"))*3
CONDITIONS=dict(paired.CONDITIONS,
    scope="same exact stock binary allocator A/B diagnostic, no alternate kernel, guest init, Podman, installed, capacity or SLO; hosted noise uncontrolled",
    treatment="A stock default boot args untouched; B appends exactly init_on_free=1 to identical fixed direct-boot command line; no init_on_alloc or other parameter changed",
    boot_projection="unique exact kernel status row required: heap alloc off in both, heap free off A/on B, stack enum unchanged; known clearing notice separate; HWM at READY and through RESULT required, optional memory layout; no raw serial")

def require(ok,message):
    if not ok:raise ValueError(message)

def hosted():
    return (os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
            and os.environ.get("GITHUB_EVENT_NAME")=="workflow_dispatch"
            and os.environ.get("IRONCELL_KVM_STOCK_INIT_FREE")=="v1")

def current_source(ci):
    workspace=os.environ.get("GITHUB_WORKSPACE","")
    require(hosted() and bool(workspace) and Path(workspace).is_absolute()
            and Path(workspace).resolve(strict=True)==ROOT and ROOT.resolve(strict=True)==ROOT,
            "harness source commit/workspace mismatch")
    require(os.environ.get("GITHUB_SHA")==ci["source_commit"] and os.environ.get("GITHUB_RUN_ID")==ci["run_id"]
            and os.environ.get("GITHUB_RUN_ATTEMPT")==ci["run_attempt"],"harness source commit/workspace mismatch")
    def git(*args):
        return subprocess.check_output(["git","-c","safe.directory="+str(ROOT),*args],cwd=ROOT,
               stderr=subprocess.DEVNULL,stdin=subprocess.DEVNULL,timeout=10,text=True).strip()
    require(git("rev-parse","HEAD")==ci["source_commit"]
            and Path(git("rev-parse","--show-toplevel")).resolve(strict=True)==ROOT,
            "harness source commit/workspace mismatch")

def inputs(commit):
    evidence=paired.stock_inputs(commit)
    require(bench.exact_equal(evidence["stock_kernel"],STOCK),"verified benchmark inputs mismatch")
    return evidence

NOTICE=re.compile(cpu.PREFIX+rb"mem auto-init: clearing system memory may take some time\.\.\.")
AUTO_LABEL=re.compile(cpu.PREFIX+rb"mem auto-init:")
class AllocatorProjection:
    observe_through_result=True
    def __init__(self,mode):
        require(mode in MODES,"invalid fixed stock diagnostic mode")
        self.mode=mode;self.row=None;self.notice=False
        self.memory=cpu.BootProjection()
    def observe(self,line):
        # Only the exact source's status and separately emitted clearing
        # notice are accepted. PAGE_POISONING precedence, KMSAN warning,
        # malformed prefix, contradictory notice or duplicate row fails.
        if not AUTO_LABEL.match(line):
            self.memory.observe(line);return
        require(len(line)<=512,"unexpected allocator status or override")
        match=cpu.AUTO.fullmatch(line)
        if match:
            require(self.row is None,"duplicate allocator status row")
            stack={b"off":"off",b"all(pattern)":"all_pattern",b"all(zero)":"all_zero"}[match[1]]
            self.row={"status":"observed","stack":stack,"heap_alloc":match[2]==b"on","heap_free":match[3]==b"on"}
            require(self.row["heap_alloc"] is False and self.row["heap_free"]==(self.mode=="stock-wipe"),
                    "unexpected allocator status or override")
        elif NOTICE.fullmatch(line):
            require(self.row is not None and self.row["heap_free"] and not self.notice,
                    "unexpected allocator status or override")
            self.notice=True
        else:raise ValueError("unexpected allocator status or override")
    def finish(self,ready_hwm,final_hwm):
        require(self.row is not None,"required allocator status row missing")
        require(type(ready_hwm) is int and 0<ready_hwm<=final_hwm,"allocator READY memory observation unavailable")
        result=self.memory.finish(ready_hwm,final_hwm)
        result["auto_init"]=self.row
        result["clearing_notice_observed"]=self.notice
        return result

def validate_trial(sample,mode):
    require(type(sample) is dict and set(sample)==set(paired.METRICS)|{"linux_release","boot_projection"},
            "invalid allocator sample")
    paired.validate_sample({key:value for key,value in sample.items() if key!="boot_projection"},"stock")
    projection=sample["boot_projection"]
    require(type(projection) is dict and set(projection)=={"auto_init","memory_layout_kib","vmm_hwm_at_ready_bytes",
                 "vmm_hwm_through_result_bytes","clearing_notice_observed"},"invalid closed boot projection")
    cpu.validate_projection({key:value for key,value in projection.items() if key!="clearing_notice_observed"},
                            sample["vmm_hwm_bytes"])
    row=projection["auto_init"]
    require(row["status"]=="observed","required allocator status row missing")
    require(row["heap_alloc"] is False and row["heap_free"]==(mode=="stock-wipe")
            and type(projection["clearing_notice_observed"]) is bool
            and (row["heap_free"] or not projection["clearing_notice_observed"]),"unexpected allocator status or override")
    require(type(projection["vmm_hwm_at_ready_bytes"]) is int and projection["vmm_hwm_at_ready_bytes"]>0,
            "allocator READY memory observation unavailable")

def consistent(samples):
    require(len({sample["linux_release"] for sample in samples})==1
            and len({sample["boot_projection"]["auto_init"]["stack"] for sample in samples})==1,
            "unexpected allocator status or override")

def summarize(pairs):
    require(type(pairs) is list and len(pairs)==len(ORDERS),"incomplete fixed allocator pairs")
    all_samples=[]
    for i,entry in enumerate(pairs):
        require(type(entry) is dict and set(entry)=={"pair","order",*MODES}
                and type(entry["pair"]) is int and entry["pair"]==i+1 and entry["order"]==list(ORDERS[i]),
                "fixed allocator pair order mismatch")
        for mode in MODES:
            validate_trial(entry[mode],mode);all_samples.append(entry[mode])
    consistent(all_samples)
    metrics=paired.summarize_metrics([(entry["stock-default"],entry["stock-wipe"]) for entry in pairs])
    for item in metrics.values():
        item["reference_median"]=item.pop("stock_median")
        item["trial_median"]=item.pop("hardened_median")
        if "stock_median_throughput" in item:
            item["reference_median_throughput"]=item.pop("stock_median_throughput")
            item["trial_median_throughput"]=item.pop("hardened_median_throughput")
    return {"reference_mode":"stock-default","trial_mode":"stock-wipe","metrics":metrics}

def validate_report(report,ci,expected):
    require(type(report) is dict and set(report)=={"schema","kind","complete","ci","inputs","host_environment",
                 "instrumented_rootfs","init_binary_sha256","conditions","warmups","pairs","comparison"}
            and type(report["schema"]) is int and report["schema"]==1 and report["kind"]=="ironcell_stock_allocator_init_on_free_paired"
            and report["complete"] is True and bench.exact_equal(report["ci"],ci) and bench.exact_equal(report["inputs"],expected)
            and bench.exact_equal(report["conditions"],CONDITIONS),"fixed allocator report scope mismatch")
    require(bench.exact_equal(expected["stock_kernel"],STOCK),"verified benchmark inputs mismatch")
    bench.validate_environment(report["host_environment"])
    root=report["instrumented_rootfs"]
    require(type(root) is dict and set(root)=={"sha256","bytes"} and re.fullmatch(r"[0-9a-f]{64}",root["sha256"])
            and type(root["bytes"]) is int and root["bytes"]==expected["stock_rootfs"]["bytes"]
            and root["sha256"]!=expected["stock_rootfs"]["sha256"]
            and re.fullmatch(r"[0-9a-f]{64}",report["init_binary_sha256"]),"instrumented rootfs evidence mismatch")
    warm=report["warmups"]
    require(type(warm) is dict and set(warm)==set(MODES),"warmup scope mismatch")
    for mode in MODES:validate_trial(warm[mode],mode)
    require(bench.exact_equal(report["comparison"],summarize(report["pairs"])),"computed allocator metrics mismatch")
    consistent([warm[mode] for mode in MODES]+[entry[mode] for entry in report["pairs"] for mode in MODES])

def run(ci,expected,output):
    require(hosted() and os.geteuid()==0 and Path("/dev/kvm").is_char_device()
            and not Path("/var/lib/ironcell").exists(),"requires disposable hosted manual KVM")
    affinity=sorted(os.sched_getaffinity(0))[:2];require(len(affinity)==2,"requires two available logical CPUs")
    paired.require_running()
    work=Path(tempfile.mkdtemp(prefix="ironcell-stock-init-free-ab-",dir="/tmp"));preserved=False
    try:
        image,identity,init_sha=paired.prepare(ROOT/"dist/guest/rootfs.ext4",work)
        observed=[]
        def trial(mode,block):
            try:
                result=paired._run_verified_trial(work,image,identity,"stock",expected["stock_kernel"],affinity,
                     ROOT/"dist/guest/vmlinux",boot_projection=AllocatorProjection(mode),stock_init_on_free=(mode=="stock-wipe"))
                with paired.diagnostic_phase("trial-serial"):
                    validate_trial(result,mode);observed.append(result);consistent(observed)
            except paired.PhaseFailure as error:raise error.attach(mode,block)
            time.sleep(1);return result
        warmups={mode:trial(mode,0) for mode in MODES};pairs=[]
        for i,order in enumerate(ORDERS):
            entry={"pair":i+1,"order":list(order)}
            for mode in order:entry[mode]=trial(mode,i+1)
            pairs.append(entry)
        with paired.diagnostic_phase("instrument-hash"):require(paired.digest(image,8<<30)==identity,"instrumented base changed")
    except paired.UnreapedVMM:
        preserved=True;raise
    finally:
        if not preserved:shutil.rmtree(work)
    paired.require_running()
    with paired.diagnostic_phase("report-verify"):
        report={"schema":1,"kind":"ironcell_stock_allocator_init_on_free_paired","complete":True,"ci":ci,
                "inputs":expected,"host_environment":bench.host_environment(),"instrumented_rootfs":{"sha256":identity[0],"bytes":identity[1]},
                "init_binary_sha256":init_sha,"conditions":CONDITIONS,"warmups":warmups,"pairs":pairs,"comparison":summarize(pairs)}
        validate_report(report,ci,expected)
    with paired.diagnostic_phase("report-write"):bench.write_report(output,report)
    print("Completed six exact stock default/init-on-free pairs; allocator-only diagnostic, no installed or workload SLO claim")

def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument("command",choices=("run","verify"))
    parser.add_argument("--source-commit",required=True);parser.add_argument("--run-id",required=True)
    parser.add_argument("--run-attempt",required=True);parser.add_argument("--report",required=True,type=Path)
    args=parser.parse_args()
    try:
        with paired.diagnostic_phase("root-source"):
            ci=bench.expected_ci(args.source_commit,args.run_id,args.run_attempt);current_source(ci)
        if args.command=="run":
            signal.signal(signal.SIGTERM,paired.cancel);signal.signal(signal.SIGINT,paired.cancel)
        expected=inputs(args.source_commit)
        if args.command=="run":run(ci,expected,args.report)
        else:
            with paired.diagnostic_phase("report-verify"):validate_report(bench.load_report(args.report),ci,expected)
            print("Verified exact same-stock allocator A/B report and required observed kernel states")
    except paired.CompileFailed as error:
        print(f"stock allocator benchmark: phase=instrument-compile cause={error.category}",file=sys.stderr);return 1
    except paired.PhaseFailure as error:
        print("stock allocator benchmark:",error.diagnostic(),file=sys.stderr);return 1
    except paired.UnreapedVMM:
        print("stock allocator benchmark: phase=trial-teardown cause=owned-child-unreaped",file=sys.stderr);return 1
    except (OSError,ValueError,TypeError,KeyError,UnicodeError,RuntimeError,subprocess.SubprocessError):
        print("stock allocator benchmark: fixed input, trial, teardown or report verification failed",file=sys.stderr);return 1
    return 0
if __name__=="__main__":raise SystemExit(main())

#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Closed full Secureblue historical vs same-source CPU128 kernel-only pairs."""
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
import zipfile
import zlib

ROOT=Path(__file__).resolve().parents[1]
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
reuse=module("cpu128_fixed_historic",ROOT/"scripts/kvm-fixed-kernel-reuse.py")
paired=reuse.paired;bench=paired.bench
FULL={"source_commit":"1443ca3c612bda49cd2140969463b178948b60ea","run_id":52989458481,"run_attempt":1,
      "artifact_id":18340249678,"zip_bytes":18341999,
      "zip_sha256":"685d9db32411d74e56ef09fc3364031f20e208fd37fd6e77a5711c80ee516c7f",
      "kernel_release":"7.3.11-ironcell-secureblue-full-v1","kernel_bytes":18661888,
      "kernel_sha256":"ebeac7b638d72ec634ba7d42e44cb2520761c57f986620485332a257325ca90b",
      "config_sha256":"fe7a40843aa6ea2a5381d61c693b5d1f6dccb102f4743d5a7239914c3e4d5689",
      "build_evidence_sha256":"9ffda72ff06d8959d24efc0c86760ca559b0ab66f7eb033353057e641000a7d0",
      "manifest_sha256":"e64db604930799e59cd287b0d3a2ac2fdfd04b8ba123f104b91f529f0ec025c7",
      "patch_report_sha256":"c74663cee80bf0c0e0a4b900e8c9f37d9e935e5a1c50950cfa4e034282dce579"}
HISTORICAL_FILES={**reuse.HISTORICAL_FILES,
    "scripts/verify-secureblue-kernel.py":256*1024,
    "scripts/guest-kernel/secureblue-full.fragment":65536,
    "scripts/guest-kernel/verify-secureblue-config.py":256*1024}
REFERENCE=ROOT/"dist/guest-kernel-cpu128-reference"
CANDIDATE=ROOT/"dist/guest-kernel-secureblue-cpu128"
RELEASE="7.3.11-ironcell-secureblue-cpu128-v1"
FULL_PATCH_POLICY="fedora-srpm-plus-secureblue-full-pinned"
PATCH_POLICY="fedora-srpm-plus-secureblue-full-pinned-cpu128-only"
MODES=("full","cpu128")
ORDERS=(("full","cpu128"),("cpu128","full"))*3
CONDITIONS=dict(paired.CONDITIONS,
    scope="full vs CPU128 Secureblue same signed Fedora source, five patches, builder and reviewed config; no stock comparison, guest init, Podman, installed, capacity or SLO; hosted noise uncontrolled",
    candidate_runtime_policy="same fixed boot command line and source defaults; userns restriction compiled but default off; no distribution sysctl profile or ELF xattr marking",
    boot_projection="optional closed kernel boot-memory fields; missing malformed or duplicate field unavailable; host process HWM sampled at READY and through RESULT, not guest working set")

def require(ok,message):
    if not ok:raise ValueError(message)

def hosted():
    return (os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
            and os.environ.get("GITHUB_EVENT_NAME")=="workflow_dispatch"
            and os.environ.get("IRONCELL_KVM_CPU128_PERFORMANCE")=="v1")

def git(*args):
    return ["git","-c","safe.directory="+str(ROOT),*args]

def git_output(*args,as_text=True):
    return subprocess.check_output(git(*args),cwd=ROOT,text=as_text,timeout=10,
                                   stdin=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

def current_source(ci):
    workspace=os.environ.get("GITHUB_WORKSPACE","")
    require(hosted() and bool(workspace) and Path(workspace).is_absolute()
            and Path(workspace).resolve(strict=True)==ROOT and ROOT.resolve(strict=True)==ROOT,
            "harness source commit/workspace mismatch")
    require(os.environ.get("GITHUB_SHA")==ci["source_commit"] and os.environ.get("GITHUB_RUN_ID")==ci["run_id"]
            and os.environ.get("GITHUB_RUN_ATTEMPT")==ci["run_attempt"],"harness source commit/workspace mismatch")
    require(git_output("rev-parse","HEAD").strip()==ci["source_commit"]
            and Path(git_output("rev-parse","--show-toplevel").strip()).resolve(strict=True)==ROOT,
            "harness source commit/workspace mismatch")

def historical_verifier(directory):
    commit=FULL["source_commit"]
    require(git_output("rev-parse",commit+"^{commit}").strip()==commit
            and subprocess.run(git("merge-base","--is-ancestor",commit,"HEAD"),cwd=ROOT,
                 stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10).returncode==0,
            "historical source is not an exact ancestor")
    directory.mkdir()
    for name,limit in HISTORICAL_FILES.items():
        raw=git_output("show",f"{commit}:{name}",as_text=False)
        require(0<len(raw)<=limit,"historical verifier source exceeds bound")
        path=directory/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    verifier=module("fixed_full_secureblue_historic",directory/"scripts/verify-secureblue-kernel.py")
    require(verifier.PINS["kernel_release"]==FULL["kernel_release"],"historical release pin mismatch")
    return verifier

def verify_full(raw,work):
    directory=work/"full"
    reuse.extract_archive(raw,FULL,directory)
    verifier=historical_verifier(work/"full-source")
    evidence=verifier.verify(directory,FULL["source_commit"])
    require(evidence["ironcell_source_commit"]==FULL["source_commit"] and evidence["kernel_release"]==FULL["kernel_release"]
            and evidence["kernel_sha256"]==FULL["kernel_sha256"] and int(evidence["kernel_size_bytes"])==FULL["kernel_bytes"]
            and evidence["final_config_sha256"]==FULL["config_sha256"]
            and evidence["secureblue_patch_check_sha256"]==FULL["patch_report_sha256"]
            and verifier.base.digest(directory/"KERNEL-BUILD.txt",16384)==FULL["build_evidence_sha256"]
            and verifier.base.digest(directory/"SHA256SUMS.txt",4096)==FULL["manifest_sha256"],
            "historical binary/config evidence mismatch")
    return directory,evidence

def local_full(work):
    require(REFERENCE.is_dir() and not REFERENCE.is_symlink() and
            {p.name for p in REFERENCE.iterdir()}=={"full.zip"},"fixed historical archive set unavailable")
    return verify_full(reuse.read_archive(REFERENCE/"full.zip",FULL),work)

def download_full(token):
    # Keep only actions:read token in memory and remove environment before any
    # historical Git or verifier child. Never forward bearer to storage.
    require(bool(token) and hosted(),"requires exclusive hosted fixed historical reuse")
    require(not REFERENCE.exists() and not REFERENCE.is_symlink(),"fixed archive output already exists")
    REFERENCE.parent.mkdir(exist_ok=True)
    require(REFERENCE.parent.is_dir() and not REFERENCE.parent.is_symlink(),"invalid fixed archive parent")
    with tempfile.TemporaryDirectory(prefix="ironcell-cpu128-full-",dir=REFERENCE.parent) as temp:
        work=Path(temp);output=work/"archives";output.mkdir(mode=0o700)
        raw=reuse.download_zip(FULL,token,secureblue_full=True)
        verify_full(raw,work)
        fd=os.open(output/"full.zip",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb") as stream:stream.write(raw)
        output.rename(REFERENCE)
    print("Verified exactly one historical full Secureblue artifact; no rebuild of reference")

def inputs(commit,full_dir,full_evidence):
    result=paired.stock_inputs(commit)
    with paired.diagnostic_phase("candidate-build"):
        verifier=module("cpu128_candidate_verify",ROOT/"scripts/verify-secureblue-cpu128-kernel.py")
        evidence=verifier.verify(CANDIDATE,commit)
        candidate_sha,candidate_size=paired.digest(CANDIDATE/"bzImage",128<<20)
        config_sha,_=paired.digest(CANDIDATE/"KERNEL-CONFIG.txt",2<<20)
        patch_sha,_=paired.digest(CANDIDATE/"SECUREBLUE-PATCH-CHECK.txt",4096)
        manifest_sha,_=paired.digest(CANDIDATE/"SHA256SUMS.txt",4096)
        build_sha,_=paired.digest(CANDIDATE/"KERNEL-BUILD.txt",16384)
        require(evidence["ironcell_source_commit"]==commit and evidence["kernel_release"]==RELEASE
                and evidence["patch_policy"]==PATCH_POLICY and evidence["kernel_sha256"]==candidate_sha
                and int(evidence["kernel_size_bytes"])==candidate_size and evidence["final_config_sha256"]==config_sha
                and evidence["secureblue_patch_check_sha256"]==patch_sha==FULL["patch_report_sha256"]
                and candidate_sha!=FULL["kernel_sha256"] and candidate_sha!=result["stock_kernel"]["sha256"],
                "verified candidate kernel input mismatch")
        # Every field of the historical verifier's exact evidence schema
        # must agree except these explicitly per-build identity dimensions.
        changed={"ironcell_source_commit","kernel_release","kernel_sha256","kernel_size_bytes","final_config_sha256","patch_policy"}
        require(full_evidence["patch_policy"]==FULL_PATCH_POLICY,"unexpected historical full patch policy")
        require(all(evidence.get(key)==value for key,value in full_evidence.items() if key not in changed),
                "candidate source, toolchain or patch evidence differs from historical full")
        difference=module("cpu128_resolved_diff",ROOT/"scripts/guest-kernel/verify-secureblue-cpu128-diff.py")
        full_config=bench.read_bounded(full_dir/"KERNEL-CONFIG.txt",2<<20)
        rebuilt_full=bench.read_bounded(CANDIDATE/"FULL-BASELINE-CONFIG.txt",2<<20)
        require(rebuilt_full==full_config and reuse.sha(rebuilt_full)==FULL["config_sha256"],
                "candidate rebuilt baseline differs bytewise from historical full")
        diff_report=bench.read_bounded(CANDIDATE/"CPU128-CONFIG-DIFF.txt",4096)
        diff_sha=reuse.sha(diff_report)
        cpu_config=bench.read_bounded(CANDIDATE/"KERNEL-CONFIG.txt",2<<20)
        changes=difference.verify(full_config,cpu_config)
        require(changes and type(changes) is dict and difference.render(changes)==diff_report
                and evidence["full_baseline_config_sha256"]==reuse.sha(rebuilt_full)
                and evidence["cpu128_config_diff_sha256"]==diff_sha
                and re.fullmatch(r"[0-9a-f]{64}",evidence["cpu128_fragment_sha256"]),
                "invalid exact verified configuration difference")
        config_changes={key:list(value) for key,value in sorted(changes.items())}
        result["full_kernel"]=FULL
        result["cpu128_kernel"]={"sha256":candidate_sha,"bytes":candidate_size,"config_sha256":config_sha,
            "source_commit":commit,"kernel_release":RELEASE,"patch_policy":PATCH_POLICY,
            "patch_report_sha256":patch_sha,"build_evidence_sha256":build_sha,"manifest_sha256":manifest_sha,
            "baseline_config_sha256":reuse.sha(rebuilt_full),"resolved_diff_sha256":diff_sha,
            "cpu128_fragment_sha256":evidence["cpu128_fragment_sha256"],
            "resolved_config_changes":config_changes}
    return result

# Exact, optional, bounded scalar prefix from pinned Linux 7.3.11. No raw
# serial line is retained or printed. Duplicate or malformed -> unavailable.
PREFIX=rb"(?:\[\s*[0-9]{1,8}\.[0-9]{1,9}\]\s*)?"
AUTO=re.compile(PREFIX+rb"mem auto-init: stack:(off|all\(pattern\)|all\(zero\)), heap alloc:(on|off), heap free:(on|off)")
MEMORY=re.compile(PREFIX+rb"Memory: ([0-9]{1,7})K/([0-9]{1,7})K available \(([0-9]{1,7})K kernel code, ([0-9]{1,7})K rwdata, ([0-9]{1,7})K rodata, ([0-9]{1,7})K init, ([0-9]{1,7})K bss, ([0-9]{1,7})K reserved, ([0-9]{1,7})K cma-reserved\)")
MEM_FIELDS=("available","total","code","rwdata","rodata","init","bss","reserved","cma_reserved")
class BootProjection:
    def __init__(self):
        self.seen={"auto_init":0,"memory_layout_kib":0}
        self.values={}
    def observe(self,line):
        for key,label,pattern in (("auto_init",b"mem auto-init:",AUTO),("memory_layout_kib",b"Memory:",MEMORY)):
            if not re.match(PREFIX+re.escape(label),line):continue
            self.seen[key]+=1;self.values.pop(key,None)
            match=pattern.fullmatch(line) if len(line)<=512 else None
            if self.seen[key]!=1 or not match:continue
            if key=="auto_init":
                stack={b"off":"off",b"all(pattern)":"all_pattern",b"all(zero)":"all_zero"}[match[1]]
                self.values[key]={"status":"observed","stack":stack,"heap_alloc":match[2]==b"on","heap_free":match[3]==b"on"}
            else:
                numbers=[int(value) for value in match.groups()]
                if 0<numbers[1]<=1<<20 and all(0<=value<=numbers[1] for value in numbers):
                    self.values[key]={"status":"observed",**dict(zip(MEM_FIELDS,numbers))}
    def finish(self,ready_hwm,final_hwm):
        return {key:self.values.get(key,{"status":"unavailable"}) for key in self.seen}|{
            "vmm_hwm_at_ready_bytes":ready_hwm if type(ready_hwm) is int and ready_hwm>0 else None,
            "vmm_hwm_through_result_bytes":final_hwm}

def validate_projection(projection,hwm):
    require(type(projection) is dict and set(projection)=={"auto_init","memory_layout_kib","vmm_hwm_at_ready_bytes","vmm_hwm_through_result_bytes"},"invalid closed boot projection")
    a=projection["auto_init"];m=projection["memory_layout_kib"]
    require(type(a) is dict and (a=={"status":"unavailable"} or set(a)=={"status","stack","heap_alloc","heap_free"}
            and a["status"]=="observed" and a["stack"] in ("off","all_pattern","all_zero")
            and type(a["heap_alloc"]) is bool and type(a["heap_free"]) is bool),"invalid auto-init scalar")
    require(type(m) is dict and (m=={"status":"unavailable"} or set(m)=={"status",*MEM_FIELDS}
            and m["status"]=="observed" and type(m["total"]) is int and 0<m["total"]<=1<<20
            and all(type(m[key]) is int and 0<=m[key]<=m["total"] for key in MEM_FIELDS)),"invalid memory-layout scalar")
    ready=projection["vmm_hwm_at_ready_bytes"]
    require((ready is None or type(ready) is int and 0<ready<=hwm) and type(projection["vmm_hwm_through_result_bytes"]) is int
            and projection["vmm_hwm_through_result_bytes"]==hwm,"invalid VMM memory scalar")

def validate_trial(sample,mode):
    require(type(sample) is dict and set(sample)==set(paired.METRICS)|{"linux_release","boot_projection"},"invalid CPU128 sample")
    exact=FULL["kernel_release"] if mode=="full" else RELEASE
    paired.validate_sample({key:value for key,value in sample.items() if key!="boot_projection"},"hardened",exact)
    validate_projection(sample["boot_projection"],sample["vmm_hwm_bytes"])

def summarize(pairs):
    require(type(pairs) is list and len(pairs)==len(ORDERS),"incomplete fixed CPU128 pairs")
    for i,entry in enumerate(pairs):
        require(type(entry) is dict and set(entry)=={"pair","order",*MODES}
                and type(entry["pair"]) is int and entry["pair"]==i+1 and entry["order"]==list(ORDERS[i]),
                "fixed CPU128 pair order mismatch")
        for mode in MODES:validate_trial(entry[mode],mode)
    metrics=paired.summarize_metrics([(entry["full"],entry["cpu128"]) for entry in pairs])
    for item in metrics.values():
        item["reference_median"]=item.pop("stock_median")
        item["trial_median"]=item.pop("hardened_median")
        if "stock_median_throughput" in item:
            item["reference_median_throughput"]=item.pop("stock_median_throughput")
            item["trial_median_throughput"]=item.pop("hardened_median_throughput")
    return {"reference_mode":"full","trial_mode":"cpu128","metrics":metrics}

def validate_report(report,ci,expected):
    require(type(report) is dict and set(report)=={"schema","kind","complete","ci","inputs","host_environment",
                 "instrumented_rootfs","init_binary_sha256","conditions","warmups","pairs","comparison"}
            and type(report["schema"]) is int and report["schema"]==1 and report["kind"]=="ironcell_secureblue_cpu128_paired"
            and report["complete"] is True and bench.exact_equal(report["ci"],ci) and bench.exact_equal(report["inputs"],expected)
            and bench.exact_equal(report["conditions"],CONDITIONS),"fixed CPU128 report scope mismatch")
    bench.validate_environment(report["host_environment"])
    root=report["instrumented_rootfs"]
    require(type(root) is dict and set(root)=={"sha256","bytes"} and re.fullmatch(r"[0-9a-f]{64}",root["sha256"])
            and type(root["bytes"]) is int and root["bytes"]==expected["stock_rootfs"]["bytes"]
            and root["sha256"]!=expected["stock_rootfs"]["sha256"]
            and re.fullmatch(r"[0-9a-f]{64}",report["init_binary_sha256"]),"instrumented rootfs evidence mismatch")
    warm=report["warmups"]
    require(type(warm) is dict and set(warm)==set(MODES),"warmup scope mismatch")
    for mode in MODES:validate_trial(warm[mode],mode)
    require(bench.exact_equal(report["comparison"],summarize(report["pairs"])),"computed CPU128 metrics mismatch")

def run(ci,expected,full_dir,output):
    require(hosted() and os.geteuid()==0 and Path("/dev/kvm").is_char_device()
            and not Path("/var/lib/ironcell").exists(),"requires disposable hosted manual KVM")
    affinity=sorted(os.sched_getaffinity(0))[:2];require(len(affinity)==2,"requires two available logical CPUs")
    paired.require_running()
    work=Path(tempfile.mkdtemp(prefix="ironcell-kernel-cpu128-paired-",dir="/tmp"))
    preserved=False
    try:
        image,identity,init_sha=paired.prepare(ROOT/"dist/guest/rootfs.ext4",work)
        def trial(mode,block):
            try:
                if mode=="full":
                    pin={"sha256":FULL["kernel_sha256"],"bytes":FULL["kernel_bytes"]}
                    result=paired._run_verified_trial(work,image,identity,"hardened",pin,affinity,full_dir/"bzImage",
                                                      FULL["kernel_release"],BootProjection())
                else:
                    result=paired._run_verified_trial(work,image,identity,"hardened",expected["cpu128_kernel"],affinity,
                                                     CANDIDATE/"bzImage",RELEASE,BootProjection())
            except paired.PhaseFailure as error:raise error.attach(mode,block)
            time.sleep(1);return result
        warmups={mode:trial(mode,0) for mode in MODES}
        pairs=[]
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
        report={"schema":1,"kind":"ironcell_secureblue_cpu128_paired","complete":True,"ci":ci,
                "inputs":expected,"host_environment":bench.host_environment(),"instrumented_rootfs":{"sha256":identity[0],"bytes":identity[1]},
                "init_binary_sha256":init_sha,"conditions":CONDITIONS,"warmups":warmups,"pairs":pairs,"comparison":summarize(pairs)}
        validate_report(report,ci,expected)
    with paired.diagnostic_phase("report-write"):bench.write_report(output,report)
    print("Completed six exact full Secureblue/CPU128 pairs; no installed or workload SLO claim")

def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    sub=parser.add_subparsers(dest="command",required=True)
    for command in ("download-full","run","verify"):
        s=sub.add_parser(command,allow_abbrev=False);s.add_argument("--source-commit",required=True)
        s.add_argument("--run-id",required=True);s.add_argument("--run-attempt",required=True)
        if command!="download-full":s.add_argument("--report",required=True,type=Path)
    args=parser.parse_args()
    try:
        # A download token may only be used by download_full; remove it from
        # current-source Git children first and keep in process memory.
        if args.command=="download-full":
            token=os.environ.pop("GITHUB_TOKEN","")
        with paired.diagnostic_phase("root-source"):
            ci=bench.expected_ci(args.source_commit,args.run_id,args.run_attempt);current_source(ci)
        if args.command=="download-full":
            with paired.diagnostic_phase("archive-verification"):download_full(token)
        else:
            if args.command=="run":
                signal.signal(signal.SIGTERM,paired.cancel);signal.signal(signal.SIGINT,paired.cancel)
            work=Path(tempfile.mkdtemp(prefix="ironcell-cpu128-fixed-full-",dir="/tmp"));preserved=False
            try:
                with paired.diagnostic_phase("archive-verification"):full_dir,evidence=local_full(work)
                expected=inputs(args.source_commit,full_dir,evidence)
                if args.command=="run":run(ci,expected,full_dir,args.report)
                else:
                    with paired.diagnostic_phase("report-verify"):validate_report(bench.load_report(args.report),ci,expected)
                    print("Verified exact historic full, current CPU128 config diff and paired report")
            except paired.UnreapedVMM:
                preserved=True;raise
            finally:
                if not preserved:shutil.rmtree(work)
    except paired.CompileFailed as error:
        print(f"CPU128 kernel benchmark: phase=instrument-compile cause={error.category}",file=sys.stderr);return 1
    except paired.PhaseFailure as error:
        print("CPU128 kernel benchmark:",error.diagnostic(),file=sys.stderr);return 1
    except paired.UnreapedVMM:
        print("CPU128 kernel benchmark: phase=trial-teardown cause=owned-child-unreaped",file=sys.stderr);return 1
    except (OSError,ValueError,TypeError,KeyError,UnicodeError,RuntimeError,subprocess.SubprocessError,zipfile.BadZipFile,zlib.error):
        print("CPU128 kernel benchmark: fixed input, trial, teardown or report verification failed",file=sys.stderr);return 1
    return 0
if __name__=="__main__":raise SystemExit(main())

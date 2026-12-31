#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Explicit fixed historical broad/min kernel experiment; never a production pin override."""
import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

ROOT=Path(__file__).resolve().parents[1]
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
paired=module("fixed_reuse_paired",ROOT/"scripts/kvm-paired-kernel-benchmark.py")
bench=paired.bench
PINNED={
    "broad":{"source_commit":"138d935e8788c36d5009c33e8dea85849d667711","run_id":52970594058,"run_attempt":1,
             "artifact_id":18335831660,"zip_bytes":63549704,
             "zip_sha256":"ec2a217d70197a49f28af22f0652898a2c3762500ac4dc51eb1f9dd08964c829",
             "kernel_release":"7.3.11-ironcell-hardened-v1","kernel_bytes":64471552,
             "kernel_sha256":"53731586af57502b8b855894d4d41df864ebb4e125d289beb0facad69832330f",
             "config_sha256":"e08788e166a3d1187171d26a431b7db479edf02fe8d53addbdd9121b07222103"},
    "min":{"source_commit":"3fcbea98b5cb5c94f53e7832c081f2b8223795e8","run_id":52977484571,"run_attempt":1,
           "artifact_id":18335965769,"zip_bytes":18333642,
           "zip_sha256":"07e9fc2dbf23945b9cf82496840d5e92babf723bd9545b6fc0b3154229e6d5ab",
           "kernel_release":"7.3.11-ironcell-hardened-min-v1","kernel_bytes":18657792,
           "kernel_sha256":"1d288b4b374941e1519f7ff6ecf049a439fdbb56bbe97de7549d2cb519136f70",
           "config_sha256":"f7eff6bff5af39924e04933000cb659f145bfba911740b2782b4d074c88c4b8f"},
}
API="https://api.github.com/repos/Dantiox/ironcell/actions/"
ARCHIVES=ROOT/"dist/guest-kernel-reuse"
HISTORICAL_FILES={
    "scripts/verify-hardened-kernel.py":256*1024,
    "scripts/guest-kernel/source-pins.json":16384,
    "scripts/guest-kernel/secureblue-reference-patches.json":16384,
    "scripts/guest-kernel/ironcell.fragment":65536,
    "scripts/guest-kernel/verify-config.py":256*1024,
}
ARTIFACT_LIMITS={"bzImage":128<<20,"KERNEL-BUILD.txt":16384,"KERNEL-CONFIG.txt":2<<20,
                 "KERNEL-BUILDER-RPMS.txt":2<<20,"SECUREBLUE-PATCH-CHECK.txt":4096,"SHA256SUMS.txt":4096}
ORDERS=(("stock","broad","min"),("broad","min","stock"),("min","stock","broad"),
        ("stock","min","broad"),("min","broad","stock"),("broad","stock","min"))
WARMUP=("stock","broad","min")
MIN_ORDERS=(("stock","min"),("min","stock"))*3
MIN_WARMUP=("stock","min")
CONDITIONS=dict(paired.CONDITIONS,
    protocol="one warmup per kernel excluded; six blocks of all six stock/broad/min orders, one VMM at a time; fixed one-second rest; no host cache/sysctl/clock changes",
    scope="fixed historic artifact direct-boot microbenchmark; both held candidates, not general KVM acceptance, Podman, installed, overlay, capacity or SLO; hosted noise uncontrolled")

MIN_CONDITIONS=dict(paired.CONDITIONS,
    protocol="one warmup per kernel excluded; six alternating stock/min AB/BA pairs, one VMM at a time; fixed one-second rest; no host cache/sysctl/clock changes",
    scope="fixed historic min-only direct-boot microbenchmark; held min candidate, not general KVM acceptance, Podman, installed, overlay, capacity or SLO; hosted noise uncontrolled")

def require(ok,message):
    if not ok:raise ValueError(message)

def hosted():
    return (os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
            and os.environ.get("GITHUB_EVENT_NAME")=="workflow_dispatch" and os.environ.get("IRONCELL_KVM_FIXED_REUSE")=="v1")

def sha(data):return hashlib.sha256(data).hexdigest()

def validate_pins():
    require(set(PINNED)=={"broad","min"},"unexpected fixed reuse modes")
    for mode,pin in PINNED.items():
        require(re.fullmatch(r"[0-9a-f]{40}",pin["source_commit"])
                and all(re.fullmatch(r"[0-9a-f]{64}",pin[k]) for k in ("zip_sha256","kernel_sha256","config_sha256"))
                and type(pin["run_id"]) is int and pin["run_id"]>0 and pin["run_attempt"]==1
                and type(pin["artifact_id"]) is int and pin["artifact_id"]>0
                and 0<pin["zip_bytes"]<=128<<20 and 0<pin["kernel_bytes"]<=128<<20,
                "invalid fixed reuse pin")
    require(PINNED["broad"]["kernel_release"]=="7.3.11-ironcell-hardened-v1"
            and PINNED["min"]["kernel_release"]=="7.3.11-ironcell-hardened-min-v1"
            and PINNED["broad"]["kernel_sha256"]!=PINNED["min"]["kernel_sha256"],"fixed kernels not distinct")

def git_command(*args):
    # The disposable runner's checkout belongs to the runner user; sudo's
    # SUDO_UID usually handles Git ownership, but do not depend on it.
    # Root trusts only this canonical checkout, for this command alone.
    if os.geteuid()==0:
        require(hosted(),"root Git requires hosted manual fixed reuse")
        workspace=os.environ.get("GITHUB_WORKSPACE","")
        require(bool(workspace) and Path(workspace).is_absolute()
                and Path(workspace).resolve(strict=True)==ROOT
                and ROOT.is_dir() and ROOT.resolve(strict=True)==ROOT,
                "root Git workspace mismatch")
        return ["git","-c","safe.directory="+str(ROOT),*args]
    return ["git",*args]

def current_source(commit):
    require(re.fullmatch(r"[0-9a-f]{40}",commit) is not None,"invalid harness commit")
    if os.geteuid()==0:
        require(os.environ.get("GITHUB_SHA","")==commit,"root Git source commit mismatch")
    head=subprocess.check_output(git_command("rev-parse","HEAD"),cwd=ROOT,text=True,timeout=10,stderr=subprocess.DEVNULL).strip()
    top=subprocess.check_output(git_command("rev-parse","--show-toplevel"),cwd=ROOT,text=True,timeout=10,stderr=subprocess.DEVNULL).strip()
    require(head==commit and Path(top).resolve(strict=True)==ROOT,"harness source commit/workspace mismatch")

def historical_verifier(pin,directory):
    commit=pin["source_commit"]
    resolved=subprocess.check_output(git_command("rev-parse",commit+"^{commit}"),cwd=ROOT,text=True,timeout=10,stderr=subprocess.DEVNULL).strip()
    require(resolved==commit and subprocess.run(git_command("merge-base","--is-ancestor",commit,"HEAD"),cwd=ROOT,
            stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10).returncode==0,
            "historical source is not an exact ancestor")
    directory.mkdir()
    for name,limit in HISTORICAL_FILES.items():
        raw=subprocess.check_output(git_command("show",f"{commit}:{name}"),cwd=ROOT,timeout=10,stderr=subprocess.DEVNULL)
        require(0<len(raw)<=limit,"historical verifier source exceeds bound")
        path=directory/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    verifier=module("fixed_historic_"+commit[:12],directory/"scripts/verify-hardened-kernel.py")
    require(verifier.PINS["kernel_release"]==pin["kernel_release"],"historical release pin mismatch")
    return verifier

def extract_archive(raw,pin,directory):
    require(len(raw)==pin["zip_bytes"] and sha(raw)==pin["zip_sha256"],"historical ZIP digest mismatch")
    directory.mkdir()
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        require(set(archive.namelist())==set(ARTIFACT_LIMITS) and len(archive.infolist())==len(ARTIFACT_LIMITS),
                "historical archive contents mismatch")
        for info in archive.infolist():
            require(not info.is_dir() and not stat.S_ISLNK((info.external_attr>>16)&0xffff)
                    and 0<info.file_size<=ARTIFACT_LIMITS[info.filename],"invalid historical archive member")
            if info.filename=="bzImage":require(info.file_size==pin["kernel_bytes"],"historical kernel size mismatch")
            data=archive.read(info)
            require(len(data)==info.file_size,"historical archive member truncated")
            (directory/info.filename).write_bytes(data)

def verify_archive(raw,mode,work):
    pin=PINNED[mode]
    destination=work/mode
    extract_archive(raw,pin,destination)
    verifier=historical_verifier(pin,work/(mode+"-source"))
    evidence=verifier.verify(destination,pin["source_commit"])
    require(evidence["ironcell_source_commit"]==pin["source_commit"] and evidence["kernel_release"]==pin["kernel_release"]
            and evidence["kernel_sha256"]==pin["kernel_sha256"] and int(evidence["kernel_size_bytes"])==pin["kernel_bytes"]
            and evidence["final_config_sha256"]==pin["config_sha256"],"historical binary/config evidence mismatch")
    return destination/"bzImage"

def read_archive(path,pin):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as stream:
        info=os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size==pin["zip_bytes"],"historical ZIP file size mismatch")
        raw=stream.read(pin["zip_bytes"]+1)
    require(len(raw)==pin["zip_bytes"],"historical ZIP changed")
    return raw

def experiment_pins(min_only):
    return {"min":PINNED["min"]} if min_only else PINNED

def local_archives(work,min_only=False):
    pins=experiment_pins(min_only)
    require(ARCHIVES.is_dir() and not ARCHIVES.is_symlink() and
            {p.name for p in ARCHIVES.iterdir()}=={mode+".zip" for mode in pins},"fixed historical archive set unavailable")
    return {mode:verify_archive(read_archive(ARCHIVES/(mode+".zip"),pin),mode,work)
            for mode,pin in pins.items()}

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None

def download_zip(pin,token,secureblue_full=False):
    if secureblue_full:
        require(pin.get("artifact_id")==18340249678 and pin.get("run_id")==52989458481
                and pin.get("source_commit")=="1443ca3c612bda49cd2140969463b178948b60ea",
                "unexpected fixed historical Secureblue artifact")
    job_name="kernel-secureblue-build" if secureblue_full else "kernel-build"
    step_name="Build exact verified full Secureblue guest kernel once" if secureblue_full else "Build exact verified hardened guest kernel once"
    artifact_name="guest-secureblue-kernel-build-attempt-1" if secureblue_full else "guest-hardened-kernel-build-attempt-1"
    headers={"Authorization":"Bearer "+token,"Accept":"application/vnd.github+json",
             "X-GitHub-Api-Version":"2022-11-28","User-Agent":"ironcell-fixed-kernel-reuse"}
    opener=urllib.request.build_opener(NoRedirect())
    def get(path):
        with opener.open(urllib.request.Request(API+path,headers=headers),timeout=20) as response:
            raw=response.read(2*1024*1024+1)
            require(len(raw)<=2*1024*1024,"artifact metadata exceeds bound")
            return json.loads(raw)
    run=get("runs/"+str(pin["run_id"]))
    require(run["id"]==pin["run_id"] and run["head_sha"]==pin["source_commit"]
            and run["run_attempt"]==pin["run_attempt"] and run["event"]=="workflow_dispatch"
            and run["head_branch"]=="feat/ironcell-roadmap","historical run identity mismatch")
    jobs=get("runs/"+str(pin["run_id"])+"/jobs?per_page=100")
    builds=[j for j in jobs["jobs"] if j["name"]==job_name and j["conclusion"]=="success"]
    require(len(builds)==1 and any(step["name"]==step_name
            and step["conclusion"]=="success" for step in builds[0]["steps"]),"historical build job not verified")
    artifact=get("artifacts/"+str(pin["artifact_id"]))
    require(artifact["id"]==pin["artifact_id"] and artifact["name"]==artifact_name
            and not artifact["expired"] and artifact["size_in_bytes"]==pin["zip_bytes"]
            and artifact["digest"]=="sha256:"+pin["zip_sha256"]
            and artifact["workflow_run"]["id"]==pin["run_id"]
            and artifact["workflow_run"]["head_sha"]==pin["source_commit"],"historical artifact metadata mismatch")
    try:
        opener.open(urllib.request.Request(API+"artifacts/"+str(pin["artifact_id"])+"/zip",headers=headers),timeout=20)
        raise ValueError("expected historical archive redirect")
    except urllib.error.HTTPError as error:
        try:
            require(error.code in (301,302,303,307,308),"historical archive download denied")
            location=error.headers["Location"]
        finally:error.close()
    target=urllib.parse.urlsplit(location)
    require(target.scheme=="https" and target.hostname and not target.username and not target.password,
            "invalid historical artifact storage redirect")
    # Never send the repository bearer to signed storage. No redirects from
    # storage, no raw URL output, no caller-selected ref or artifact ID.
    with opener.open(urllib.request.Request(location,headers={"User-Agent":"ironcell-fixed-kernel-reuse"}),timeout=90) as response:
        raw=response.read(pin["zip_bytes"]+1)
    require(len(raw)==pin["zip_bytes"] and sha(raw)==pin["zip_sha256"],"historical ZIP digest mismatch")
    return raw

def download(min_only=False):
    require(hosted(),"requires exclusive hosted manual fixed reuse")
    # Keep the read token only in this process; historical verifiers/git
    # children and later benchmark steps do not inherit it.
    token=os.environ.pop("GITHUB_TOKEN","")
    require(bool(token),"repository artifact read authorization unavailable")
    current_source(os.environ.get("GITHUB_SHA",""))
    require(not ARCHIVES.exists() and not ARCHIVES.is_symlink(),"fixed archive output already exists")
    ARCHIVES.parent.mkdir(exist_ok=True)
    require(ARCHIVES.parent.is_dir() and not ARCHIVES.parent.is_symlink(),"invalid fixed archive parent")
    with tempfile.TemporaryDirectory(prefix="ironcell-fixed-reuse-",dir=ARCHIVES.parent) as temp:
        work=Path(temp);output=work/"archives";output.mkdir(mode=0o700)
        for mode,pin in experiment_pins(min_only).items():
            raw=download_zip(pin,token)
            verify_archive(raw,mode,work)
            path=output/(mode+".zip")
            fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,"wb") as stream:stream.write(raw)
        output.rename(ARCHIVES)
    print("Verified exact historical min kernel ZIP and source-specific config; no kernel build" if min_only else "Verified both exact historical kernel ZIPs and source-specific configs; no kernel build")

def validate_trial(sample,mode):
    if mode=="stock":paired.validate_sample(sample,"stock")
    else:paired.validate_sample(sample,"hardened",PINNED[mode]["kernel_release"])

def summarize(blocks,min_only=False):
    orders=MIN_ORDERS if min_only else ORDERS
    modes=MIN_WARMUP if min_only else WARMUP
    require(type(blocks) is list and len(blocks)==len(orders),"incomplete fixed triple repetitions")
    for i,block in enumerate(blocks):
        require(type(block) is dict and set(block)=={"block","order",*modes}
                and type(block["block"]) is int and block["block"]==i+1 and block["order"]==list(orders[i]),
                "fixed triple order mismatch")
        for mode in modes:validate_trial(block[mode],mode)
    result={}
    comparisons=(("min_vs_stock","stock","min"),) if min_only else (("broad_vs_stock","stock","broad"),("min_vs_stock","stock","min"),("min_vs_broad","broad","min"))
    for name,a,b in comparisons:
        values=paired.summarize_metrics([(block[a],block[b]) for block in blocks])
        for item in values.values():
            item["reference_median"]=item.pop("stock_median")
            item["trial_median"]=item.pop("hardened_median")
            if "stock_median_throughput" in item:
                item["reference_median_throughput"]=item.pop("stock_median_throughput")
                item["trial_median_throughput"]=item.pop("hardened_median_throughput")
        result[name]={"reference_mode":a,"trial_mode":b,"metrics":values}
    return result

def validate_report(report,ci,expected,min_only=False):
    modes=MIN_WARMUP if min_only else WARMUP
    kind="ironcell_fixed_historical_kernel_min_pair" if min_only else "ironcell_fixed_historical_kernel_triple"
    conditions=MIN_CONDITIONS if min_only else CONDITIONS
    require(type(report) is dict and set(report)=={"schema","kind","complete","ci","inputs","historical_artifacts","host_environment",
                "instrumented_rootfs","init_binary_sha256","conditions","warmups","blocks","metrics"}
            and type(report["schema"]) is int and report["schema"]==1
            and report["kind"]==kind and report["complete"] is True
            and bench.exact_equal(report["ci"],ci) and bench.exact_equal(report["inputs"],expected)
            and bench.exact_equal(report["historical_artifacts"],experiment_pins(min_only))
            and bench.exact_equal(report["conditions"],conditions),"fixed triple report scope mismatch")
    bench.validate_environment(report["host_environment"])
    root=report["instrumented_rootfs"]
    require(type(root) is dict and set(root)=={"sha256","bytes"} and re.fullmatch(r"[0-9a-f]{64}",root["sha256"])
            and type(root["bytes"]) is int and root["bytes"]==expected["stock_rootfs"]["bytes"]
            and root["sha256"]!=expected["stock_rootfs"]["sha256"]
            and re.fullmatch(r"[0-9a-f]{64}",report["init_binary_sha256"]),"instrumented rootfs evidence mismatch")
    warm=report["warmups"]
    require(type(warm) is dict and set(warm)==set(modes),"warmup scope mismatch")
    for mode in modes:validate_trial(warm[mode],mode)
    require(bench.exact_equal(report["metrics"],summarize(report["blocks"],min_only)),"fixed triple metrics mismatch")
    for mode in modes:
        require(all(block[mode]["linux_release"]==warm[mode]["linux_release"] for block in report["blocks"]),
                "same fixed kernel observed another release")

def run(ci,expected,output,min_only=False):
    modes=MIN_WARMUP if min_only else WARMUP
    orders=MIN_ORDERS if min_only else ORDERS
    conditions=MIN_CONDITIONS if min_only else CONDITIONS
    require(hosted() and os.geteuid()==0 and Path("/dev/kvm").is_char_device()
            and not Path("/var/lib/ironcell").exists(),"requires disposable hosted manual KVM")
    affinity=sorted(os.sched_getaffinity(0))[:2];require(len(affinity)==2,"requires two available logical CPUs")
    paired.require_running()
    work=Path(tempfile.mkdtemp(prefix="ironcell-fixed-kernel-triple-",dir="/tmp"))
    preserved=False
    try:
        with paired.diagnostic_phase("archive-verification"):
            kernels=work/"kernels";kernels.mkdir()
            images=local_archives(kernels,min_only)
        image,identity,init_sha=paired.prepare(ROOT/"dist/guest/rootfs.ext4",work)
        def trial(mode,block):
            try:
                if mode=="stock":
                    result=paired.run_trial(work,image,identity,"stock",expected["stock_kernel"],affinity)
                else:
                    pin=PINNED[mode]
                    result=paired._run_verified_trial(work,image,identity,"hardened",
                        {"sha256":pin["kernel_sha256"],"bytes":pin["kernel_bytes"]},
                        affinity,images[mode],pin["kernel_release"])
            except paired.PhaseFailure as error:raise error.attach(mode,block)
            time.sleep(1)
            return result
        warmups={mode:trial(mode,0) for mode in modes}
        blocks=[]
        for i,order in enumerate(orders):
            block={"block":i+1,"order":list(order)}
            for mode in order:block[mode]=trial(mode,i+1)
            blocks.append(block)
        with paired.diagnostic_phase("instrument-hash"):require(paired.digest(image,8<<30)==identity,"instrumented base changed")
    except paired.UnreapedVMM:
        preserved=True;raise
    finally:
        if not preserved:shutil.rmtree(work)
    paired.require_running()
    with paired.diagnostic_phase("report-verify"):
        report={"schema":1,"kind":"ironcell_fixed_historical_kernel_min_pair" if min_only else "ironcell_fixed_historical_kernel_triple","complete":True,"ci":ci,
                "inputs":expected,"historical_artifacts":experiment_pins(min_only),"host_environment":bench.host_environment(),
                "instrumented_rootfs":{"sha256":identity[0],"bytes":identity[1]},"init_binary_sha256":init_sha,
                "conditions":conditions,"warmups":warmups,"blocks":blocks,"metrics":summarize(blocks,min_only)}
        validate_report(report,ci,expected,min_only)
    with paired.diagnostic_phase("report-write"):bench.write_report(output,report)
    print("Completed six alternating stock/min direct-boot pairs; no installed or workload SLO claim" if min_only else "Completed six balanced stock/broad/min direct-boot blocks; no installed or workload SLO claim")

def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    sub=parser.add_subparsers(dest="command",required=True)
    sub.add_parser("download")
    sub.add_parser("download-min")
    for command in ("run","verify","run-min","verify-min"):
        args=sub.add_parser(command,allow_abbrev=False)
        args.add_argument("--source-commit",required=True);args.add_argument("--run-id",required=True)
        args.add_argument("--run-attempt",required=True);args.add_argument("--report",required=True,type=Path)
    args=parser.parse_args()
    try:
        validate_pins()
        min_only=args.command.endswith("-min")
        if args.command in ("download","download-min"):download(min_only)
        else:
            if args.command in ("run","run-min"):
                require(hosted(),"requires hosted manual fixed reuse")
                signal.signal(signal.SIGTERM,paired.cancel);signal.signal(signal.SIGINT,paired.cancel)
            with paired.diagnostic_phase("root-source"):
                current_source(args.source_commit)
                ci=bench.expected_ci(args.source_commit,args.run_id,args.run_attempt)
            expected=paired.stock_inputs(args.source_commit)
            if args.command in ("run","run-min"):run(ci,expected,args.report,min_only)
            else:
                with paired.diagnostic_phase("archive-verification"):
                    with tempfile.TemporaryDirectory(prefix="ironcell-fixed-reuse-verify-") as work:
                        local_archives(Path(work),min_only)
                with paired.diagnostic_phase("report-verify"):validate_report(bench.load_report(args.report),ci,expected,min_only)
                print("Verified exact fixed historical min ZIP, source-specific config and paired report" if min_only else "Verified exact fixed historical ZIPs, source-specific config and triple report")
    except paired.CompileFailed as error:
        print(f"fixed historical benchmark: phase=instrument-compile cause={error.category}",file=sys.stderr)
        return 1
    except paired.PhaseFailure as error:
        print("fixed historical kernel reuse:",error.diagnostic(),file=sys.stderr)
        return 1
    except paired.UnreapedVMM:
        print("fixed historical kernel reuse: phase=trial-teardown cause=owned-child-unreaped",file=sys.stderr)
        return 1
    except (OSError,ValueError,TypeError,KeyError,UnicodeError,RuntimeError,subprocess.SubprocessError,zipfile.BadZipFile):
        print("fixed historical kernel reuse: exact artifact, source, trial or report verification failed",file=sys.stderr)
        return 1
    return 0
if __name__=="__main__":raise SystemExit(main())

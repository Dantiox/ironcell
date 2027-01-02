#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Fixed hosted runtime staging/launch only; no caller-selected path or command."""
import hashlib
import importlib.util
import os
from pathlib import Path
import platform
import re
import resource
import signal
import stat
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]


def load(name):
    spec=importlib.util.spec_from_file_location(name,ROOT/"scripts"/(name+".py"))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


C=load("memos-runtime-ci-contract")
P=C.preboot
D=load("kvm-memos-object-binding")
GATE=load("kvm-candidate-output")
ACQ=load("ci-acquire-memos-seed")
need=P.require
VERSION="v55.0"
PINS={"cloud-hypervisor":"ce7133bf535ed5a4e2a63ea1f26025445a5b1241f73ddfb81ff2fbcb2e803a59",
      "ch-remote":"2a77651c6a628a5a0edf9ec07b79a2996104577662489ec670ae65511f17ba69"}
FIELDS={"cloud-hypervisor":"CH_SHA256","ch-remote":"CH_REMOTE_SHA256"}
RELEASE_URL="https://github.com/cloud-hypervisor/cloud-hypervisor/releases/download/"+VERSION+"/"
CDN="release-assets.githubusercontent.com"
CAP=128<<20
STOCK_PATHS={b"?? dist/guest/GUEST-BUILD.txt",b"?? dist/guest/GUEST-RPMS.txt",b"?? dist/guest/SHA256SUMS.txt"}
BIN_PATHS={b"?? dist/bin/cloud-hypervisor",b"?? dist/bin/ch-remote"}

LAUNCH_STAGES=("host-source","outer-namespace","handoff","receipts","fixture","vmm","devices","command-boundary","gate")
LAUNCH_STAGE=None


def launch_stage(value):
    global LAUNCH_STAGE
    need(value in LAUNCH_STAGES)
    LAUNCH_STAGE=value


def hosted(env,with_vmm):
    need(P.spent.prerequisite_scope(env)==P.spent.RUNTIME_PREREQUISITE_SCOPE)
    source,run_id=P.spent.hosted_identity(env)
    need(os.getuid()==os.geteuid()!=0 and platform.system()=="Linux" and platform.machine()=="x86_64"
         and env.get("GITHUB_WORKSPACE")==str(ROOT) and Path.cwd()==ROOT)
    def git(*args):
        return subprocess.check_output(["/usr/bin/git",*args],cwd=ROOT,stderr=subprocess.DEVNULL,
            env={"PATH":"/usr/bin:/bin","LC_ALL":"C","GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null"},timeout=5)
    need(git("rev-parse","HEAD")==source.encode()+b"\n")
    status=git("status","--porcelain","--untracked-files=all").splitlines()
    expected=STOCK_PATHS|(BIN_PATHS if with_vmm else set())
    need(len(status)==len(expected) and set(status)==expected)
    temp=P.spent.canonical(env.get("RUNNER_TEMP",""))
    fd=P.spent.open_dir(temp)
    try:
        P.spent.require_dir(fd,False)
        need(os.fstat(fd).st_uid==os.geteuid())
    finally:os.close(fd)
    return source,run_id,temp


def source_pins(root):
    raw=P.read_small(root/"Containerfile",128<<10).decode("utf-8")
    keys={FIELDS[name]:digest for name,digest in PINS.items()}|{"CH_VERSION":VERSION}
    for key,value in keys.items():
        found=re.findall(r"^ARG "+key+r"=(.*)$",raw,re.MULTILINE)
        need(found==[value])
    return {"version":VERSION,"sha256":PINS["cloud-hypervisor"],"remote_sha256":PINS["ch-remote"]}


def redirect(headers):
    values=headers.get_all("Location",[])
    need(len(values)==1 and len(values[0])<=8192 and all(32<ord(c)<127 for c in values[0]))
    parsed=urllib.parse.urlsplit(values[0])
    need(parsed.scheme=="https" and parsed.netloc==CDN and parsed.hostname==CDN
         and parsed.path.startswith("/") and not parsed.fragment and not parsed.username and not parsed.password)
    return values[0]


def response(client,name):
    need(name in PINS)
    headers={"User-Agent":"ironcell-memos-fixture/1","Accept-Encoding":"identity"}
    try:
        return client.open(urllib.request.Request(RELEASE_URL+name+"-static",headers=headers),timeout=15)
    except urllib.error.HTTPError as error:
        with error:
            need(error.code in (301,302,307,308))
            location=redirect(error.headers)
        return client.open(urllib.request.Request(location,headers=headers),timeout=15)


def stage_vmm(root,client):
    expected=source_pins(root)
    parent=P.spent.open_dir(root/"dist")
    try:
        P.spent.require_dir(parent,True)
        fd=P.mkdir_private(parent,"bin")
        try:
            for name,digest in PINS.items():
                with response(client,name) as reply:
                    flags=os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC
                    with os.fdopen(os.open(name,flags,0o600,dir_fd=fd),"wb") as file:
                        need(ACQ.stream(reply,CAP,consumer=file.write)=="sha256:"+digest)
                        file.flush();os.fsync(file.fileno())
                        # No executable mode until the exact transfer hash agrees.
                        os.fchmod(file.fileno(),0o700);os.fsync(file.fileno())
                        info=os.fstat(file.fileno())
                        need(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_uid==os.geteuid()
                             and stat.S_IMODE(info.st_mode)==0o700 and 0<info.st_size<=CAP)
                        P.spent.entry_matches(fd,name,file.fileno())
                need(P.checked_input(root/"dist/bin"/name,CAP)[0]==digest)
            need(set(os.listdir(fd))==set(PINS))
            P.spent.entry_matches(parent,"bin",fd)
            os.fsync(fd)
        finally:os.close(fd)
    finally:os.close(parent)
    return expected


def runner_receipt_contract(source,run_id,temp,env):
    # Re-read all independently selected closed receipt bytes immediately
    # before the privilege boundary. The root driver repeats this proof.
    pins={key:env[key] for key in C.DIGEST_INPUTS}
    directory=temp/"ironcell-memos-prerequisites"
    fd=P.spent.open_dir(directory)
    try:
        P.spent.require_dir(fd,True)
        need(set(os.listdir(fd))=={"registry-auth.json","STOCK.json","SEED-EVIDENCE.json","PREREQUISITES.json"})
        raws=[D.read_runner_record(fd,name,os.geteuid()) for name in ("STOCK.json","SEED-EVIDENCE.json","PREREQUISITES.json")]
        D.prerequisite_records(source=source,run_id=run_id,builder=env["MEMOS_EXPECTED_BUILDER_ID"],pins=pins,
                               stock_raw=raws[0],seed_raw=raws[1],result_raw=raws[2])
    finally:os.close(fd)


def launch(source,run_id,temp,env):
    # No externally supplied namespace pin. Read the runner's own namespace
    # now and recheck it before sudo; the privileged inner driver independently
    # compares PID1 to the pin and its private self to PID1 before effects.
    launch_stage("outer-namespace")
    need("MEMOS_OUTER_NETNS" not in env)
    env={**env,"MEMOS_OUTER_NETNS":C.outer_namespace()}
    launch_stage("handoff")
    handoff=C.runtime_handoff(env)
    launch_stage("receipts")
    runner_receipt_contract(source,run_id,temp,handoff)
    launch_stage("fixture")
    P.check_fixture_binary(ROOT/C.STAGED_BINARY,handoff["MEMOS_EXPECTED_FIXTURE_SHA"])
    launch_stage("vmm")
    need(D.H.vmm_pins()==source_pins(ROOT))
    launch_stage("devices")
    need(Path("/dev/kvm").is_char_device() and Path("/dev/net/tun").is_char_device())
    launch_stage("command-boundary")
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    command=C.runtime_command_plan(handoff)
    launch_stage("gate")
    # Keep the inner gate's exact marker/exit checks unchanged. A gate
    # refusal also gets a fixed runner phase, never the child stderr.
    need(GATE.run("memos-object-binding",command)==0)
    return 0


def timeout(*_):
    raise TimeoutError("fixed VMM acquisition deadline")


def main():
    global LAUNCH_STAGE
    LAUNCH_STAGE=None
    need(len(sys.argv)==2 and sys.argv[1] in ("--stage-fixture","--stage-vmm","--launch"))
    mode=sys.argv[1]
    if mode=="--launch":launch_stage("host-source")
    source,run_id,temp=hosted(os.environ,mode=="--launch")
    os.umask(0o077)
    if mode=="--stage-fixture":
        print(C.stage_fixture(ROOT))
        return 0
    if mode=="--stage-vmm":
        need(Path("/dev/kvm").is_char_device() and Path("/dev/net/tun").is_char_device())
        signal.signal(signal.SIGALRM,timeout);signal.alarm(300)
        need(stage_vmm(ROOT,ACQ.opener())==D.H.vmm_pins())
        signal.alarm(0)
        print("Verified exact fixed Cloud Hypervisor v55.0 fixture executables")
        return 0
    return launch(source,run_id,temp,os.environ)


def entrypoint():
    try:
        return main()
    except Exception:
        if LAUNCH_STAGE in LAUNCH_STAGES:
            print("Fixed Memos runtime launcher refused at "+LAUNCH_STAGE,file=sys.stderr)
        else:
            print("Fixed Memos runtime stage refused",file=sys.stderr)
        return 1


if __name__=="__main__":
    sys.exit(entrypoint())

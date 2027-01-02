#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Inert future Memos runtime CI handoff. No runnable CLI, boot or network."""
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import stat

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("preboot", ROOT/"scripts/kvm-memos-preboot.py")
preboot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preboot)
spent = preboot.spent
require = spent.require
FEATURE = "kvm-memos-object-binding"
TARGET = "target/memos-object-binding-fixture"
CARGO_BINARY = TARGET+"/debug/ironcell-guestd"
STAGED_BINARY = TARGET+"/staged/ironcell-guestd"
MAX_BINARY = 128 << 20
DEBUG_BUILD_ARGV = ("cargo","build","--locked","-p","ironcell-guestd","--features",FEATURE,
                    "--target-dir",TARGET)
LAUNCHER = "scripts/kvm-memos-object-binding.py"
require(STAGED_BINARY == preboot.AGENT_REL)
DIGEST_INPUTS = ("MEMOS_EXPECTED_STOCK_RECEIPT_SHA", "MEMOS_EXPECTED_SKOPEO_RECEIPT_SHA",
                 "MEMOS_EXPECTED_SEED_RECEIPT_SHA", "MEMOS_EXPECTED_PREREQUISITES_SHA",
                 "MEMOS_EXPECTED_FIXTURE_SHA")
RUNTIME_INPUTS = ("MEMOS_RUNTIME_ONLY", "MEMOS_SEED_PREREQUISITE_ONLY", "MEMOS_EXPECTED_BUILDER_ID",
                  "MEMOS_OUTER_NETNS", "GITHUB_WORKSPACE", "RUNNER_TEMP", "GITHUB_SHA",
                  "GITHUB_WORKFLOW_SHA", "GITHUB_RUN_ID", "EXPECTED_MEMOS_SOURCE")
# Explicit nonsecret environment selection. Never include a caller's
# SUDO_UID/GID/USER or a bearer/token. Actual sudo must generate its own.
SUDO_PRESERVE = tuple(sorted(set(spent.HOSTED)|set(spent.COMPETITORS)|set(DIGEST_INPUTS)|set(RUNTIME_INPUTS)))

# This exact literal runs under the system Python immediately after sudo.
# It imports only os/sys before rebuilding the environment, never checkout
# modules or caller-supplied code. sudo/PAM and the system loader are trusted.
# Tests independently compare its fixed input names with SUDO_PRESERVE.
PRIVILEGED_SHIM = r"""import os,sys
def need(ok):
    if not ok: raise ValueError()
def decimal(value,limit,zero=False):
    return (0<len(value)<=limit and all(c in "0123456789" for c in value)
            and (value=="0" if value[0]=="0" else True) and (zero or value!="0"))
def sha(value,n):
    return len(value)==n and value!="0"*n and all(c in "0123456789abcdef" for c in value)
def path(value):
    return (0<len(value)<=4096 and value.startswith("/") and value!="/"
            and all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./-" for c in value)
            and value==os.path.normpath(value) and ".." not in value.split("/"))
def run():
    need(sys.argv==["-c"] and os.getuid()==os.geteuid()==0)
    fixed={
        "GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted",
        "GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REPOSITORY":"Dantiox/ironcell",
        "GITHUB_REF":"refs/heads/feat/ironcell-roadmap","GITHUB_REF_TYPE":"branch",
        "MEMOS_OBJECT_BINDING_ONLY":"true","GITHUB_RUN_ATTEMPT":"1",
        "GITHUB_WORKFLOW_REF":"Dantiox/ironcell/.github/workflows/build.yml@refs/heads/feat/ironcell-roadmap",
        "MEMOS_RUNTIME_ONLY":"true","MEMOS_SEED_PREREQUISITE_ONLY":"false",
        "NUMERIC_BUILD_ONLY":"false","NUMERIC_HEALTH_ONLY":"false","NUMERIC_ECHO_PROOF_ONLY":"false",
        "NUMERIC_ECHO_RELEASE_BUILD_ONLY":"false","NUMERIC_ECHO_RELEASE_ONLY":"false","REGISTRY_PACKET_ONLY":"false",
        "NUMERIC_ECHO_SEALED_BUILD_ONLY":"false","NUMERIC_ECHO_SEALED_RUNTIME_ONLY":"false",
        "NUMERIC_ECHO_SEALED_PINNED_HOSTS_ONLY":"false","VIKUNJA_ONLY":"false"}
    digests=("MEMOS_EXPECTED_STOCK_RECEIPT_SHA","MEMOS_EXPECTED_SKOPEO_RECEIPT_SHA",
             "MEMOS_EXPECTED_SEED_RECEIPT_SHA","MEMOS_EXPECTED_PREREQUISITES_SHA","MEMOS_EXPECTED_FIXTURE_SHA")
    inputs=tuple(fixed)+digests+("MEMOS_EXPECTED_BUILDER_ID","MEMOS_OUTER_NETNS","GITHUB_WORKSPACE",
            "RUNNER_TEMP","GITHUB_SHA","GITHUB_WORKFLOW_SHA","GITHUB_RUN_ID","EXPECTED_MEMOS_SOURCE")
    clean={key:os.environ[key] for key in inputs}
    need(all(clean[key]==value for key,value in fixed.items()))
    source=clean["GITHUB_SHA"]
    need(sha(source,40) and clean["GITHUB_WORKFLOW_SHA"]==source and clean["EXPECTED_MEMOS_SOURCE"]==source)
    need(decimal(clean["GITHUB_RUN_ID"],20) and all(sha(clean[key],64) for key in digests))
    builder=clean["MEMOS_EXPECTED_BUILDER_ID"]
    need(builder.startswith("sha256:") and sha(builder[7:],64))
    ns=clean["MEMOS_OUTER_NETNS"]
    need(ns.startswith("net:[") and ns.endswith("]") and decimal(ns[5:-1],20))
    need(path(clean["GITHUB_WORKSPACE"]) and path(clean["RUNNER_TEMP"]) and clean["GITHUB_WORKSPACE"]!=clean["RUNNER_TEMP"])
    uid=os.environ["SUDO_UID"];gid=os.environ["SUDO_GID"];user=os.environ["SUDO_USER"]
    need(decimal(uid,10) and int(uid)<4294967295 and decimal(gid,10,True) and int(gid)<4294967295)
    need(0<len(user)<=64 and all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-" for c in user)
         and user[0] in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_")
    clean.update({"SUDO_UID":uid,"SUDO_GID":gid,"SUDO_USER":user,
                  "PATH":"/usr/bin:/bin","LC_ALL":"C","LANG":"C"})
    argv=("/usr/bin/timeout","--kill-after=60","1200","/usr/bin/unshare","--net","--",
          "/usr/bin/python3","-I","-B","scripts/kvm-memos-object-binding.py","--inner")
    os.execve(argv[0],argv,clean)
    raise ValueError()
try: run()
except BaseException:
    print("Memos object-binding fixture failed at preflight-env-projection",flush=True)
    sys.exit(1)
"""


def runtime_handoff(env):
    """Pure closed input projection, not a command, privilege grant or live verifier."""
    require(spent.prerequisite_scope(env)==spent.RUNTIME_PREREQUISITE_SCOPE)
    require(all(spent.sha(env.get(name)) and env[name]!="0"*64 for name in DIGEST_INPUTS))
    builder=env.get("MEMOS_EXPECTED_BUILDER_ID","")
    require(re.fullmatch(r"sha256:[a-f0-9]{64}",builder) and builder!="sha256:"+"0"*64)
    require(re.fullmatch(r"net:\[[1-9][0-9]{0,19}\]",env.get("MEMOS_OUTER_NETNS","")))
    for name in ("RUNNER_TEMP","GITHUB_WORKSPACE"):
        path=env.get(name,"")
        require(0<len(path)<=4096 and re.fullmatch(r"[A-Za-z0-9_./-]+",path)
                and str(spent.canonical(path))==path and path!="/")
    require(env["RUNNER_TEMP"]!=env["GITHUB_WORKSPACE"])
    return {name:env[name] for name in SUDO_PRESERVE}


def outer_namespace(readlink=os.readlink):
    """Pin the unprivileged runner's own namespace without a PID1 read.

    /proc/1/ns/net may require ptrace permission unavailable to the runner.
    The privileged inner driver independently compares this pin against PID1
    and rejects its own namespace if not distinct before reservation/effects.
    """
    current=readlink("/proc/self/ns/net")
    require(re.fullmatch(r"net:\[[1-9][0-9]{0,19}\]",current))
    return current


def runtime_command_plan(env, readlink=os.readlink):
    """Construct only the proposed closed argv; no subprocess or sudo execution."""
    handoff=runtime_handoff(env)
    require(handoff["MEMOS_OUTER_NETNS"]==outer_namespace(readlink))
    # Clear ambient state before sudo; sudo generates its own identities.
    # Rebuild the closed environment immediately after sudo/PAM, before
    # timeout/unshare and the unchanged strict privileged inner checks.
    return ("/usr/bin/env","-i","PATH=/usr/bin:/bin","LC_ALL=C",
            *(key+"="+handoff[key] for key in SUDO_PRESERVE),
            "/usr/bin/sudo","-n","--preserve-env="+",".join(SUDO_PRESERVE),"--",
            "/usr/bin/python3","-I","-S","-B","-c",PRIVILEGED_SHIM)


def hash_fd(fd, size):
    os.lseek(fd,0,os.SEEK_SET)
    h=hashlib.sha256()
    remaining=size
    while remaining:
        raw=os.read(fd,min(remaining,1<<20))
        require(raw)
        remaining-=len(raw)
        h.update(raw)
    require(not os.read(fd,1))
    return h.hexdigest()


def source_info(fd):
    info=os.fstat(fd)
    # Cargo can legitimately hard-link the public debug output. Only this
    # trusted producer MAY have more than one link; staged input cannot.
    require(stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid()
            and info.st_nlink>=1 and not info.st_mode&0o022 and 0<info.st_size<=MAX_BINARY)
    return info


def stage_fixture(root):
    """Fixed private staging seam; caller must have independently verified hosted source.

    This is not a CLI and is not wired into the reserved workflow. Test only
    with synthetic binaries; no actual fixture build in this change.
    """
    base=spent.open_dir(root/TARGET)
    try:
        spent.require_dir(base,False)
        require(os.fstat(base).st_uid==os.geteuid())
        debug=os.open("debug",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=base)
        try:
            spent.require_dir(debug,False)
            require(os.fstat(debug).st_uid==os.geteuid())
            source=os.open("ironcell-guestd",os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=debug)
            try:
                before=source_info(source)
                stamp=(spent.file_stamp(before),before.st_nlink)
                spent.entry_matches(debug,"ironcell-guestd",source)
                expected=hash_fd(source,before.st_size)
                stage=preboot.mkdir_private(base,"staged")
                try:
                    dest=os.open("ironcell-guestd",os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o700,dir_fd=stage)
                    try:
                        os.lseek(source,0,os.SEEK_SET)
                        remain=before.st_size
                        while remain:
                            data=os.read(source,min(remain,1<<20))
                            require(data)
                            remain-=len(data)
                            view=memoryview(data)
                            while view:
                                written=os.write(dest,view)
                                require(written>0)
                                view=view[written:]
                        require(not os.read(source,1))
                        os.fsync(dest)
                        os.fsync(stage)
                        out=os.fstat(dest)
                        require(stat.S_ISREG(out.st_mode) and out.st_uid==os.geteuid()
                                and stat.S_IMODE(out.st_mode)==0o700 and out.st_nlink==1
                                and out.st_size==before.st_size
                                and spent.identity(out)!=spent.identity(before))
                        require(hash_fd(dest,out.st_size)==expected==hash_fd(source,before.st_size))
                        now=source_info(source)
                        require((spent.file_stamp(now),now.st_nlink)==stamp)
                        spent.entry_matches(debug,"ironcell-guestd",source)
                        spent.entry_matches(stage,"ironcell-guestd",dest)
                        spent.entry_matches(base,"debug",debug)
                        spent.entry_matches(base,"staged",stage)
                        preboot.check_fixture_binary(root/STAGED_BINARY,expected)
                        return expected
                    finally:
                        os.close(dest)
                finally:
                    os.close(stage)
            finally:
                os.close(source)
        finally:
            os.close(debug)
    finally:
        os.close(base)

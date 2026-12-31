#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Paired direct-boot microbenchmark. Hosted manual KVM only, never production."""
import argparse
from contextlib import contextmanager
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import statistics
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
def module(name, filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/"scripts"/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
bench=module("paired_bench","kvm-benchmark.py")
builder=module("paired_builder","verify-hardened-kernel.py")
stock=module("paired_stock","verify-guest-assets.py")
live=module("paired_live","kvm-kernel-live-evidence.py")
PAIR_COUNT=6
CPU_ITERS=100_000_000
MEMORY_BYTES=64*1024*1024
MEMORY_SUM=534773760
DISK_BYTES=32*1024*1024
HTTP_COUNT=128
HTTP_BYTES=4096
MAX_NS=120*1_000_000_000
MAX_LOG=512*1024
METRICS=("boot_ns","cpu_ns","memory_ns","disk_write_ns","disk_read_ns","http_ns","vmm_hwm_bytes")
READY=re.compile(rb"^IRONCELL_BENCH_READY v1 ([A-Za-z0-9._+~-]{1,128})$")
RESULT=re.compile(rb"^IRONCELL_BENCH_RESULT v1 ([0-9]{1,20}) ([0-9]{1,20}) ([0-9]{1,20}) ([0-9]{1,20}) ([0-9]{1,20}) ([0-9a-f]{16}) ([0-9]{1,20})$")
SOURCE=ROOT/"scripts/guest-kernel/paired-bench-init.c"
CONDITIONS={"vcpus":1,"memory_mib":512,"vmm_affinity_logical_cpu_count":2,
            "guest_rootfs":"same instrumented ext4 byte image cloned and SHA-256 verified before each VM; original Fedora userland retained; direct benchmark PID1 only",
            "boot":"host monotonic spawn to observed serial READY, includes VMM/startup/direct boot; polling resolution about 10ms",
            "cpu":"100000000 xorshift64 dependent iterations, deterministic checksum",
            "memory":"64MiB anonymous mmap, first touch one byte per cache line, four read passes, munmap; duration not RSS",
            "disk_write":"32MiB deterministic fresh file, buffered write plus fdatasync; guest/host cache uncontrolled",
            "disk_read":"32MiB same file, advisory DONTNEED then buffered read + byte verification; not guaranteed cold",
            "http":"128 sequential fresh TCP loopback HTTP connections with exact 4096-byte body; no virtual NIC, no external traffic",
            "vmm_hwm":"maximum observed host /proc child VmHWM before teardown; includes VMM/guest mappings, not guest working set",
            "protocol":"one warmup per kernel excluded; six paired AB/BA alternating order; one VMM at a time; fixed one-second rest; no host cache/sysctl/clock changes",
            "scope":"direct-boot microbenchmark, not Podman workload latency, installed appliance, overlay, capacity or SLO; hosted CPU/noise/thermal/cache uncontrolled"}

def require(ok,message):
    if not ok: raise ValueError(message)

CANCELLED=False
class UnreapedVMM(RuntimeError):
    """Preserve private trial files and abort if the owned child cannot exit."""

DIAGNOSTIC_PHASES=frozenset((
    "root-source","stock-guest-evidence","stock-vmm-pins","stock-compiler-provenance",
    "candidate-build","archive-verification","instrument-compile","instrument-elf-selftest",
    "instrument-copy","instrument-debugfs","instrument-fsck","instrument-hash","instrument-capacity",
    "trial-identity","trial-spawn","trial-serial","trial-teardown","report-verify","report-write"))
GUEST_FAILURE_PHASES=frozenset(("startup","cpu","memory","disk-write","disk-read","http-setup","http-transfer","result"))
FIXED_CAUSES={
    "benchmark interrupted":"interrupted",
    "invalid compiler/tool version output":"tool-version-shape",
    "invalid compiler/tool version":"tool-version-shape",
    "verified benchmark inputs mismatch":"stock-pin-mismatch",
    "verified candidate kernel input mismatch":"candidate-pin-mismatch",
    "not an x86_64 ELF":"static-elf-identity",
    "invalid ELF program headers":"static-elf-headers",
    "guest executable requires dynamic interpreter":"static-elf-interpreter",
    "guest deterministic compute selftest mismatch":"selftest-mismatch",
    "benchmark init mode mismatch":"init-mode-mismatch",
    "benchmark init extraction mismatch":"init-extraction-mismatch",
    "benchmark rootfs lacks fixed synthetic disk working space":"rootfs-capacity",
    "ext4 capacity metadata exceeds bound":"rootfs-capacity-shape",
    "kernel changed":"kernel-digest-mismatch",
    "trial rootfs differs":"rootfs-digest-mismatch",
    "VMM exited before readiness":"vmm-exited-before-ready",
    "VMM exited before result":"vmm-exited-before-result",
    "guest readiness timeout":"ready-timeout",
    "guest result timeout":"result-timeout",
    "guest boot exceeded bound":"ready-timeout",
    "required allocator status row missing":"allocator-status-missing",
    "duplicate allocator status row":"allocator-status-duplicate",
    "unexpected allocator status or override":"allocator-status-override",
    "allocator READY memory observation unavailable":"allocator-ready-memory-unavailable",
    "invalid guest readiness marker":"ready-marker-invalid",
    "guest version mismatch":"guest-release-mismatch",
    "invalid fixed guest result":"result-marker-invalid",
    "guest benchmark checksum or duration mismatch":"result-checksum-mismatch",
    "invalid guest failure marker":"guest-failure-marker-invalid",
    "serial evidence exceeds bound":"serial-bound",
    "duplicate readiness":"duplicate-ready",
    "out-of-order/duplicate result":"result-order",
    "VMM memory observation unavailable":"vmm-rss-unavailable",
    "VMM API socket missing":"vmm-socket-missing",
    "VMM did not exit cleanly":"vmm-unclean-exit",
    "trial resource remains":"trial-cleanup",
    "trial directory remains":"trial-cleanup",
    "root Git source commit mismatch":"source-commit-mismatch",
    "root Git workspace mismatch":"workspace-mismatch",
    "harness source commit/workspace mismatch":"source-workspace-mismatch",
    "fixed historical archive set unavailable":"archive-set-missing",
    "historical ZIP digest mismatch":"archive-digest-mismatch",
    "historical binary/config evidence mismatch":"historic-pin-mismatch",
}

class GuestFailure(ValueError):
    def __init__(self,phase):
        self.guest_phase=phase
        super().__init__("fixed guest workload failed")

class PhaseFailure(ValueError):
    def __init__(self,phase,cause):
        allowed=set(FIXED_CAUSES.values())|{"command-timeout","command-failed","io-failure","schema-rejected",
                                          "contract-rejected","guest-workload-failed"}|{"guest-"+item for item in GUEST_FAILURE_PHASES}
        self.phase=phase if phase in DIAGNOSTIC_PHASES else "report-verify"
        self.cause=cause if cause in allowed else "contract-rejected"
        self.trial_mode=None;self.block=None
        super().__init__("fixed benchmark phase failed")
    def attach(self,mode,block):
        if mode in ("stock","hardened","broad","min","secureblue","full","cpu128","stock-default","stock-wipe") and type(block) is int and 0<=block<=6:
            self.trial_mode=mode;self.block=block
        return self
    def diagnostic(self):
        result=f"phase={self.phase} cause={self.cause}"
        if self.trial_mode is not None:result+=f" mode={self.trial_mode} block={self.block}"
        return result

def diagnostic_cause(error):
    if isinstance(error,GuestFailure):
        return "guest-"+error.guest_phase if error.guest_phase in GUEST_FAILURE_PHASES else "guest-workload-failed"
    if isinstance(error,subprocess.TimeoutExpired):return "command-timeout"
    if isinstance(error,subprocess.CalledProcessError):return "command-failed"
    if isinstance(error,OSError):return "io-failure"
    if isinstance(error,(TypeError,KeyError,UnicodeError,RecursionError)):return "schema-rejected"
    return FIXED_CAUSES.get(str(error),"contract-rejected")

@contextmanager
def diagnostic_phase(name):
    if name not in DIAGNOSTIC_PHASES:raise ValueError("invalid fixed diagnostic phase")
    try:yield
    except (PhaseFailure,CompileFailed,UnreapedVMM):raise
    except (OSError,ValueError,TypeError,KeyError,UnicodeError,RuntimeError,subprocess.SubprocessError) as error:
        raise PhaseFailure(name,diagnostic_cause(error)) from None

def cancel(_signum,_frame):
    global CANCELLED
    CANCELLED=True

def require_running():
    require(not CANCELLED,"benchmark interrupted")

def reap_owned(process):
    try:
        if process.poll() is None:
            process.terminate()
            try:process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill();process.wait(timeout=5)
        if process.poll() is None:
            raise UnreapedVMM("owned VMM child remains")
    except (OSError,subprocess.SubprocessError) as error:
        if process.poll() is None:
            raise UnreapedVMM("owned VMM could not be reaped") from error

def xorshift(x):
    mask=(1<<64)-1
    x ^= (x<<13)&mask
    x ^= x>>7
    x ^= (x<<17)&mask
    return x&mask

def apply_matrix(columns,x):
    out=0
    while x:
        bit=(x&-x).bit_length()-1
        out^=columns[bit];x&=x-1
    return out

def cpu_checksum(n):
    columns=[xorshift(1<<i) for i in range(64)]
    value=0x9e3779b97f4a7c15
    while n:
        if n&1:value=apply_matrix(columns,value)
        columns=[apply_matrix(columns,v) for v in columns];n>>=1
    return f"{value:016x}"
CPU_SUM=cpu_checksum(CPU_ITERS)

def digest(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as stream:
        info=os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and 0<info.st_size<=limit,"invalid benchmark input")
        h=hashlib.sha256();size=0
        while chunk:=stream.read(1024*1024):
            size+=len(chunk);require(size<=info.st_size,"benchmark input changed");h.update(chunk)
        require(size==info.st_size,"benchmark input changed")
        return h.hexdigest(),size

def checked(command,timeout=60,cwd=None):
    require_running()
    completed=subprocess.run(command,cwd=cwd,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL,timeout=timeout,check=False)
    require(completed.returncode==0,"fixed benchmark prerequisite failed")
    require_running()

def tool_version(command):
    raw=subprocess.check_output(command,stdin=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
    require(0<len(raw)<=256,"invalid compiler/tool version output")
    value=raw.decode("ascii").strip()
    require(re.fullmatch(r"[A-Za-z0-9.+:~_-]{1,128}",value),"invalid compiler/tool version")
    return value

COMPILE_DIAGNOSTIC_LIMIT=16*1024

def compile_category(raw):
    # Fixed allowlisted categories only. Never echo compiler source excerpts,
    # absolute paths, environment or arbitrary stderr into CI diagnostics.
    data=raw[:COMPILE_DIAGNOSTIC_LIMIT].lower()
    if b"warn_unused_result" in data or b"[-werror=unused-result]" in data:
        return "fortified-unused-result"
    if any(fragment in data for fragment in (b"cannot find -lc",b"cannot find -lgcc",
            b"cannot find crt",b"cannot find scrt",b"cannot find libc.a",b"static version of the c library")):
        return "static-link-prerequisite"
    if b"fatal error:" in data and b"no such file or directory" in data:
        return "missing-header-or-tool"
    if b"[-werror" in data or b"warnings being treated as errors" in data:
        return "strict-compiler-warning"
    if b"undefined reference" in data:
        return "static-link-symbol"
    if b"unrecognized command-line option" in data or b"unknown argument" in data:
        return "compiler-option"
    return "compiler-or-linker-failure"

class CompileFailed(ValueError):
    def __init__(self,category):
        allowed={"fortified-unused-result","static-link-prerequisite","missing-header-or-tool","strict-compiler-warning",
                 "static-link-symbol","compiler-option","compiler-or-linker-failure","compiler-timeout","compiler-unavailable"}
        self.category=category if category in allowed else "compiler-or-linker-failure"
        super().__init__("fixed guest fixture compile failed")

def compile_guest(target,*,static=True,fortified=False,object_only=False):
    require_running()
    flags=["/usr/bin/cc","-std=c17","-O2","-Wall","-Wextra","-Werror"]
    if fortified:flags.append("-D_FORTIFY_SOURCE=3")
    if object_only:flags.append("-c")
    elif static:flags.append("-static")
    # Keep compiler diagnostics private and transient; only bounded prefix
    # classification survives. The entire static build still fails closed.
    with tempfile.TemporaryFile() as diagnostic:
        try:
            completed=subprocess.run(flags+[str(SOURCE),"-o",str(target)],stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL,stderr=diagnostic,timeout=60,check=False)
        except subprocess.TimeoutExpired:
            raise CompileFailed("compiler-timeout") from None
        except OSError:
            raise CompileFailed("compiler-unavailable") from None
        if completed.returncode:
            diagnostic.seek(0)
            raise CompileFailed(compile_category(diagnostic.read(COMPILE_DIAGNOSTIC_LIMIT)))
    require_running()

def static_x86_elf(path):
    # Independent ELF header/program-table check: exact x86_64, no interpreter.
    with path.open("rb") as stream:
        header=stream.read(64)
        require(len(header)==64 and header[:6]==bytes((0x7f,0x45,0x4c,0x46,2,1))
                and int.from_bytes(header[18:20],"little")==62,"not an x86_64 ELF")
        offset=int.from_bytes(header[32:40],"little")
        entsize=int.from_bytes(header[54:56],"little")
        number=int.from_bytes(header[56:58],"little")
        require(entsize==56 and 0<number<=128 and 64<=offset<=65536,"invalid ELF program headers")
        stream.seek(offset)
        table=stream.read(entsize*number)
    types=[int.from_bytes(table[i:i+4],"little") for i in range(0,len(table),entsize)]
    require(len(table)==entsize*number and 1 in types and 3 not in types,"guest executable requires dynamic interpreter")

def stock_inputs(commit):
    guest=ROOT/"dist/guest"
    with diagnostic_phase("stock-guest-evidence"):
        stock.verify(guest);stock.production_evidence(guest,"standard",commit)
        meta=bench.guest_artifacts(guest,ROOT/"Containerfile",commit)
    with diagnostic_phase("stock-vmm-pins"):
        stock_sha,stock_size=digest(guest/"vmlinux",128<<20)
        root_sha,root_size=digest(guest/"rootfs.ext4",8<<30)
        vmm_sha,_=digest(ROOT/"dist/bin/cloud-hypervisor",128<<20)
        remote_sha,_=digest(ROOT/"dist/bin/ch-remote",128<<20)
        require(stock_sha==live.STOCK_SHA and root_sha==meta["guest_rootfs_sha256"]
                and vmm_sha==meta["cloud_hypervisor_expected_sha256"]
                and remote_sha==meta["ch_remote_expected_sha256"],"verified benchmark inputs mismatch")
    with diagnostic_phase("stock-compiler-provenance"):
        return {"stock_kernel":{"sha256":stock_sha,"bytes":stock_size},
                "stock_rootfs":{"sha256":root_sha,"bytes":root_size,"rpms_sha256":meta["guest_rpms_sha256"]},
                "vmm":{"version":meta["cloud_hypervisor_version"],"sha256":vmm_sha,"remote_sha256":remote_sha},
                "init_source_sha256":digest(SOURCE,65536)[0],
                "compiler":{"cc_version":tool_version(["/usr/bin/cc","-dumpfullversion","-dumpversion"]),
                            "cc_sha256":digest(Path("/usr/bin/cc").resolve(strict=True),128<<20)[0],
                            "libc6_dev_version":tool_version(["dpkg-query","-W","-f=${Version}","libc6-dev"]),
                            "binutils_version":tool_version(["dpkg-query","-W","-f=${Version}","binutils"]),
                            "flags":"-std=c17 -O2 -Wall -Wextra -Werror -static"}}

def inputs(commit):
    # The ordinary paired path still requires the candidate to be verified
    # against this exact current source. Fixed historic reuse is a separate
    # explicit script and cannot supply alternative inputs to this CLI.
    result=stock_inputs(commit)
    with diagnostic_phase("candidate-build"):
        candidate=ROOT/"dist/guest-kernel-hardened"
        evidence=builder.verify(candidate,commit)
        hard_sha,hard_size=digest(candidate/"bzImage",128<<20)
        require(hard_sha==evidence["kernel_sha256"] and hard_size==int(evidence["kernel_size_bytes"]),
                "verified candidate kernel input mismatch")
        result["hardened_kernel"]={"sha256":hard_sha,"bytes":hard_size,"config_sha256":evidence["final_config_sha256"]}
    return result

def prepare(base,work):
    binary=work/"bench-init"
    with diagnostic_phase("instrument-compile"):
        compile_guest(binary)
    with diagnostic_phase("instrument-elf-selftest"):
        static_x86_elf(binary)
        selftest=subprocess.check_output([str(binary),"--selftest"],stdin=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=5).decode("ascii").strip()
        require(selftest==cpu_checksum(1024),"guest deterministic compute selftest mismatch")
    image,identity,init_sha=inject_benchmark(base,work,binary)
    with diagnostic_phase("instrument-capacity"):
        raw=subprocess.check_output(["tune2fs","-l",str(image)],stdin=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
        require(len(raw)<=65536,"ext4 capacity metadata exceeds bound")
        free=re.search(rb"(?m)^Free blocks:\s*([0-9]{1,12})$",raw)
        block=re.search(rb"(?m)^Block size:\s*([0-9]{1,8})$",raw)
        require(free and block and int(free[1])*int(block[1])>=DISK_BYTES+(8<<20),
                "benchmark rootfs lacks fixed synthetic disk working space")
    return image,identity,init_sha

def inject_benchmark(base,work,binary):
    image=work/"benchmark.ext4"
    with diagnostic_phase("instrument-copy"):
        checked(["cp","--reflink=auto","--",str(base),str(image)],timeout=120)
    # Private file-only ext4 edit. No host mount, no installed guest mutation.
    with diagnostic_phase("instrument-debugfs"):
        checked(["debugfs","-w","-R",f"write {binary} /ironcell-kernel-bench",str(image)])
        checked(["debugfs","-w","-R","set_inode_field /ironcell-kernel-bench mode 0100755",str(image)])
        info=subprocess.check_output(["debugfs","-R","stat /ironcell-kernel-bench",str(image)],
                                     stdin=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
        require(len(info)<=4096 and re.search(rb"Mode:\s+0755\b",info),"benchmark init mode mismatch")
        extracted=work/"extracted-init"
        checked(["debugfs","-R",f"dump /ironcell-kernel-bench {extracted}",str(image)])
        require(digest(extracted,16<<20)==digest(binary,16<<20),"benchmark init extraction mismatch")
    with diagnostic_phase("instrument-fsck"):
        checked(["e2fsck","-fn",str(image)],timeout=120)
    with diagnostic_phase("instrument-hash"):
        return image,digest(image,8<<30),digest(binary,16<<20)[0]

def valid_release(version,mode,exact_release=None):
    if exact_release is None:
        return live.observed_version(f"Linux version {version} x".encode("ascii"),mode)==version
    # Internal direct-boot fixture only; no CLI/runtime production pin
    # override. Historic caller supplies a release from fixed verified pins.
    return mode=="hardened" and version==exact_release and re.fullmatch(r"[A-Za-z0-9._+~-]{1,128}",version) is not None

def parse_serial(line,mode,exact_release=None):
    if line.startswith(b"IRONCELL_BENCH_FAILED"):
        marker=re.fullmatch(rb"IRONCELL_BENCH_FAILED v1(?: ([a-z-]{1,32}))?",line)
        require(marker is not None,"invalid guest failure marker")
        phase=marker[1].decode("ascii") if marker[1] else None
        require(phase is None or phase in GUEST_FAILURE_PHASES,"invalid guest failure marker")
        raise GuestFailure(phase)
    if line.startswith(b"IRONCELL_BENCH_READY"):
        m=READY.fullmatch(line)
        require(m is not None,"invalid guest readiness marker")
        version=m[1].decode("ascii")
        require(valid_release(version,mode,exact_release),"guest version mismatch")
        return "ready",version
    if line.startswith(b"IRONCELL_BENCH_RESULT"):
        m=RESULT.fullmatch(line)
        require(m is not None,"invalid fixed guest result")
        durations=list(map(int,m.groups()[:5]))
        require(all(0<x<=MAX_NS for x in durations) and m[6].decode("ascii")==CPU_SUM
                and int(m[7])==MEMORY_SUM,"guest benchmark checksum or duration mismatch")
        return "result",dict(zip(METRICS[1:6],durations))
    return None

def observed_hwm(pid):
    try:
        with open(f"/proc/{pid}/status","rb") as stream: raw=stream.read(65537)
        m=re.search(rb"(?m)^VmHWM:\s*([0-9]{1,12}) kB$",raw)
        return int(m[1])*1024 if m and len(raw)<=65536 else 0
    except OSError:return 0

def run_trial(work,base,base_identity,mode,kernel_identity,affinity):
    kernel=ROOT/("dist/guest/vmlinux" if mode=="stock" else "dist/guest-kernel-hardened/bzImage")
    return _run_verified_trial(work,base,base_identity,mode,kernel_identity,affinity,kernel)

def _run_verified_trial(work,base,base_identity,mode,kernel_identity,affinity,kernel,exact_release=None,boot_projection=None,stock_init_on_free=False):
    # Private helper shared with the separately verified fixed historic
    # artifact experiment; never accepts a caller-selected CLI path.
    with diagnostic_phase("trial-identity"):
        require(type(stock_init_on_free) is bool,"invalid fixed stock diagnostic mode")
        if stock_init_on_free:
            require(mode=="stock" and exact_release is None and boot_projection is not None
                    and kernel==ROOT/"dist/guest/vmlinux" and kernel_identity["sha256"]==live.STOCK_SHA
                    and os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
                    and os.environ.get("GITHUB_EVENT_NAME")=="workflow_dispatch"
                    and os.environ.get("IRONCELL_KVM_STOCK_INIT_FREE")=="v1",
                    "invalid fixed stock diagnostic mode")
        require(digest(kernel,128<<20)==(kernel_identity["sha256"],kernel_identity["bytes"]),"kernel changed")
        require_running()
        trial=Path(tempfile.mkdtemp(prefix="vm-",dir=work))
    result=None
    disk=trial/"rootfs.ext4";sock=trial/"api.sock";serial=trial/"serial.log"
    process=None
    try:
        with diagnostic_phase("trial-identity"):
            checked(["cp","--reflink=auto","--",str(base),str(disk)],timeout=120)
            require(digest(disk,8<<30)==base_identity,"trial rootfs differs")
        cmdline="console=ttyS0 root=/dev/vda rw panic=1 rootwait init=/ironcell-kernel-bench"
        if stock_init_on_free:cmdline+=" init_on_free=1"
        args=["taskset","-c",",".join(map(str,affinity)),str(ROOT/"dist/bin/cloud-hypervisor"),
              "--api-socket",str(sock),"--kernel",str(kernel),"--cmdline",cmdline,
              "--disk",f"path={disk},image_type=raw","--cpus","boot=1","--memory","size=512M",
              "--serial",f"file={serial}","--console","off"]
        with diagnostic_phase("trial-spawn"):
            require_running()
            start=time.monotonic_ns()
            process=subprocess.Popen(args,cwd=trial,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        with diagnostic_phase("trial-serial"):
            offset=0;pending=b"";ready=None;version=None;hwm=0;ready_hwm=None
            deadline=time.monotonic()+120
            while time.monotonic()<deadline and result is None:
                require_running()
                require(process.poll() is None,"VMM exited before readiness" if ready is None else "VMM exited before result")
                hwm=max(hwm,observed_hwm(process.pid))
                try:
                    fd=os.open(serial,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
                except FileNotFoundError:pass
                else:
                    with os.fdopen(fd,"rb") as stream:
                        info=os.fstat(stream.fileno())
                        require(stat.S_ISREG(info.st_mode) and offset<=info.st_size<=MAX_LOG,"serial evidence exceeds bound")
                        stream.seek(offset)
                        chunk=stream.read(MAX_LOG-offset+1)
                    offset+=len(chunk);require(offset<=MAX_LOG,"serial evidence exceeds bound")
                    pending+=chunk
                    lines=pending.split(b"\n");pending=lines.pop()
                    for line in lines:
                        line=line.rstrip(b"\r")
                        if boot_projection is not None and (ready is None or getattr(boot_projection,"observe_through_result",False)):
                            boot_projection.observe(line)
                        marker=parse_serial(line,mode,exact_release)
                        if marker is None:continue
                        if marker[0]=="ready":
                            require(ready is None and result is None,"duplicate readiness")
                            ready=time.monotonic_ns();version=marker[1]
                            if boot_projection is not None:
                                hwm=max(hwm,observed_hwm(process.pid));ready_hwm=hwm
                        else:
                            require(ready is not None and result is None,"out-of-order/duplicate result")
                            result=marker[1]
                if ready is not None:require(ready-start<=60*1_000_000_000,"guest boot exceeded bound")
                if result is None:time.sleep(.01)
            require_running()
            require(ready is not None and version is not None,"guest readiness timeout")
            require(result is not None,"guest result timeout")
            hwm=max(hwm,observed_hwm(process.pid))
            require(hwm>0,"VMM memory observation unavailable")
            result.update(boot_ns=ready-start,vmm_hwm_bytes=hwm,linux_release=version)
            if boot_projection is not None:
                result["boot_projection"]=boot_projection.finish(ready_hwm,hwm)
        # Graceful shutdown of only the directly owned child, no global
        # process lookup/host-network state. A failed shutdown is not a sample.
        with diagnostic_phase("trial-teardown"):
            require(sock.is_socket(),"VMM API socket missing")
            # CH v55.0 shutdown is vm.shutdown (guest only); its VMM
            # event loop deliberately remains alive. shutdown-vmm
            # requests vmm.shutdown and is the exact owned-child exit.
            checked([str(ROOT/"dist/bin/ch-remote"),"--api-socket",str(sock),"shutdown-vmm"],timeout=10)
            require(process.wait(timeout=10)==0,"VMM did not exit cleanly")
    finally:
        with diagnostic_phase("trial-teardown"):
            if process is not None:reap_owned(process)
            # If reap_owned failed, preserve the private live disk and abort;
            # never remove a trial's files while its VMM remains alive.
            for path in (disk,sock,serial):
                path.unlink(missing_ok=True)
            require(not any(p.exists() or p.is_symlink() for p in (disk,sock,serial)),"trial resource remains")
            shutil.rmtree(trial)
            require(not trial.exists(),"trial directory remains")
    with diagnostic_phase("trial-teardown"):require_running()
    return result

def order(pair):
    return ["stock","hardened"] if pair%2==0 else ["hardened","stock"]

def validate_sample(sample,mode,exact_release=None):
    require(type(sample) is dict and set(sample)==set(METRICS)|{"linux_release"},"sample schema mismatch")
    version=sample["linux_release"]
    require(isinstance(version,str) and valid_release(version,mode,exact_release),"sample version mismatch")
    for metric in METRICS:
        limit=1<<40 if metric=="vmm_hwm_bytes" else MAX_NS
        require(type(sample[metric]) is int and 0<sample[metric]<=limit,"invalid metric value")
    require(sample["boot_ns"]<=60*1_000_000_000,"boot exceeds bound")

def summarize(pairs):
    require(type(pairs) is list and len(pairs)==PAIR_COUNT,"incomplete paired repetitions")
    for index,pair in enumerate(pairs):
        require(type(pair) is dict and set(pair)=={"pair","order","stock","hardened"}
                and type(pair["pair"]) is int and pair["pair"]==index+1 and pair["order"]==order(index),
                "pair order mismatch")
        for mode in ("stock","hardened"):validate_sample(pair[mode],mode)
    return summarize_metrics([(p["stock"],p["hardened"]) for p in pairs])

def summarize_metrics(comparisons):
    require(len(comparisons)==PAIR_COUNT,"incomplete paired repetitions")
    metrics={}
    for metric in METRICS:
        stock_values=[p[0][metric] for p in comparisons]
        hard_values=[p[1][metric] for p in comparisons]
        effects=[100*(b/a-1) for a,b in zip(stock_values,hard_values)]
        med=statistics.median(effects);mad=statistics.median(abs(x-med) for x in effects)
        worse=sum(x>0 for x in effects);better=sum(x<0 for x in effects)
        if med>10 and worse>=5 and med-mad>10: verdict="material_regression_observed"
        elif med< -10 and better>=5 and med+mad< -10: verdict="material_improvement_observed"
        elif abs(med)>10 or mad>10: verdict="noise_dependent_or_inconclusive"
        else:verdict="no_clear_material_regression_observed"
        item={"stock_median":round(statistics.median(stock_values)),"hardened_median":round(statistics.median(hard_values)),
              "paired_effect_percent":[round(x,1) for x in effects],"median_effect_percent":round(med,1),
              "median_absolute_deviation_percentage_points":round(mad,1),"worse_pairs":worse,
              "classification":verdict,"effect_direction":"positive means slower or more host RSS"}
        if metric in ("disk_write_ns","disk_read_ns","http_ns"):
            amount=HTTP_COUNT if metric=="http_ns" else DISK_BYTES
            scale=1 if metric=="http_ns" else 1/(1024*1024)
            item.update(throughput_unit="requests/s" if metric=="http_ns" else "MiB/s",
                        stock_median_throughput=round(statistics.median(amount*1e9/x*scale for x in stock_values),1),
                        hardened_median_throughput=round(statistics.median(amount*1e9/x*scale for x in hard_values),1),
                        median_paired_throughput_effect_percent=round(statistics.median(100*(a/b-1) for a,b in zip(stock_values,hard_values)),1))
        metrics[metric]=item
    return metrics

def validate_report(report,ci,expected):
    require(type(report) is dict and set(report)=={"schema","kind","complete","ci","inputs","host_environment",
                                                  "instrumented_rootfs","init_binary_sha256","conditions","warmups","pairs","metrics"}
            and type(report["schema"]) is int and report["schema"]==1 and report["kind"]=="ironcell_paired_guest_kernel_microbenchmark"
            and report["complete"] is True and bench.exact_equal(report["ci"],ci)
            and bench.exact_equal(report["inputs"],expected) and bench.exact_equal(report["conditions"],CONDITIONS),
            "report identity/scope mismatch")
    bench.validate_environment(report["host_environment"])
    root=report["instrumented_rootfs"]
    require(type(root) is dict and set(root)=={"sha256","bytes"} and re.fullmatch(r"[0-9a-f]{64}",root["sha256"])
            and type(root["bytes"]) is int and root["bytes"]==expected["stock_rootfs"]["bytes"]
            and root["sha256"]!=expected["stock_rootfs"]["sha256"]
            and re.fullmatch(r"[0-9a-f]{64}",report["init_binary_sha256"]),"instrumented rootfs evidence mismatch")
    warm=report["warmups"]
    require(type(warm) is dict and set(warm)=={"stock","hardened"},"warmup scope mismatch")
    for mode in warm:validate_sample(warm[mode],mode)
    require(bench.exact_equal(report["metrics"],summarize(report["pairs"])),"computed metrics mismatch")
    for mode in warm:
        require(all(pair[mode]["linux_release"]==warm[mode]["linux_release"] for pair in report["pairs"]),
                "same-kernel sample observed another release")

def run(ci,expected,output):
    require(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
            and os.environ.get("GITHUB_EVENT_NAME")=="workflow_dispatch" and os.environ.get("IRONCELL_KVM_PAIRED_KERNEL")=="v1"
            and os.geteuid()==0 and Path("/dev/kvm").is_char_device(),"requires disposable hosted manual KVM")
    require(not Path("/var/lib/ironcell").exists(),"refusing an existing IronCell host")
    affinity=sorted(os.sched_getaffinity(0))[:2];require(len(affinity)==2,"requires two available logical CPUs")
    require_running()
    work=Path(tempfile.mkdtemp(prefix="ironcell-kernel-paired-",dir="/tmp"))
    preserved=False
    try:
        image,identity,init_sha=prepare(ROOT/"dist/guest/rootfs.ext4",work)
        def trial(mode,block):
            try:result=run_trial(work,image,identity,mode,expected[f"{mode}_kernel"],affinity)
            except PhaseFailure as error:raise error.attach(mode,block)
            time.sleep(1);return result
        warmup={mode:trial(mode,0) for mode in order(0)}
        pairs=[]
        for i in range(PAIR_COUNT):
            entry={"pair":i+1,"order":order(i)}
            for mode in entry["order"]:entry[mode]=trial(mode,i+1)
            pairs.append(entry)
        with diagnostic_phase("instrument-hash"):require(digest(image,8<<30)==identity,"instrumented base changed")
    except UnreapedVMM:
        preserved=True
        raise
    finally:
        if not preserved:shutil.rmtree(work)
    require_running()
    with diagnostic_phase("report-verify"):
        report={"schema":1,"kind":"ironcell_paired_guest_kernel_microbenchmark","complete":True,"ci":ci,
                "inputs":expected,"host_environment":bench.host_environment(),
                "instrumented_rootfs":{"sha256":identity[0],"bytes":identity[1]},"init_binary_sha256":init_sha,
                "conditions":CONDITIONS,"warmups":warmup,"pairs":pairs,"metrics":summarize(pairs)}
        validate_report(report,ci,expected)
    with diagnostic_phase("report-write"):bench.write_report(output,report)
    print("Completed six paired direct-boot kernel microbenchmark repetitions; no installed or workload SLO claim")

def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument("command",choices=("run","verify"))
    parser.add_argument("--source-commit",required=True);parser.add_argument("--run-id",required=True)
    parser.add_argument("--run-attempt",required=True);parser.add_argument("--report",required=True,type=Path)
    args=parser.parse_args()
    try:
        ci=bench.expected_ci(args.source_commit,args.run_id,args.run_attempt)
        if args.command=="run":
            # Reject local invocation before reading guest artifacts.
            require(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
                    and os.environ.get("GITHUB_EVENT_NAME")=="workflow_dispatch" and os.environ.get("IRONCELL_KVM_PAIRED_KERNEL")=="v1",
                    "requires hosted manual KVM")
        if args.command=="run":
            # Signal handler only marks cancellation; the owned child handle
            # is always available to the finally/reap path before cleanup.
            signal.signal(signal.SIGTERM,cancel)
            signal.signal(signal.SIGINT,cancel)
        expected=inputs(args.source_commit)
        if args.command=="run":run(ci,expected,args.report)
        else:
            with diagnostic_phase("report-verify"):validate_report(bench.load_report(args.report),ci,expected)
            print("Verified complete paired kernel report and exact input pins")
    except CompileFailed as error:
        print(f"paired guest-kernel benchmark: phase=instrument-compile cause={error.category}",file=sys.stderr)
        return 1
    except PhaseFailure as error:
        print("paired guest-kernel benchmark:",error.diagnostic(),file=sys.stderr)
        return 1
    except UnreapedVMM:
        print("paired guest-kernel benchmark: phase=trial-teardown cause=owned-child-unreaped",file=sys.stderr)
        return 1
    except (OSError,ValueError,TypeError,KeyError,UnicodeError,RuntimeError,subprocess.SubprocessError):
        print("paired guest-kernel benchmark: fixed input, trial, teardown or report verification failed",file=sys.stderr)
        return 1
    return 0
if __name__=="__main__":raise SystemExit(main())

#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Held private read-only adapter for future isolated hosted Memos driver.

No executable entry point. Never invoke outside the exact guarded disposable
runner. Tests cover only synthetic bounded helpers and mock subprocesses.
"""
import importlib.util
import os
from pathlib import Path
import re
import select
import selectors
import stat
import subprocess
import time

ROOT=Path(__file__).resolve().parents[1]
def load(name):
    spec=importlib.util.spec_from_file_location(name,ROOT/"scripts"/(name+".py"))
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod

C=load("kvm-memos-runtime-collect")
S=load("kvm-memos-spent")
D=C.D
need=D.need
DIR_FLAGS=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
FILE_FLAGS=os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK


def identity(st):
    return st.st_dev,st.st_ino


def bounded_read(parent,name,limit):
    # name is a private fixed relative entry or validated decimal FD number.
    need(type(name) is str and re.fullmatch(r"[a-z0-9_]+",name) and type(limit) is int and 1<=limit<=128*1024)
    fd=os.open(name,FILE_FLAGS,dir_fd=parent)
    try:
        need(stat.S_ISREG(os.fstat(fd).st_mode))
        raw=bytearray()
        while len(raw)<=limit:
            chunk=os.read(fd,min(4096,limit+1-len(raw)))
            if not chunk:break
            raw.extend(chunk)
        need(len(raw)<=limit)
        return bytes(raw)
    finally:os.close(fd)


def fixed_dir(parent,name):
    need(type(name) is str and re.fullmatch(r"[a-z0-9_]+",name))
    return os.open(name,DIR_FLAGS,dir_fd=parent)


def decimal_fds(parent):
    found=[]
    with os.scandir(parent) as entries:
        for entry in entries:
            need(re.fullmatch(r"0|[1-9][0-9]{0,5}",entry.name) and len(found)<C.M.MAX_FDS)
            found.append(entry.name)
    need(found and len(found)==len(set(found)))
    return sorted(found,key=int)


def no_events(fd):
    poll=select.poll();poll.register(fd,select.POLLIN|select.POLLHUP|select.POLLERR)
    return not poll.poll(0)


def cmdline(raw):
    need(type(raw) is bytes and 0<len(raw)<=8192 and raw.endswith(b"\0"))
    values=raw[:-1].split(b"\0")
    need(0<len(values)<=64 and all(v for v in values))
    return tuple(v.decode("ascii","strict") for v in values)


def read_child(command,timeout,cap,env,*,popen=subprocess.Popen,clock=time.monotonic,selector=selectors.DefaultSelector):
    """Private fixed argv runner, no shell, streaming bounded output and reap."""
    need(type(command) is tuple and command in C.COMMANDS.values() and env==C.ENV
         and type(timeout) in (int,float) and 0<timeout<=C.COMMAND_SECONDS and cap==C.COMMAND_MAX)
    deadline=clock()+timeout
    child=popen(command,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                env=dict(env),close_fds=True,start_new_session=True)
    stream=child.stdout
    try:
        need(stream is not None)
        out=bytearray()
        with selector() as sel:
            sel.register(stream,selectors.EVENT_READ)
            while True:
                left=deadline-clock();need(left>0)
                need(bool(sel.select(left)))
                chunk=os.read(stream.fileno(),min(4096,cap+1-len(out)))
                if not chunk:break
                out.extend(chunk);need(len(out)<=cap)
            left=deadline-clock();need(left>0)
            status=child.wait(timeout=left)
        need(clock()<deadline and type(status) is int and status==0)
        return status,bytes(out)
    finally:
        if stream is not None:stream.close()
        if child.poll() is None:
            # Owned direct child remains unreaped until wait; no process
            # discovery or arbitrary pid/pgid signal. Unknown reap is fatal.
            child.kill()
            child.wait(timeout=1)


class Adapter:
    """Private future hosted use only; no API or entry point.

    Constructor requires existing spent guard and owned Popen child. The
    runner must already have independently verified exact VMM executable and
    preboot clone/source pins before launch. The adapter does not launch,
    mutate network, or signal the VMM. Caller owns safe teardown.
    """
    def __init__(self,guard,process,outer,token_sha,exe_identity,*,diagnostic=D.no_diagnostic):
        diagnostic("binding-guard")
        need(os.geteuid()==0 and D.namespace(outer) and D.sha(token_sha) and D.identity(exe_identity))
        source,run_id=S.hosted_identity(os.environ)
        need(type(process) is subprocess.Popen and process.poll() is None and D.integer(process.pid))
        need(guard.root==ROOT and guard.source==source and guard.work==Path(os.environ["RUNNER_TEMP"])/("ironcell-memos-object-binding-"+run_id))
        need(Path.cwd()==ROOT and Path(os.environ["GITHUB_WORKSPACE"])==ROOT)
        guard.recheck()
        self.guard=guard;self.process=process;self.outer=outer;self.exe_identity=exe_identity
        self.argv=D.fixed_argv(ROOT,guard.work,source,run_id,guard.generation_sha256,token_sha)
        need(tuple(process.args)==self.argv)
        self.fds=[]
        try:
            diagnostic("binding-proc-open")
            self.proc=self._own(os.open("/proc",DIR_FLAGS))
            self.selfproc=self._own(fixed_dir(self.proc,str(os.getpid())))
            self.parent1=self._own(fixed_dir(self.proc,"1"))
            self.selfns=self._own(fixed_dir(self.selfproc,"ns"))
            self.initns=self._own(fixed_dir(self.parent1,"ns"))
            diagnostic("binding-namespace")
            self.namespace=self.current()
            diagnostic("binding-pidfd")
            self.pidfd=self._own(os.pidfd_open(process.pid,0))
            self.procdir=self._own(fixed_dir(self.proc,str(process.pid)))
            self.procns=self._own(fixed_dir(self.procdir,"ns"))
            self.procnet=self._own(fixed_dir(self.procdir,"net"))
            self.procfd=self._own(fixed_dir(self.procdir,"fd"))
            self.procinfo=self._own(fixed_dir(self.procdir,"fdinfo"))
            self.selfinfo=self._own(fixed_dir(self.selfproc,"fdinfo"))
            diagnostic("binding-clone-exe")
            self.workfd=self._own(S.open_dir(guard.work))
            need(S.require_dir(self.workfd,True)==identity(os.fstat(self.workfd)))
            self.clone_id=identity(os.stat("rootfs.ext4",dir_fd=self.workfd,follow_symlinks=False))
            need(D.identity(self.clone_id) and self.clone_id==guard._clone_identity)
            exe=os.stat(ROOT/"dist/bin/cloud-hypervisor")
            need(stat.S_ISREG(exe.st_mode) and identity(exe)==exe_identity)
            diagnostic("binding-anchor-read")
            sample=self.anchor()
            diagnostic("binding-anchor-contract")
            C.process_anchor(sample,process.pid)
        except BaseException:
            self.close()
            raise

    def _own(self,fd):
        self.fds.append(fd);return fd

    def close(self):
        while self.fds:os.close(self.fds.pop())

    def current(self):
        a=os.readlink("net",dir_fd=self.selfns);b=os.readlink("net",dir_fd=self.initns)
        need(D.namespace(a) and b==self.outer and a!=b)
        if hasattr(self,"namespace"):need((a,b)==self.namespace)
        return a,b

    def read_command(self,argv,timeout,cap,env):
        self.current()
        need(argv in C.COMMANDS.values())
        # Fixed system tool paths only. Trust host root, require ordinary
        # root-owned executable file (may be distro symlink).
        info=os.stat(argv[0])
        need(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_mode&0o022==0 and info.st_mode&0o111!=0)
        result=read_child(argv,timeout,cap,env)
        self.current()
        return result

    def read_forward(self,label,timeout,cap):
        self.current();need(label in ("ipv4","ipv6") and type(timeout) in (int,float) and 0<timeout<=3 and cap==16)
        start=time.monotonic()
        # /proc/sys/net namespace-sensitive, exact fixed labels, read only.
        sysfd=fixed_dir(self.proc,"sys")
        try:
            netfd=fixed_dir(sysfd,"net")
            try:
                family=fixed_dir(netfd,label)
                try:
                    if label=="ipv4":raw=bounded_read(family,"ip_forward",cap)
                    else:
                        conf=fixed_dir(family,"conf")
                        try:
                            allfd=fixed_dir(conf,"all")
                            try:
                                raw=bounded_read(allfd,"forwarding",cap)
                                need(bounded_read(allfd,"disable_ipv6",cap)==b"1\n")
                            finally:os.close(allfd)
                        finally:os.close(conf)
                finally:os.close(family)
            finally:os.close(netfd)
        finally:os.close(sysfd)
        need(time.monotonic()-start<timeout);self.current();return raw

    def anchor(self):
        self.current();need(self.process.poll() is None and no_events(self.pidfd))
        pid=self.process.pid
        need(identity(os.stat(str(pid),dir_fd=self.proc,follow_symlinks=False))==identity(os.fstat(self.procdir)))
        result={"pidfd_raw":bounded_read(self.selfinfo,str(self.pidfd),4096),"pidfd_live":True,
                "procdir":identity(os.fstat(self.procdir)),"stat":bounded_read(self.procdir,"stat",8192).decode("ascii"),
                "namespace":os.readlink("net",dir_fd=self.procns)}
        need(no_events(self.pidfd) and self.process.poll() is None and result["namespace"]==self.namespace[0])
        return result

    def inspect(self,*,diagnostic=D.no_diagnostic):
        start=time.monotonic()
        diagnostic("binding-process-paths")
        self.current();self.guard.recheck()
        need(identity(os.stat("rootfs.ext4",dir_fd=self.workfd,follow_symlinks=False))==self.clone_id)
        exe=identity(os.stat("exe",dir_fd=self.procdir))
        argv=cmdline(bounded_read(self.procdir,"cmdline",8192))
        info=os.stat("api.sock",dir_fd=self.workfd,follow_symlinks=False)
        diagnostic("binding-process-fds")
        rows=[]
        names=decimal_fds(self.procfd)
        for fd in names:
            need(time.monotonic()-start<5)
            target=os.readlink(fd,dir_fd=self.procfd)
            st=os.stat(fd,dir_fd=self.procfd)
            rdev=(os.major(st.st_rdev),os.minor(st.st_rdev))
            raw=bounded_read(self.procinfo,fd,4096) if target=="/dev/net/tun" or rdev==(10,200) else None
            # Consecutive readlink/stat identity prevents silent projection of
            # observable FD replacement during the sample.
            need(os.readlink(fd,dir_fd=self.procfd)==target and identity(os.stat(fd,dir_fd=self.procfd))==identity(st))
            rows.append((int(fd),target,st.st_mode,st.st_dev,st.st_ino,rdev,raw))
        need(decimal_fds(self.procfd)==names)
        diagnostic("binding-unix-read")
        unix=bounded_read(self.procnet,"unix",128*1024)
        again=os.stat("api.sock",dir_fd=self.workfd,follow_symlinks=False)
        need((identity(again),again.st_uid,again.st_mode)==(identity(info),info.st_uid,info.st_mode))
        self.current();self.guard.recheck();need(time.monotonic()-start<5)
        return {"argv":argv,"exe":exe,"clone":self.clone_id,"socket_path":identity(info),
                "socket_owner":info.st_uid,"socket_mode":info.st_mode,"unix_raw":unix,"fds":rows}

    def observe(self,*,diagnostic=D.no_diagnostic):
        """Actual read-only sample. Only the initial call supplies a stage callback."""
        diagnostic("binding-guard")
        self.guard.recheck()
        net=C.collect_network(outer=self.outer,current=self.current,read_command=self.read_command,read_forward=self.read_forward,
                              diagnostic=diagnostic)
        result=C.collect_process(pid=self.process.pid,network=net,expected_argv=self.argv,
                 clone_id=self.clone_id,exe_id=self.exe_identity,anchor=self.anchor,
                 inspect=lambda:self.inspect(diagnostic=diagnostic),diagnostic=diagnostic)
        diagnostic("binding-final-guard")
        self.guard.recheck()
        return result

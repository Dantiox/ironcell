#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Disposable hosted KVM proof; no production launch hook or state editing."""
import ctypes
import hashlib
import http.client
import importlib.util
import json
import os
import pathlib
import re
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import tomllib

ROOT=pathlib.Path(__file__).resolve().parents[1]
STATE=pathlib.Path("/var/lib/ironcell/state.json")
CONFIG=pathlib.Path("/etc/ironcell/config.toml")
API=pathlib.Path("/run/ironcell/api.sock")
CH=ROOT/"dist/bin/cloud-hypervisor"
WRAPPER=ROOT/"scripts/kvm-interrupted-launch-wrapper.py"
TARGET="iso-crash-fence"
SIBLING="iso-crash-sibling"
IMAGE="docker.io/nginx/nginx-unprivileged@sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8"
PORT=23021
SIBLING_PORT=23022
LIMIT=1024*1024
_spec=importlib.util.spec_from_file_location("fixture_wrapper",WRAPPER)
_wrapper=importlib.util.module_from_spec(_spec);_spec.loader.exec_module(_wrapper)

def require(test):
    if not test: raise RuntimeError("fixture assertion")

def command(args,timeout=20):
    # Fixed local utility only. Stream bounded output before allocating it,
    # and signal its own stable kernel handle if deadline/size is exceeded.
    proc=subprocess.Popen(args,cwd=ROOT,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    fd=os.pidfd_open(proc.pid)
    try:
        deadline=time.monotonic()+timeout
        poll=select.poll();poll.register(proc.stdout,select.POLLIN|select.POLLHUP)
        output=bytearray()
        while True:
            remain=deadline-time.monotonic()
            require(remain>0 and bool(poll.poll(max(1,int(remain*1000)))))
            data=os.read(proc.stdout.fileno(),min(65536,LIMIT+1-len(output)))
            if not data: break
            output.extend(data);require(len(output)<=LIMIT)
        status=proc.wait(timeout=max(.1,deadline-time.monotonic()))
        if status: raise subprocess.CalledProcessError(status,args)
        return bytes(output)
    finally:
        try:
            if proc.poll() is None:
                signal.pidfd_send_signal(fd,signal.SIGKILL)
                proc.wait(timeout=10)
        finally:
            proc.stdout.close()
            os.close(fd)


def guarded():
    return (os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("RUNNER_ENVIRONMENT")=="github-hosted"
        and os.getenv("GITHUB_EVENT_NAME")=="workflow_dispatch" and os.getenv("IRONCELL_KVM_INTERRUPTED_LAUNCH_ACCEPTANCE")=="fixture-v1"
        and re.fullmatch(r"[0-9a-f]{40}",os.getenv("IRONCELL_BUILD_COMMIT","")) is not None)

def read_state():
    require(STATE.stat().st_size<=64*1024*1024)
    return json.loads(STATE.read_bytes())

def proc_stat(pid):
    tail=pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")",1)[1].split()
    return tail[0],int(tail[1]),int(tail[19])

def identity(path):
    item=path.stat(follow_symlinks=False)
    return item.st_dev,item.st_ino,stat.S_IFMT(item.st_mode),item.st_size

def executable(pid):
    item=pathlib.Path(f"/proc/{pid}/exe").stat()
    return item.st_dev,item.st_ino

class Owned:
    def __init__(self,pid,parent=None):
        require(pid>1)
        self.pid=pid
        self.fd=os.pidfd_open(pid)
        try:
            self.start=proc_stat(pid)[2]
            if parent is not None: require(proc_stat(pid)[1]==parent)
            require(self.alive())
        except BaseException:
            os.close(self.fd)
            raise
    def alive(self):
        poll=select.poll();poll.register(self.fd,select.POLLIN)
        return not poll.poll(0)
    def send(self,sig):
        require(self.alive() and proc_stat(self.pid)[2]==self.start)
        signal.pidfd_send_signal(self.fd,sig)
    def wait(self,seconds):
        poll=select.poll();poll.register(self.fd,select.POLLIN)
        require(bool(poll.poll(int(seconds*1000))))
    def stop(self):
        if self.alive():
            self.send(signal.SIGKILL)
        self.wait(10)
        try: os.waitpid(self.pid,os.WNOHANG)
        except ChildProcessError: pass

class UnixHTTP(http.client.HTTPConnection):
    def __init__(self,path,timeout,peer=None):
        super().__init__("localhost",timeout=timeout);self.path=path;self.peer=peer
    def connect(self):
        self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);self.sock.settimeout(self.timeout)
        self.sock.connect(str(self.path))
        if self.peer is not None:
            pid,uid,_=struct.unpack("3i",self.sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            require(pid==self.peer and uid==0)

def request(conn,method,path,token=None,body=None):
    try:
        headers={}
        if token is not None: headers["Authorization"]="Bearer "+token
        data=None
        if body is not None: data=json.dumps(body).encode();headers["Content-Type"]="application/json"
        conn.request(method,path,body=data,headers=headers)
        reply=conn.getresponse();raw=reply.read(LIMIT+1);require(len(raw)<=LIMIT)
        result=json.loads(raw) if raw else None
        return reply.status,result
    finally: conn.close()

def eventually(fn,seconds=50):
    deadline=time.monotonic()+seconds
    while time.monotonic()<deadline:
        try:
            result=fn()
            if result: return result
        except (OSError,ValueError,RuntimeError,http.client.HTTPException,subprocess.SubprocessError): pass
        time.sleep(.2)
    raise RuntimeError("fixture deadline")

def socket_path(name): return pathlib.Path("/run/ironcell/vms")/f"{name}.sock"
def disk_path(name): return pathlib.Path("/var/lib/ironcell/vms")/name/"rootfs.ext4"
def tap_name(name): return "irtap-"+hashlib.sha256(name.encode()).hexdigest()[:8]

class Fixture:
    def __init__(self,work):
        self.work=work;self.daemon=None;self.popen=None;self.owned=[];self.launches={};self.launch_counts={TARGET:0,SIBLING:0}
        self.gate=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.gate.bind(str(work/"gate.sock"));self.gate.listen(2);self.gate.settimeout(.2)
        self.done=threading.Event();self.armed=False;self.no_new_launches=False;self.unexpected_launch=False;self.barrier=threading.Event();self.release=threading.Event();self.error=False
        self.token=pathlib.Path("/etc/ironcell/auth/bootstrap-token").read_text().strip()
        require(bool(re.fullmatch(r"ic_[0-9a-f]{64}",self.token)))
        self.thread=threading.Thread(target=self.serve,daemon=True);self.thread.start()
    def serve(self):
        while not self.done.is_set():
            try: conn,_=self.gate.accept()
            except socket.timeout: continue
            except OSError: return
            try:
                with conn:
                    conn.settimeout(10)
                    pid,uid,_=struct.unpack("3i",conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                    raw=b""
                    while not raw.endswith(b"\n"):
                        chunk=conn.recv(64-len(raw))
                        require(bool(chunk) and len(raw)+len(chunk)<64)
                        raw+=chunk
                    name=raw[:-1].decode("ascii")
                    require(uid==0 and name in (TARGET,SIBLING) and self.daemon is not None and self.daemon.alive())
                    child=Owned(pid,self.daemon.pid)
                    try:
                        argv=pathlib.Path(f"/proc/{pid}/cmdline").read_bytes()
                        require(len(argv)<=8192 and argv.endswith(b"\0"))
                        args=argv[:-1].split(b"\0")
                        index=args.index(str(WRAPPER).encode())
                        require(_wrapper.permitted([arg.decode("ascii") for arg in args[index+1:]])==name)
                        require(proc_stat(pid)[2]==child.start and child.alive())
                    except BaseException:
                        os.close(child.fd)
                        raise
                    self.owned.append(child)
                    self.launch_counts[name]+=1
                    expected=2 if self.armed and name==TARGET else 1
                    if self.no_new_launches or self.launch_counts[name]!=expected:
                        self.unexpected_launch=True
                        continue # close gate, never exec an unexpected new VMM
                    self.launches[name]=child
                    if self.armed and name==TARGET:
                        self.barrier.set()
                        require(self.release.wait(90) and not self.done.is_set())
                    conn.sendall(b"G")
            except Exception:
                self.error=True;self.barrier.set()
    def daemon_start(self,use_wrapper,expect_fence=False):
        original=CONFIG.read_text()
        cfg=tomllib.loads(original)
        require(cfg["runtime"]["cloud_hypervisor_bin"]==str(CH))
        require(cfg["api"]["host_update_enabled"] is False and cfg["auth"]["trust_unix_socket"] is False and cfg["api"]["web_ui_enabled"] is False)
        require(cfg["network"]["external_interface"]=="ic-host")
        text=original.replace("listen_tcp = true","listen_tcp = false")
        require(tomllib.loads(text)["api"]["listen_tcp"] is False)
        if use_wrapper:
            text=text.replace(f'cloud_hypervisor_bin = "{CH}"',f'cloud_hypervisor_bin = "{WRAPPER}"')
            require(tomllib.loads(text)["runtime"]["cloud_hypervisor_bin"]==str(WRAPPER))
        config=self.work/"daemon.toml";config.write_text(text);config.chmod(0o600)
        env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C.UTF-8","GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","GITHUB_EVENT_NAME":"workflow_dispatch","IRONCELL_KVM_INTERRUPTED_LAUNCH_ACCEPTANCE":"fixture-v1","IRONCELL_CRASH_GATE":str(self.work/"gate.sock")}
        self.popen=subprocess.Popen([str(ROOT/"target/debug/ironcelld"),"--config",str(config)],cwd=ROOT,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
        self.daemon=Owned(self.popen.pid,os.getpid());self.owned.append(self.daemon)
        if expect_fence:
            def first_inventory():
                code,cells=self.api("GET","/v1/cells")
                if code!=200: return False
                target=[c for c in cells if c["name"]==TARGET]
                require(len(target)==1 and target[0]["state"]=="recovery_required" and target[0]["pid"] is None and target[0]["process_identity"] is None)
                require(not self.unexpected_launch)
                return True
            # A successful but ambiguous first authenticated response is a
            # failure, not a condition to poll until the fence appears.
            deadline=time.monotonic()+50
            while True:
                require(time.monotonic()<deadline)
                try: result=first_inventory()
                except (OSError,http.client.HTTPException):
                    time.sleep(.2);continue
                require(result);break
        else: eventually(lambda:self.api("GET","/v1/status")[0]==200)
    def api(self,method,path,body=None,timeout=15):
        require(self.daemon is not None and self.daemon.alive())
        return request(UnixHTTP(API,timeout,self.daemon.pid),method,path,self.token,body)
    def expect(self,method,path,status,body=None,timeout=15):
        code,data=self.api(method,path,body,timeout);require(code==status);return data
    def kill_daemon(self):
        require(self.daemon is not None and self.daemon.alive())
        self.daemon.stop();self.popen.wait(timeout=10)
        self.daemon=None
    def deploy(self,name,port):
        body={"name":name,"image":IMAGE,"placement":"isolated","identity_policy":"image_user_acknowledged","vcpus":1,"memory_mib":128,"cap_add":[],"ports":[{"host_port":port,"container_port":8080,"protocol":"tcp"}]}
        plan=self.expect("POST","/v1/containers/plan",200,{"containers":[body]})
        require(plan["entries"][0]["action"]=="create" and plan["entries"][0]["creates_cell"] is True)
        result=self.expect("POST","/v1/containers/apply",200,{"containers":[body],"plan_digest":plan["plan_digest"]},240)
        require(result["complete"] is True and result["entries"][0]["action"]=="created")
        return body
    def http(self,port):
        return b"Welcome to nginx" in command(["ip","netns","exec","client","curl","-q","--noproxy","*","--connect-timeout","2","--max-time","4","--max-filesize",str(LIMIT),"-fsS",f"http://192.0.2.1:{port}/"],6)
    def vm_running(self,child,name):
        require(child.alive() and proc_stat(child.pid)[2]==child.start)
        require(executable(child.pid)==(CH.stat().st_dev,CH.stat().st_ino))
        code,ping=request(UnixHTTP(socket_path(name),5,child.pid),"GET","/api/v1/vmm.ping")
        require(code==200 and ping["pid"]==child.pid)
        code,info=request(UnixHTTP(socket_path(name),5,child.pid),"GET","/api/v1/vm.info")
        disk=disk_path(name).stat(follow_symlinks=False)
        require(stat.S_ISREG(disk.st_mode))
        fds=list(pathlib.Path(f"/proc/{child.pid}/fd").iterdir());require(len(fds)<=4096)
        owned_disk=False
        for fd in fds:
            try: observed=fd.stat()
            except FileNotFoundError: continue
            if (observed.st_dev,observed.st_ino)==(disk.st_dev,disk.st_ino): owned_disk=True
        return code==200 and info["state"]=="Running" and owned_disk
    def snapshot_identity(self):
        directory=pathlib.Path("/var/lib/ironcell/snapshots")/TARGET/"before-crash"
        manifest=directory/"manifest.json"
        disk=directory/"rootfs.ext4"
        return (identity(directory),identity(manifest),hashlib.sha256(manifest.read_bytes()).digest(),identity(disk))
    def target_resources(self):
        tap=json.loads(command(["ip","-j","-d","link","show","dev",tap_name(TARGET)]))[0]
        require(tap["linkinfo"]["info_kind"]=="tun")
        return (identity(disk_path(TARGET)),identity(socket_path(TARGET)),tap["ifindex"],tap["address"],self.snapshot_identity(),tuple(sorted(p.name for p in disk_path(TARGET).parent.iterdir())))
    def denied(self,body,frozen=False):
        before=STATE.read_bytes();resources=self.target_resources()
        rules=command(["nft","-j","list","chain","inet","ironcell","prerouting"])
        for method,path in [("POST",f"/v1/cells/{TARGET}/stop"),("DELETE",f"/v1/cells/{TARGET}"),
            ("POST",f"/v1/cells/{TARGET}/snapshots/other"),("POST",f"/v1/cells/{TARGET}/snapshots/before-crash/restore"),
            ("DELETE",f"/v1/cells/{TARGET}/snapshots/before-crash"),("POST","/v1/containers/crash-fence/stop"),("DELETE","/v1/containers/crash-fence")]:
            self.expect(method,path,409,{} if method=="POST" else None)
        for path in (f"/v1/cells/{TARGET}/start","/v1/containers/crash-fence/start"):
            code,_=self.api("POST",path,{})
            require(code==(503 if frozen else 409))
        if not frozen:
            self.expect("POST","/v1/containers",409,body)
            plan=self.expect("POST","/v1/containers/plan",200,{"containers":[body]})
            require(plan["entries"][0]["action"]=="conflict")
            self.expect("POST","/v1/containers/apply",409,{"containers":[body],"plan_digest":plan["plan_digest"]})
        require(STATE.read_bytes()==before and self.target_resources()==resources)
        require(command(["nft","-j","list","chain","inet","ironcell","prerouting"])==rules)
    def cleanup(self):
        self.done.set();self.release.set();self.gate.close();self.thread.join(timeout=12)
        failed=False
        # Stop the current owned daemon before its captured children.
        if self.daemon is not None:
            try: self.daemon.stop()
            except Exception: failed=True
        for owned in reversed(self.owned):
            try: owned.stop()
            except Exception: failed=True
            finally: os.close(owned.fd)
        if self.popen:
            try: self.popen.wait(timeout=5)
            except Exception: failed=True
        return not failed and not self.error and not self.unexpected_launch and not self.thread.is_alive()

def run():
    stage="preflight";fixture=None;success=False
    def abort(_signum,_frame):
        raise RuntimeError("fixture interrupted")
    signal.signal(signal.SIGTERM,abort);signal.signal(signal.SIGINT,abort)
    try:
        require(guarded())
        fd=os.pidfd_open(os.getpid())
        try: signal.pidfd_send_signal(fd,0)
        finally: os.close(fd)
        require(ROOT == pathlib.Path.cwd().resolve())
        cfg=tomllib.loads(CONFIG.read_text())
        require(cfg["state_dir"]=="/var/lib/ironcell" and cfg["runtime"]["run_dir"]=="/run/ironcell/vms" and cfg["api"]["unix_socket"]==str(API))
        require(cfg["runtime"]["guest_kernel"]==str(ROOT/"dist/guest/vmlinux") and cfg["runtime"]["guest_rootfs"]==str(ROOT/"dist/guest/rootfs.ext4"))
        require(cfg["runtime"]["guest_agent_port"]==9444 and cfg["placement"]["isolated_vcpus"]==2 and cfg["placement"]["isolated_memory_mib"]==1024)
        require(cfg["network"]["bridge_name"]=="irbr0" and cfg["network"]["bridge_cidr"]=="10.77.0.1/24" and cfg["network"]["egress_policy"]=="unrestricted")
        initial=read_state()
        require(all(not initial[k] for k in ("cells","containers","pending_deployments","port_forwards","desired_cells","desired_containers")))
        require(not json.loads(command(["ip","-j","-d","link","show","master","irbr0"])))
        for directory in (pathlib.Path("/var/lib/ironcell/vms"),pathlib.Path("/run/ironcell/vms")):
            require(not directory.exists() or (directory.is_dir() and not any(directory.iterdir())))
        require(not any("dnat" in e for r in json.loads(command(["nft","-j","list","chain","inet","ironcell","prerouting"]))["nftables"] if "rule" in r for e in r["rule"]["expr"]))
        # Ordinary harness must have stopped its daemon; never contact another listener.
        try:
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
                conn.settimeout(1);conn.connect(str(API))
        except (ConnectionRefusedError,FileNotFoundError): pass
        else: raise RuntimeError("existing listener")
        expected=re.search(r"^ARG CH_SHA256=([0-9a-f]{64})$", (ROOT/"Containerfile").read_text(),re.M).group(1)
        require(CH.is_file() and not CH.is_symlink())
        with CH.open("rb") as stream: require(hashlib.file_digest(stream,"sha256").hexdigest()==expected)
        command(["python3","-B","scripts/verify-guest-assets.py","dist/guest","--production-variant","standard","--expected-source",os.environ["IRONCELL_BUILD_COMMIT"]],120)
        require(ctypes.CDLL(None,use_errno=True).prctl(36,1,0,0,0)==0) # PR_SET_CHILD_SUBREAPER
        with tempfile.TemporaryDirectory(prefix="ironcell-crash-",dir="/tmp") as directory:
            fixture=Fixture(pathlib.Path(directory))
            try:
                stage="retained target and sibling"
                fixture.daemon_start(True)
                body=fixture.deploy("crash-fence",PORT)
                fixture.deploy("crash-sibling",SIBLING_PORT)
                eventually(lambda:fixture.http(PORT));eventually(lambda:fixture.http(SIBLING_PORT))
                sibling=fixture.launches[SIBLING];require(fixture.vm_running(sibling,SIBLING))
                fixture.expect("POST",f"/v1/cells/{TARGET}/stop",200,{},90)
                fixture.expect("POST",f"/v1/cells/{TARGET}/snapshots/before-crash",201,{},120)
                saved=read_state();require(saved["cells"][TARGET]["state"]=="stopped")
                ports=[p for p in saved["port_forwards"] if p["cell_name"]==TARGET]
                require(len(ports)==1 and ports[0]["host_port"]==PORT and not ports[0]["active"])
                snap=fixture.snapshot_identity()
                snapshot_disk=pathlib.Path("/var/lib/ironcell/snapshots")/TARGET/"before-crash/rootfs.ext4"
                require(saved["cells"][TARGET]["disk_gib"]==8 and snapshot_disk.stat().st_size==8*(1<<30))
                with snapshot_disk.open("rb") as stream: snapshot_hash=hashlib.file_digest(stream,"sha256").digest()
                stage="exact interrupted launch window"
                fixture.armed=True
                # A single asynchronous authenticated start. No retries.
                def launch():
                    try: fixture.api("POST",f"/v1/cells/{TARGET}/start",{},120)
                    except (OSError,http.client.HTTPException): pass
                requester=threading.Thread(target=launch,daemon=True);requester.start()
                require(fixture.barrier.wait(30) and not fixture.error)
                child=fixture.launches[TARGET]
                require(child.alive() and proc_stat(child.pid)[1]==fixture.daemon.pid)
                fixture.daemon.send(signal.SIGSTOP)
                def stopped():
                    tasks=list(pathlib.Path(f"/proc/{fixture.daemon.pid}/task").iterdir())
                    return bool(tasks) and all(proc_stat(int(t.name))[0] in ("T","t") for t in tasks)
                eventually(stopped,10)
                interrupted=read_state()
                cell=interrupted["cells"][TARGET]
                require(cell["state"]=="starting" and cell["pid"] is None and cell["process_identity"] is None)
                require(cell["created_at"]==saved["cells"][TARGET]["created_at"])
                require(fixture.snapshot_identity()==snap)
                fixture.release.set()
                eventually(lambda:fixture.vm_running(child,TARGET),60)
                agent=cell["ip_address"];require(re.fullmatch(r"10\.77\.0\.[0-9]{1,3}",agent))
                guest_token=interrupted["guest_tokens"][TARGET]
                require(re.fullmatch(r"ic_[0-9a-f]{64}",guest_token) is not None)
                require(not interrupted["pending_deployments"])
                def health():
                    code,report=request(http.client.HTTPConnection(agent,9444,3),"GET","/guest/v1/health",guest_token)
                    return code==200 and all(report.get(k)==v for k,v in {"status":"ok","agent":"ironcell-guestd","admission_inventory":1,"minimal_capabilities":1,"named_volume_mounts":1,"volume_observation":1,"managed_image_volume_policy":1,"explicit_identity_policy":1}.items()) and "guest_variant" not in report

                eventually(health,60)
                code,_=request(http.client.HTTPConnection(agent,9444,3),"GET","/guest/v1/health")
                require(code==401)
                require(read_state()==interrupted and stopped())
                require(fixture.launch_counts=={TARGET:2,SIBLING:1})
                fixture.no_new_launches=True
                before=fixture.target_resources()
                fixture.kill_daemon();requester.join(timeout=10)
                require(not requester.is_alive() and fixture.vm_running(child,TARGET))
                stage="normal recovery and denials"
                fixture.daemon_start(True,expect_fence=True)
                def fenced():
                    live=read_state();item=live["cells"][TARGET]
                    return (item["state"]=="recovery_required" and item["pid"] is None and item["process_identity"] is None
                        and not live["pending_deployments"] and not fixture.unexpected_launch and fixture.launch_counts=={TARGET:2,SIBLING:1}
                        and TARGET not in live["desired_cells"] and live["guest_tokens"][TARGET]==guest_token
                        and live["containers"]["crash-fence"]["state"]=="unknown"
                        and {k:v for k,v in live["containers"]["crash-fence"].items() if k!="state"}=={k:v for k,v in interrupted["containers"]["crash-fence"].items() if k!="state"}
                        and [p for p in live["port_forwards"] if p["cell_name"]==TARGET]==[dict(p,active=False) for p in interrupted["port_forwards"] if p["cell_name"]==TARGET]
                        and item["created_at"]==cell["created_at"] and item.get("volume_owner")==cell.get("volume_owner"))
                require(fenced() and fixture.vm_running(child,TARGET))
                require(any(c["name"]==TARGET and c["state"]=="recovery_required" and c["pid"] is None for c in fixture.expect("GET","/v1/cells",200)))
                require(b"crash-fence:tcp:23021" not in command(["nft","list","chain","inet","ironcell","prerouting"]))
                require(fixture.target_resources()==before)
                eventually(lambda:fixture.http(SIBLING_PORT))
                require(fixture.vm_running(sibling,SIBLING))
                try: fixture.http(PORT)
                except subprocess.CalledProcessError: pass
                else: raise RuntimeError("fenced publication reachable")
                fixture.denied(body)
                require(fenced() and fixture.vm_running(child,TARGET))
                stage="frozen restart and denials"
                fixture.expect("POST","/v1/maintenance",200,{"enabled":True})
                fixture.kill_daemon()
                fixture.daemon_start(True,expect_fence=True)
                require(fenced() and fixture.vm_running(child,TARGET) and fixture.vm_running(sibling,SIBLING))
                require(any(c["name"]==TARGET and c["state"]=="recovery_required" and c["pid"] is None for c in fixture.expect("GET","/v1/cells",200)))
                require(fixture.expect("GET","/v1/maintenance",200)["enabled"] is True)
                fixture.denied(body,True)
                require(fenced() and fixture.vm_running(child,TARGET) and fixture.target_resources()==before)
                stage="disposable teardown"
                with snapshot_disk.open("rb") as stream: require(hashlib.file_digest(stream,"sha256").digest()==snapshot_hash)
                fixture.expect("POST","/v1/maintenance",200,{"enabled":False})
                eventually(lambda:fixture.http(SIBLING_PORT))
                fixture.expect("DELETE","/v1/containers/crash-sibling",200,timeout=90)
                fixture.expect("DELETE",f"/v1/cells/{SIBLING}",200,timeout=90)
                require(fenced() and fixture.vm_running(child,TARGET))
                success=True
            finally:
                if not fixture.cleanup(): success=False
        if success:
            print("Interrupted launch dedicated KVM acceptance completed")
            return 0
    except BaseException:
        pass
    if fixture is not None and fixture.unexpected_launch: stage="unexpected new launch"
    print("Interrupted launch KVM acceptance failed at "+stage)
    return 1

if __name__=="__main__":
    sys.exit(run())

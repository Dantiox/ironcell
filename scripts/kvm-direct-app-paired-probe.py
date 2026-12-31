#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Held physical single-pair direct guest runtime feasibility probe.

No host admission or runtime kernel security observation claims. Requires
a separately prepared verified seed and a fresh hosted network namespace
with no uplink. Never run on an installed node. No workflow is supplied.
"""
import contextlib
import hashlib
import http.client
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import signal
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
def load(name, file):
    spec=importlib.util.spec_from_file_location(name,ROOT/"scripts"/file)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
ev=load("direct_app_contract","kvm-paired-app-evidence.py")
paired=load("direct_app_kernel_inputs","kvm-paired-kernel-benchmark.py")
seq=load("direct_app_host_guard","kvm-paired-app-sequence.py")
reuse=load("direct_app_historical_min","kvm-fixed-kernel-reuse.py")
seed_proxy=load("direct_app_seed_egress","kvm-app-seed-proxy.py")

HOST_IP="192.0.2.1"
GUEST_IP="192.0.2.2"
GUEST_MAC="02:00:00:00:00:42"
TAP="icapp0"
TABLE="ic_app_probe"
SEED_DIR="ironcell-app-seed"
OUT_DIR="ironcell-direct-app-pair"
DISK_BYTES=8<<30
MAX_HTTP=64<<10
SEED_PROFILE="paired_app_prefetch_v1"
KIND="ironcell_direct_guest_paired_probe_v1"
GUESTD="/usr/local/bin/ironcell-guestd"
FIXED_FILES=(GUESTD,"/sbin/init","/usr/share/containers/seccomp.json")
FIXED_ABSENT=("/root/.docker/config.json","/root/.dockercfg","/root/.config/containers/auth.json",
              "/run/containers/0/auth.json","/run/user/0/containers/auth.json",
              "/run/ironcell-guest/app-prefetch-v1","/run/ironcell-guest/app-prefetch-halt.ready",
              "/run/ironcell-guest/token.sha256","/var/lib/containers/storage/auth.json")
NS=1_000_000_000


def require(ok,category):
    if not ok:raise ValueError(category)


def digest(path,cap=DISK_BYTES):
    return paired.digest(path,cap)


def run(args,timeout=10,input_data=None,limit=64<<10,env=None,merge_stderr=False):
    """Bound fixed tool output/deadline; stderr discarded by default."""
    deadline=time.monotonic()+timeout
    p=subprocess.Popen(args,stdin=subprocess.PIPE if input_data is not None else subprocess.DEVNULL,
                       stdout=subprocess.PIPE,stderr=subprocess.STDOUT if merge_stderr else subprocess.DEVNULL,env=env)
    try:
        if input_data is not None:
            # only small, fixed nft script input
            require(len(input_data)<4096,"command-input-bound")
            p.stdin.write(input_data);p.stdin.close()
        buf=bytearray()
        with selectors.DefaultSelector() as sel:
            sel.register(p.stdout,selectors.EVENT_READ)
            while True:
                remain=deadline-time.monotonic()
                require(remain>0,"command-timeout")
                ready=sel.select(remain)
                require(bool(ready),"command-timeout")
                chunk=os.read(p.stdout.fileno(),min(4096,limit-len(buf)+1))
                if not chunk:break
                buf.extend(chunk);require(len(buf)<=limit,"command-output-bound")
        require(p.wait(timeout=max(.01,deadline-time.monotonic()))==0,"command-failed")
        return bytes(buf)
    finally:
        if p.poll() is None:paired.reap_owned(p)
        if p.stdout is not None:p.stdout.close()
        if p.stdin is not None and not p.stdin.closed:p.stdin.close()


def fixed_json(args,timeout=10):
    return json.loads(run(args,timeout),object_pairs_hook=ev.unique_pairs)


def hosted(env):
    # This is a separate opt-in from the unimplemented six-pair executor.
    require(env.get("IRONCELL_KVM_DIRECT_APP_PROBE")=="v1" and env.get("IRONCELL_KVM_APP_PAIRED") is None,
            "explicit-direct-probe-required")
    proxy={**env,"IRONCELL_KVM_APP_PAIRED":"v1"}
    ci,temp=seq.hosted_inputs(proxy)
    require(os.geteuid()==0 and Path("/dev/kvm").is_char_device()
            and not Path("/var/lib/ironcell").exists(),"disposable-host-required")
    require(os.stat("/proc/self/ns/net").st_ino!=os.stat("/proc/1/ns/net").st_ino,"fresh-netns-required")
    require(seq.git("rev-parse","HEAD")==ci["source_commit"]
            and not seq.git("status","--porcelain","--untracked-files=no"),"source-identity")
    return ci,temp


def seed_receipt():
    result={"profile":SEED_PROFILE,"version":1,"outer_uid_count":65536,"outer_gid_count":65536,
            "storage_driver":"vfs","graphroot_verified":True,"containers_empty":True,"volumes_empty":True,
            "mounted_images_empty":True,"anonymous_pull":True,"synced":True,"images":{}}
    for name,item in ev.IMAGES.items():
        result["images"][name]={"manifest_digest":"sha256:"+item["manifest_sha256"],
                                "config_digest":"sha256:"+item["config_sha256"],
                                "declared_volumes":len(item["volumes"])}
    return result


def compare_seed_evidence(meta,ci,root_hash,seed_hash,size,files):
    ev.keys(meta,("schema","kind","ci","stock_rootfs_sha256","seed_rootfs_sha256","seed_bytes",
                  "release_guestd_sha256","init_sha256","seccomp_sha256","seed_fixture_sha256",
                  "receipt","clean_shutdown","empty_seed","auth_files_absent"),"seed-schema")
    require(type(meta["schema"]) is int and meta["schema"]==1 and meta["kind"]=="ironcell_app_seed_handoff_v1"
            and meta["ci"]==ci,"seed-context")
    require(meta["stock_rootfs_sha256"]==root_hash and meta["seed_rootfs_sha256"]==seed_hash!=root_hash
            and type(meta["seed_bytes"]) is int and meta["seed_bytes"]==size==DISK_BYTES,"seed-digest")
    require(meta["release_guestd_sha256"]==files[GUESTD]
            and meta["init_sha256"]==files["/sbin/init"]
            and meta["seccomp_sha256"]==files["/usr/share/containers/seccomp.json"]
            and ev.sha(meta["seed_fixture_sha256"]) and meta["seed_fixture_sha256"]!=files[GUESTD],"seed-files")
    require(ev.canonical_equal(meta["receipt"],seed_receipt()),"seed-receipt")
    require(all(meta[field] is True for field in ("clean_shutdown","empty_seed","auth_files_absent")),"seed-gates")


def extract_file(image,path,output):
    # debugfs arguments are fixed absolute in-image paths and a private
    # temp directory created here. No shell/mount or caller paths.
    require(path in FIXED_FILES and re.fullmatch(r"/[A-Za-z0-9_./-]+",str(output)), "extract-path")
    info=run(["debugfs","-R","stat "+path,str(image)],timeout=10,limit=8192)
    require(re.search(rb"Type:\s+regular\b",info) is not None,"seed-file-type")
    if path in (GUESTD,"/sbin/init"):
        require(re.search(rb"Mode:\s+0755\b",info) is not None,"seed-file-mode")
    run(["debugfs","-R",f"dump {path} {output}",str(image)],timeout=30)
    return digest(output,128<<20)[0]


def verify_seed(ci,temp,work,inputs):
    directory=temp/SEED_DIR
    require(directory.is_dir() and not directory.is_symlink() and directory.resolve()==directory
            and directory.stat().st_uid==0 and stat.S_IMODE(directory.stat().st_mode)==0o700,"seed-unavailable")
    seed=directory/"prepared.ext4"
    source=ROOT/"dist/guest/rootfs.ext4"
    require(seed.is_file() and not seed.is_symlink(),"seed-unavailable")
    info=seed.stat()
    require(stat.S_IMODE(info.st_mode)==0o400 and info.st_uid==0,"seed-not-private-immutable")
    seed_hash,seed_size=digest(seed)
    root_hash,root_size=digest(source)
    require((root_hash,root_size)==(inputs["stock_rootfs"]["sha256"],inputs["stock_rootfs"]["bytes"]),"seed-source")
    run(["e2fsck","-fn",str(seed)],timeout=120)
    files={}
    for i,path in enumerate(FIXED_FILES):
        original=extract_file(source,path,work/("source-file-"+str(i)))
        restored=extract_file(seed,path,work/("seed-file-"+str(i)))
        require(original==restored,"seed-release-file-changed")
        files[path]=original
    # Production file hash equality excludes seed-only/observer additions.
    # Known auth/token paths must not exist in persistent seed storage.
    for path in FIXED_ABSENT:
        # Distinguish a known absent ext4 path from unexpected I/O failure.
        info=run(["debugfs","-R","stat "+path,str(seed)],timeout=10,limit=8192,merge_stderr=True,env=dict(os.environ,LC_ALL="C"))
        require(b"File not found by ext2_lookup" in info and b"Inode:" not in info,"seed-auth-file-present-or-unknown")
    meta=ev.read_json(directory/"seed.json")
    compare_seed_evidence(meta,ci,root_hash,seed_hash,seed_size,files)
    egress=ev.read_json(directory/"seed-egress.json")
    seed_proxy.validate_handoff_egress(egress,ci,seed_hash)
    fixture=directory/"prefetch-guestd"
    fixture_hash,fixture_size=digest(fixture,128<<20)
    require(fixture_hash==meta["seed_fixture_sha256"],"seed-fixture-digest")
    # Same-run, tracked guest fixture source/build still needs independent
    # workflow provenance. These checks do not prove physical seed work.
    with fixture.open("rb") as stream:
        raw=stream.read(fixture_size+1)
    require(len(raw)==fixture_size and all(marker in raw for marker in
            (b"/guest/v1/kvm/app-prefetch",b"paired_app_prefetch_v1",b"/guest/v1/kvm/app-prefetch-halt",b"paired_app_prefetch_halt_v1")),
            "seed-fixture-marker")
    require(digest(seed)==(seed_hash,seed_size),"seed-drift")
    return seed,(seed_hash,seed_size),files,meta,egress


def historical_inputs(ci,work):
    # The current ordinary guest bundle is verified independently. The
    # min binary is the fixed historical signed-source artifact, never
    # an unverified current build or mutable user-selected path.
    result=paired.stock_inputs(ci["source_commit"])
    require("IRONCELL_KVM_FIXED_REUSE" not in os.environ,"historical-inherited-flag")
    reuse.validate_pins()
    archive_work=work/"historical-min"
    archive_work.mkdir(mode=0o700)
    try:
        os.environ["IRONCELL_KVM_FIXED_REUSE"]="v1"
        reuse.current_source(ci["source_commit"])
        min_path=reuse.local_archives(archive_work,min_only=True)["min"]
    finally:
        os.environ.pop("IRONCELL_KVM_FIXED_REUSE",None)
    pin=reuse.PINNED["min"]
    require(digest(min_path,128<<20)==(pin["kernel_sha256"],pin["kernel_bytes"]),"historical-min-pin")
    result["hardened_kernel"]={"sha256":pin["kernel_sha256"],"bytes":pin["kernel_bytes"],"config_sha256":pin["config_sha256"]}
    return result,min_path


def metadata_digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")).hexdigest()


def interface_names():
    rows=fixed_json(["ip","-j","link","show"])
    require(type(rows) is list,"link-inventory")
    return {row["ifname"] for row in rows}


def no_uplink(expected):
    require(interface_names()==set(expected),"unexpected-interface")
    for family in ("-4","-6"):
        routes=fixed_json(["ip",family,"-j","route","show","table","main"])
        require(type(routes) is list and all(row.get("dev") in expected and row.get("dst") not in ("default","0.0.0.0/0","::/0")
                for row in routes),"unexpected-route")


def guard_rules(device):
    require(device in (TAP,"icprobe0"),"fixed-interface")
    return (f"add table netdev {TABLE}\n"
            f"add counter netdev {TABLE} denied\n"
            f"add chain netdev {TABLE} ingress {{ type filter hook ingress device \"{device}\" priority 0; policy drop; }}\n"
            f"add rule netdev {TABLE} ingress ether saddr {GUEST_MAC} ether type arp arp saddr ip {GUEST_IP} arp daddr ip {HOST_IP} accept\n"
            f"add rule netdev {TABLE} ingress ether saddr {GUEST_MAC} ip saddr {GUEST_IP} ip daddr {HOST_IP} accept\n"
            f"add rule netdev {TABLE} ingress ether type ip counter name denied drop\n"
            # Drop IPv6 link-local control without calling it registry
            # egress. Count other IPv6 destinations as denied attempts.
            f"add rule netdev {TABLE} ingress ip6 daddr != fe80::/10 ip6 daddr != ff02::/16 counter name denied drop\n").encode("ascii")


def install_guard(device):
    run(["nft","-f","-"],input_data=guard_rules(device))


def denied_count():
    raw=fixed_json(["nft","-j","list","counter","netdev",TABLE,"denied"])
    counters=[it["counter"] for it in raw["nftables"] if "counter" in it]
    require(len(counters)==1 and counters[0].get("family")=="netdev" and counters[0].get("table")==TABLE
            and counters[0].get("name")=="denied" and ev.number(counters[0].get("packets"),0,1<<40),"counter")
    return counters[0]["packets"]


def checksum(data):
    require(len(data)%2==0,"packet")
    n=sum(struct.unpack("!"+str(len(data)//2)+"H",data))
    while n>>16:n=(n&0xffff)+(n>>16)
    return (~n)&0xffff


def probe_frame():
    # A fixed synthetic IPv4 UDP frame to TEST-NET-2. The peer veth
    # exists only inside the disconnected namespace; no route to host.
    ip=struct.pack("!BBHHHBBH4s4s",0x45,0,28,1,0,64,17,0,
                   ipaddress.ip_address(GUEST_IP).packed,ipaddress.ip_address("198.51.100.1").packed)
    ip=ip[:10]+struct.pack("!H",checksum(ip))+ip[12:]
    return bytes.fromhex("020000000001"+GUEST_MAC.replace(":","")+"0800")+ip+struct.pack("!HHHH",12345,443,8,0)


def verify_guard_probe():
    no_uplink({"lo"})
    run(["ip","link","add","icprobe0","type","veth","peer","name","icprobe1"])
    try:
        run(["ip","link","set","icprobe0","up"]);run(["ip","link","set","icprobe1","up"])
        install_guard("icprobe0")
        try:
            require(denied_count()==0,"counter-initial")
            with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x0800)) as packet:
                packet.bind(("icprobe1",0));packet.send(probe_frame())
            deadline=time.monotonic()+2
            while denied_count()==0 and time.monotonic()<deadline:time.sleep(.02)
            require(denied_count()==1,"counter-probe")
        finally:run(["nft","delete","table","netdev",TABLE])
    finally:run(["ip","link","delete","icprobe0"])
    no_uplink({"lo"})


@contextlib.contextmanager
def tap():
    no_uplink({"lo"})
    run(["ip","tuntap","add","dev",TAP,"mode","tap"])
    guard=False
    try:
        run(["ip","addr","add",HOST_IP+"/30","dev",TAP])
        install_guard(TAP);guard=True
        run(["ip","link","set",TAP,"up"])
        no_uplink({"lo",TAP})
        require(denied_count()==0,"initial-egress")
        yield
        require(denied_count()==0,"external-egress-attempt")
    finally:
        if guard:run(["nft","delete","table","netdev",TABLE])
        run(["ip","link","delete",TAP])
        no_uplink({"lo"})


@contextlib.contextmanager
def http_deadline(seconds):
    # Main-thread hosted driver only. A socket's per-read timeout alone
    # does not bound a slow trickle or header stream.
    def expired(_signum,_frame):
        raise TimeoutError("fixed-http-deadline")
    original=signal.signal(signal.SIGALRM,expired)
    old=signal.setitimer(signal.ITIMER_REAL,seconds)
    try:
        require(old==(0.0,0.0),"unexpected-http-alarm")
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL,0)
        signal.signal(signal.SIGALRM,original)
        if old!=(0.0,0.0):signal.setitimer(signal.ITIMER_REAL,*old)


def http_raw(port,path,method="GET",token=None,body=None,timeout=3):
    header={}
    raw=None
    if token is not None:header["Authorization"]="Bearer "+token
    if body is not None:
        raw=json.dumps(body,ensure_ascii=True,separators=(",",":")).encode()
        require(len(raw)<=8192,"guest-request-bound")
        header["Content-Type"]="application/json"
    connection=http.client.HTTPConnection(GUEST_IP,port,timeout=timeout)
    try:
        with http_deadline(timeout):
            connection.request(method,path,body=raw,headers=header)
            response=connection.getresponse()
            data=response.read(MAX_HTTP+1)
            require(len(data)<=MAX_HTTP,"response-bound")
            return response.status,data
    finally:connection.close()


def api(token,path,method="GET",body=None,expected=200,timeout=8):
    status,data=http_raw(9444,"/guest/v1"+path,method,token,body,timeout)
    require(status==expected,"guest-api-status")
    return json.loads(data,object_pairs_hook=ev.unique_pairs)


def health(value):
    expected={"status":"ok","agent":"ironcell-guestd","admission_inventory":1,"minimal_capabilities":1,
              "volume_observation":1,"managed_image_volume_policy":1,"explicit_identity_policy":1,
              "fixed_pids_limit":512,"vendor_seccomp_policy":1,"named_volume_mounts":1}
    require(type(value) is dict and all(ev.canonical_equal(value.get(k),v) for k,v in expected.items()),"guest-health-policy")
    require("fixture" not in value,"not-ordinary-guest")


def bounded_ready(process,token,start):
    deadline=start/NS+60
    while time.monotonic()<deadline:
        require(process.poll() is None,"vmm-exited")
        try:
            status,data=http_raw(9444,"/guest/v1/health",token=token,timeout=.75)
        except (OSError,http.client.HTTPException):
            time.sleep(.05);continue
        require(status==200,"guest-health-status")
        health(json.loads(data,object_pairs_hook=ev.unique_pairs))
        duration=time.monotonic_ns()-start
        require(duration<=60*NS,"guest-ready-timeout")
        return duration
    raise ValueError("guest-ready-timeout")


def live_release(serial,mode):
    fd=os.open(serial,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as f:
        info=os.fstat(f.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size<=paired.MAX_LOG,"serial-bound")
        raw=f.read(paired.MAX_LOG+1)
    require(len(raw)<=paired.MAX_LOG,"serial-bound")
    return paired.live.observed_version(raw,"stock" if mode=="stock" else "hardened")


def guest_request(name,password=None):
    app=ev.IMAGES[name]
    return {"name":"probe-"+name,"image":app["reference"],"identity_policy":"non_root_numeric",
            "user":":".join(map(str,app["uid_gid"])),"command":[],"env":{} if password is None else {"POSTGRES_PASSWORD":password},
            "ports":[{"host_port":app["target_tcp"],"container_port":app["target_tcp"],"protocol":"tcp"}],
            "volumes":app["volumes"],"memory_mib":app["workload_memory_mib"],"vcpus":app["workload_vcpus"],
            "privileged":False,"cap_add":[]}


def inventory(token,name=None,statuses=("running",)):
    result=api(token,"/containers")
    if name is None:require(result==[],"guest-inventory-not-empty")
    else:
        require(type(result) is list and len(result)==1,"guest-inventory-count")
        row=result[0]
        ev.keys(row,("name","image","status"),"guest-inventory-schema")
        require(row["name"]=="probe-"+name and row["status"] in statuses
                and type(row["image"]) is str and 0<len(row["image"])<=512,"guest-inventory-identity")


def create(token,name,password=None):
    req=guest_request(name,password)
    reply=api(token,"/containers","POST",req,201,125)
    require(reply=={"name":req["name"],"image":req["image"],"status":"running"},"guest-create-response")
    inventory(token,name)


def observe_volume(token):
    reply=api(token,"/containers/probe-postgres/volumes/observe","POST",{"volumes":ev.IMAGES["postgres"]["volumes"]},timeout=10)
    require(ev.canonical_equal(reply,{"verified_metadata":True}),"guest-volume-metadata")


def http_body():
    status,raw=http_raw(8080,"/",timeout=3)
    require(status==200 and 0<len(raw)<=MAX_HTTP and b"Welcome to nginx!" in raw,"nginx-response")
    return hashlib.sha256(raw).hexdigest(),len(raw)


def wait_http():
    deadline=time.monotonic()+45
    while time.monotonic()<deadline:
        try:return http_body()
        except (OSError,http.client.HTTPException):time.sleep(.05)
    raise ValueError("nginx-ready-timeout")


def psql(password,sql,timeout=8):
    # Synthetic password stays only in this subprocess environment.
    # No shell, output/argv/log credential, or inherited PG/net config.
    env={"PATH":"/usr/bin:/bin","PGPASSWORD":password,"PGCONNECT_TIMEOUT":"2",
         "PGOPTIONS":"-c statement_timeout=5000","LC_ALL":"C","HOME":"/nonexistent"}
    return run(["/usr/bin/psql","-X","-q","-w","-A","-t","-v","ON_ERROR_STOP=1",
                "-h",GUEST_IP,"-p","5432","-U","postgres","-d","postgres","-c",sql],
               timeout=timeout,limit=4096,env=env)


def wait_sql(password):
    deadline=time.monotonic()+45
    while time.monotonic()<deadline:
        try:
            if psql(password,"SELECT 1",5)==b"1\n":return
        except ValueError as exc:
            if str(exc) not in ("command-failed","command-timeout"):raise
        time.sleep(.1)
    raise ValueError("postgres-ready-timeout")


DB_DATA_SHA=hashlib.sha256(",".join(str(i) for i in range(1,257)).encode("ascii")).hexdigest()
SQL_CHECK=("SELECT system_identifier FROM pg_control_system(); "
           "SELECT count(*) || ',' || sum(i) || ',' || encode(sha256(convert_to(string_agg(i::text,',' ORDER BY i),'UTF8')),'hex') FROM probe_data;")
SQL_INIT="BEGIN; CREATE TABLE probe_data (i integer PRIMARY KEY); INSERT INTO probe_data SELECT generate_series(1,256); COMMIT; "+SQL_CHECK
def db_proof(password,fresh):
    raw=psql(password,SQL_INIT if fresh else SQL_CHECK)
    m=re.fullmatch(rb"([0-9]{1,20})\n256,32896,"+DB_DATA_SHA.encode("ascii")+rb"\n",raw)
    require(m is not None,"postgres-data")
    return hashlib.sha256(m[1]).hexdigest()


def clone(seed,identity,disk):
    require(not disk.exists() and digest(seed)==identity,"seed-before-clone")
    run(["cp","--reflink=auto","--sparse=always","--",str(seed),str(disk)],120)
    os.chmod(disk,0o600)
    require(digest(disk)==identity and digest(seed)==identity,"fresh-clone")
    return identity[0]


def check_hwm(process):
    value=paired.observed_hwm(process.pid)
    require(ev.number(value,1,1<<34),"vmm-hwm")
    return value


class Driver:
    def __init__(self,work,seed,identity,inputs,affinity,min_path):
        self.work=work
        self.seed=seed
        self.seed_identity=identity
        self.inputs=inputs
        self.affinity=affinity
        self.min_path=min_path
        self.children=[]

    def kernel(self,mode):
        require(mode in ("stock","min"),"kernel-mode")
        if mode=="stock":
            return ROOT/"dist/guest/vmlinux",self.inputs["stock_kernel"]
        return self.min_path,self.inputs["hardened_kernel"]

    @contextlib.contextmanager
    def boot(self,mode,disk,directory):
        kernel,identity=self.kernel(mode)
        require(digest(kernel,128<<20)==(identity["sha256"],identity["bytes"]),"kernel-pin")
        vmm=ROOT/"dist/bin/cloud-hypervisor"
        remote=ROOT/"dist/bin/ch-remote"
        require(digest(vmm,128<<20)[0]==self.inputs["vmm"]["sha256"]
                and digest(remote,128<<20)[0]==self.inputs["vmm"]["remote_sha256"],"vmm-pin")
        require(directory.is_dir() and not directory.is_symlink() and disk.is_file() and not disk.is_symlink(),"vm-private-files")
        sock=directory/"api.sock";serial=directory/"serial.log"
        require(not sock.exists() and not serial.exists(),"vm-stale-files")
        token=secrets.token_hex(32)
        token_hash=hashlib.sha256(token.encode("ascii")).hexdigest()
        cmdline=(f"console=ttyS0 root=/dev/vda rw panic=1 rootwait ironcell.port=9444 "
                 f"ironcell.ip={GUEST_IP}/30 ironcell.gw={HOST_IP} ironcell.token_hash={token_hash}")
        args=["taskset","-c",",".join(map(str,self.affinity)),str(vmm),"--api-socket",str(sock),
              "--kernel",str(kernel),"--cmdline",cmdline,"--disk",f"path={disk},image_type=raw",
              "--cpus","boot=2","--memory","size=1024M","--net",f"tap={TAP},mac={GUEST_MAC}",
              "--serial",f"file={serial}","--console","off"]
        with tap():
            start=time.monotonic_ns()
            process=subprocess.Popen(args,cwd=directory,stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            self.children.append(process)
            try:
                ready=bounded_ready(process,token,start)
                release=live_release(serial,mode)
                status,_=http_raw(9444,"/guest/v1/health",timeout=3)
                require(status==401,"guest-authentication")
                yield process,token,ready,release,start
                # Guest must already have been stopped/quiesced by the
                # precise trial sequence before this exact VMM shutdown.
                require(sock.is_socket(),"vmm-socket")
                run([str(remote),"--api-socket",str(sock),"shutdown-vmm"],10)
                require(process.wait(timeout=10)==0,"vmm-exit")
            finally:
                paired.reap_owned(process)
            require(denied_count()==0,"external-egress-attempt")
        require(process.poll() is not None,"vmm-not-reaped")
        # Never pass serial content to host output/artifacts.
        sock.unlink(missing_ok=True)
        serial.unlink(missing_ok=True)

    def trial(self,mode):
        directory=self.work/mode
        directory.mkdir(mode=0o700)
        nginx_dir=directory/"nginx";nginx_dir.mkdir(mode=0o700)
        nginx_disk=nginx_dir/"rootfs.ext4"
        seed_digest=clone(self.seed,self.seed_identity,nginx_disk)
        metrics={}
        with self.boot(mode,nginx_disk,nginx_dir) as (proc,token,boot_ns,release_nginx,_):
            metrics["nginx_boot_ready_ns"]=boot_ns
            inventory(token)
            started=time.monotonic_ns()
            create(token,"nginx")
            metrics["nginx_create_running_ns"]=time.monotonic_ns()-started
            body=wait_http()
            metrics["nginx_create_first_http_ns"]=time.monotonic_ns()-started
            began=time.monotonic_ns()
            for _ in range(ev.HTTP_COUNT):
                require(time.monotonic_ns()-began<=120*NS,"http-loop-timeout")
                require(http_body()==body,"nginx-body-drift")
            metrics["nginx_http_128_ns"]=time.monotonic_ns()-began
            metrics["nginx_vmm_hwm_bytes"]=check_hwm(proc)
            require(api(token,"/containers/probe-nginx/stop","POST",timeout=20)==
                    {"status":"stopped","name":"probe-nginx"},"nginx-stop")
            require(api(token,"/containers/probe-nginx","DELETE",timeout=20)==
                    {"status":"deleted","name":"probe-nginx"},"nginx-delete")
            inventory(token)
            require(ev.canonical_equal(api(token,"/quiesce","POST",timeout=25),{"synced":True}),"nginx-sync")
        nginx_disk.unlink()
        nginx_dir.rmdir()

        db_dir=directory/"postgres";db_dir.mkdir(mode=0o700)
        db_disk=db_dir/"rootfs.ext4"
        db_boot_dir=db_dir/"fresh";db_boot_dir.mkdir(mode=0o700)
        seed_digest_db=clone(self.seed,self.seed_identity,db_disk)
        password=secrets.token_urlsafe(32)
        with self.boot(mode,db_disk,db_boot_dir) as (proc,token,boot_ns,release_db,_):
            metrics["db_boot_ready_ns"]=boot_ns
            inventory(token)
            started=time.monotonic_ns()
            create(token,"postgres",password)
            metrics["db_create_running_ns"]=time.monotonic_ns()-started
            wait_sql(password)
            cluster=db_proof(password,True)
            metrics["db_create_verified_sql_ns"]=time.monotonic_ns()-started
            observe_volume(token)
            metrics["db_vmm_hwm_bytes"]=check_hwm(proc)
            require(ev.canonical_equal(api(token,"/quiesce","POST",timeout=30),{"synced":True}),"db-sync")
            inventory(token,"postgres",("exited","stopped"))
        db_boot_dir.rmdir()
        # A retained disk is never reseeded or resized. Hash before
        # and immediately before second boot, outside timed window.
        retained=digest(db_disk)
        require(retained!=self.seed_identity,"db-retained-not-mutated")
        restart_dir=db_dir/"retained";restart_dir.mkdir(mode=0o700)
        require(digest(db_disk)==retained,"retained-disk-drift")
        with self.boot(mode,db_disk,restart_dir) as (proc,token,boot_ns,release_db_retained,started):
            metrics["db_retained_boot_ready_ns"]=boot_ns
            inventory(token,"postgres",("exited","stopped"))
            require(api(token,"/containers/probe-postgres/start","POST",timeout=40)==
                    {"status":"running","name":"probe-postgres"},"db-retained-start")
            wait_sql(password)
            cluster_retained=db_proof(password,False)
            metrics["db_retained_boot_through_sql_ns"]=time.monotonic_ns()-started
            require(cluster_retained==cluster,"db-cluster-changed")
            observe_volume(token)
            inventory(token,"postgres")
            metrics["db_retained_vmm_hwm_bytes"]=check_hwm(proc)
            require(api(token,"/containers/probe-postgres/stop","POST",timeout=20)==
                    {"status":"stopped","name":"probe-postgres"},"db-retained-stop")
            require(api(token,"/containers/probe-postgres","DELETE",timeout=20)==
                    {"status":"deleted","name":"probe-postgres"},"db-retained-delete")
            inventory(token)
            require(ev.canonical_equal(api(token,"/quiesce","POST",timeout=25),{"synced":True}),"db-final-sync")
        restart_dir.rmdir();db_disk.unlink();db_dir.rmdir();directory.rmdir()
        require(all(p.poll() is not None for p in self.children),"unreaped-vmm")
        no_uplink({"lo"})
        require(digest(self.seed)==self.seed_identity,"seed-after-trial")
        return {"kernel_sha256":self.kernel(mode)[1]["sha256"],"linux_releases":[release_nginx,release_db,release_db_retained],
                "metrics":metrics,"fresh_clone_sha256":[seed_digest,seed_digest_db],
                "seed_after_sha256":self.seed_identity[0],"nginx_body_sha256":body[0],"nginx_body_bytes":body[1],
                "nginx_verified_requests":ev.HTTP_COUNT,"db_fresh_cluster_sha256":cluster,
                "db_retained_cluster_sha256":cluster_retained,"db_rows":256,"db_sum":32896,"db_data_sha256":DB_DATA_SHA,
                "db_retained_disk_sha256":retained[0],"zero_external_egress":True,"cleanup_verified":True,
                "ordinary_guest_authenticated":True,"named_volume_metadata_verified":True}


DIRECT_METRICS=(set(ev.METRICS)-{"db_retained_start_ready_ns","db_retained_start_verified_sql_ns"}) | {
    "db_retained_boot_ready_ns","db_retained_boot_through_sql_ns"}


def validate_direct(sample,mode,seed,inputs):
    ev.keys(sample,("kernel_sha256","linux_releases","metrics","fresh_clone_sha256","seed_after_sha256",
                    "nginx_body_sha256","nginx_body_bytes","nginx_verified_requests","db_fresh_cluster_sha256",
                    "db_retained_cluster_sha256","db_rows","db_sum","db_data_sha256","db_retained_disk_sha256","zero_external_egress",
                    "cleanup_verified","ordinary_guest_authenticated","named_volume_metadata_verified"),"sample-schema")
    key="stock_kernel" if mode=="stock" else "hardened_kernel"
    require(sample["kernel_sha256"]==inputs[key]["sha256"],"sample-kernel")
    release=sample["linux_releases"]
    require(type(release) is list and len(release)==3 and all(type(x) is str for x in release) and len(set(release))==1,"sample-release")
    require((mode=="stock" and ev.STOCK_RELEASE_RE.fullmatch(release[0])) or (mode=="min" and release[0]==ev.MIN_RELEASE),"sample-release")
    require(sample["fresh_clone_sha256"]==[seed,seed] and sample["seed_after_sha256"]==seed,"sample-seed")
    ev.keys(sample["metrics"],DIRECT_METRICS,"sample-metrics")
    for key,value in sample["metrics"].items():
        cap=ev.METRICS.get(key,60*NS if key=="db_retained_boot_ready_ns" else 180*NS)
        require(ev.number(value,1,cap),"sample-metric-bound")
    m=sample["metrics"]
    require(m["nginx_create_running_ns"]<=m["nginx_create_first_http_ns"]
            and m["db_create_running_ns"]<=m["db_create_verified_sql_ns"]
            and m["db_retained_boot_ready_ns"]<=m["db_retained_boot_through_sql_ns"],"sample-metric-order")
    require(ev.sha(sample["nginx_body_sha256"]) and ev.number(sample["nginx_body_bytes"],1,MAX_HTTP)
            and ev.number(sample["nginx_verified_requests"],128,128),"sample-http")
    require(ev.sha(sample["db_fresh_cluster_sha256"]) and sample["db_fresh_cluster_sha256"]==sample["db_retained_cluster_sha256"]
            and ev.sha(sample["db_retained_disk_sha256"]) and sample["db_retained_disk_sha256"]!=seed
            and ev.number(sample["db_rows"],256,256) and ev.number(sample["db_sum"],32896,32896)
            and sample["db_data_sha256"]==DB_DATA_SHA,"sample-db")
    require(all(sample[k] is True for k in ("zero_external_egress","cleanup_verified","ordinary_guest_authenticated",
                                           "named_volume_metadata_verified")),"sample-gate")


def validate_pair(pair,seed,inputs):
    ev.keys(pair,("stock","min"),"pair-schema")
    for mode in ("stock","min"):validate_direct(pair[mode],mode,seed,inputs)
    require(pair["stock"]["nginx_body_sha256"]==pair["min"]["nginx_body_sha256"]
            and pair["stock"]["nginx_body_bytes"]==pair["min"]["nginx_body_bytes"],"pair-http-drift")
    require(pair["stock"]["db_fresh_cluster_sha256"]!=pair["min"]["db_fresh_cluster_sha256"],"pair-reused-db")


def expected_vmm_pin():
    source=paired.bench.read_bounded(ROOT/"Containerfile",128*1024).decode("utf-8")
    pins=re.findall(r"^ARG CH_SHA256=([0-9a-f]{64})$",source,re.M)
    require(len(pins)==1,"report-vmm-pin")
    return pins[0]


def verify_report(report,seed_meta,egress,ci):
    ev.validate_ci(ci)
    ev.keys(report,("schema","kind","ci","complete","pair_order","scope","seed_sha256","guestd_sha256",
                    "init_sha256","seccomp_file_sha256","images","stock_kernel_sha256","historical_min",
                    "vmm_sha256","host_environment","seed_handoff_sha256","seed_egress_sha256","conditions","pair"),
            "report-schema")
    require(type(report["schema"]) is int and report["schema"]==1 and report["kind"]==KIND
            and report["ci"]==ci and report["complete"] is True and report["pair_order"]==["stock","min"]
            and report["scope"]=="single_direct_guest_runtime_pair_no_host_api_or_kernel_policy_observation","report-context")
    require(report["stock_kernel_sha256"]==ev.STOCK_SHA and ev.canonical_equal(report["historical_min"],reuse.PINNED["min"])
            and ev.canonical_equal(report["images"],ev.IMAGES) and report["vmm_sha256"]==expected_vmm_pin(),"report-pins")
    for field in ("seed_sha256","guestd_sha256","init_sha256","seccomp_file_sha256","seed_handoff_sha256","seed_egress_sha256"):
        require(ev.sha(report[field]),"report-digest")
    files={GUESTD:report["guestd_sha256"],"/sbin/init":report["init_sha256"],"/usr/share/containers/seccomp.json":report["seccomp_file_sha256"]}
    compare_seed_evidence(seed_meta,ci,seed_meta["stock_rootfs_sha256"],report["seed_sha256"],DISK_BYTES,files)
    require(ev.sha(seed_meta["stock_rootfs_sha256"]) and report["seed_handoff_sha256"]==metadata_digest(seed_meta)
            and report["seed_egress_sha256"]==metadata_digest(egress),"report-seed-digest")
    seed_proxy.validate_handoff_egress(egress,ci,report["seed_sha256"])
    paired.bench.validate_environment(report["host_environment"])
    cond=report["conditions"]
    ev.keys(cond,("vcpus","memory_mib","disk_gib","affinity","requests","no_uplink","egress_counter_probe","warmups","rest_seconds","scope"),"report-conditions")
    cpus=cond["affinity"]
    require(type(cpus) is list and len(cpus)==2 and all(ev.number(c,0,65535) for c in cpus) and cpus[0]<cpus[1],"report-affinity")
    require(ev.canonical_equal(cond,{"vcpus":2,"memory_mib":1024,"disk_gib":8,"affinity":cpus,
                     "requests":ev.HTTP_COUNT,"no_uplink":True,"egress_counter_probe":True,"warmups":0,
                     "rest_seconds":1,"scope":"requested numeric identity, actual guest API/image policy and volume metadata; not observed kernel UID/GID/cap/NNP or host owner pin"}),"report-conditions")
    validate_pair(report["pair"],report["seed_sha256"],{"stock_kernel":{"sha256":ev.STOCK_SHA},
                                      "hardened_kernel":{"sha256":reuse.PINNED["min"]["kernel_sha256"]}})


def main():
    work=None;driver=None
    try:
        require(len(sys.argv)==1,"no-arguments")
        ci,temp=hosted(os.environ)
        output=temp/OUT_DIR
        require(not output.exists() and not output.is_symlink(),"output-exists")
        no_uplink({"lo"})
        tables=fixed_json(["nft","-j","list","tables"])
        require(type(tables.get("nftables")) is list and len(tables["nftables"])==1
                and "metainfo" in tables["nftables"][0],"netns-nft-not-empty")
        require(Path("/usr/bin/psql").is_file(),"psql-unavailable")
        available=sorted(os.sched_getaffinity(0));require(len(available)>=2,"affinity")
        affinity=available[:2]
        work=Path(tempfile.mkdtemp(prefix="ironcell-app-probe-",dir="/tmp"))
        inputs,min_path=historical_inputs(ci,work)
        seed,seed_identity,files,seed_meta,egress=verify_seed(ci,temp,work,inputs)
        run(["ip","link","set","lo","up"])
        verify_guard_probe()
        driver=Driver(work,seed,seed_identity,inputs,affinity,min_path)
        pair={}
        for mode in ("stock","min"):
            sample=driver.trial(mode)
            validate_direct(sample,mode,seed_identity[0],inputs)
            pair[mode]=sample
            time.sleep(1)
        validate_pair(pair,seed_identity[0],inputs)
        require(digest(seed)==seed_identity and all(p.poll() is not None for p in driver.children),"final-cleanup")
        no_uplink({"lo"})
        shutil.rmtree(work);work=None
        report={"schema":1,"kind":KIND,"ci":ci,"complete":True,"pair_order":["stock","min"],
                "scope":"single_direct_guest_runtime_pair_no_host_api_or_kernel_policy_observation",
                "seed_sha256":seed_identity[0],"guestd_sha256":files[GUESTD],"init_sha256":files["/sbin/init"],
                "seccomp_file_sha256":files["/usr/share/containers/seccomp.json"],"images":ev.IMAGES,
                "stock_kernel_sha256":inputs["stock_kernel"]["sha256"],"historical_min":reuse.PINNED["min"],
                "vmm_sha256":inputs["vmm"]["sha256"],"host_environment":paired.bench.host_environment(),
                "seed_handoff_sha256":metadata_digest(seed_meta),"seed_egress_sha256":metadata_digest(egress),
                "conditions":{"vcpus":2,"memory_mib":1024,"disk_gib":8,"affinity":affinity,
                              "requests":ev.HTTP_COUNT,"no_uplink":True,"egress_counter_probe":True,
                              "warmups":0,"rest_seconds":1,
                              "scope":"requested numeric identity, actual guest API/image policy and volume metadata; not observed kernel UID/GID/cap/NNP or host owner pin"},
                "pair":pair}
        verify_report(report,seed_meta,egress,ci)
        output.mkdir(mode=0o700)
        seq.write_exclusive(output/"report.json",report)
    except (Exception,KeyboardInterrupt):
        print("held direct app probe: prerequisite, seed, runtime or cleanup failed",file=sys.stderr)
        return 1
    finally:
        if work is not None and (driver is None or all(p.poll() is not None for p in driver.children)):
            shutil.rmtree(work,ignore_errors=True)
    print("Completed one fixed direct guest-runtime feasibility pair; not full platform or material-regression verdict")
    return 0


if __name__=="__main__":
    raise SystemExit(main())

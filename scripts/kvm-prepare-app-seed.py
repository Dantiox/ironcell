#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Hosted-only actual direct app seed; no arbitrary image/registry or VM input."""
import contextlib
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/"scripts"/file)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
direct=load("seed_driver_contract","kvm-direct-app-paired-probe.py")
disk=load("seed_disk","kvm-app-seed-disk.py")
proxy=load("seed_proxy","kvm-app-seed-proxy.py")
ev=direct.ev;seq=direct.seq;paired=direct.paired
require=direct.require;run=direct.run
TABLE="ic_app_seed"
FIXTURE_BUILD="ironcell-app-prefetch-build"
WORK_PREFIX="ironcell-app-seed-work-"
PROFILE="paired_app_prefetch_v1"
# Only compile-time stage and cause enums are ever printed. In particular
# exception text, guest replies, socket/registry addresses and argv are not
# diagnostics. The isolated child writes a private fixed record instead of
# forwarding its stderr (which could contain raw tool/guest information).
STAGES=frozenset((
    "host-preflight","outer-stock","outer-fixture","outer-disk","outer-proxy",
    "outer-disk-init","outer-disk-agent","outer-disk-auth","outer-disk-seccomp",
    "outer-disk-clone","outer-disk-inject","outer-disk-inject-init","outer-disk-inject-agent",
    "outer-inner","outer-egress","outer-restore","outer-handoff","outer-cleanup",
    "stock-guest-evidence","stock-vmm-pins","stock-compiler-provenance",
    "inner-preflight","inner-stock","inner-net-guard","inner-vmm-pin",
    "inner-tap-relay","inner-vmm-ready","inner-prefetch","inner-halt",
    "inner-ro-shutdown","inner-teardown","inner-evidence"))
# Fixed host diagnostics for authenticated seed POST only. Guest category
# is accepted exclusively from the precise fixture 503 schema, never an
# arbitrary error string or unrecognized body. The values, not the input,
# are our compile-time diagnostic codes.
PREFETCH_ERROR_TEXT="fixed app prefetch not verified; discard preparation VM"
PREFETCH_ERROR_CODES={
    "namespace":"seed-prefetch-namespace",
    "ambient":"seed-prefetch-ambient",
    "storage_info":"seed-prefetch-storage-info",
    "storage_path":"seed-prefetch-storage-path",
    "pre_containers":"seed-prefetch-pre-containers",
    "pre_mounts":"seed-prefetch-pre-mounts",
    "pre_volumes":"seed-prefetch-pre-volumes",
    "pre_images":"seed-prefetch-pre-images",
    "authfile":"seed-prefetch-authfile",
    "nginx_pull":"seed-prefetch-nginx-pull",
    "nginx_inspect":"seed-prefetch-nginx-inspect",
    "postgres_pull":"seed-prefetch-postgres-pull",
    "postgres_inspect":"seed-prefetch-postgres-inspect",
    "auth_cleanup":"seed-prefetch-auth-cleanup",
    "post_ambient":"seed-prefetch-post-ambient",
    "post_storage_info":"seed-prefetch-post-storage-info",
    "post_storage_path":"seed-prefetch-post-storage-path",
    "post_containers":"seed-prefetch-post-containers",
    "post_mounts":"seed-prefetch-post-mounts",
    "post_volumes":"seed-prefetch-post-volumes",
    "post_images":"seed-prefetch-post-images",
    "sync":"seed-prefetch-sync",
    "timeout":"seed-prefetch-timeout",
}
HTTP_STATUS_CODES={400:"seed-http-400",401:"seed-http-401",409:"seed-http-409",503:"seed-http-503"}
CONTRACT_CAUSES=frozenset((
    "explicit-seed-only","hosted-manual-only","workspace-identity","disposable-host-required",
    "seed-network-namespace","source-identity","seed-work-identity","seed-no-arguments",
    "seed-caller-work","seed-output-exists","seed-fixture-unavailable","seed-stock-identity",
    "seed-fixture-identity","seed-root-owned-executable","seed-file-metadata","seed-dump-metadata",
    "seed-unknown-xattr","seed-xattr-size","seed-fixture-not-distinct","stock-fixture-marker",
    "seed-path-not-absent","seed-path-unknown","debugfs-path","stock-init-tail",
    "seed-private-clone","seed-stock-size","seed-replace-verification","seed-stock-mutated",
    "seed-mutation-type","seed-mutation-link","seed-mutation-parent","seed-mutation-alias",
    "dns-result-bound","dns-result","dns-address","dns-address-count","dns-nonpublic",
    "seed-inner-failed","seed-owned-group-remains","seed-owned-group-residue","seed-inner-schema",
    "seed-inner-evidence","seed-boot-disk","seed-netns-nft-not-empty","seed-counter",
    "seed-counter-initial","seed-denial-probe","seed-vmm-kernel-pin","seed-stale-vmm-files",
    "seed-initial-egress","seed-direct-egress-attempt","seed-vmm-exited","seed-health-identity",
    "seed-health-auth","seed-ready-timeout","seed-receipt-mismatch","seed-halt-receipt",
    "seed-vmm-exited-before-ro","seed-serial-bound","seed-ro-marker-duplicate",
    "seed-ro-marker-timeout","seed-vmm-socket","seed-vmm-exit","seed-relay-unreaped",
    "seed-vmm-not-reaped","seed-store-directory","seed-store-entry","seed-container-store-nonempty",
    "seed-container-records","seed-volume-store-nonempty","seed-image-store-count",
    "seed-image-store-identity","seed-image-store-digest","seed-fixture-drift",
    "seed-release-restore","seed-fixture-remains","seed-seccomp-drift","seed-final-stock-or-size",
    "seed-fixture-copy","seed-final-handoff","command-timeout","command-failed",
    "command-output-bound","command-input-bound","stock-pin-mismatch","tool-version-shape",
    "io-failure","schema-rejected","contract-rejected","interrupted",
    "seed-http-other","seed-http-timeout","seed-http-transport","seed-http-protocol",
    "seed-http-response-bound","seed-http-json"))|frozenset(PREFETCH_ERROR_CODES.values())|frozenset(HTTP_STATUS_CODES.values())
CURRENT_STAGE="host-preflight"
def stage(name):
    global CURRENT_STAGE
    if name not in STAGES:raise ValueError("invalid diagnostic stage")
    CURRENT_STAGE=name

class SeedFailure(Exception):
    def __init__(self,phase,cause):
        self.phase=phase if phase in STAGES else "outer-inner"
        self.cause=cause if cause in CONTRACT_CAUSES else "contract-rejected"
        super().__init__("fixed seed failure")

def diagnostic(error):
    if isinstance(error,SeedFailure):return error
    if isinstance(error,paired.PhaseFailure):
        # The paired module already classifies its own errors. Retain only
        # specifically allowed stock-input phases and fixed cause enums.
        phase=error.phase if error.phase in ("stock-guest-evidence","stock-vmm-pins",
                                             "stock-compiler-provenance") else CURRENT_STAGE
        return SeedFailure(phase,error.cause)
    if isinstance(error,KeyboardInterrupt):cause="interrupted"
    elif isinstance(error,subprocess.TimeoutExpired):cause="command-timeout"
    elif isinstance(error,subprocess.CalledProcessError):cause="command-failed"
    elif isinstance(error,OSError):cause="io-failure"
    elif isinstance(error,(TypeError,KeyError,UnicodeError,RecursionError)):cause="schema-rejected"
    elif isinstance(error,ValueError) and len(error.args)==1 and type(error.args[0]) is str and error.args[0] in CONTRACT_CAUSES:
        cause=error.args[0]
    else:cause="contract-rejected"
    return SeedFailure(CURRENT_STAGE,cause)

def decode_inner_failure(obj):
    if (type(obj) is dict and obj.keys()=={"phase","cause"}
            and type(obj["phase"]) is str and type(obj["cause"]) is str
            and (obj["phase"].startswith("inner-") or obj["phase"].startswith("stock-"))
            and obj["phase"] in STAGES and obj["cause"] in CONTRACT_CAUSES
            and (obj["cause"] not in PREFETCH_ERROR_CODES.values() or obj["phase"]=="inner-prefetch")):
        return SeedFailure(obj["phase"],obj["cause"])
    return None

def inner_failure(work):
    # This file is written only by the owned child in our private work
    # directory after its own hosted and work identity checks. Treat even
    # that data as untrusted and allow only bounded exact enums.
    path=work/"inner-failure.json"
    try:
        info=path.lstat()
        if not (stat.S_ISREG(info.st_mode) and info.st_uid==0 and
                stat.S_IMODE(info.st_mode)==0o600 and 0<info.st_size<=256):
            return None
        return decode_inner_failure(ev.read_json(path))
    except (OSError,ValueError,TypeError,KeyError):pass
    return None


def hosted(env,inner):
    require(env.get("IRONCELL_KVM_APP_SEED")=="v1" and env.get("IRONCELL_KVM_APP_PAIRED") is None
            and env.get("IRONCELL_KVM_DIRECT_APP_PROBE") is None,"explicit-seed-only")
    ci,temp=seq.hosted_inputs(dict(env,IRONCELL_KVM_APP_PAIRED="v1"))
    require(os.geteuid()==0 and Path("/dev/kvm").is_char_device()
            and not Path("/var/lib/ironcell").exists(),"disposable-host-required")
    different=os.stat("/proc/self/ns/net").st_ino!=os.stat("/proc/1/ns/net").st_ino
    require(different==inner,"seed-network-namespace")
    require(seq.git("rev-parse","HEAD")==ci["source_commit"]
            and not seq.git("status","--porcelain","--untracked-files=no"),"source-identity")
    return ci,temp

def private_work(temp,env):
    path=Path(env.get("IRONCELL_KVM_APP_SEED_WORK",""))
    require(path.is_absolute() and path.parent==temp and path.name.startswith(WORK_PREFIX)
            and re.fullmatch(r"[a-z0-9_-]+",path.name) and path.resolve(strict=True)==path
            and stat.S_ISDIR(path.lstat().st_mode) and path.stat().st_uid==0
            and stat.S_IMODE(path.stat().st_mode)==0o700,"seed-work-identity")
    return path

def rules(device):
    require(device in (direct.TAP,"icprobe0"),"fixed-seed-interface")
    return (f"add table netdev {TABLE}\n"
            f"add counter netdev {TABLE} denied\n"
            f"add chain netdev {TABLE} ingress {{ type filter hook ingress device \"{device}\" priority 0; policy drop; }}\n"
            f"add rule netdev {TABLE} ingress ether saddr {direct.GUEST_MAC} ether type arp arp saddr ip {direct.GUEST_IP} arp daddr ip {direct.HOST_IP} accept\n"
            f"add rule netdev {TABLE} ingress ether saddr {direct.GUEST_MAC} ip saddr {direct.GUEST_IP} ip daddr {direct.HOST_IP} tcp dport {proxy.PORT} accept\n"
            f"add rule netdev {TABLE} ingress ether saddr {direct.GUEST_MAC} ip saddr {direct.GUEST_IP} ip daddr {direct.HOST_IP} tcp sport 9444 accept\n"
            f"add rule netdev {TABLE} ingress ether type ip counter name denied drop\n"
            f"add rule netdev {TABLE} ingress ip6 daddr != fe80::/10 ip6 daddr != ff02::/16 counter name denied drop\n").encode("ascii")

def denied():
    value=direct.fixed_json(["nft","-j","list","counter","netdev",TABLE,"denied"])
    entries=[row["counter"] for row in value["nftables"] if "counter" in row]
    require(len(entries)==1 and entries[0].get("family")=="netdev" and entries[0].get("table")==TABLE
            and entries[0].get("name")=="denied" and ev.number(entries[0].get("packets"),0,1<<40),"seed-counter")
    return entries[0]["packets"]

def guard_probe():
    direct.no_uplink({"lo"})
    run(["ip","link","add","icprobe0","type","veth","peer","name","icprobe1"])
    try:
        run(["ip","link","set","icprobe0","up"]);run(["ip","link","set","icprobe1","up"])
        run(["nft","-f","-"],input_data=rules("icprobe0"))
        try:
            require(denied()==0,"seed-counter-initial")
            with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x0800)) as packet:
                packet.bind(("icprobe1",0));packet.send(direct.probe_frame())
            deadline=time.monotonic()+2
            while denied()==0 and time.monotonic()<deadline:time.sleep(.02)
            require(denied()==1,"seed-denial-probe")
        finally:run(["nft","delete","table","netdev",TABLE])
    finally:run(["ip","link","delete","icprobe0"])
    direct.no_uplink({"lo"})

@contextlib.contextmanager
def tap():
    direct.no_uplink({"lo"})
    run(["ip","tuntap","add","dev",direct.TAP,"mode","tap"])
    guard=False
    try:
        run(["ip","addr","add",direct.HOST_IP+"/30","dev",direct.TAP])
        run(["nft","-f","-"],input_data=rules(direct.TAP));guard=True
        run(["ip","link","set",direct.TAP,"up"])
        direct.no_uplink({"lo",direct.TAP});require(denied()==0,"seed-initial-egress")
        yield
        require(denied()==0,"seed-direct-egress-attempt")
    finally:
        if guard:run(["nft","delete","table","netdev",TABLE])
        run(["ip","link","delete",direct.TAP])
        direct.no_uplink({"lo"})

def ready(process,token):
    deadline=time.monotonic()+60
    expected={"status":"ok","agent":"ironcell-guestd","fixture":PROFILE}
    while time.monotonic()<deadline:
        require(process.poll() is None,"seed-vmm-exited")
        try:
            status,data=direct.http_raw(9444,"/guest/v1/health",token=token,timeout=.75)
        except (OSError,http.client.HTTPException):time.sleep(.05);continue
        require(status==200 and ev.canonical_equal(json.loads(data,object_pairs_hook=ev.unique_pairs),expected),
                "seed-health-identity")
        status,_=direct.http_raw(9444,"/guest/v1/health",timeout=3)
        require(status==401,"seed-health-auth")
        return
    raise ValueError("seed-ready-timeout")

def strict_seed_json(data):
    return json.loads(data,object_pairs_hook=ev.unique_pairs,
                      parse_constant=lambda _:require(False,"seed-http-json"))

def seed_http_failure(status,data,kind):
    code=HTTP_STATUS_CODES.get(status,"seed-http-other")
    if status==503 and kind=="prefetch" and type(data) is bytes and 0<len(data)<=512:
        try:
            obj=strict_seed_json(data)
            if (type(obj) is dict and obj.keys()=={"error","category"}
                    and obj["error"]==PREFETCH_ERROR_TEXT and type(obj["category"]) is str):
                code=PREFETCH_ERROR_CODES.get(obj["category"],code)
        except (ValueError,TypeError,UnicodeError,RecursionError):pass
    return SeedFailure(CURRENT_STAGE,code)

def seed_post(token,kind):
    # Exactly one request, empty body, no query, fixed authenticated fixture
    # paths. No retry or fallback even for transport or malformed response.
    if kind=="prefetch":path,timeout="/guest/v1/kvm/app-prefetch",365
    elif kind=="halt":path,timeout="/guest/v1/kvm/app-prefetch-halt",8
    else:raise ValueError("invalid fixed seed operation")
    try:
        status,data=direct.http_raw(9444,path,"POST",token=token,timeout=timeout)
    except TimeoutError:
        raise SeedFailure(CURRENT_STAGE,"seed-http-timeout") from None
    except http.client.HTTPException:
        raise SeedFailure(CURRENT_STAGE,"seed-http-protocol") from None
    except OSError:
        raise SeedFailure(CURRENT_STAGE,"seed-http-transport") from None
    except ValueError as error:
        cause="seed-http-response-bound" if error.args==("response-bound",) else "seed-http-protocol"
        raise SeedFailure(CURRENT_STAGE,cause) from None
    if status!=200:
        raise seed_http_failure(status,data,kind) from None
    try:return strict_seed_json(data)
    except (ValueError,TypeError,UnicodeError,RecursionError):
        raise SeedFailure(CURRENT_STAGE,"seed-http-json") from None

def serial_ro(serial,process):
    deadline=time.monotonic()+35
    while time.monotonic()<deadline:
        require(process.poll() is None,"seed-vmm-exited-before-ro")
        if serial.exists():
            fd=os.open(serial,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
            with os.fdopen(fd,"rb") as f:
                info=os.fstat(f.fileno())
                require(stat.S_ISREG(info.st_mode) and info.st_size<=paired.MAX_LOG,"seed-serial-bound")
                raw=f.read(paired.MAX_LOG+1)
            require(len(raw)<=paired.MAX_LOG,"seed-serial-bound")
            markers=[line.rstrip(b"\r") for line in raw.split(b"\n") if line.rstrip(b"\r")==disk.HALT_SERIAL]
            if markers:
                require(len(markers)==1,"seed-ro-marker-duplicate")
                direct.live_release(serial,"stock")
                return
        time.sleep(.1)
    raise ValueError("seed-ro-marker-timeout")

def inner(ci,temp,work):
    # Reverify stock input pins in the disconnected process before boot.
    stage("inner-stock")
    inputs=paired.stock_inputs(ci["source_commit"])
    root=work/"prepared.ext4"
    require(root.is_file() and not root.is_symlink() and root.stat().st_uid==0
            and stat.S_IMODE(root.stat().st_mode)==0o600 and root.stat().st_size==direct.DISK_BYTES,
            "seed-boot-disk")
    stage("inner-net-guard")
    direct.no_uplink({"lo"})
    tables=direct.fixed_json(["nft","-j","list","tables"])
    require(type(tables.get("nftables")) is list and len(tables["nftables"])==1
            and "metainfo" in tables["nftables"][0],"seed-netns-nft-not-empty")
    run(["ip","link","set","lo","up"]);guard_probe()
    stage("inner-vmm-pin")
    token=secrets.token_hex(32);token_hash=hashlib.sha256(token.encode("ascii")).hexdigest()
    vmm=ROOT/"dist/bin/cloud-hypervisor";remote=ROOT/"dist/bin/ch-remote";kernel=ROOT/"dist/guest/vmlinux"
    require(direct.digest(vmm,128<<20)[0]==inputs["vmm"]["sha256"]
            and direct.digest(remote,128<<20)[0]==inputs["vmm"]["remote_sha256"]
            and direct.digest(kernel,128<<20)==(inputs["stock_kernel"]["sha256"],inputs["stock_kernel"]["bytes"]),
            "seed-vmm-kernel-pin")
    sock=work/"api.sock";serial=work/"serial.log"
    require(not sock.exists() and not serial.exists(),"seed-stale-vmm-files")
    cmdline=(f"console=ttyS0 root=/dev/vda rw panic=1 rootwait ironcell.port=9444 "
             f"ironcell.ip={direct.GUEST_IP}/30 ironcell.gw={direct.HOST_IP} ironcell.token_hash={token_hash}")
    args=[str(vmm),"--api-socket",str(sock),"--kernel",str(kernel),"--cmdline",cmdline,
          "--disk",f"path={root},image_type=raw","--cpus","boot=2","--memory","size=1024M",
          "--net",f"tap={direct.TAP},mac={direct.GUEST_MAC}","--serial",f"file={serial}","--console","off"]
    stage("inner-tap-relay")
    with tap():
        relay=proxy.Inner(work/"proxy.sock");thread=proxy.start(relay)
        process=None
        try:
            stage("inner-vmm-ready")
            process=subprocess.Popen(args,cwd=work,stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            ready(process,token)
            # Exact no-input one-shot seed fixture, not a general pull API.
            stage("inner-prefetch")
            receipt=seed_post(token,"prefetch")
            require(ev.canonical_equal(receipt,direct.seed_receipt()),"seed-receipt-mismatch")
            stage("inner-halt")
            halt=seed_post(token,"halt")
            require(ev.canonical_equal(halt,{"halt_ready":True}),"seed-halt-receipt")
            stage("inner-ro-shutdown")
            serial_ro(serial,process)
            require(sock.is_socket(),"seed-vmm-socket")
            run([str(remote),"--api-socket",str(sock),"shutdown-vmm"],10)
            require(process.wait(timeout=10)==0,"seed-vmm-exit")
            require(denied()==0,"seed-direct-egress-attempt")
        finally:
            if process is not None:paired.reap_owned(process)
            proxy.stop(relay,thread)
        stage("inner-teardown")
        relay_stats=relay.stats.evidence()
        require(relay_stats["active"]==0 and relay_stats["failures"]==0,"seed-relay-unreaped")
    require(process is not None and process.poll() is not None,"seed-vmm-not-reaped")
    sock.unlink(missing_ok=True);serial.unlink(missing_ok=True)
    direct.no_uplink({"lo"})
    stage("inner-evidence")
    seq.write_exclusive(work/"inner.json",{"ci":ci,"receipt":receipt,"rootfs_ro_marker":True,
                                           "vmm_exit":True,"no_uplink":True,"egress_probe":True,
                                           "direct_denied":0,"relay":relay_stats})

def group_gone(pgid):
    try:os.killpg(pgid,0)
    except ProcessLookupError:return True
    return False

def run_inner(work,env):
    # New process group owns only the seed subprocess and its VMM.
    child=subprocess.Popen(["unshare","--net","--",sys.executable,"-B",str(Path(__file__).resolve()),"--inner"],
                           cwd=ROOT,env=dict(env,IRONCELL_KVM_APP_SEED_WORK=str(work)),
                           stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                           start_new_session=True)
    try:
        if child.wait(timeout=520)!=0:
            raise inner_failure(work) or ValueError("seed-inner-failed")
        require(group_gone(child.pid),"seed-owned-group-remains")
    finally:
        if child.poll() is None:
            os.killpg(child.pid,signal.SIGTERM)
            try:child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid,signal.SIGKILL);child.wait(timeout=5)
        # The child was started in its own session. If its owned group
        # remains after the leader exited, reject the seed and terminate
        # only that group; no broad process lookup or unrelated kill.
        if not group_gone(child.pid):
            (work/"uncertain-cleanup").touch(mode=0o600,exist_ok=False)
            try:os.killpg(child.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            deadline=time.monotonic()+5
            while not group_gone(child.pid) and time.monotonic()<deadline:time.sleep(.05)
            raise ValueError("seed-owned-group-residue")

def outer(ci,temp,work):
    output=temp/direct.SEED_DIR
    require(not output.exists() and not output.is_symlink(),"seed-output-exists")
    stage("outer-stock")
    inputs=paired.stock_inputs(ci["source_commit"])
    stage("outer-fixture")
    source=ROOT/"dist/guest/rootfs.ext4"
    fixture=temp/FIXTURE_BUILD/"debug/ironcell-guestd"
    require(fixture.is_file() and not fixture.is_symlink() and fixture.resolve(strict=True)==fixture,
            "seed-fixture-unavailable")
    identity=(inputs["stock_rootfs"]["sha256"],inputs["stock_rootfs"]["bytes"])
    stage("outer-disk")
    image,original_init,original_agent,sec_sha,fixture_sha=disk.prepare(source,fixture,work,identity,progress=stage)
    # Outer endpoint exists only in this hosted runner's original network;
    # the seed VMM namespace has no uplink, DNS path or forwarding interface.
    stage("outer-proxy")
    server=proxy.Outer(work/"proxy.sock",proxy.resolve_fixed());thread=proxy.start(server)
    try:
        stage("outer-inner")
        run_inner(work,os.environ)
        stage("outer-egress")
        result=ev.read_json(work/"inner.json")
        ev.keys(result,("ci","receipt","rootfs_ro_marker","vmm_exit","no_uplink","egress_probe","direct_denied","relay"),"seed-inner-schema")
        require(result["ci"]==ci and ev.canonical_equal(result["receipt"],direct.seed_receipt())
                and all(result[name] is True for name in ("rootfs_ro_marker","vmm_exit","no_uplink","egress_probe"))
                and type(result["direct_denied"]) is int and result["direct_denied"]==0,"seed-inner-evidence")
        deadline=time.monotonic()+5
        while server.stats.evidence()["active"] and time.monotonic()<deadline:time.sleep(.05)
        outer_stats=server.stats.evidence()
        proxy.validate_evidence(outer_stats,result["relay"])
    finally:proxy.stop(server,thread)
    # Only after the actual RO marker, owned VMM exit and no tunnel residue.
    stage("outer-restore")
    files=disk.restore(source,image,work,original_init,original_agent,sec_sha,fixture_sha,identity)
    stage("outer-handoff")
    seed_sha,seed_size=direct.digest(image)
    meta={"schema":1,"kind":"ironcell_app_seed_handoff_v1","ci":ci,
          "stock_rootfs_sha256":identity[0],"seed_rootfs_sha256":seed_sha,"seed_bytes":seed_size,
          "release_guestd_sha256":files[direct.GUESTD],"init_sha256":files["/sbin/init"],
          "seccomp_sha256":files["/usr/share/containers/seccomp.json"],"seed_fixture_sha256":fixture_sha,
          "receipt":result["receipt"],"clean_shutdown":True,"empty_seed":True,"auth_files_absent":True}
    direct.compare_seed_evidence(meta,ci,identity[0],seed_sha,seed_size,files)
    staging=work/"handoff";staging.mkdir(mode=0o700)
    image.rename(staging/"prepared.ext4");(staging/"prepared.ext4").chmod(0o400)
    shutil.copyfile(fixture,staging/"prefetch-guestd");(staging/"prefetch-guestd").chmod(0o400)
    require(direct.digest(staging/"prefetch-guestd",128<<20)[0]==fixture_sha,"seed-fixture-copy")
    seq.write_exclusive(staging/"seed.json",meta)
    egress={"schema":1,"kind":"ironcell_app_seed_egress_v1","ci":ci,
        "seed_sha256":seed_sha,"allowed_hosts":list(proxy.HOSTS),"proxy":"fixed-connect-and-sni",
        "public_ipv4_pinned":True,"no_uplink":True,"direct_denied":0,"egress_probe":True,
        "rootfs_ro_marker":True,"vmm_exit":True,"outer":outer_stats,"relay":result["relay"]}
    proxy.validate_handoff_egress(egress,ci,seed_sha)
    seq.write_exclusive(staging/"seed-egress.json",egress)
    require(not output.exists() and not output.is_symlink() and direct.digest(staging/"prepared.ext4")== (seed_sha,seed_size),
            "seed-final-handoff")
    staging.rename(output)

def main():
    work=None;inner_work=None
    try:
        stage("host-preflight")
        if sys.argv[1:]==["--inner"]:
            stage("inner-preflight")
            ci,temp=hosted(os.environ,True);inner_work=private_work(temp,os.environ)
            inner(ci,temp,inner_work);return 0
        require(len(sys.argv)==1,"seed-no-arguments")
        ci,temp=hosted(os.environ,False)
        require("IRONCELL_KVM_APP_SEED_WORK" not in os.environ,"seed-caller-work")
        work=Path(tempfile.mkdtemp(prefix=WORK_PREFIX,dir=temp));work.chmod(0o700)
        outer(ci,temp,work)
        stage("outer-cleanup")
        shutil.rmtree(work);work=None
    except (Exception,KeyboardInterrupt) as error:
        # No partial seed is published. If an owned child cannot be reaped,
        # leave private runner scratch for disposable teardown rather than
        # deleting a possibly in-use image.
        failure=diagnostic(error)
        if inner_work is not None:
            try:seq.write_exclusive(inner_work/"inner-failure.json",{"phase":failure.phase,"cause":failure.cause})
            except (OSError,ValueError):pass
        print("held app seed: phase="+failure.phase+" cause="+failure.cause,file=sys.stderr)
        return 1
    finally:
        if work is not None:
            # Failed scratch is private and not uploaded; delete only if no
            # inner VMM socket remains (uncertain process cleanup => leave).
            if not (work/"api.sock").exists() and not (work/"uncertain-cleanup").exists():shutil.rmtree(work,ignore_errors=True)
    print("Completed fixed prepared app seed handoff; no timed application acceptance")
    return 0

if __name__=="__main__":
    raise SystemExit(main())

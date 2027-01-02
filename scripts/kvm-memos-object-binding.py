#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Held hosted-only fixed Memos object proof driver; no workflow invokes it."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import time

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
def load(name):
    spec=importlib.util.spec_from_file_location(name,ROOT/"scripts"/(name+".py"))
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod

P=load("kvm-memos-preboot")
A=load("kvm-memos-runtime-adapter")
C=A.C;D=C.D
H=load("kvm-numeric-guest-health")
DIRECT=load("kvm-direct-app-paired-probe")
SEED=load("memos-seed-evidence")
need=D.need
SUCCESS="Memos object-binding fixture passed"
# preflight-env-projection is emitted only by the fixed post-sudo shim.
STAGES=("preflight","preflight-env-projection","preflight-invocation","preflight-mode","preflight-env-keys",
        "preflight-hosted-identity","preflight-env-apply","preflight-namespace-read",
        "preflight-namespace-pin","preflight-workspace-devices","preflight-host-state",
        "preflight-source","preflight-pins","prerequisites","preboot","namespace","network",
        "boot","binding",
        "binding-guard","binding-proc-open","binding-namespace","binding-pidfd",
        "binding-clone-exe","binding-anchor-read","binding-anchor-contract","binding-net-links",
        "binding-net-addresses","binding-net-route4","binding-net-route6","binding-net-policy",
        "binding-nft-table","binding-nft-guard",
        "binding-nft-guard-read","binding-nft-guard-json","binding-nft-guard-meta",
        "binding-nft-guard-rows","binding-nft-guard-row-shape","binding-nft-guard-table",
        "binding-nft-guard-chain","binding-nft-guard-counter-shape","binding-nft-guard-counter-nonzero",
        "binding-nft-guard-rule-shape","binding-nft-guard-inventory","binding-nft-guard-expression",
        "binding-nft-guard-rule-1-count","binding-nft-guard-rule-1-expr-1","binding-nft-guard-rule-1-expr-2",
        "binding-nft-guard-rule-1-expr-3","binding-nft-guard-rule-1-expr-4",
        "binding-nft-guard-rule-2-count","binding-nft-guard-rule-2-expr-1","binding-nft-guard-rule-2-expr-2",
        "binding-nft-guard-rule-2-expr-3","binding-nft-guard-rule-2-expr-4","binding-nft-guard-rule-3-count",
        "binding-nft-guard-rule-3-expr-1","binding-nft-guard-rule-3-expr-2","binding-nft-guard-rule-3-expr-3",
        "binding-nft-guard-rule-4-count","binding-nft-guard-rule-4-expr-1","binding-nft-guard-rule-4-expr-2",
        "binding-nft-guard-rule-4-expr-3","binding-nft-guard-rule-4-expr-4",
        "binding-net-forward4","binding-net-forward6",
        "binding-network-contract","binding-process-before","binding-process-paths","binding-process-fds",
        "binding-unix-read","binding-unix-listener","binding-owned-fds","binding-owned-disk",
        "binding-owned-socket","binding-owned-tap","binding-process-contract","binding-process-after",
        "binding-final-guard",
        "health","proof","replay","shutdown","cleanup")
STAGE=STAGES[0]
HEAD_MAX=8192
ENV_KEYS=("MEMOS_EXPECTED_PREREQUISITES_SHA","MEMOS_EXPECTED_STOCK_RECEIPT_SHA",
          "MEMOS_EXPECTED_SKOPEO_RECEIPT_SHA","MEMOS_EXPECTED_SEED_RECEIPT_SHA","MEMOS_EXPECTED_FIXTURE_SHA")


def stage(value):
    global STAGE
    need(value in STAGES);STAGE=value


def namespace(outer,expected=None,*,diagnostic=False):
    if diagnostic:stage("preflight-namespace-read")
    a=os.readlink("/proc/self/ns/net");b=os.readlink("/proc/1/ns/net")
    if diagnostic:stage("preflight-namespace-pin")
    need(D.namespace(outer) and D.namespace(a) and b==outer and a!=b)
    if expected is not None:need(a==expected)
    return a


def digest(raw):return hashlib.sha256(raw).hexdigest()


def canonical_record(raw,expected_sha):
    need(type(raw) is bytes and 0<len(raw)<=16384 and D.sha(expected_sha) and digest(raw)==expected_sha)
    data=json.loads(raw.decode("ascii"),object_pairs_hook=P.unique)
    need(type(data) is dict and P.canonical_json(data)==raw)
    return data


def prerequisite_records(*,source,run_id,builder,pins,stock_raw,seed_raw,result_raw):
    """Fixed independent same-run receipt projection, not trust in a filename."""
    need(D.sha(source,40) and re.fullmatch(r"[1-9][0-9]{0,19}",run_id) and
         re.fullmatch(r"sha256:[0-9a-f]{64}",builder) and builder!="sha256:"+"0"*64)
    need(set(pins)==set(ENV_KEYS) and all(D.sha(v) for v in pins.values()))
    stock=canonical_record(stock_raw,pins["MEMOS_EXPECTED_STOCK_RECEIPT_SHA"])
    seed=canonical_record(seed_raw,pins["MEMOS_EXPECTED_SEED_RECEIPT_SHA"])
    result=canonical_record(result_raw,pins["MEMOS_EXPECTED_PREREQUISITES_SHA"])
    ident={"schema":1,"source_commit":source,"run_id":run_id,"run_attempt":"1"}
    assets=stock.get("asset_sha256")
    need(type(assets) is dict and set(assets)==set(P.CAPS) and all(D.sha(v) for v in assets.values()))
    need(P.canonical_json(stock)==P.canonical_json({**ident,"builder_image_id":builder,"asset_sha256":assets}))
    need(assets["vmlinux"]==P.assets.KERNEL)
    uncompressed=seed.get("uncompressed_layer_bytes")
    need(type(uncompressed) is int and 0<uncompressed<=SEED.MAX_EXPANDED)
    files={"manifest.json":D.MANIFEST,D.CONFIG[7:]:D.CONFIG,"version":SEED.digest(SEED.VERSION),
           **{layer:"sha256:"+layer for _,layer,_ in SEED.LAYERS}}
    expected_seed={"schema":1,"image":SEED.IMAGE,"manifest_digest":D.MANIFEST,"config_digest":D.CONFIG,
        "layer_count":len(SEED.LAYERS),"compressed_layer_bytes":SEED.COMPRESSED_BYTES,
        "uncompressed_layer_bytes":uncompressed,"declared_volumes":["/var/opt/memos"],"files":files}
    need(P.canonical_json(seed)==P.canonical_json(expected_seed))
    expected={**ident,"scope":"offline_memos_runtime_prerequisites_only","builder_image_id":builder,
        "stock_receipt_sha256":pins["MEMOS_EXPECTED_STOCK_RECEIPT_SHA"],"stock_rpms_sha256":assets["GUEST-RPMS.txt"],
        "signed_skopeo_receipt_sha256":pins["MEMOS_EXPECTED_SKOPEO_RECEIPT_SHA"],
        "seed_receipt_sha256":pins["MEMOS_EXPECTED_SEED_RECEIPT_SHA"],"memos_manifest_digest":D.MANIFEST,
        "memos_config_digest":D.CONFIG,"layer_count":len(SEED.LAYERS),"compressed_layer_bytes":SEED.COMPRESSED_BYTES,
        "uncompressed_layer_bytes":uncompressed}
    need(P.canonical_json(result)==P.canonical_json(expected))
    return assets


def read_runner_record(parent,name,uid):
    need(name in ("STOCK.json","SEED-EVIDENCE.json","PREREQUISITES.json"))
    fd=os.open(name,A.FILE_FLAGS,dir_fd=parent)
    try:
        info=os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_uid==uid and stat.S_IMODE(info.st_mode)==0o600
             and info.st_nlink==1 and 0<info.st_size<=16384)
        raw=bytearray()
        while len(raw)<=16384:
            chunk=os.read(fd,min(4096,16385-len(raw)))
            if not chunk:break
            raw.extend(chunk)
        need(len(raw)==info.st_size and P.spent.file_stamp(os.fstat(fd))==P.spent.file_stamp(info))
        P.spent.entry_matches(parent,name,fd)
        return bytes(raw)
    finally:os.close(fd)


def runner_receipts(guard,run_id,pins,builder):
    uid=P.runner_uid(guard)
    path=guard.temp/"ironcell-memos-prerequisites"
    fd=P.spent.open_dir(path)
    try:
        info=os.fstat(fd)
        need(info.st_uid==uid and stat.S_IMODE(info.st_mode)==0o700)
        need(set(os.listdir(fd))=={"registry-auth.json","STOCK.json","SEED-EVIDENCE.json","PREREQUISITES.json"})
        raws=[read_runner_record(fd,name,uid) for name in ("STOCK.json","SEED-EVIDENCE.json","PREREQUISITES.json")]
        return prerequisite_records(source=guard.source,run_id=run_id,builder=builder,pins=pins,
            stock_raw=raws[0],seed_raw=raws[1],result_raw=raws[2])
    finally:os.close(fd)


def parse_http(raw):
    """Fixed HTTP/1.1 Json response; no redirects/chunked/duplicate headers."""
    need(type(raw) is bytes and 0<len(raw)<=HEAD_MAX+D.MAX_HTTP)
    header,sep,body=raw.partition(b"\r\n\r\n")
    need(sep and len(header)+4<=HEAD_MAX and b"\x00" not in header)
    lines=header.decode("ascii","strict").split("\r\n")
    code=re.fullmatch(r"HTTP/1\.1 (200 OK|401 Unauthorized|409 Conflict|503 Service Unavailable)",lines[0])
    need(code is not None and 1<len(lines)<=32)
    headers={}
    for line in lines[1:]:
        m=re.fullmatch(r"([A-Za-z0-9-]+):[ \t]*([ -~]+)",line)
        need(m is not None)
        k=m[1].lower();need(k not in headers);headers[k]=m[2].strip()
    need(headers.get("cache-control")=="no-store" and headers.get("content-type")=="application/json"
         and all(key not in headers for key in ("transfer-encoding","upgrade","location","content-encoding","set-cookie"))
         and headers.get("connection","close").lower()=="close")
    length=headers.get("content-length","")
    need(re.fullmatch(r"[1-9][0-9]{0,3}",length) and int(length)<=D.MAX_HTTP and len(body)==int(length))
    return int(code[1][:3]),["no-store"],body


def request_bytes(method,path,token):
    need((method,path) in (("GET",D.HEALTH),("POST",D.POST)) and (token is None or D.sha(token)))
    need(token is not None or method=="GET")
    auth="" if token is None else "Authorization: Bearer "+token+"\r\n"
    return (f"{method} {path} HTTP/1.1\r\nHost: {D.GUEST}:9444\r\nConnection: close\r\n"
            f"Content-Length: 0\r\n{auth}\r\n").encode("ascii")


def wire(outer,ns,method,path,token,timeout):
    """Fixed IPv4 TCP, no proxy/redirect or external address; one exchange."""
    need(type(timeout) in (int,float) and 0<timeout<=D.POST_TIMEOUT)
    namespace(outer,ns);deadline=time.monotonic()+timeout
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as conn:
        def remaining():
            left=deadline-time.monotonic();need(left>0);return left
        conn.settimeout(remaining());conn.connect((D.GUEST,9444))
        need(conn.getpeername()==(D.GUEST,9444) and conn.getsockname()[0]==D.HOST)
        conn.settimeout(remaining());conn.sendall(request_bytes(method,path,token))
        raw=bytearray()
        while True:
            conn.settimeout(remaining())
            chunk=conn.recv(min(4096,HEAD_MAX+D.MAX_HTTP+1-len(raw)))
            if not chunk:break
            raw.extend(chunk);need(len(raw)<=HEAD_MAX+D.MAX_HTTP)
        namespace(outer,ns);need(time.monotonic()<deadline)
        return parse_http(bytes(raw))


def scoped_network_commands(outer,ns):
    """Reuse the reviewed synthetic direct guard via a finite exact command set.

    This wrapper is installed only inside the owned namespace. It checks
    actual namespace and exact root-owned absolute executable each time.
    """
    base=DIRECT.run
    allowed={
        ("ip","-j","link","show"),
        ("ip","-j","-details","link","show"),
        ("ip","-j","addr","show"),
        ("ip","-4","-j","route","show","table","all"),
        ("ip","-6","-j","route","show","table","all"),
        ("ip","-4","-j","rule","show"),("ip","-6","-j","rule","show"),
        ("ip","-4","-j","route","show","table","main"),
        ("ip","-6","-j","route","show","table","main"),
        ("nft","-j","list","tables"),
        ("nft","-j","list","counter","netdev",DIRECT.TABLE,"denied"),
        ("nft","delete","table","netdev",DIRECT.TABLE),
        ("ip","link","set","lo","up"),
        ("ip","link","add","icprobe0","type","veth","peer","name","icprobe1"),
        ("ip","link","set","icprobe0","up"),("ip","link","set","icprobe1","up"),
        ("ip","link","delete","icprobe0"),
        ("ip","tuntap","add","dev",D.TAP,"mode","tap"),
        ("ip","addr","add",D.HOST+"/30","dev",D.TAP),
        ("ip","link","set",D.TAP,"up"),("ip","link","delete",D.TAP),
        ("nft","-f","-"),
    }
    def run(args,timeout=10,input_data=None,limit=64<<10,env=None,merge_stderr=False):
        namespace(outer,ns)
        argv=tuple(args)
        need(argv in allowed and type(timeout) in (int,float) and 0<timeout<=10 and
             type(limit) is int and 0<limit<=65536 and not merge_stderr and env is None)
        if argv==("nft","-f","-"):
            need(input_data in (DIRECT.guard_rules("icprobe0"),DIRECT.guard_rules(D.TAP)))
        else:need(input_data is None)
        tool="/usr/sbin/"+argv[0]
        info=os.stat(tool)
        need(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_mode&0o022==0 and info.st_mode&0o111!=0)
        raw=base([tool,*argv[1:]],timeout=timeout,input_data=input_data,limit=limit,env=C.ENV)
        namespace(outer,ns);return raw
    return run


def fresh_namespace(outer,ns):
    """Read-only exact empty private topology before reserving a generation."""
    namespace(outer,ns)
    links=C.M.load_rows(DIRECT.run(["ip","-j","-details","link","show"]))
    need(len(links)==1)
    lo=links[0];flags=lo.get("flags")
    need(lo.get("ifname")=="lo" and D.integer(lo.get("ifindex")) and
         lo.get("link_type")=="loopback" and "master" not in lo and
         type(flags) is list and flags==["LOOPBACK"])
    addresses=C.M.load_rows(DIRECT.run(["ip","-j","addr","show"]))
    need(len(addresses)==1 and addresses[0].get("ifname")=="lo" and
         addresses[0].get("ifindex")==lo["ifindex"] and addresses[0].get("addr_info")==[])
    for family in ("-4","-6"):
        need(C.M.load_rows(DIRECT.run(["ip",family,"-j","route","show","table","all"]))==[])
    C.M.default_policy_rules(DIRECT.run(["ip","-4","-j","rule","show"]),DIRECT.run(["ip","-6","-j","rule","show"]))
    need(C.nft_objects(DIRECT.run(["nft","-j","list","tables"]))==[])
    namespace(outer,ns)


def verify_stock_assets(guard,assets):
    need(type(assets) is dict and set(assets)==set(P.CAPS))
    for name,cap in P.CAPS.items():
        need(P.checked_input(guard.bundle.parent/name,cap)[0]==assets[name])


def prepare_network(outer,ns):
    namespace(outer,ns)
    DIRECT.no_uplink({"lo"})
    need(len(C.nft_objects(DIRECT.run(["nft","-j","list","tables"])))==0)
    # Namespace-local only, before TAP or guest. No changes outside it.
    for path,value in (("/proc/sys/net/ipv4/ip_forward","0\n"),
                       ("/proc/sys/net/ipv6/conf/all/forwarding","0\n"),
                       ("/proc/sys/net/ipv6/conf/all/disable_ipv6","1\n"),
                       ("/proc/sys/net/ipv6/conf/default/disable_ipv6","1\n")):
        namespace(outer,ns);Path(path).write_text(value)
    namespace(outer,ns);DIRECT.run(["ip","link","set","lo","up"])
    namespace(outer,ns);DIRECT.verify_guard_probe()
    namespace(outer,ns);DIRECT.run(["ip","tuntap","add","dev",D.TAP,"mode","tap"])
    namespace(outer,ns);DIRECT.run(["ip","addr","add",D.HOST+"/30","dev",D.TAP])
    namespace(outer,ns);DIRECT.install_guard(D.TAP)
    namespace(outer,ns);DIRECT.run(["ip","link","set",D.TAP,"up"])
    namespace(outer,ns);DIRECT.no_uplink({"lo",D.TAP})
    need(DIRECT.denied_count()==0)


def cleanup_network(outer,ns):
    namespace(outer,ns);DIRECT.no_uplink({"lo",D.TAP})
    DIRECT.run(["nft","delete","table","netdev",DIRECT.TABLE])
    namespace(outer,ns);DIRECT.run(["ip","link","delete",D.TAP])
    namespace(outer,ns);DIRECT.no_uplink({"lo"})
    need(len(C.nft_objects(DIRECT.run(["nft","-j","list","tables"])))==0)


def reap(process):
    if process is not None and process.poll() is None:
        process.terminate()
        try:process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill();process.wait(timeout=10)
    need(process is None or process.poll() is not None)


def runtime_env(env,*,diagnostic=False):
    # The outer workflow supplies only checked nonsecret fields through
    # env-i before sudo. SUDO_UID/USER/GID must be generated by sudo.
    allowed=set(P.spent.HOSTED)|set(P.spent.COMPETITORS)|set(ENV_KEYS)|{
        "MEMOS_RUNTIME_ONLY","MEMOS_SEED_PREREQUISITE_ONLY","MEMOS_OUTER_NETNS","MEMOS_EXPECTED_BUILDER_ID",
        "GITHUB_SHA","GITHUB_RUN_ID","GITHUB_WORKFLOW_SHA","GITHUB_WORKSPACE","RUNNER_TEMP","EXPECTED_MEMOS_SOURCE",
        "SUDO_UID","SUDO_GID","SUDO_USER","SUDO_COMMAND","PATH","HOME","USER","LOGNAME","SHELL","MAIL","TERM",
        "LANG","LC_ALL","LC_CTYPE","PWD"}
    if diagnostic:stage("preflight-env-keys")
    need(set(env)<=allowed and env.get("MEMOS_RUNTIME_ONLY")=="true" and env.get("MEMOS_SEED_PREREQUISITE_ONLY")=="false")
    if diagnostic:stage("preflight-hosted-identity")
    return P.spent.hosted_identity(env)


def preflight():
    """Fixed privileged preflight, with finite diagnostics only."""
    stage("preflight-invocation")
    need(len(sys.argv)==2 and sys.argv[1]=="--inner")
    stage("preflight-mode")
    need(os.geteuid()==0 and os.environ.get("MEMOS_SEED_PREREQUISITE_ONLY")=="false"
         and os.environ.get("MEMOS_RUNTIME_ONLY")=="true")
    source,run_id=runtime_env(os.environ,diagnostic=True)
    # Private process environment only; no inherited tool search overrides.
    stage("preflight-env-apply")
    os.environ.update(C.ENV)
    outer=os.environ.get("MEMOS_OUTER_NETNS","");ns=namespace(outer,diagnostic=True)
    stage("preflight-workspace-devices")
    need(Path.cwd()==ROOT and Path("/dev/kvm").is_char_device() and Path("/dev/net/tun").is_char_device())
    stage("preflight-host-state")
    need(not Path("/var/lib/ironcell").exists() and not Path("/var/lib/ironcell").is_symlink())
    stage("preflight-source")
    H.check_source(source)
    stage("preflight-pins")
    os.umask(0o077)
    pins={key:os.environ.get(key,"") for key in ENV_KEYS};need(all(D.sha(v) for v in pins.values()))
    builder=os.environ.get("MEMOS_EXPECTED_BUILDER_ID","")
    return source,run_id,outer,ns,pins,builder


def run_inner():
    stage("preflight")
    source,run_id,outer,ns,pins,builder=preflight()
    # First prove actual empty isolated topology using read-only commands;
    # only then reserve generation before any clone/network mutation.
    stage("namespace");DIRECT.run=scoped_network_commands(outer,ns)
    fresh_namespace(outer,ns)
    guard=P.spent.reserve(os.environ);process=adapter=None;assets=None;success=False;stock_checked=False
    try:
        stage("prerequisites")
        assets=runner_receipts(guard,run_id,pins,builder)
        vmm=H.vmm_pins();need(vmm["version"]=="v55.0")
        exe=ROOT/"dist/bin/cloud-hypervisor";exe_stat=exe.lstat()
        exe_id=A.identity(exe_stat)
        stage("network");prepare_network(outer,ns)
        # A plain bearer is generated only after the private owned network
        # is prepared. Only its hash reaches the clone and VMM argv.
        wrong="f"*64
        token=secrets.token_hex(32);need(D.sha(token) and token!=wrong);token_sha=digest(token.encode("ascii"))
        stage("preboot")
        prepared=P.prepare(guard,assets,pins["MEMOS_EXPECTED_FIXTURE_SHA"],pins["MEMOS_EXPECTED_SEED_RECEIPT_SHA"],
                   pins["MEMOS_EXPECTED_SKOPEO_RECEIPT_SHA"],D.DESCRIPTOR,token_sha)
        need(set(prepared)=={"generation_sha256","descriptor_sha256","clone_sha256","fixture_sha256","kernel_sha256"}
             and prepared["generation_sha256"]==guard.generation_sha256 and prepared["descriptor_sha256"]==D.DESCRIPTOR
             and prepared["fixture_sha256"]==pins["MEMOS_EXPECTED_FIXTURE_SHA"] and prepared["kernel_sha256"]==assets["vmlinux"]
             and D.sha(prepared["clone_sha256"]))
        stage("boot")
        guard.recheck();need(H.vmm_pins()==vmm and A.identity(exe.lstat())==exe_id
                            and H.digest(ROOT/"dist/guest/vmlinux",128<<20)[0]==assets["vmlinux"])
        sock=guard.work/"api.sock";need(not sock.exists() and not sock.is_symlink())
        argv=D.fixed_argv(ROOT,guard.work,source,run_id,guard.generation_sha256,token_sha)
        namespace(outer,ns)
        process=subprocess.Popen(argv,cwd=guard.work,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                  stderr=subprocess.DEVNULL,env=C.ENV,close_fds=True)
        end=time.monotonic()+30
        while not sock.exists():
            need(process.poll() is None and not sock.is_symlink() and time.monotonic()<end)
            time.sleep(.1)
        stage("binding");adapter=A.Adapter(guard,process,outer,token_sha,exe_id,diagnostic=stage)
        binding=adapter.observe(diagnostic=stage)
        stage("health")
        # No auth request until actual host binding is established. Only
        # connection refusal during startup is retried, never any POST.
        until=time.monotonic()+60
        while True:
            need(adapter.observe()==binding and time.monotonic()<until)
            try:
                reply=wire(outer,ns,"GET",D.HEALTH,token,min(5,until-time.monotonic()))
            except ConnectionRefusedError:
                time.sleep(.2);continue
            D.health_reply(reply,guard.generation_sha256);break
        need(adapter.observe()==binding)
        need(D.exact_reply(wire(outer,ns,"GET",D.HEALTH,None,5),401)=={"error":"memos fixture unavailable"})
        need(adapter.observe()==binding)
        need(D.exact_reply(wire(outer,ns,"GET",D.HEALTH,wrong,5),401)=={"error":"memos fixture unavailable"})
        need(adapter.observe()==binding)
        stage("proof")
        single=D.OneShot(guard,guard.generation_sha256,adapter.observe)
        result=single.exercise(lambda method,path,timeout:wire(outer,ns,method,path,token,timeout))
        need(D.sha(result) and adapter.observe()==binding)
        # Exact deliberate negative only after confirmed first result.
        stage("replay");D.replay_reply(wire(outer,ns,"POST",D.POST,token,5))
        need(adapter.observe()==binding)
        stage("shutdown")
        need(H.vmm_pins()==vmm and adapter.observe()==binding)
        namespace(outer,ns)
        subprocess.run([str(ROOT/"dist/bin/ch-remote"),"--api-socket",str(sock),"shutdown-vmm"],
            stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
            env=C.ENV,timeout=10,check=True)
        need(process.wait(timeout=10)==0)
        stage("cleanup");guard.recheck()
        stock_checked=True;verify_stock_assets(guard,assets)
        cleanup_network(outer,ns)
        # Only exact owned workdir, no symlink-following deletion; spent
        # sibling remains permanently. Success requires source identity.
        need(shutil.rmtree.avoids_symlink_attacks)
        guard.recheck();shutil.rmtree(guard.work.name,dir_fd=guard._temp)
        success=True
    finally:
        if adapter is not None:adapter.close()
        try:
            reap(process)
            if process is not None and assets is not None and not stock_checked:
                verify_stock_assets(guard,assets)
            # If setup or teardown was uncertain, the owned namespace is
            # discarded with the runner; never mutate over a live VMM.
            # A failed or partial topology is discarded by this owned
            # process's private namespace lifetime, with no repair attempt.
        finally:guard.close()
    need(success)
    print(SUCCESS,flush=True)


if __name__=="__main__":
    try:run_inner()
    except BaseException:
        print("Memos object-binding fixture failed at "+STAGE,flush=True)
        sys.exit(1)

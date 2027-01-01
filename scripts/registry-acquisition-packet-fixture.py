#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Hosted-only isolated kernel packet acceptance of the pure registry lease renderer.

All public-looking destinations are synthetic aliases in another owned
network namespace. No external traffic, host routes, VMM or production
lease manager. Each phase has a fresh namespace and conntrack epoch.
"""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import socket
import struct
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[1]
TABLE="ic_test"
BRIDGE="icbrtest"
EXT="icext"
PEER="icclient"
TARGET="10.77.0.100"
SIBLING="10.77.0.101"
HOST="192.0.2.1"
REMOTE="192.0.2.2"
ALLOWED="44.192.1.3"
SESSION="54.160.1.2"
THIRD="13.226.1.2"
OTHER="44.192.1.4"
PRIVATE="192.168.10.2"
DNS1="1.1.1.1"
DNS2="8.8.8.8"
BRIDGE_MAC="02:4a:43:99:00:01"
PORT=443
FILES=("base.nft","identities.nft","closed.nft","physical.nft","open.nft","revoke.nft")
TEST="network::registry_acquisition::tests::real_registry_acquisition_packet_planner"
STAGES=("preflight","topology","renderer","renderer-invoke","renderer-output","render-base","render-identities",
        "render-closed","render-physical","network-setup","witness","service-ready","closed","open","tuple-mark-dnat",
        "physical-spoof","physical-ipv6","established","revoke","expiry","same-name-index","sibling","cleanup")
STAGE=STAGES[0]
PROCS=[]
def require(ok,msg="fixed fixture gate"):
    if not ok:raise ValueError(msg)
def stage(name):
    global STAGE
    require(name in STAGES);STAGE=name
def identities(owner):
    digest=hashlib.sha256(("iso-"+owner).encode()).hexdigest()
    return "irtap-"+digest[:8],"02:49:43:"+":".join(digest[i:i+2] for i in range(0,6,2))
TAP,MAC=identities("echo")
SIBTAP,SIBMAC=identities("sibling")
TAG="ra_"+hashlib.sha256(b"iso-echo").hexdigest()[:16]
def fixed_json(args):
    return json.loads(run(args).decode("ascii"))
def run(args,timeout=10,input_data=None):
    if input_data is not None:require(len(input_data)<=16384)
    completed=subprocess.run(args,input=input_data,stdin=subprocess.DEVNULL if input_data is None else None,
                             stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=timeout)
    require(completed.returncode==0 and len(completed.stdout)<=65536)
    return completed.stdout

def create_process(args):
    p=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    PROCS.append(p);return p
def reap(p):
    if p.poll() is None:
        p.terminate()
        try:p.wait(timeout=3)
        except subprocess.TimeoutExpired:p.kill();p.wait(timeout=3)
    if p.stdin is not None:p.stdin.close()
    if p.stdout is not None:p.stdout.close()
def line(proc,timeout=4):
    end=time.monotonic()+timeout;out=bytearray()
    while time.monotonic()<end:
        readable,_,_=select.select([proc.stdout.fileno()],[],[],max(0,end-time.monotonic()))
        require(readable,"child deadline")
        c=os.read(proc.stdout.fileno(),1)
        require(c,"child EOF")
        if c==b"\n":return bytes(out)
        out.extend(c);require(len(out)<=64,"child output bound")
    raise TimeoutError("child deadline")

def owned_namespace():
    process=create_process(["unshare","-n","sleep","180"])
    outer=os.readlink("/proc/self/ns/net")
    end=time.monotonic()+3
    while time.monotonic()<end:
        require(process.poll() is None)
        try:inner=os.readlink(f"/proc/{process.pid}/ns/net")
        except OSError:inner=""
        if inner and inner!=outer:return process
        time.sleep(.02)
    raise TimeoutError("namespace deadline")
def inside(process,*args):
    require(process.poll() is None and os.readlink(f"/proc/{process.pid}/ns/net")!=os.readlink("/proc/self/ns/net"))
    return ["nsenter","-t",str(process.pid),"-n",*args]
def linknames():
    return {row["ifname"] for row in fixed_json(["ip","-j","link","show"])}
def fresh():
    require(os.geteuid()==0 and os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
            and os.environ.get("IRONCELL_REGISTRY_PACKET_FIXTURE")=="fixture-v1"
            and os.environ.get("GITHUB_EVENT_NAME")=="workflow_dispatch"
            and re.fullmatch(r"net:\[[0-9]+\]",os.environ.get("IRONCELL_REGISTRY_PACKET_OUTER_NETNS",""))
            and os.readlink("/proc/self/ns/net")!=os.environ["IRONCELL_REGISTRY_PACKET_OUTER_NETNS"]
            and os.readlink("/proc/self/ns/net")!=os.readlink("/proc/1/ns/net"),"isolated hosted fixture only")
    require(linknames()=={"lo"} and len(fixed_json(["nft","-j","list","tables"])["nftables"])==1,"fresh namespace")
    no_default()
def no_default():
    for family in ("-4","-6"):
        require(not any(x.get("dst")=="default" for x in fixed_json(["ip",family,"-j","route","show","table","main"])),"external route")
def create_topology():
    run(["ip","link","set","lo","up"])
    run(["ip","link","add",BRIDGE,"type","bridge"])
    run(["ip","link","set",BRIDGE,"address",BRIDGE_MAC])
    run(["ip","addr","add","10.77.0.1/24","dev",BRIDGE])
    for name,peer in ((TAP,"icg1"),(SIBTAP,"icg2")):
        run(["ip","link","add",name,"type","veth","peer","name",peer])
        run(["ip","link","set",name,"master",BRIDGE])
        run(["bridge","link","set","dev",name,"isolated","on"])
    run(["ip","link","add",EXT,"type","veth","peer","name",PEER])
    no_default()
def attach_guest(process,inner,addr,mac,already_moved=False):
    if not already_moved:run(["ip","link","set",inner,"netns",str(process.pid)])
    run(inside(process,"ip","link","set","lo","up"))
    run(inside(process,"sysctl","-q","-w","net.ipv6.conf.all.disable_ipv6=1"))
    run(inside(process,"ip","link","set",inner,"address",mac))
    run(inside(process,"ip","addr","add",addr+"/24","dev",inner))
    run(inside(process,"ip","link","set",inner,"up"))
    run(inside(process,"ip","route","add","default","via","10.77.0.1"))
def attach_external(process):
    run(["ip","addr","add",HOST+"/24","dev",EXT])
    run(["ip","link","set",EXT,"up"])
    run(inside(process,"ip","link","set","lo","up"))
    run(inside(process,"sysctl","-q","-w","net.ipv6.conf.all.disable_ipv6=1"))
    run(inside(process,"ip","addr","add",REMOTE+"/24","dev",PEER))
    run(inside(process,"ip","link","set",PEER,"up"))
    run(inside(process,"ip","route","add","10.77.0.0/24","via",HOST))
    for address in (ALLOWED,SESSION,THIRD,OTHER,PRIVATE,DNS1,DNS2):
        run(inside(process,"ip","addr","add",address+"/32","dev",PEER))
        run(["ip","route","add",address+"/32","dev",EXT])
    no_default()
    require(not any(x.get("dst")=="default" for x in fixed_json(inside(process,"ip","-4","-j","route","show","table","main"))))

def renderer(binary,phase,directory):
    require(phase in ("revoke","expiry"))
    binary=Path(binary)
    require(binary.is_absolute() and binary.resolve()==binary and binary.is_file() and not binary.is_symlink()
            and binary.parent==ROOT/"target/debug/deps" and re.fullmatch(r"ironcelld-[a-f0-9]+",binary.name),"exact test binary")
    env={**os.environ,"IRONCELL_REGISTRY_PACKET_PHASE":phase,"IRONCELL_REGISTRY_PACKET_DIR":str(directory)}
    stage("renderer-invoke")
    result=subprocess.run([str(binary),"--ignored","--nocapture","--exact",TEST],env=env,
                          stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=20)
    require(result.returncode==0 and len(result.stdout)<=65536,"renderer test failed")
    stage("renderer-output")
    require({x.name for x in directory.iterdir()}==set(FILES),"renderer files")
    for name in FILES:
        path=directory/name;info=path.lstat()
        require(path.is_file() and not path.is_symlink() and info.st_nlink==1 and info.st_uid==0
                and info.st_mode&0o777==0o600 and 0<info.st_size<=16384,"renderer output identity")
def apply(directory,name):
    require(name in FILES)
    run(["nft","-f",str(directory/name)])
def counter(name):
    entries=fixed_json(["nft","-j","list","counter","inet","acq_witness",name])["nftables"]
    found=[x["counter"] for x in entries if "counter" in x]
    require(len(found)==1 and found[0].get("family")=="inet" and found[0].get("table")=="acq_witness"
            and found[0].get("name")==name and type(found[0].get("packets")) is int)
    return found[0]["packets"]
def witness(mark):
    lines=["add table inet acq_witness"]
    for name in ("pre_orig","pre_reply","post_orig","post_reply","stale","dnat_out","dnat_in"):
        lines.append(f"add counter inet acq_witness {name}")
    lines.extend(["add chain inet acq_witness before { type filter hook forward priority -1; policy accept; }",
                  "add chain inet acq_witness after { type filter hook forward priority 1; policy accept; }",
                  "add chain inet acq_witness mark_old { type filter hook prerouting priority mangle; policy accept; }",
                  # "dnat" is a reserved lexer token, not a chain identifier in nft
                  # 1.0.9 scanner.l:464 / parser_bison.y:2770,2829.
                  "add chain inet acq_witness acq_nat_probe { type nat hook prerouting priority dstnat - 5; policy accept; }",
                  f'add rule inet acq_witness mark_old iifname "{BRIDGE}" ip saddr {TARGET} ip daddr {ALLOWED} tcp sport 34343 tcp dport 443 ct direction original ct state new ct mark set 99 counter name stale'])
    for where,prefix,mark_clause in (("before","pre",""),("after","post",f"ct mark {mark} ")):
        lines.append(f'add rule inet acq_witness {where} iifname "{BRIDGE}" ip saddr {TARGET} ip daddr {SESSION} tcp dport 443 ct direction original {mark_clause}counter name {prefix}_orig')
        lines.append(f'add rule inet acq_witness {where} oifname "{BRIDGE}" ip daddr {TARGET} ip saddr {SESSION} tcp sport 443 ct direction reply {mark_clause}counter name {prefix}_reply')
    return ("\n".join(lines)+"\n").encode()
def dnat_witness_rules():
    return (f'add rule inet acq_witness acq_nat_probe iifname "{BRIDGE}" ip daddr {OTHER} tcp dport 443 counter name dnat_out dnat ip to {ALLOWED}:443\n'
            f'add rule inet acq_witness acq_nat_probe iifname "{EXT}" ip daddr {HOST} tcp dport 23456 counter name dnat_in dnat ip to {TARGET}:9000\n').encode()
def counters():
    return tuple(counter(x) for x in ("pre_orig","pre_reply","post_orig","post_reply"))
def parse_physical_counts(rules):
    result={}
    selectors={("meta","iif"):"index",("ether","saddr"):"mac",("ip","saddr"):"source",("ether","type"):"family"}
    for item in rules:
        rule=item.get("rule",{});expr=rule.get("expr",[])
        if not expr or expr[-1]!={"drop":None}:continue
        matched=any(x.get("match",{}).get("left")=={"meta":{"key":"iifname"}} and x["match"].get("right")==TAP for x in expr)
        if not matched:continue
        keys=[]
        for x in expr:
            match=x.get("match",{})
            if match.get("op")!="!=":continue
            left=match.get("left",{})
            if "meta" in left:selector=("meta",left["meta"].get("key"))
            elif "payload" in left:selector=(left["payload"].get("protocol"),left["payload"].get("field"))
            else:continue
            if selector in selectors:keys.append(selectors[selector])
        values=[x["counter"]["packets"] for x in expr if "counter" in x]
        require(len(keys)==1 and keys[0] not in result and len(values)==1 and type(values[0]) is int and values[0]>=0,"physical counter selector")
        result[keys[0]]=values[0]
    require(set(result)==set(selectors.values()),"physical fence rules")
    return result
def physical_drop_counts():
    rules=fixed_json(["nft","-j","list","chain","bridge",TABLE,"cell_ingress"])["nftables"]
    return parse_physical_counts(rules)
def snapshots():
    return [run(["nft","-j","list","table",family,"acq_unrelated"]) for family in ("inet","bridge")]

ENDPOINTS={
    "allowed":(ALLOWED,443,"tcp"),"wrong-port":(ALLOWED,444,"tcp"),
    "wrong-dest":(OTHER,443,"tcp"),"private":(PRIVATE,443,"tcp"),
    "wrong-dns-tcp":(OTHER,53,"tcp"),"wrong-dns-udp":(OTHER,53,"udp"),"wrong-proto":(ALLOWED,443,"udp"),
    "dns1-tcp":(DNS1,53,"tcp"),"dns1-udp":(DNS1,53,"udp"),
    "dns2-tcp":(DNS2,53,"tcp"),"dns2-udp":(DNS2,53,"udp"),
    "target-service":(TARGET,9000,"tcp"),"inbound-dnat":(HOST,23456,"tcp"),
    "stale":(ALLOWED,443,"tcp"),"dnat-out":(OTHER,443,"tcp"),
}
def role_guard():
    # The helper is called only by the hosted parent with a distinct
    # network namespace and explicit fixture mode; no arbitrary endpoints.
    require(os.geteuid()==0 and os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
            and os.environ.get("IRONCELL_REGISTRY_PACKET_FIXTURE")=="fixture-v1"
            and os.environ.get("GITHUB_EVENT_NAME")=="workflow_dispatch"
            and re.fullmatch(r"net:\[[0-9]+\]",os.environ.get("IRONCELL_REGISTRY_PACKET_OUTER_NETNS",""))
            and os.readlink("/proc/self/ns/net")!=os.environ["IRONCELL_REGISTRY_PACKET_OUTER_NETNS"]
            and os.readlink("/proc/self/ns/net")!=os.readlink("/proc/1/ns/net"))
def sock_for(address,port,kind):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM if kind=="udp" else socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind((address,port))
    if kind=="tcp":s.listen(16)
    return s
def receive_exact(sock,size):
    data=bytearray()
    while len(data)<size:
        try:chunk=sock.recv(size-len(data))
        except (TimeoutError,ConnectionError):
            if data:raise ValueError("partial packet receipt") from None
            raise
        require(chunk,"unexpected socket EOF")
        data.extend(chunk)
    return bytes(data)
def server(kind):
    role_guard()
    keys=("allowed","wrong-port","wrong-dest","private","wrong-dns-tcp","wrong-dns-udp","wrong-proto","dns1-tcp","dns1-udp","dns2-tcp","dns2-udp") if kind=="external" else ("target-service",)
    sockets={}
    try:
        for key in keys:
            address,port,proto=ENDPOINTS[key]
            sock=sock_for(address,port,proto);sockets[sock]=proto
        print("READY",flush=True)
        end=time.monotonic()+120
        while time.monotonic()<end:
            ready,_,_=select.select(list(sockets),[],[],.5)
            for sock in ready:
                if sockets[sock]=="udp":
                    data,remote=sock.recvfrom(1024)
                    if data==b"PING":sock.sendto(b"PONG",remote)
                else:
                    conn,_=sock.accept()
                    with conn:
                        conn.settimeout(.8)
                        try:
                            if receive_exact(conn,4)==b"PING":conn.sendall(b"PONG")
                        except (TimeoutError,ConnectionError,ValueError):pass
    finally:
        for s in sockets:s.close()
def probe_role(key):
    role_guard()
    require(key in ENDPOINTS)
    address,port,proto=ENDPOINTS[key]
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM if proto=="udp" else socket.SOCK_STREAM) as s:
        s.settimeout(1.0)
        if key in ("stale","dnat-out"):s.bind((TARGET,34343 if key=="stale" else 34344))
        try:
            s.connect((address,port));s.sendall(b"PING")
            data=s.recv(16) if proto=="udp" else receive_exact(s,4)
        except (TimeoutError,ConnectionError):return 2
        require(data==b"PONG","unexpected echo")
        return 0
def probe(process,key,positive):
    args=[sys.executable,"-B",str(Path(__file__).resolve()),"--probe",key]
    if process is not None:args=inside(process,*args)
    result=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=3)
    require(result.returncode==(0 if positive else 2),"packet probe verdict")

def session_role(role):
    role_guard();require(role in ("server","client"))
    listener=None
    try:
        if role=="server":
            listener=sock_for(SESSION,443,"tcp");listener.settimeout(5)
            print("READY",flush=True);conn,_=listener.accept()
        else:
            conn=socket.socket(socket.AF_INET,socket.SOCK_STREAM);conn.settimeout(3);conn.connect((SESSION,443))
        with conn:
            conn.settimeout(1.2);print("CONNECTED",flush=True)
            sent=b"CLIENT" if role=="client" else b"SERVER"
            wanted=b"SERVER" if role=="client" else b"CLIENT"
            while True:
                cmd=sys.stdin.buffer.readline(32)
                if cmd==b"quit\n":return
                if cmd==b"send\n":conn.sendall(sent);print("SENT",flush=True)
                elif cmd==b"recv\n":
                    require(receive_exact(conn,len(wanted))==wanted,"positive session payload");print("RECEIVED",flush=True)
                elif cmd==b"deny\n":
                    try:conn.recv(16)
                    except TimeoutError:print("DENIED",flush=True)
                    else:raise ValueError("unexpected delivery or close")
                else:raise ValueError("session command")
    finally:
        if listener is not None:listener.close()
def session_command(proc,command,expected):
    require(proc.poll() is None)
    proc.stdin.write(command+b"\n");proc.stdin.flush()
    if expected is not None:require(line(proc)==expected)
def session_open(guest,external):
    script=str(Path(__file__).resolve())
    serverp=create_process(inside(external,sys.executable,"-B",script,"--session","server"))
    require(line(serverp)==b"READY")
    clientp=create_process(inside(guest,sys.executable,"-B",script,"--session","client"))
    require(line(serverp)==b"CONNECTED" and line(clientp)==b"CONNECTED")
    for a,b in ((clientp,serverp),(serverp,clientp)):
        session_command(a,b"send",b"SENT");session_command(b,b"recv",b"RECEIVED")
    return clientp,serverp
def session_denied(pair):
    for proc in pair:session_command(proc,b"send",b"SENT")
    for proc in pair:session_command(proc,b"deny",b"DENIED")
    for proc in pair:
        session_command(proc,b"quit",None);require(proc.wait(timeout=3)==0)

def checksum(data):
    require(len(data)%2==0)
    value=sum(struct.unpack("!%dH"%(len(data)//2),data))
    while value>>16:value=(value&65535)+(value>>16)
    return ~value&65535
def raw_frame(kind):
    source_mac="02:49:43:ff:ff:ff" if kind=="wrong-mac" else MAC
    ether=bytes.fromhex(BRIDGE_MAC.replace(":","")+source_mac.replace(":",""))
    if kind=="ipv6":
        ip6=struct.pack("!IHBB16s16s",6<<28,0,59,64,ipaddress.IPv6Address("fd00::100").packed,ipaddress.IPv6Address("2001:4860:4860::8888").packed)
        return ether+b"\x86\xdd"+ip6
    require(kind in ("ipv4","wrong-mac","wrong-source"))
    src=ipaddress.IPv4Address(SIBLING if kind=="wrong-source" else TARGET).packed;dst=ipaddress.IPv4Address(ALLOWED).packed
    ip=struct.pack("!BBHHHBBH4s4s",0x45,0,40,1,0,64,6,0,src,dst)
    ip=ip[:10]+struct.pack("!H",checksum(ip))+ip[12:]
    tcp=struct.pack("!HHIIHHHH",35555,443,1,0,0x5002,4096,0,0)
    tcp=tcp[:16]+struct.pack("!H",checksum(src+dst+struct.pack("!BBH",0,6,20)+tcp))+tcp[18:]
    return ether+b"\x08\x00"+ip+tcp
def raw_probe(kind):
    role_guard()
    with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3)) as sock:
        sock.bind(("icg1",0));sock.send(raw_frame(kind))
def physical_probe(guest,kind):
    expected_kind={"ipv6":"family","ipv4":"index","wrong-mac":"mac","wrong-source":"source"}[kind]
    before=physical_drop_counts()
    expected=dict(before);expected[expected_kind]+=1
    run(inside(guest,sys.executable,"-B",str(Path(__file__).resolve()),"--raw",kind))
    until=time.monotonic()+1
    while physical_drop_counts()==before and time.monotonic()<until:time.sleep(.02)
    require(physical_drop_counts()==expected,"exact physical counter")

def fixture(binary,phase):
    fresh()
    directory=Path("/tmp")/("ironcell-registry-lease."+secrets.token_hex(4))
    directory.mkdir(mode=0o700)
    try:
        stage("topology");create_topology()
        guest=owned_namespace();sibling=owned_namespace();external=owned_namespace()
        for peer,process in (("icg1",guest),("icg2",sibling),(PEER,external)):
            run(["ip","link","set",peer,"netns",str(process.pid)])
        require(linknames()=={"lo",BRIDGE,TAP,SIBTAP,EXT},"exact outer topology")
        stage("renderer");renderer(binary,phase,directory)
        for name in ("base","identities","closed","physical"):
            stage("render-"+name);apply(directory,name+".nft")
        stage("network-setup")
        for family in ("inet","bridge"):run(["nft","add","table",family,"acq_unrelated"])
        before_unrelated=snapshots()
        Path("/proc/sys/net/ipv4/ip_forward").write_text("1\n")
        Path("/proc/sys/net/ipv6/conf/all/disable_ipv6").write_text("1\n")
        run(["ip","link","set",BRIDGE,"up"])
        attach_guest(guest,"icg1",TARGET,MAC,already_moved=True);attach_guest(sibling,"icg2",SIBLING,SIBMAC,already_moved=True)
        for tap in (TAP,SIBTAP):run(["ip","link","set",tap,"up"])
        attach_external(external)
        mark=91 if phase=="revoke" else 92
        stage("witness");run(["nft","-f","-"],input_data=witness(mark))
        stage("service-ready");script=str(Path(__file__).resolve())
        echos=create_process(inside(external,sys.executable,"-B",script,"--server","external"))
        require(line(echos)==b"READY")
        target_server=create_process(inside(guest,sys.executable,"-B",script,"--server","target"))
        require(line(target_server)==b"READY")
        stage("closed")
        probe(None,"allowed",True);probe(None,"target-service",True)
        probe(sibling,"wrong-dest",True);probe(guest,"allowed",False)
        stage("open");apply(directory,"open.nft")
        for group,address in (("tls",SESSION),("dns",DNS1)):
            run(["nft","get","element","inet",TABLE,TAG+"_"+group,"{",address,"}"])
        if phase=="revoke":
            for key in ("allowed","dns1-tcp","dns1-udp","dns2-tcp","dns2-udp"):probe(guest,key,True)
            stage("tuple-mark-dnat")
            for key in ("wrong-port","wrong-dest","private","wrong-dns-tcp","wrong-dns-udp","wrong-proto"):probe(None,key,True);probe(guest,key,False)
            probe(external,"target-service",False)
            probe(guest,"stale",False);require(counter("stale")>0)
            run(["nft","-f","-"],input_data=dnat_witness_rules())
            probe(guest,"dnat-out",False);require(counter("dnat_out")>0)
            probe(external,"inbound-dnat",False);require(counter("dnat_in")>0)
            stage("physical-spoof");physical_probe(guest,"wrong-mac");physical_probe(guest,"wrong-source")
            stage("physical-ipv6");physical_probe(guest,"ipv6")
        stage("established")
        pair=session_open(guest,external)
        old=counters();require(all(x>0 for x in old),"original/reply marked positive")
        if phase=="revoke":
            stage("revoke");apply(directory,"revoke.nft")
        else:
            stage("expiry")
            # No manager/revocation call. Starting from a known newly opened
            # 8-second lease, require actual kernel timed-set expiry.
            time.sleep(9)
        # Positive membership query was proven while open. After either
        # exact atomic revoke or kernel expiry, both sets must reject lookup.
        for group,address in (("tls",SESSION),("dns",DNS1)):
            result=subprocess.run(["nft","get","element","inet",TABLE,TAG+"_"+group,"{",address,"}"],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=5)
            require(result.returncode!=0,"timed element still present")
        time.sleep(.1) # drain pre-revocation ACKs before taking the witness baseline
        baseline=counters()
        session_denied(pair)
        final=counters()
        require(final[0]>baseline[0] and final[1]>baseline[1] and final[2:]==baseline[2:],"both directional drops")
        probe(guest,"allowed",False)
        stage("sibling");probe(sibling,"wrong-port",True)
        if phase=="revoke":
            stage("same-name-index")
            old_index=fixed_json(["ip","-j","link","show","dev",TAP])[0]["ifindex"]
            run(["ip","link","delete",TAP])
            run(["ip","link","add",TAP,"type","veth","peer","name","icg1"])
            run(["ip","link","set",TAP,"master",BRIDGE]);run(["bridge","link","set","dev",TAP,"isolated","on"])
            require(fixed_json(["ip","-j","link","show","dev",TAP])[0]["ifindex"]!=old_index,"replacement index")
            attach_guest(guest,"icg1",TARGET,MAC);run(["ip","link","set",TAP,"up"])
            physical_probe(guest,"ipv4")
            probe(sibling,"wrong-port",True)
        stage("cleanup");require(snapshots()==before_unrelated,"unrelated tables changed");no_default()
    finally:
        for proc in reversed(PROCS):reap(proc)
        for name in FILES:
            path=directory/name
            if path.exists() or path.is_symlink():path.unlink()
        directory.rmdir()

def main():
    try:
        if len(sys.argv)==3 and sys.argv[1]=="--server" and sys.argv[2] in ("external","target"):server(sys.argv[2]);return
        if len(sys.argv)==3 and sys.argv[1]=="--probe":raise SystemExit(probe_role(sys.argv[2]))
        if len(sys.argv)==3 and sys.argv[1]=="--session":session_role(sys.argv[2]);return
        if len(sys.argv)==3 and sys.argv[1]=="--raw":raw_probe(sys.argv[2]);return
        require(len(sys.argv)==3 and sys.argv[2] in ("revoke","expiry"))
        for sig in (signal.SIGTERM,signal.SIGINT):signal.signal(sig,lambda *_: (_ for _ in ()).throw(InterruptedError()))
        fixture(sys.argv[1],sys.argv[2])
    except (Exception,KeyboardInterrupt):
        print("Registry acquisition packet fixture failed at "+STAGE,flush=True)
        raise SystemExit(1) from None
    print("Registry acquisition packet fixture completed",flush=True)
if __name__=="__main__":main()

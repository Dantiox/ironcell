#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Hosted-only release numeric Echo acceptance. Never seeds an image or edits host networking.

Fixed DNS/IP allowlist is not a hostname firewall (CDN IPs may be shared).
Private/LAN/metadata and unsolicited inbound witnesses are synthetic packets
in the owned namespace; registry forwarding is observed during actual VM
admission. Before stop/start the private forward chain becomes drop-only,
IPv4 forwarding is disabled, default route removed and uplink link down.
The owned slirp process remains alive until the final lifecycle cleanup;
its mere existence is not represented as a live forward path. No workload
HTTP, general host integration or rootless claim.
"""
import hashlib
import http.client
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/"scripts"/file)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod

health=load("numeric_release_health_helpers","kvm-numeric-guest-health.py")
direct=load("numeric_release_direct_helpers","kvm-direct-app-paired-probe.py")
require=health.require
BUNDLE=ROOT/"dist/guest-remap-numeric-echo-v1"
BUILD="NUMERIC-ECHO-RELEASE-BUILD-CI.json"
OUTPUT="NUMERIC-ECHO-RELEASE-CI.json"
VARIANT="disjoint_numeric_echo_release_v1"
HEALTH={"status":"ok","agent":"ironcell-guestd","guest_variant":VARIANT,"numeric_echo_profile":1}
IMAGE="docker.io/hashicorp/http-echo@sha256:2c213d6c05a0f68adfe9c7fe1a78a314e5c4fee783e2ee8592d49f10d0c4513f"
CONFIG="sha256:04fa556e62bddac2a783622a3cccc35d6d5c599199eecf75b6b4f2bc76c8c825"
NAME="numeric-echo-acceptance"
OTHER="numeric-echo-other"
BASE="/guest/v1/numeric-echo"
QUIESCE="/guest/v1/quiesce"
ROUTES=tuple(x for x in health.ROUTES if x!=("POST",QUIESCE))+(("POST","/guest/v1/kvm/numeric-echo-proof"),)
ERROR={"error":"numeric Echo owner or proof unavailable; no retry or fallback"}
HOSTS=("auth.docker.io","registry-1.docker.io","production.cloudfront.docker.com")
DNS=("1.1.1.1","8.8.8.8")
TAP=direct.TAP
UPLINK="icnumup0"
NETTABLE="ic_numeric_release"
GUARD="ic_numeric_ingress"
STAGES=("preflight","bundle","vmm-pins","dns-allowlist","namespace","network-guard","disk-clone",
        "boot","health","route-denial","admission","identity","egress-revoke","stop-start",
        "reboot","retire","retired-reboot","shutdown","cleanup","receipt")
STAGE=STAGES[0]
MAX_DISK=8<<30
MAX_HTTP=4096
LIFECYCLE_TIMEOUT=65 # guest bounds all typed operations at 60 seconds
ADMIT_TIMEOUT=245 # guest bounds admission at 240 seconds
HEALTH_TIMEOUT=5
CI_KEYS=("GITHUB_ACTIONS","RUNNER_ENVIRONMENT","GITHUB_EVENT_NAME","GITHUB_REPOSITORY","GITHUB_REF","GITHUB_REF_TYPE",
         "GITHUB_SHA","GITHUB_RUN_ID","GITHUB_RUN_ATTEMPT","GITHUB_WORKSPACE","RUNNER_TEMP","EXPECTED_NUMERIC_SOURCE",
         "NUMERIC_ECHO_RELEASE_ONLY")
def stage(value):
    global STAGE
    require(value in STAGES,"invalid stage");STAGE=value

def hosted(env):
    source,temp=health.hosted({**env,"NUMERIC_HEALTH_ONLY":env.get("NUMERIC_ECHO_RELEASE_ONLY","")})
    require(env.get("NUMERIC_ECHO_RELEASE_ONLY")=="true","exclusive release mode required")
    return source,temp

def build_evidence(env,source):
    health.private_dir(BUNDLE)
    manifest=health.bounded(BUNDLE/"SHA256SUMS.txt",4096)
    require(manifest.endswith(b"\n"),"manifest framing")
    assets={}
    for line in manifest.decode("ascii").splitlines():
        m=re.fullmatch(r"([0-9a-f]{64})  (GUEST-BUILD\.txt|GUEST-RPMS\.txt|vmlinux|rootfs\.ext4)",line)
        require(m and m[2] not in assets,"manifest schema");assets[m[2]]=m[1]
    require(set(assets)=={"GUEST-BUILD.txt","GUEST-RPMS.txt","vmlinux","rootfs.ext4"},"manifest set")
    caps={"GUEST-BUILD.txt":16384,"GUEST-RPMS.txt":8388608,"vmlinux":128<<20,"rootfs.ext4":MAX_DISK}
    for name in assets:
        health.checked_regular(BUNDLE/name,caps[name])
    for name in ("GUEST-BUILD.txt","GUEST-RPMS.txt"):
        require(health.digest(BUNDLE/name,caps[name])[0]==assets[name],"small evidence hash")
    raw=health.bounded(BUNDLE/"GUEST-BUILD.txt",16384)
    require(raw.endswith(b"\n"),"build framing")
    fields={}
    for line in raw.decode("ascii").splitlines():
        key,sep,value=line.partition("=")
        require(sep and value and key not in fields,"build field");fields[key]=value
    fixed={"schema":"4","source_commit":source,"guest_variant":VARIANT,"outer_uid_count":"131072","outer_gid_count":"131072",
           "guest_arch":"amd64","guest_base_original_tag":"quay.io/fedora/fedora-minimal:45","kernel_release":"ch-release-v7.2.8-20261223",
           "kernel_sha256":"e9ddc7a90e57e9b193b8b00c9ab2d4df979f161277db9a912104f2e4c6330cdf"}
    patterns={"guest_base":r"quay.io/fedora/fedora-minimal@sha256:[0-9a-f]{64}","guestd_sha256":r"[0-9a-f]{64}",
              "init_sha256":r"[0-9a-f]{64}","rootfs_size_mib":r"[1-9][0-9]{0,4}"}
    require(set(fields)==set(fixed)|set(patterns) and all(fields[k]==v for k,v in fixed.items())
            and all(re.fullmatch(v,fields[k]) for k,v in patterns.items()),"build identity")
    require(assets["vmlinux"]==fixed["kernel_sha256"] and int(fields["rootfs_size_mib"])*1048576==(BUNDLE/"rootfs.ext4").stat().st_size,"build kernel and disk")
    return {"schema":1,"source_commit":source,"source_ref":env["GITHUB_REF"],"run_id":env["GITHUB_RUN_ID"],
            "run_attempt":env["GITHUB_RUN_ATTEMPT"],"guest_variant":VARIANT,"guest_build_schema":4,
            "asset_directory":"dist/guest-remap-numeric-echo-v1","manifest_sha256":hashlib.sha256(manifest).hexdigest(),"assets":assets}

def write_receipt(path,value):
    raw=(json.dumps(value,sort_keys=True,allow_nan=False)+"\n").encode("ascii")
    require(len(raw)<=8192 and not path.exists() and not path.is_symlink(),"receipt bound")
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(fd,"wb") as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno());os.fchmod(stream.fileno(),0o644)

def verify_bundle(build,source):
    health.checked([sys.executable,"-B",str(ROOT/"scripts/verify-guest-assets.py"),str(BUNDLE),
                    "--production-variant",VARIANT,"--expected-source",source],120)
    require(health.digest(BUNDLE/"SHA256SUMS.txt",4096)[0]==build["manifest_sha256"],"manifest drift")

# IP allowlist is deliberately narrower than unrestricted public HTTPS.
# Shared CDN IPs are not a hostname firewall; TLS remains normal guest registry validation.
def public_ipv4(text):
    ip=ipaddress.IPv4Address(text)
    reject=("0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8","169.254.0.0/16","172.16.0.0/12",
            "192.0.0.0/24","192.0.2.0/24","192.31.196.0/24","192.52.193.0/24","192.88.99.0/24","192.168.0.0/16","192.175.48.0/24","198.18.0.0/15","198.51.100.0/24","203.0.113.0/24","224.0.0.0/4","240.0.0.0/4")
    require(str(ip)==text and ip.is_global and not ip.is_multicast and not any(ip in ipaddress.IPv4Network(x) for x in reject),"nonpublic address")
    return text

def checked_addresses(value):
    require(type(value) is dict and set(value)==set(HOSTS),"registry host set")
    result={}
    for name in HOSTS:
        items=value[name];require(type(items) is list and 1<=len(items)<=16 and all(type(x) is str for x in items),"registry addresses")
        require(len(set(items))==len(items),"duplicate registry address")
        result[name]=sorted(public_ipv4(x) for x in items)
    require(sum(len(x) for x in result.values())<=48,"registry address bound")
    return result

def resolve():
    out={}
    for name in HOSTS:
        data=direct.run(["getent","ahostsv4",name],timeout=10,limit=16384,env=health.CHILD_ENV).decode("ascii")
        entries=set()
        for row in data.splitlines():
            parts=row.split()
            require(2<=len(parts)<=3 and parts[1] in ("STREAM","DGRAM","RAW"),"resolver output")
            entries.add(public_ipv4(parts[0]))
        out[name]=sorted(entries)
    return checked_addresses(out)

def guard_rules(device,addresses):
    require(device in (TAP,"icnumprobe0"),"fixed guard device")
    ips=", ".join(sorted(set(x for v in checked_addresses(addresses).values() for x in v)))
    dns=", ".join(DNS)
    return (f"add table netdev {GUARD}\nadd counter netdev {GUARD} denied\n"
            f"add chain netdev {GUARD} ingress {{ type filter hook ingress device \"{device}\" priority 0; policy drop; }}\n"
            f"add rule netdev {GUARD} ingress ether saddr {direct.GUEST_MAC} ether type arp arp saddr ip {direct.GUEST_IP} arp daddr ip {direct.HOST_IP} accept\n"
            f"add rule netdev {GUARD} ingress ether saddr {direct.GUEST_MAC} ip saddr {direct.GUEST_IP} ip daddr {direct.HOST_IP} tcp sport 9444 accept\n"
            f"add rule netdev {GUARD} ingress ether saddr {direct.GUEST_MAC} ip saddr {direct.GUEST_IP} ip daddr {{ {dns} }} udp dport 53 accept\n"
            f"add rule netdev {GUARD} ingress ether saddr {direct.GUEST_MAC} ip saddr {direct.GUEST_IP} ip daddr {{ {dns} }} tcp dport 53 accept\n"
            f"add rule netdev {GUARD} ingress ether saddr {direct.GUEST_MAC} ip saddr {direct.GUEST_IP} ip daddr {{ {ips} }} tcp dport 443 accept\n"
            f"add rule netdev {GUARD} ingress ether type ip counter name denied drop\n").encode("ascii")

def forwarding(addresses,enabled):
    ips=", ".join(sorted(set(x for v in checked_addresses(addresses).values() for x in v)))
    dns=", ".join(DNS)
    rules=(f"flush chain inet {NETTABLE} forward\n")
    if enabled:
        rules+=(f"add rule inet {NETTABLE} forward iifname {TAP} oifname {UPLINK} ip saddr {direct.GUEST_IP} ip daddr {{ {dns} }} udp dport 53 ct direction original accept\n"
                f"add rule inet {NETTABLE} forward iifname {TAP} oifname {UPLINK} ip saddr {direct.GUEST_IP} ip daddr {{ {dns} }} tcp dport 53 ct direction original accept\n"
                f"add rule inet {NETTABLE} forward iifname {TAP} oifname {UPLINK} ip saddr {direct.GUEST_IP} ip daddr {{ {ips} }} tcp dport 443 ct direction original counter name registry accept\n"
                f"add rule inet {NETTABLE} forward iifname {UPLINK} oifname {TAP} ip daddr {direct.GUEST_IP} ct direction reply ct state established accept\n")
    rules+=f"add rule inet {NETTABLE} forward counter name forward_denied drop\n"
    return rules.encode("ascii")

def counter(family,table,name):
    raw=direct.fixed_json(["nft","-j","list","counter",family,table,name])
    values=[x["counter"] for x in raw["nftables"] if "counter" in x]
    require(len(values)==1 and values[0].get("family")==family and values[0].get("table")==table and values[0].get("name")==name
            and type(values[0].get("packets")) is int and 0<=values[0]["packets"]<1<<40,"counter")
    return values[0]["packets"]

def packet(destination,source=direct.GUEST_IP,source_mac=direct.GUEST_MAC,destination_mac="02:00:00:00:00:01",port=443):
    ip=struct.pack("!BBHHHBBH4s4s",0x45,0,40,1,0,64,6,0,ipaddress.ip_address(source).packed,ipaddress.ip_address(destination).packed)
    ip=ip[:10]+struct.pack("!H",direct.checksum(ip))+ip[12:]
    tcp=struct.pack("!HHIIHHHH",12345,port,1,0,0x5002,4096,0,0)
    pseudo=ip[12:20]+struct.pack("!BBH",0,6,len(tcp))
    tcp=tcp[:16]+struct.pack("!H",direct.checksum(pseudo+tcp))+tcp[18:]
    return bytes.fromhex(destination_mac.replace(":","")+source_mac.replace(":","")+"0800")+ip+tcp

def probe_guard(addresses):
    # Synthetic frames only on a temporary veth wholly within the private namespace.
    direct.no_uplink({"lo"})
    direct.run(["ip","link","add","icnumprobe0","type","veth","peer","name","icnumprobe1"])
    try:
        for name in ("icnumprobe0","icnumprobe1"):direct.run(["ip","link","set",name,"up"])
        direct.run(["nft","-f","-"],input_data=guard_rules("icnumprobe0",addresses))
        try:
            require(counter("netdev",GUARD,"denied")==0,"initial counter")
            with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x0800)) as sock:
                sock.bind(("icnumprobe1",0))
                for dst in ("10.0.0.1","192.168.0.1","100.64.0.1","169.254.169.254","198.51.100.1"):sock.send(packet(dst))
            end=time.monotonic()+2
            while counter("netdev",GUARD,"denied")<5 and time.monotonic()<end:time.sleep(.02)
            require(counter("netdev",GUARD,"denied")==5,"private packet guard")
        finally:direct.run(["nft","delete","table","netdev",GUARD])
    finally:direct.run(["ip","link","delete","icnumprobe0"])
    direct.no_uplink({"lo"})

def prepare_network(addresses):
    direct.no_uplink({"lo"})
    require(os.stat("/proc/self/ns/net").st_ino!=os.stat("/proc/1/ns/net").st_ino,"fresh namespace")
    tables=direct.fixed_json(["nft","-j","list","tables"])
    require(len(tables["nftables"])==1 and "metainfo" in tables["nftables"][0],"fresh nft")
    direct.run(["ip","link","set","lo","up"])
    probe_guard(addresses)
    direct.run(["ip","tuntap","add","dev",TAP,"mode","tap"])
    direct.run(["ip","addr","add",direct.HOST_IP+"/30","dev",TAP])
    direct.run(["nft","-f","-"],input_data=guard_rules(TAP,addresses))
    rules=(f"add table inet {NETTABLE}\nadd counter inet {NETTABLE} registry\nadd counter inet {NETTABLE} forward_denied\n"
           f"add chain inet {NETTABLE} input {{ type filter hook input priority 0; policy drop; }}\n"
           f"add rule inet {NETTABLE} input iifname lo accept\n"
           f"add rule inet {NETTABLE} input iifname {TAP} ip saddr {direct.GUEST_IP} ip daddr {direct.HOST_IP} tcp sport 9444 ct direction reply ct state established accept\n"
           f"add chain inet {NETTABLE} output {{ type filter hook output priority 0; policy drop; }}\n"
           f"add rule inet {NETTABLE} output oifname lo accept\n"
           f"add rule inet {NETTABLE} output oifname {TAP} ip saddr {direct.HOST_IP} ip daddr {direct.GUEST_IP} tcp dport 9444 accept\n"
           f"add chain inet {NETTABLE} forward {{ type filter hook forward priority 0; policy drop; }}\n"
           f"add chain inet {NETTABLE} nat {{ type nat hook postrouting priority srcnat; policy accept; }}\n"
           f"add rule inet {NETTABLE} nat iifname {TAP} oifname {UPLINK} ip saddr {direct.GUEST_IP} masquerade\n").encode("ascii")
    direct.run(["nft","-f","-"],input_data=rules)
    direct.run(["ip","link","set",TAP,"up"])
    direct.no_uplink({"lo",TAP})
    probe_inbound(addresses)

def probe_inbound(addresses):
    # No slirp yet. A synthetic SYN from an allowlisted address over an
    # owned private veth must hit the actual forward chain's default deny,
    # even with the release egress rules temporarily enabled.
    direct.no_uplink({"lo",TAP})
    src=checked_addresses(addresses)[HOSTS[0]][0]
    direct.run(["ip","link","add",UPLINK,"type","veth","peer","name","icnuminpeer"])
    try:
        for name in (UPLINK,"icnuminpeer"):direct.run(["ip","link","set",name,"up"])
        direct.run(["ip","route","add",src+"/32","dev",UPLINK])
        rows=direct.fixed_json(["ip","-j","link","show","dev",UPLINK])
        require(len(rows)==1 and rows[0].get("ifname")==UPLINK,"probe interface")
        mac=rows[0].get("address","")
        require(re.fullmatch(r"[a-f0-9]{2}(?::[a-f0-9]{2}){5}",mac),"probe mac")
        Path("/proc/sys/net/ipv4/ip_forward").write_text("1\n")
        direct.run(["nft","-f","-"],input_data=forwarding(addresses,True))
        before=counter("inet",NETTABLE,"forward_denied")
        with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x0800)) as sock:
            sock.bind(("icnuminpeer",0))
            sock.send(packet(direct.GUEST_IP,src,"02:00:00:00:00:71",mac,9444))
        end=time.monotonic()+2
        while counter("inet",NETTABLE,"forward_denied")==before and time.monotonic()<end:time.sleep(.02)
        require(counter("inet",NETTABLE,"forward_denied")==before+1,"unsolicited inbound guard")
        require(counter("inet",NETTABLE,"registry")==0,"unexpected registry forward")
    finally:
        direct.run(["nft","-f","-"],input_data=forwarding(addresses,False))
        Path("/proc/sys/net/ipv4/ip_forward").write_text("0\n")
        direct.run(["ip","link","delete",UPLINK])
    direct.no_uplink({"lo",TAP})

def activate_network(addresses):
    require(direct.interface_names()=={"lo",TAP,UPLINK},"uplink interfaces")
    rows=direct.fixed_json(["ip","-4","-j","route","show","table","main"])
    defaults=[x for x in rows if x.get("dst")=="default"]
    require(len(defaults)==1 and defaults[0].get("dev")==UPLINK and defaults[0].get("gateway")=="10.0.2.2","slirp default")
    require(all(x.get("dev") in (TAP,UPLINK) for x in rows),"unexpected routes")
    require(not any(x.get("dst")=="default" for x in direct.fixed_json(["ip","-6","-j","route","show","table","main"])),"IPv6 uplink")
    Path("/proc/sys/net/ipv4/ip_forward").write_text("1\n")
    direct.run(["nft","-f","-"],input_data=forwarding(addresses,True))

def revoke_network(addresses):
    direct.run(["nft","-f","-"],input_data=forwarding(addresses,False))
    Path("/proc/sys/net/ipv4/ip_forward").write_text("0\n")
    direct.run(["ip","route","del","default","via","10.0.2.2","dev",UPLINK])
    direct.run(["ip","link","set",UPLINK,"down"])
    rows=direct.fixed_json(["ip","-4","-j","route","show","table","main"])
    require(not any(x.get("dst")=="default" for x in rows),"uplink revoked")
    link=direct.fixed_json(["ip","-j","link","show","dev",UPLINK])
    require(len(link)==1 and link[0].get("ifname")==UPLINK and type(link[0].get("flags")) is list
            and "UP" not in link[0]["flags"] and Path("/proc/sys/net/ipv4/ip_forward").read_text()=="0\n","uplink down")

def bounded_line(stream,cap):
    line=stream.readline(cap+1)
    require(line.endswith(b"\r\n") and len(line)<=cap,"HTTP line framing")
    return line[:-2]

def read_exact(stream,size):
    raw=stream.read(size)
    require(len(raw)==size,"truncated HTTP body")
    return raw

def parse_wire(stream):
    # One direct HTTP/1.1 response, no redirects/interim responses, no
    # ambiguous transfer framing or folded/duplicate significant headers.
    line=stream.readline(129)
    if not line:raise http.client.RemoteDisconnected("empty health response")
    require(line.endswith(b"\r\n") and len(line)<=128,"HTTP status framing")
    status_line=line[:-2]
    match=re.fullmatch(rb"HTTP/1[.]1 ([0-9]{3}) [ -~]{1,96}",status_line)
    require(match,"HTTP status framing")
    status=int(match[1]);require(status in (200,400,401,404,405,409,413,503),"unexpected HTTP status")
    headers={};total=0
    for _ in range(48):
        line=bounded_line(stream,2048);total+=len(line)+2
        require(total<=8192,"HTTP header bound")
        if not line:break
        row=re.fullmatch(rb"([!#$%&'*+.^_`|~0-9A-Za-z-]+):([\t -~]*)",line)
        require(row,"HTTP header framing")
        key=row[1].decode("ascii").lower()
        value=row[2].strip(b" \t").decode("ascii")
        headers.setdefault(key,[]).append(value)
    else:raise ValueError("HTTP header count")
    for key in ("content-length","transfer-encoding","content-type","cache-control"):
        require(len(headers.get(key,[]))<=1,"duplicate HTTP framing header")
    lengths=headers.get("content-length",[]);transfers=headers.get("transfer-encoding",[])
    require(bool(lengths)!=bool(transfers),"ambiguous HTTP framing")
    if status in (200,503):
        require(headers.get("content-type",[])==["application/json"],"JSON content type")
    if lengths:
        require(re.fullmatch(r"0|[1-9][0-9]{0,3}",lengths[0]),"Content-Length syntax")
        size=int(lengths[0]);require(size<=MAX_HTTP,"HTTP body bound")
        body=read_exact(stream,size)
    else:
        require(transfers==["chunked"],"Transfer-Encoding syntax")
        parts=[];size=0
        for _ in range(MAX_HTTP+1):
            count=bounded_line(stream,16)
            require(re.fullmatch(rb"0|[1-9a-fA-F][0-9a-fA-F]{0,3}",count),"chunk size framing")
            amount=int(count,16)
            if amount==0:
                require(bounded_line(stream,2)==b"","unexpected chunk trailers")
                break
            size+=amount;require(size<=MAX_HTTP,"chunk body bound")
            parts.append(read_exact(stream,amount))
            require(read_exact(stream,2)==b"\r\n","chunk terminator")
        else:raise ValueError("chunk count bound")
        body=b"".join(parts)
    return status,headers.get("cache-control",[]),body

def wire(method,path,token,body=None,timeout=LIFECYCLE_TIMEOUT):
    payload=None if body is None else json.dumps(body,separators=(",",":"),ensure_ascii=True).encode("ascii")
    headers={} if token is None else {"Authorization":"Bearer "+token}
    if payload is not None:headers["Content-Type"]="application/json"
    c=http.client.HTTPConnection(direct.GUEST_IP,9444,timeout=timeout)
    try:
        with direct.http_deadline(timeout):
            c.request(method,path,body=payload,headers=headers)
            require(c.sock is not None,"HTTP socket")
            with c.sock.makefile("rb") as stream:return parse_wire(stream)
    finally:c.close()

def exact(reply,status,expected):
    code,cache,body=reply
    require(code==status and cache==["no-store"] and health.canonical_equal(health.decode(body),expected),"response mismatch")

def proof(reply,status,expected_hash=None):
    code,cache,body=reply;value=health.decode(body)
    require(type(value) is dict,"proof schema")
    digest=value.get("container_id_sha256")
    require(type(digest) is str and re.fullmatch(r"[a-f0-9]{64}",digest) and digest!="0"*64 and (expected_hash is None or digest==expected_hash),"object digest")
    expected={"name":NAME,"image":IMAGE,"status":"running","profile":"http_echo_numeric_v1","version":1,"container_id_sha256":digest,
              "manifest_digest":IMAGE.rsplit("@",1)[1],"config_digest":CONFIG,"outer_uid_count":131072,"outer_gid_count":131072,
              "child_uid_base":65536,"child_gid_base":65536,"child_uid_count":65536,"child_gid_count":65536,
              "guest_uid":66536,"guest_gid":66536,"distinct_user_namespace":True,"zero_capabilities":True,"no_new_privileges":True,
              "seccomp_filter":True,"pids_limit":512,"no_ports":True}
    exact(reply,status,expected);return digest

def inventory(digest,status):
    return [{"name":NAME,"image":IMAGE,"status":status,"container_id_sha256":digest}]

def stopped(digest,status):
    return {"name":NAME,"status":status,"container_id_sha256":digest}

def exercise(call,boot,shutdown,addresses,token):
    prefix=BASE+"/"+NAME
    boot()
    stage("route-denial")
    bad=call("POST",health.HEALTH_PATH);require(bad[0]==405 and bad[1]==["no-store"],"health method denied")
    for bad in (None,"0"*64):
        for method,path,body in (("GET",health.HEALTH_PATH,None),("GET",BASE,None),("POST",BASE+"/admit",{"name":NAME}),
                                 ("GET",prefix+"/proof",None),("POST",prefix+"/start",None),("POST",prefix+"/stop",None),
                                 ("DELETE",prefix,None),("POST",QUIESCE,None)):
            reply=call(method,path,body,auth=bad);require(reply[0]==401 and reply[1]==["no-store"],"auth denial")
    for method,path in ROUTES:
        for auth in (None,token):
            reply=call(method,path,auth=auth);require(reply[0]==404 and reply[1]==["no-store"],"forbidden route")
    exact(call("GET",BASE),200,[])
    bad=call("POST",BASE+"/admit",{"name":NAME,"extra":True});require(bad[0]==400 and bad[1]==["no-store"],"malformed denied")
    exact(call("GET",BASE),200,[])
    stage("admission")
    digest=proof(call("POST",BASE+"/admit",{"name":NAME},timeout=ADMIT_TIMEOUT),200)
    stage("identity")
    exact(call("GET",BASE),200,inventory(digest,"running"))
    proof(call("GET",prefix+"/proof"),200,digest)
    exact(call("POST",BASE+"/admit",{"name":NAME}),503,ERROR)
    exact(call("POST",BASE+"/admit",{"name":OTHER}),503,ERROR)
    exact(call("GET",BASE),200,inventory(digest,"running"))
    require(counter("inet",NETTABLE,"registry")>0,"registry flow not observed")
    stage("egress-revoke");revoke_network(addresses)
    registry_count=counter("inet",NETTABLE,"registry")
    stage("stop-start")
    exact(call("POST",prefix+"/stop",timeout=LIFECYCLE_TIMEOUT),200,stopped(digest,"stopped"))
    exact(call("GET",BASE),200,inventory(digest,"stopped"))
    exact(call("GET",prefix+"/proof"),503,ERROR)
    proof(call("POST",prefix+"/start",timeout=LIFECYCLE_TIMEOUT),200,digest)
    proof(call("GET",prefix+"/proof"),200,digest)
    exact(call("POST",prefix+"/stop",timeout=LIFECYCLE_TIMEOUT),200,stopped(digest,"stopped"))
    exact(call("POST",QUIESCE),200,{"synced":True});shutdown()
    stage("reboot");boot()
    exact(call("GET",BASE),200,inventory(digest,"stopped"))
    proof(call("POST",prefix+"/start",timeout=LIFECYCLE_TIMEOUT),200,digest)
    proof(call("GET",prefix+"/proof"),200,digest)
    stage("retire")
    exact(call("POST",prefix+"/stop",timeout=LIFECYCLE_TIMEOUT),200,stopped(digest,"stopped"))
    exact(call("DELETE",prefix,timeout=LIFECYCLE_TIMEOUT),200,stopped(digest,"deleted"))
    exact(call("GET",BASE),200,[])
    exact(call("POST",BASE+"/admit",{"name":NAME}),503,ERROR)
    exact(call("POST",BASE+"/admit",{"name":OTHER}),503,ERROR)
    exact(call("POST",prefix+"/start"),503,ERROR)
    exact(call("POST",QUIESCE),200,{"synced":True});shutdown()
    stage("retired-reboot");boot()
    exact(call("GET",BASE),200,[])
    exact(call("POST",BASE+"/admit",{"name":NAME}),503,ERROR)
    exact(call("POST",BASE+"/admit",{"name":OTHER}),503,ERROR)
    exact(call("GET",BASE),200,[])
    require(counter("inet",NETTABLE,"registry")==registry_count,"registry after revoke")
    exact(call("POST",QUIESCE),200,{"synced":True});shutdown()
    return digest

def run_vm(temp,build,vmm,addresses):
    work=Path(tempfile.mkdtemp(prefix="ironcell-numeric-release-",dir=temp))
    disk=work/"rootfs.ext4";sock=work/"api.sock";process=None
    token=secrets.token_hex(32)
    require(re.fullmatch(r"[a-f0-9]{64}",token) and token!="0"*64,"private token")
    def call(method,path,body=None,timeout=LIFECYCLE_TIMEOUT,auth=token):return wire(method,path,auth,body,timeout)
    def boot():
        nonlocal process
        stage("boot")
        require(not sock.exists() and not sock.is_symlink(),"stale socket")
        require(health.digest(BUNDLE/"vmlinux",128<<20)[0]==build["assets"]["vmlinux"] and health.canonical_equal(health.vmm_pins(),vmm),"execution pin")
        cmdline=(f"console=ttyS0 root=/dev/vda rw panic=1 rootwait ironcell.port=9444 ironcell.ip={direct.GUEST_IP}/30 "
                 f"ironcell.gw={direct.HOST_IP} ironcell.token_hash="+hashlib.sha256(token.encode()).hexdigest())
        args=[str(health.BIN_DIR/"cloud-hypervisor"),"--api-socket",str(sock),"--kernel",str(BUNDLE/"vmlinux"),
              "--cmdline",cmdline,"--disk",f"path={disk},image_type=raw","--cpus","boot=1","--memory","size=512M",
              "--net",f"tap={TAP},mac={direct.GUEST_MAC}","--serial","null","--console","off"]
        process=subprocess.Popen(args,cwd=work,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=health.CHILD_ENV)
        stage("health");end=time.monotonic()+60
        while time.monotonic()<end:
            require(process.poll() is None,"VMM exited")
            try:reply=call("GET",health.HEALTH_PATH,timeout=HEALTH_TIMEOUT)
            except (ConnectionRefusedError,TimeoutError,ConnectionResetError,http.client.RemoteDisconnected):time.sleep(.2);continue
            exact(reply,200,HEALTH);return
        raise TimeoutError("health deadline")
    def shutdown():
        nonlocal process
        stage("shutdown")
        info=sock.lstat();require(stat.S_ISSOCK(info.st_mode) and info.st_uid==0,"owned socket")
        health.checked([str(health.BIN_DIR/"ch-remote"),"--api-socket",str(sock),"shutdown-vmm"],10)
        require(process.wait(timeout=10)==0,"shutdown")
        if sock.exists():
            require(stat.S_ISSOCK(sock.lstat().st_mode),"socket type");sock.unlink()
    try:
        stage("disk-clone")
        health.checked(["cp","--reflink=auto","--sparse=always","--",str(BUNDLE/"rootfs.ext4"),str(disk)],120)
        os.chmod(disk,0o600)
        require(not os.path.samefile(disk,BUNDLE/"rootfs.ext4") and health.digest(disk,MAX_DISK)[0]==build["assets"]["rootfs.ext4"],"pristine copy")
        health.checked(["e2fsck","-fn",str(disk)],60)
        # No debugfs writes, seed, package or image injection.
        digest=exercise(call,boot,shutdown,addresses,token)
        stage("cleanup")
        require(health.digest(BUNDLE/"rootfs.ext4",MAX_DISK)[0]==build["assets"]["rootfs.ext4"],"source disk changed")
        return {"object_sha256":digest,"registry_forward_observed":True,"egress_revoked_before_start":True,"same_object_restart":True,
                "same_object_reboot":True,"retired_reboot_denied":True,"generic_routes_denied":2*len(ROUTES),"fresh_inventory_empty":True,
                "no_ports":True,"no_seed_or_image_injection":True,"private_guard_probes":5,"unsolicited_inbound_probe":True,"vmm_reaped":True,"source_disk_unchanged":True,
                "no_workload_http_claim":True}
    finally:
        if process is not None:direct.paired.reap_owned(process)
        if process is None or process.poll() is not None:
            sock.unlink(missing_ok=True);disk.unlink(missing_ok=True);work.rmdir()

def expect_checks(digest):
    require(type(digest) is str and re.fullmatch(r"[a-f0-9]{64}",digest) and digest!="0"*64,"receipt digest")
    return {"object_sha256":digest,"registry_forward_observed":True,"egress_revoked_before_start":True,"same_object_restart":True,
            "same_object_reboot":True,"retired_reboot_denied":True,"generic_routes_denied":2*len(ROUTES),"fresh_inventory_empty":True,
            "no_ports":True,"no_seed_or_image_injection":True,"private_guard_probes":5,"unsolicited_inbound_probe":True,"vmm_reaped":True,
            "source_disk_unchanged":True,"no_workload_http_claim":True}

def receipt(build,vmm,checks):
    require(type(checks) is dict and health.canonical_equal(checks,expect_checks(checks.get("object_sha256"))),"closed checks")
    return {"schema":1,"kind":"ironcell_numeric_echo_release_kvm_v1","build":build,"vmm":vmm,
            "network":{"model":"private_slirp_fixed_public_ipv4_destination_allowlist","registry_hosts":list(HOSTS),
                       "public_dns":list(DNS),"host_interface_or_firewall_changes":False,
                       "slirp_reaped_after_lifecycle":True,"uplink_down_before_restart":True,"no_port_forwarding":True,"hostname_exclusivity_claim":False},
            "checks":checks}

def read_line(fd,seconds,cap=8192):
    end=time.monotonic()+seconds;buf=bytearray()
    while time.monotonic()<end:
        readable,_,_=select.select([fd],[],[],max(0,end-time.monotonic()))
        require(readable,"bounded pipe deadline")
        chunk=os.read(fd,1)
        require(chunk,"unexpected pipe EOF")
        if chunk==b"\n":return bytes(buf)
        buf.extend(chunk);require(len(buf)<=cap,"bounded pipe")
    raise TimeoutError("bounded pipe deadline")

def owned_reap(process,group=False):
    if process is None:return
    if process.poll() is None:
        if group:
            require(os.getpgid(process.pid)==process.pid,"owned process group")
            os.killpg(process.pid,signal.SIGTERM)
        else:process.terminate()
        try:process.wait(timeout=45)
        except subprocess.TimeoutExpired:
            if group:
                require(os.getpgid(process.pid)==process.pid,"owned process group")
                os.killpg(process.pid,signal.SIGKILL)
            else:process.kill()
            process.wait(timeout=10)

def inner():
    # The outer hosted parent is the only supported caller. It transmits
    # a bounded allowlist over the private inherited stdin pipe, no token.
    source,temp=hosted(os.environ);health.check_source(source)
    require(os.geteuid()==0 and os.stat("/proc/self/ns/net").st_ino!=os.stat("/proc/1/ns/net").st_ino,"inner namespace")
    stage("network-guard")
    addresses=checked_addresses(json.loads(read_line(0,20,4096).decode("ascii"),object_pairs_hook=health.unique_pairs))
    prepare_network(addresses)
    print("READY",flush=True)
    require(read_line(0,40,8)==b"GO","parent handshake")
    activate_network(addresses)
    build=build_evidence(os.environ,source);vmm=health.vmm_pins()
    observed=run_vm(temp,build,vmm,addresses)
    require(health.canonical_equal(observed,expect_checks(observed.get("object_sha256"))),"closed checks")
    print(json.dumps(observed,sort_keys=True,separators=(",",":")),flush=True)

def outer(build,vmm):
    require(os.geteuid()==0 and Path("/dev/kvm").is_char_device() and Path("/dev/net/tun").is_char_device()
            and not Path("/var/lib/ironcell").exists() and not Path("/var/lib/ironcell").is_symlink(),"disposable runner")
    require(os.stat("/proc/self/ns/net").st_ino==os.stat("/proc/1/ns/net").st_ino,"outer initial runner namespace")
    stage("dns-allowlist")
    addresses=resolve()
    env={**health.CHILD_ENV,**{key:os.environ[key] for key in CI_KEYS}}
    help_text=direct.run(["slirp4netns","--help"],timeout=5,limit=32768,env=health.CHILD_ENV)
    require(all(x in help_text for x in (b"--disable-host-loopback",b"--disable-dns",b"--ready-fd",b"--exit-fd",b"--enable-sandbox",b"--enable-seccomp")),"required slirp flags")
    stage("namespace")
    child=slirp=None;ready_r=ready_w=exit_r=exit_w=None
    try:
        child=subprocess.Popen(["unshare","--net","--",sys.executable,"-B",str(Path(__file__).resolve()),"--inner"],
             stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=env,cwd=ROOT,start_new_session=True)
        child.stdin.write((json.dumps(addresses,separators=(",",":"))+"\n").encode("ascii"));child.stdin.flush()
        message=read_line(child.stdout.fileno(),35,128)
        if message.startswith(b"FAIL "):
            name=message[5:].decode("ascii");require(name in STAGES,"inner failure");stage(name);raise ValueError("inner failure")
        require(message==b"READY" and child.poll() is None,"namespace readiness")
        require(os.stat(f"/proc/{child.pid}/ns/net").st_ino!=os.stat("/proc/self/ns/net").st_ino
                and os.getpgid(child.pid)==child.pid,"owned private namespace")
        ready_r,ready_w=os.pipe();exit_r,exit_w=os.pipe()
        slirp=subprocess.Popen(["slirp4netns","--configure","--disable-host-loopback","--disable-dns","--enable-sandbox","--enable-seccomp",
                               "--ready-fd",str(ready_w),"--exit-fd",str(exit_r),str(child.pid),UPLINK],
                               stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=health.CHILD_ENV,
                               pass_fds=(ready_w,exit_r))
        os.close(ready_w);ready_w=None;os.close(exit_r);exit_r=None
        readable,_,_=select.select([ready_r],[],[],20)
        require(readable and os.read(ready_r,1)==b"1" and slirp.poll() is None and child.poll() is None,"slirp readiness")
        child.stdin.write(b"GO\n");child.stdin.flush();child.stdin.close()
        stage("admission")
        message=read_line(child.stdout.fileno(),900,4096)
        if message.startswith(b"FAIL "):
            name=message[5:].decode("ascii");require(name in STAGES,"inner failure");stage(name);raise ValueError("inner failure")
        observed=health.decode(message)
        require(child.wait(timeout=10)==0 and health.canonical_equal(observed,expect_checks(observed.get("object_sha256"))),"inner status")
        require(slirp.poll() is None,"slirp unexpected exit")
        os.close(exit_w);exit_w=None
        require(slirp.wait(timeout=10)==0,"slirp shutdown")
        return observed
    finally:
        if exit_w is not None:os.close(exit_w)
        for fd in (ready_r,ready_w,exit_r):
            if fd is not None:os.close(fd)
        try:owned_reap(child,group=True)
        finally:
            try:owned_reap(slirp)
            finally:
                if child is not None:
                    if child.stdin is not None:child.stdin.close()
                    if child.stdout is not None:child.stdout.close()

def main():
    try:
        require(sys.argv[1:] in ([],["--capture-build-receipt"],["--verify-receipt"],["--inner"]),"fixed invocation")
        for sig in (signal.SIGTERM,signal.SIGINT):signal.signal(sig,health.signal_abort)
        if sys.argv[1:]==["--inner"]:
            try:inner()
            except (Exception,KeyboardInterrupt):
                print("FAIL "+STAGE,flush=True);raise SystemExit(1) from None
            return
        source,temp=hosted(os.environ);health.check_source(source)
        stage("bundle");build=build_evidence(os.environ,source)
        if sys.argv[1:]==["--capture-build-receipt"]:
            verify_bundle(build,source);write_receipt(BUNDLE/BUILD,build)
            print("Verified bounded numeric Echo release build receipt");return
        require(health.canonical_equal(health.decode(health.bounded(BUNDLE/BUILD,4096)),build),"same-run build receipt")
        stage("vmm-pins");vmm=health.vmm_pins()
        if sys.argv[1:]==["--verify-receipt"]:
            stage("receipt");observed=json.loads(health.bounded(BUNDLE/OUTPUT,8192).decode("ascii"),object_pairs_hook=health.unique_pairs,
                parse_constant=health.invalid_constant)
            require(type(observed) is dict and health.canonical_equal(observed,receipt(build,vmm,observed.get("checks"))),"receipt mismatch")
            print("Verified bounded numeric Echo release KVM receipt");return
        stage("bundle");verify_bundle(build,source)
        require(not (BUNDLE/OUTPUT).exists() and not (BUNDLE/OUTPUT).is_symlink(),"stale result")
        observed=outer(build,vmm)
        stage("receipt");write_receipt(BUNDLE/OUTPUT,receipt(build,vmm,observed))
    except (Exception,KeyboardInterrupt):
        print("Numeric Echo release KVM acceptance failed at "+STAGE)
        raise SystemExit(1) from None
    print("Numeric Echo release KVM acceptance completed")
if __name__=="__main__":main()

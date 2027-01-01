#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Separate held pinned-hosts DNS schema5 KVM candidate; no host installation or fallback.

Actual renderer and strict guest wire modules are separate reviewed prerequisites.
The registry allowlist is destination-IP only. The driver validates set revocation
and physical isolation before RUN; the separate packet fixture supplies active
established-flow witnesses. No claim of an actual post-revoke VM TLS packet.
"""
import hashlib
import http.client
import ipaddress
import math
import shutil
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import stat
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/"scripts"/file)
    mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod

prior=load("sealed_prior_reviewed_helpers","kvm-numeric-echo-release.py")
health=prior.health
direct=prior.direct
capture=load("sealed_build_evidence","numeric-echo-sealed-build-evidence.py")
dns_transport=load("sealed_dns_transport","kvm-sealed-dns-transport.py")
hosts_clone=load("sealed_hosts_clone","kvm-numeric-echo-sealed-hosts.py")
require=health.require
BUNDLE=ROOT/"dist/guest-remap-numeric-echo-sealed-v1"
SIDECAR=ROOT/"dist/numeric-echo-sealed-pinned-hosts-evidence"
BUILD="NUMERIC-ECHO-SEALED-BUILD-CI.json"
OUTPUT="NUMERIC-ECHO-SEALED-PINNED-HOSTS-CI.json"
VARIANT="disjoint_numeric_echo_sealed_v1"
PROFILE="http_echo_numeric_sealed_v1"
NAME="numeric-echo-acceptance"
OTHER="numeric-echo-other"
BASE="/guest/v1/numeric-echo"
QUIESCE="/guest/v1/quiesce"
BRIDGE="icnumbr0"
TAP="irtap-57957a82"
MAC="02:49:43:57:95:7a"
GUEST="10.77.0.100"
HOST="10.77.0.1"
UPLINK="icnumup0"
TABLE="ic_numseal"
TAG="ra_57957a827bb7c196"
MARK=93
CONTROL="ic_numseal_control"
DNS=prior.DNS
HOSTS=prior.HOSTS
LEASE=120
MAX_DISK=8<<30
STAGES=("preflight","bundle","vmm-pins","dns-allowlist","dns-refresh","namespace","topology","renderer",
        "closed-guard","disk-clone","boot","health","route-denial","lease-open","acquire","acquire-window","acquire-health-transport","acquire-health-response","acquire-post-transport","acquire-post-503","acquire-post-non200","acquire-guest-readiness","acquire-guest-session","acquire-guest-journal-read","acquire-guest-journal-begin","acquire-guest-fresh-inventory","acquire-guest-credential-guard","acquire-guest-pull-command","acquire-guest-pull-timeout","acquire-guest-pull-spawn","acquire-guest-pull-io","acquire-guest-pull-output-limit","acquire-guest-pull-exit-nonzero","acquire-guest-pull-signaled","acquire-guest-pull-id","acquire-guest-inspect-command","acquire-guest-inspect-metadata","acquire-guest-pinned-identity","acquire-guest-post-inventory","acquire-guest-journal-persist","acquire-guest-deadline","acquire-receipt","acquire-deadline","outer-result-read","outer-result-decode","outer-child-exit","outer-slirp-exit",
        "lease-revoke","cache-proof","run","identity","stop-start","reboot","retire",
        "retired-reboot","shutdown","cleanup","receipt")
# Only authenticated exact pull-command failure subtypes get this
# diagnostic. Four presence bits: DNS original/reply, TLS original/reply.
PULL_FAILURE_PREFIXES=("acquire-guest-pull-command","acquire-guest-pull-timeout","acquire-guest-pull-spawn",
                       "acquire-guest-pull-io","acquire-guest-pull-output-limit","acquire-guest-pull-exit-nonzero",
                       "acquire-guest-pull-signaled")
NET_BITS=tuple(f"{n:04b}" for n in range(16))+("unknown",)
NET_CLOSE=("verified","unknown")
PULL_FAILURE_STAGES=tuple(prefix+"-net-"+bits+"-close-"+closed
                          for prefix in PULL_FAILURE_PREFIXES for bits in NET_BITS for closed in NET_CLOSE)
STAGES=STAGES+PULL_FAILURE_STAGES
STAGE=STAGES[0]
CI_KEYS=("GITHUB_ACTIONS","RUNNER_ENVIRONMENT","GITHUB_EVENT_NAME","GITHUB_REPOSITORY",
         "GITHUB_REF","GITHUB_REF_TYPE","GITHUB_SHA","GITHUB_RUN_ID","GITHUB_RUN_ATTEMPT",
         "GITHUB_WORKSPACE","RUNNER_TEMP","EXPECTED_NUMERIC_SOURCE","NUMERIC_ECHO_SEALED_PINNED_HOSTS_ONLY",
         "IRONCELL_SEALED_RENDERER_BINARY")
RENDERER_FILES=("base.nft","identities.nft","closed.nft","physical.nft","open.nft","revoke.nft","expected.json")
RENDERER_TEST="network::registry_acquisition::tests::real_sealed_registry_acquisition_pinned_dns_renderer"
def stage(value):
    global STAGE
    require(value in STAGES,"fixed stage");STAGE=value

def hosted(env):
    source,temp=health.hosted({**env,"NUMERIC_HEALTH_ONLY":env.get("NUMERIC_ECHO_SEALED_PINNED_HOSTS_ONLY","")})
    require(env.get("NUMERIC_ECHO_SEALED_PINNED_HOSTS_ONLY")=="true" and source!="0"*40,"exclusive sealed mode")
    return source,temp

def build_evidence(env,source):
    health.private_dir(BUNDLE)
    return capture.capture(BUNDLE,source,env["GITHUB_REF"],env["GITHUB_RUN_ID"],env["GITHUB_RUN_ATTEMPT"])

def verify_bundle(build,source):
    health.checked([sys.executable,"-B",str(ROOT/"scripts/verify-guest-assets.py"),str(BUNDLE),
                    "--production-variant",VARIANT,"--expected-source",source],180)
    require(health.digest(BUNDLE/"SHA256SUMS.txt",4096)[0]==build["manifest_sha256"],"bundle drift")

def fixed_json(args):
    raw=direct.run(args,timeout=10,limit=131072,env=health.CHILD_ENV)
    return json.loads(raw.decode("ascii"),object_pairs_hook=health.unique_pairs,parse_constant=health.invalid_constant)

def run(args,data=None):
    direct.run(args,timeout=15,limit=65536,input_data=data,env=health.CHILD_ENV)

def read_link(name):
    rows=fixed_json(["ip","-j","link","show","dev",name])
    require(type(rows) is list and len(rows)==1 and rows[0].get("ifname")==name
            and type(rows[0].get("ifindex")) is int and rows[0]["ifindex"]>0,"interface identity")
    return rows[0]

def assert_interfaces():
    require(direct.interface_names()=={"lo",BRIDGE,TAP,UPLINK},"exact topology")
    tap=read_link(TAP);uplink=read_link(UPLINK)
    require(tap.get("master")==BRIDGE and tap["ifindex"]!=uplink["ifindex"],"physical binding")
    return tap["ifindex"],uplink["ifindex"]

def prepare_topology():
    direct.no_uplink({"lo"})
    require(os.readlink("/proc/self/ns/net")!=os.readlink("/proc/1/ns/net"),"private network namespace")
    nft=fixed_json(["nft","-j","list","tables"])
    require(len(nft.get("nftables",[]))==1 and "metainfo" in nft["nftables"][0],"fresh nft")
    Path("/proc/sys/net/ipv4/ip_forward").write_text("0\n")
    Path("/proc/sys/net/ipv6/conf/all/disable_ipv6").write_text("1\n")
    run(["ip","link","set","lo","up"])
    run(["ip","link","add",BRIDGE,"type","bridge"])
    run(["ip","link","set","dev",BRIDGE,"address","02:00:00:00:00:01"])
    run(["ip","addr","add",HOST+"/24","dev",BRIDGE])
    run(["ip","tuntap","add","dev",TAP,"mode","tap"])
    run(["ip","link","set",TAP,"master",BRIDGE])
    run(["bridge","link","set","dev",TAP,"isolated","on"])
    # TAP remains down until actual renderer and independent management
    # input/output guard have been installed and read back.
    direct.no_uplink({"lo",BRIDGE,TAP})

def control_rules():
    return (f"add table inet {CONTROL}\n"
            f"add chain inet {CONTROL} input {{ type filter hook input priority -10; policy drop; }}\n"
            f"add rule inet {CONTROL} input iifname lo accept\n"
            f"add rule inet {CONTROL} input iifname {BRIDGE} ip saddr {GUEST} ip daddr {HOST} tcp sport 9444 ct direction reply ct state established accept\n"
            f"add chain inet {CONTROL} output {{ type filter hook output priority -10; policy drop; }}\n"
            f"add rule inet {CONTROL} output oifname lo accept\n"
            f"add rule inet {CONTROL} output oifname {BRIDGE} ip saddr {HOST} ip daddr {GUEST} tcp dport 9444 accept\n").encode("ascii")

def renderer_binary():
    p=Path(os.environ["IRONCELL_SEALED_RENDERER_BINARY"])
    require(p.is_absolute() and p.resolve()==p and p.parent==ROOT/"target/debug/deps"
            and re.fullmatch(r"ironcelld-[a-f0-9]+",p.name),"exact renderer compiler artifact")
    health.checked_regular(p,512<<20)
    require(os.access(p,os.X_OK),"renderer executable")
    return p

def emit(directory,addresses,outer_ns,seconds,phase,deadline_ns=None):
    require(directory.is_absolute() and directory.parent==Path("/tmp")
            and re.fullmatch(r"ironcell-sealed-registry\.[a-z0-9]{8}",directory.name)
            and os.readlink("/proc/self/ns/net")!=outer_ns,"renderer namespace and path")
    path=directory/"addresses.json"
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as stream:
        checked=prior.checked_addresses(addresses)
        checked={name:sorted(values,key=ipaddress.IPv4Address) for name,values in checked.items()}
        require(checked==addresses,"exact numeric A order")
        stream.write((json.dumps(checked,sort_keys=True)+"\n").encode("ascii"))
        stream.flush();os.fsync(stream.fileno())
    require(type(seconds) is int and 1<=seconds<=LEASE and phase in ("prepare","refresh"),"fixed renderer mode")
    lease=directory/"lease.json"
    fd=os.open(lease,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as stream:
        stream.write((json.dumps({"version":1,"kernel_seconds":seconds,"dns_mode":"pinned_hosts_no_dns"},sort_keys=True)+"\n").encode("ascii"))
        stream.flush();os.fsync(stream.fileno())
    env={**health.CHILD_ENV,**{k:os.environ[k] for k in CI_KEYS},
         "EXPECTED_SEALED_SOURCE":os.environ["GITHUB_SHA"],
         "IRONCELL_SEALED_REGISTRY_RENDERER":"fixture-pinned-dns-v2-"+phase,
         "IRONCELL_SEALED_REGISTRY_OUTER_NETNS":outer_ns,
         "IRONCELL_SEALED_REGISTRY_DIR":str(directory)}
    timeout=25 if deadline_ns is None else (deadline_ns-time.monotonic_ns())/1e9
    require(timeout>0,"renderer commit deadline")
    result=subprocess.run([str(renderer_binary()),"--ignored","--nocapture","--exact",RENDERER_TEST],
                          env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                          timeout=timeout,check=False)
    require(result.returncode==0 and len(result.stdout)<=65536,"renderer failed")
    require({x.name for x in directory.iterdir()}==set(RENDERER_FILES)|{"addresses.json","lease.json"},"renderer files")
    for p in directory.iterdir():
        info=health.checked_regular(p,16384)
        require(info.st_uid==0 and stat.S_IMODE(info.st_mode)==0o600,"renderer file identity")
    return health.decode(health.bounded(directory/"expected.json",4096))

def apply(directory,name):
    require(name in RENDERER_FILES and name.endswith(".nft"),"fixed renderer file")
    data=health.bounded(directory/name,16384)
    run(["nft","-f","-"],data)

def nft_table(family,name):
    d=fixed_json(["nft","-j","-a","list","table",family,name])
    require(type(d) is dict and set(d)=={"nftables"} and type(d["nftables"]) is list,"nft table schema")
    return d["nftables"]

def objects(rows,key):
    result=[]
    for row in rows:
        require(type(row) is dict and len(row)==1,"nft object")
        if key in row:result.append(row[key])
    return result

def rules(rows,chain):
    return [x for x in objects(rows,"rule") if x.get("chain")==chain]

def normalized(rows):
    # Ignore counters' changing values and set element countdown only;
    # all handles, hook priorities, rule ordering and expressions persist.
    def walk(v):
        if type(v) is list:return [walk(x) for x in v]
        if type(v) is dict:
            out={}
            for k,x in v.items():
                if k=="counter" and type(x) is dict:
                    out[k]={a:walk(b) for a,b in x.items() if a not in ("packets","bytes")}
                elif k=="set" and type(x) is dict and "name" in x:
                    out[k]={a:walk(b) for a,b in x.items() if a!="elem"}
                elif k=="metainfo":
                    continue
                else:out[k]=walk(x)
            return out
        return v
    return walk(rows)

def expression_tokens(rule):
    require(type(rule.get("expr")) is list,"rule expressions")
    return json.dumps(rule["expr"],sort_keys=True,separators=(",",":"))

def verdict(rule,key):
    return type(rule.get("expr")) is list and bool(rule["expr"]) and key in rule["expr"][-1]

def terminal(rule):
    e=rule.get("expr")
    return type(e) is list and len(e)==2 and "counter" in e[0] and e[1]=={"drop":None}

def exact_anchor(rule,direction):
    e=rule.get("expr")
    require(type(e) is list and len(e)==3,"forward anchor framing")
    side="iifname" if direction=="out" else "oifname"
    addr="saddr" if direction=="out" else "daddr"
    require(e[0]=={"match":{"op":"==","left":{"meta":{"key":side}},"right":BRIDGE}}
            and e[1]=={"match":{"op":"==","left":{"payload":{"protocol":"ip","field":addr}},"right":GUEST}}
            and e[2]=={"jump":{"target":TAG+"_"+direction}},"exact forward anchor")

def set_values(rows,group,open_state,addresses,seconds):
    listed=objects(rows,"set");names={x.get("name"):x for x in listed}
    require(len(listed)==2 and set(names)=={TAG+"_tls",TAG+"_dns"},"exact timed sets")
    item=names[TAG+"_"+group]
    require(item.get("type")=="ipv4_addr" and item.get("flags")==["timeout"],"kernel timeout set")
    elems=item.get("elem",[])
    if type(elems) is dict:
        elems=[elems]  # nft JSON permits a sole explicit element expression.
    require(type(elems) is list,"timed element schema")
    if not open_state or group=="dns":
        require(not elems,"lease set not empty")
        return
    expected=set(DNS) if group=="dns" else {x for v in addresses.values() for x in v}
    observed=set()
    for x in elems:
        require(type(x) is dict and set(x)=={"elem"} and type(x["elem"]) is dict,"timed element framing")
        row=x["elem"];require(set(row)=={"val","timeout","expires"} and type(row["val"]) is str
                               and type(row["timeout"]) is int and row["timeout"]==seconds
                               and type(row["expires"]) is int and 0<row["expires"]<=seconds,"kernel timeout bound")
        require(row["val"] not in observed,"duplicate set element");observed.add(row["val"])
    require(observed==expected,"exact timed address set")

def checked_rules(rows):
    forward=rules(rows,"forward")
    require(len(forward)>=2,"forward anchors absent")
    exact_anchor(forward[0],"in");exact_anchor(forward[1],"out")
    out=rules(rows,TAG+"_out");inc=rules(rows,TAG+"_in")
    require(len(out)==8 and len(inc)==5 and terminal(out[-1]) and terminal(inc[-1]),"owner chain shape")
    for chain in (out,inc):
        require(verdict(chain[0],"drop") and '"dnat"' in expression_tokens(chain[0]),"DNAT deny first")
    def check_tuple(rule,group,proto,port,direction,new=False):
        expr=rule["expr"];tokens=expression_tokens(rule);setref="@"+TAG+"_"+group
        # Both the packet tuple and original conntrack tuple must reference
        # the same live timed set. Every marked accept, including established
        # and reply, therefore loses its authorization when that set empties.
        matches=[x["match"] for x in expr if type(x) is dict and "match" in x]
        def match(left,right):
            return sum(type(m) is dict and m.get("left")==left and m.get("right")==right
                       and m.get("op") in ("==","in") for m in matches)==1
        side="oifname" if direction=="original" else "iifname"
        addr="saddr" if direction=="original" else "daddr"
        remote="daddr" if direction=="original" else "saddr"
        field="dport" if direction=="original" else "sport"
        require(verdict(rule,"accept") and match({"meta":{"key":side}},UPLINK)
                and match({"ct":{"key":"direction"}},direction)
                and match({"payload":{"protocol":"ip","field":addr}},GUEST)
                and match({"payload":{"protocol":"ip","field":remote}},setref)
                and match({"payload":{"protocol":proto,"field":field}},port)
                and tokens.count(json.dumps(setref))==2
                and '"original"' in tokens and '"mark"' in tokens
                and sum("counter" in x for x in expr)==1,"scoped marked tuple rule")
        # Mark compare may be a zero-before-set for NEW, never a markless
        # established/reply accept. Verify the exact fixed mark is present.
        require(match({"ct":{"key":"mark"}},0 if new else MARK),"marked tuple compare")
        if new:
            require(any(x.get("mangle")=={"key":{"ct":{"key":"mark"}},"value":MARK} for x in expr),
                    "exact new-flow mark")
    for i,(group,proto,port) in enumerate((("tls","tcp",443),("dns","udp",53),("dns","tcp",53))):
        check_tuple(out[1+2*i],group,proto,port,"original",True)
        check_tuple(out[2+2*i],group,proto,port,"original")
        check_tuple(inc[1+i],group,proto,port,"reply")
    return out,inc

def bounded_packets(rule):
    counters=[x["counter"] for x in rule["expr"] if "counter" in x]
    require(len(counters)==1 and type(counters[0]) is dict
            and type(counters[0].get("packets")) is int
            and 0<=counters[0]["packets"]<1<<40,"bounded packet counter")
    return counters[0]["packets"]

def registry_packets(rows):
    out,_=checked_rules(rows)
    return sum(bounded_packets(rule) for rule in out[1:3])

def failure_packet_presence(rows):
    # Evaluate every exact accept counter even when one already has
    # packets, so an invalid sibling counter never yields a valid bit.
    out,inc=checked_rules(rows)
    groups=(out[3:7],inc[2:4],out[1:3],inc[1:2])
    bits="".join("1" if sum(bounded_packets(rule) for rule in group)>0 else "0" for group in groups)
    require(bits in NET_BITS,"fixed packet presence")
    return bits

def failure_network_stage(acquire_stage,bits,closed):
    require(acquire_stage in PULL_FAILURE_PREFIXES and bits in NET_BITS and closed in NET_CLOSE,
            "fixed pull failure diagnostic")
    result=acquire_stage+"-net-"+bits+"-close-"+closed
    require(result in PULL_FAILURE_STAGES,"fixed combined stage")
    return result

def verify_control(rows):
    for name in ("input","output"):
        chains=[x for x in objects(rows,"chain") if x.get("name")==name]
        require(len(chains)==1 and chains[0].get("policy")=="drop" and chains[0].get("hook")==name,
                "control chain")
        found=rules(rows,name)
        require(len(found)==2 and all(verdict(x,"accept") for x in found),"control allowlist size")
        tokens=expression_tokens(found[1])
        require('"'+BRIDGE+'"' in tokens and '"'+GUEST+'"' in tokens and '"'+HOST+'"'
                in tokens and '9444' in tokens,"control fixed endpoint")

def pid_start(process):
    require(process is not None and process.poll() is None,"owned live VMM")
    p=Path(f"/proc/{process.pid}/stat")
    raw=p.read_bytes()
    require(len(raw)<=8192 and raw.startswith((str(process.pid)+" (").encode()),"process identity")
    rest=raw.rsplit(b") ",1)[1].split()
    require(len(rest)>=20 and rest[0] not in (b"Z",b"X") and rest[19].isdigit(),"process start ticks")
    ticks=int(rest[19]);require(ticks>0,"process start ticks")
    return ticks

class Fence:
    def __init__(self,directory,prepared,outer_ns,contract):
        self.directory=directory;self.prepared=prepared;self.addresses=prepared.addresses();self.contract=contract
        self.outer_ns=outer_ns;self.seconds=1;self.refresh_dir=None
        addresses=self.addresses
        self.indices=assert_interfaces()
        self.bridge_index=read_link(BRIDGE)["ifindex"]
        self.expected=emit(directory,addresses,outer_ns,1,"prepare")
        # Exact emitter manifest is checked below by held integration tests;
        # never trust its addresses in place of independently resolved pins.
        self.check_manifest()
        for name in ("base.nft","identities.nft","closed.nft","physical.nft"):apply(directory,name)
        run(["nft","-f","-"],control_rules())
        self.opened=False;self.explicit=False;self.failed=False;self.registry=None;self.deadline=None
        rows=nft_table("inet",TABLE);checked_rules(rows)
        set_values(rows,"tls",False,addresses,self.seconds);set_values(rows,"dns",False,addresses,self.seconds)
        require(registry_packets(rows)==0,"unexpected pre-lease traffic")
        self.base=normalized(rows)
        bridge=nft_table("bridge",TABLE)
        require(len(rules(bridge,"cell_ingress"))==7,"physical identity rules")
        self.bridge=normalized(bridge)
        control=nft_table("inet",CONTROL);verify_control(control);self.control=normalized(control)
        run(["ip","link","set",BRIDGE,"up"]);run(["ip","link","set",TAP,"up"])
        self.assert_policy(False)
    def check_manifest(self,actual=None,seconds=1):
        # The Rust emitter's fixed manifest is not a substitute for kernel
        # readback. It is required to bind exact topology and lease facts.
        expected=self.expected if actual is None else actual
        tls=sorted({x for v in self.addresses.values() for x in v},key=ipaddress.IPv4Address)
        manifest={"version":2,"source":os.environ["GITHUB_SHA"],"owner":NAME,"cell":"iso-"+NAME,
                  "image":prior.IMAGE,"table":TABLE,"bridge":BRIDGE,"bridge_ifindex":self.bridge_index,
                  "tap":TAP,"tap_ifindex":self.indices[0],"guest_mac":MAC,"guest_ipv4":GUEST,"host_ipv4":HOST,
                  "uplink":UPLINK,"uplink_ifindex":self.indices[1],"mark":MARK,"lease_seconds":seconds,
                  "tls_set":TAG+"_tls","dns_set":TAG+"_dns","out_chain":TAG+"_out","in_chain":TAG+"_in",
                  "tls_ipv4":tls,"dns_ipv4":[],"dns_mode":"pinned_hosts_no_dns",
                  "authority_ipv4":self.addresses,"forward_scope_anchor_order":["in","out"],
                  "out_rule_count":8,"in_rule_count":5,"physical_drop_rule_count":4,
                  "tls_out_counter_rule_indexes":[1,2],"tls_in_counter_rule_index":1}
        require(health.canonical_equal(expected,manifest),"renderer manifest mismatch")
    def policy_rows(self):
        require(assert_interfaces()==self.indices and read_link(BRIDGE)["ifindex"]==self.bridge_index,"interface drift")
        rows=nft_table("inet",TABLE);checked_rules(rows)
        require(health.canonical_equal(normalized(rows),self.base),"forward rule drift")
        bridge=nft_table("bridge",TABLE);control=nft_table("inet",CONTROL);verify_control(control)
        require(health.canonical_equal(normalized(bridge),self.bridge)
                and health.canonical_equal(normalized(control),self.control),"physical/control rule drift")
        return rows
    def assert_policy(self,opened,require_tls=False):
        rows=self.policy_rows()
        for group in ("tls","dns"):set_values(rows,group,opened,self.addresses,self.seconds)
        bits=failure_packet_presence(rows)
        require(bits[:2]=="00","unexpected DNS forward")
        if require_tls:
            require(bits=="0011","bidirectional TLS packet evidence missing")
        return registry_packets(rows)
    def bind(self,process):
        return self.contract.GuardBinding(self.indices[0],self.indices[1],process.pid,pid_start(process))
    def open(self,binding,process):
        require(not self.opened and not self.explicit and not self.failed and self.assert_policy(False)==0,"one lease")
        require(self.bind(process)==binding,"exact preflight binding")
        stage("dns-refresh")
        print("RESOLVE",flush=True)
        refreshed=dns_transport.decode_wire(prior.read_line(0,20,dns_transport.MAX_PIPE))
        start_ns=time.monotonic_ns()
        lease=dns_transport.proof.fresh_lease(self.prepared,refreshed,start_ns)
        stage("lease-open")
        self.seconds=lease.kernel_seconds
        start=start_ns/1e9
        self.deadline=math.nextafter(lease.host_deadline_ns/1e9,start)
        directory=Path("/tmp")/("ironcell-sealed-registry."+secrets.token_hex(4))
        directory.mkdir(mode=0o700);self.refresh_dir=directory
        actual=emit(directory,self.addresses,self.outer_ns,self.seconds,"refresh",lease.commit_deadline_ns)
        self.check_manifest(actual,self.seconds)
        for name in ("base.nft","identities.nft","closed.nft","physical.nft","revoke.nft"):
            require(health.bounded(directory/name,16384)==health.bounded(self.directory/name,16384),"renderer baseline drift")
        require(self.bind(process)==binding and self.assert_policy(False)==0,"closed binding drift")
        open_bytes=health.bounded(directory/"open.nft",16384)
        budget=(lease.commit_deadline_ns-time.monotonic_ns())/1e9
        require(budget>0,"lease commit deadline")
        self.opened=True # uncertainty triggers explicit failure cleanup
        try:
            subprocess.run(["nft","-f","-"],input=open_bytes,
                           stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                           timeout=budget,env=health.CHILD_ENV,check=True)
            self.assert_policy(True)
            rows=fixed_json(["ip","-4","-j","route","show","table","main"])
            defaults=[x for x in rows if x.get("dst")=="default"]
            require(len(defaults)==1 and defaults[0].get("dev")==UPLINK and defaults[0].get("gateway")=="10.0.2.2","slirp default")
            require(time.monotonic_ns()<lease.commit_deadline_ns and self.bind(process)==binding,"lease commit deadline")
            Path("/proc/sys/net/ipv4/ip_forward").write_text("1\n")
            require(time.monotonic_ns()<lease.commit_deadline_ns,"lease commit deadline")
            return start,self.deadline
        except BaseException:
            self.failed_pull(binding,process)
            raise
    def revoke(self,binding,process):
        require(self.opened and not self.explicit and not self.failed and self.bind(process)==binding
                and self.deadline is not None and time.monotonic()<self.deadline,"exact current live lease binding")
        # The set flush must actually execute even if kernel timeout already
        # removed entries. Never substitute expiry for explicit revocation.
        before=self.assert_policy(True,require_tls=True)
        require(before>0 and self.bind(process)==binding and time.monotonic()<self.deadline,
                "no timely bidirectional registry forward observed")
        apply(self.directory,"revoke.nft")
        require(time.monotonic()<self.deadline,"explicit revoke too late")
        Path("/proc/sys/net/ipv4/ip_forward").write_text("0\n")
        run(["ip","route","del","default","via","10.0.2.2","dev",UPLINK])
        run(["ip","link","set",UPLINK,"down"])
        # The entire explicit close, not only the flush, must be proven
        # while the original host lease is still live. Any failure leaves
        # explicit false; exercise's failure cleanup attempts closure and
        # discards the VM, never reaches cache proof or RUN.
        self.registry=self.assert_policy(False,require_tls=True)
        require(self.registry>=before,"registry counter drift")
        require(Path("/proc/sys/net/ipv4/ip_forward").read_text()=="0\n","forwarding not disabled")
        link=read_link(UPLINK)
        require(type(link.get("flags")) is list and "UP" not in link["flags"],"uplink still up")
        direct.no_uplink({"lo",BRIDGE,TAP,UPLINK})
        require(self.bind(process)==binding and time.monotonic()<self.deadline,"complete explicit close too late")
        self.explicit=True
    def failed_pull(self,binding,process):
        # Failure-only cleanup, never a successful revoke receipt. The
        # caller will discard the VM and slirp even if these checks pass.
        require(self.opened and not self.explicit and not self.failed,"single failure cleanup")
        self.failed=True
        bits="unknown"
        try:
            require(self.bind(process)==binding,"failure VMM identity")
            bits=failure_packet_presence(self.policy_rows())
        except Exception:
            pass
        # Explicitly revoke even if no TLS packet passed or the timer
        # expired. Attempt physical closure independently of set-flush
        # outcome. All commands are the existing fixed disposable paths.
        actions=(lambda:apply(self.directory,"revoke.nft"),
                 lambda:Path("/proc/sys/net/ipv4/ip_forward").write_text("0\n"),
                 lambda:run(["ip","route","del","default","via","10.0.2.2","dev",UPLINK]),
                 lambda:run(["ip","link","set",UPLINK,"down"]))
        completed=True
        for action in actions:
            try:action()
            except Exception:completed=False
        closed="unknown"
        try:
            require(completed and self.bind(process)==binding,"failure cleanup binding")
            self.assert_policy(False)
            require(Path("/proc/sys/net/ipv4/ip_forward").read_text()=="0\n","failure forwarding closure")
            link=read_link(UPLINK)
            require(type(link.get("flags")) is list and "UP" not in link["flags"],"failure uplink closure")
            direct.no_uplink({"lo",BRIDGE,TAP,UPLINK})
            require(self.bind(process)==binding,"failure binding drift")
            closed="verified"
        except Exception:
            pass
        return bits,closed
    def read_closed(self,binding,process):
        observed=self.bind(process)
        require(self.explicit and not self.failed and observed==binding and self.assert_policy(False,require_tls=True)==self.registry,"closed policy drift")
        require(Path("/proc/sys/net/ipv4/ip_forward").read_text()=="0\n","forwarding not disabled")
        link=read_link(UPLINK);require(type(link.get("flags")) is list and "UP" not in link["flags"],"uplink still up")
        direct.no_uplink({"lo",BRIDGE,TAP,UPLINK})
        # The actual empty sets + unchanged marked-owner rule structure +
        # terminal drops and disabled forwarding deny established marked
        # traffic. This is kernel state evidence, not an active VM TLS probe.
        require(self.bind(process)==binding,"VMM binding drift during readback")
        return self.contract.ClosedGuardObservation(
            binding=binding, observed_at=time.monotonic(), lease_sets_empty=True,
            forwarding_disabled=True, uplink_down=True, default_route_absent=True,
            terminal_drop_verified=True, established_marked_flow_fence_verified=True,
            input_guard_verified=True)

def wire(contract,method,path,token,body=None,timeout=65):
    payload=None if body is None else json.dumps(body,separators=(",",":"),ensure_ascii=True).encode("ascii")
    headers={"Connection":"close"}
    if token is not None:headers["Authorization"]="Bearer "+token
    if payload is not None:headers["Content-Type"]="application/json"
    c=http.client.HTTPConnection(GUEST,9444,timeout=timeout)
    try:
        with direct.http_deadline(timeout):
            c.request(method,path,body=payload,headers=headers)
            require(c.sock is not None,"HTTP socket")
            with c.sock.makefile("rb") as stream:raw=stream.read(4097)
            if not raw:raise http.client.RemoteDisconnected("empty health response")
            return contract.parse_wire(raw)
    finally:c.close()

def exercise(contract,call,boot,shutdown,fence,process,token):
    prefix=BASE+"/"+NAME
    boot()
    stage("route-denial")
    bad=call("POST",health.HEALTH_PATH);require(bad[0]==405 and bad[1]==["no-store"],"health method denied")
    for auth in (None,"0"*64):
        for method,path,body in (("GET",health.HEALTH_PATH,None),("GET",BASE,None),
                ("POST",BASE+"/acquire",{"name":NAME}),("GET",prefix+"/cache-proof",None),
                ("POST",prefix+"/run",{"cache_receipt_sha256":"a"*64}),("GET",prefix+"/proof",None),
                ("POST",prefix+"/start",None),("POST",prefix+"/stop",None),("DELETE",prefix,None),("POST",QUIESCE,None)):
            bad=call(method,path,body,auth=auth);require(bad[0]==401 and bad[1]==["no-store"],"auth denial")
    for method,path in prior.ROUTES:
        for auth in (None,token):
            bad=call(method,path,auth=auth);require(bad[0]==404 and bad[1]==["no-store"],"forbidden route")
    bad=call("POST",BASE+"/admit",{"name":NAME});require(bad[0]==405 and bad[1]==["no-store"],"old admit denied")
    bad=call("POST",BASE+"/acquire",{"name":"acquire"});require(bad[0]==400 and bad[1]==["no-store"],"reserved owner")
    bad=call("POST",BASE+"/acquire",{"name":NAME,"extra":True});require(bad[0]==400 and bad[1]==["no-store"],"malformed denied")
    session=object();binding=fence.bind(process())
    sequence=contract.SealedSequence(session,binding)
    sequence.preflight(call,session)
    stage("lease-open");opened,deadline=fence.open(binding,process())
    stage("acquire")
    try:
        sequence.acquire(call,session,opened,deadline)
    except (Exception, KeyboardInterrupt):
        stage(sequence.acquire_stage)
        bits,closed=fence.failed_pull(binding,process())
        if sequence.acquire_stage in PULL_FAILURE_PREFIXES:
            stage(failure_network_stage(sequence.acquire_stage,bits,closed))
        raise
    # No extra mutation/probe while acquired. Lost response is never
    # authorized by a subsequent cache GET; exceptions fence permanently.
    stage("lease-revoke")
    def revoke(current):
        fence.revoke(current,process())
        stage("cache-proof")
    def read_closed(current):return fence.read_closed(current,process())
    try:
        sequence.revoke_and_cache(call,session,revoke,read_closed)
    except BaseException:
        if fence.opened and not fence.explicit and not fence.failed:
            fence.failed_pull(binding,process())
        raise
    stage("run");digest=sequence.run(call,session,read_closed)
    stage("identity")
    require(type(digest) is str and re.fullmatch(r"[a-f0-9]{64}",digest) and digest!="0"*64,"object digest")
    contract.exact(call("GET",BASE),200,contract.inventory(digest,"running"))
    contract.proof(call("GET",prefix+"/proof"),digest)
    # Reacquisition must not recreate or alter the exact object. Do not send
    # a second authenticated RUN even as a negative in the positive path.
    contract.exact(call("POST",BASE+"/acquire",{"name":NAME}),503,prior.ERROR)
    contract.exact(call("POST",BASE+"/acquire",{"name":OTHER}),503,prior.ERROR)
    contract.exact(call("GET",BASE),200,contract.inventory(digest,"running"))
    stage("stop-start")
    contract.exact(call("POST",prefix+"/stop"),200,contract.lifecycle(digest,"stopped"))
    contract.exact(call("GET",BASE),200,contract.inventory(digest,"stopped"))
    contract.exact(call("GET",prefix+"/proof"),503,prior.ERROR)
    contract.proof(call("POST",prefix+"/start"),digest)
    contract.proof(call("GET",prefix+"/proof"),digest)
    contract.exact(call("POST",prefix+"/stop"),200,contract.lifecycle(digest,"stopped"))
    contract.exact(call("POST",QUIESCE),200,{"synced":True});shutdown()
    stage("reboot");boot()
    require(fence.assert_policy(False)==fence.registry,"registry after revoke")
    contract.exact(call("GET",BASE),200,contract.inventory(digest,"stopped"))
    contract.proof(call("POST",prefix+"/start"),digest)
    contract.proof(call("GET",prefix+"/proof"),digest)
    stage("retire")
    contract.exact(call("POST",prefix+"/stop"),200,contract.lifecycle(digest,"stopped"))
    contract.exact(call("DELETE",prefix),200,contract.lifecycle(digest,"deleted"))
    contract.exact(call("GET",BASE),200,[])
    contract.exact(call("POST",BASE+"/acquire",{"name":NAME}),503,prior.ERROR)
    contract.exact(call("POST",prefix+"/start"),503,prior.ERROR)
    contract.exact(call("POST",QUIESCE),200,{"synced":True});shutdown()
    stage("retired-reboot");boot()
    contract.exact(call("GET",BASE),200,[])
    contract.exact(call("POST",BASE+"/acquire",{"name":NAME}),503,prior.ERROR)
    contract.exact(call("POST",BASE+"/acquire",{"name":OTHER}),503,prior.ERROR)
    contract.exact(call("GET",BASE),200,[])
    require(fence.assert_policy(False)==fence.registry,"registry after revoke")
    contract.exact(call("POST",QUIESCE),200,{"synced":True});shutdown()
    return digest

def run_vm(temp,build,vmm,fence,contract):
    work=Path(tempfile.mkdtemp(prefix="ironcell-numeric-sealed-",dir=temp))
    disk=work/"rootfs.ext4";sock=work/"api.sock";process=None
    token=secrets.token_hex(32)
    require(re.fullmatch(r"[a-f0-9]{64}",token) and token!="0"*64,"private token")
    def call(method,path,body=None,timeout=65,auth=token):return wire(contract,method,path,auth,body,timeout)
    def boot():
        nonlocal process
        stage("boot")
        require(not sock.exists() and not sock.is_symlink(),"stale socket")
        require(health.digest(BUNDLE/"vmlinux",128<<20)[0]==build["assets"]["vmlinux"]
                and health.canonical_equal(health.vmm_pins(),vmm),"execution pin")
        cmdline=(f"console=ttyS0 root=/dev/vda rw panic=1 rootwait ironcell.port=9444 ironcell.ip={GUEST}/24 "
                 f"ironcell.gw={HOST} ironcell.token_hash="+hashlib.sha256(token.encode()).hexdigest())
        args=[str(health.BIN_DIR/"cloud-hypervisor"),"--api-socket",str(sock),"--kernel",str(BUNDLE/"vmlinux"),
              "--cmdline",cmdline,"--disk",f"path={disk},image_type=raw","--cpus","boot=1","--memory","size=512M",
              "--net",f"tap={TAP},mac={MAC}","--serial","null","--console","off"]
        process=subprocess.Popen(args,cwd=work,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL,env=health.CHILD_ENV)
        stage("health");end=time.monotonic()+60
        while time.monotonic()<end:
            require(process.poll() is None,"VMM exited")
            try:reply=call("GET",health.HEALTH_PATH,timeout=5)
            except (ConnectionRefusedError,TimeoutError,ConnectionResetError,http.client.RemoteDisconnected):time.sleep(.2);continue
            contract.exact_health(reply);return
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
        stock=BUNDLE/"rootfs.ext4"
        prepared_disk,hosts_hash=hosts_clone.prepare_hosts_clone(stock,work,
            (build["assets"]["rootfs.ext4"],stock.stat().st_size),fence.addresses)
        require(prepared_disk==disk,"fixed hosts clone")
        digest=exercise(contract,call,boot,shutdown,fence,lambda:process,token)
        stage("cleanup")
        require(health.digest(BUNDLE/"rootfs.ext4",MAX_DISK)[0]==build["assets"]["rootfs.ext4"],"source disk changed")
        return expect_checks(digest,hosts_hash,fence.seconds)
    finally:
        if process is not None:direct.paired.reap_owned(process)
        if process is None or process.poll() is not None:
            sock.unlink(missing_ok=True);shutil.rmtree(work)

def expect_checks(digest,hosts_hash,seconds):
    require(type(digest) is str and re.fullmatch(r"[a-f0-9]{64}",digest) and digest!="0"*64,"receipt digest")
    require(type(hosts_hash) is str and re.fullmatch(r"[a-f0-9]{64}",hosts_hash) and hosts_hash!="0"*64
            and type(seconds) is int and 1<=seconds<=LEASE,"fixed mapping evidence")
    return {"object_sha256":digest,"hosts_sha256":hosts_hash,"lease_seconds":seconds,
            "fresh_dns_mapping_equal":True,"guest_dns_sets_empty":True,"tls_original_and_reply_observed":True,"explicit_close_before_host_deadline":True,"source_guest_init_agent_unchanged":True,"registry_forward_observed":True,"one_acquisition_lease":True,
            "explicit_kernel_revoke_before_cache_proof":True,"same_cache_receipt":True,
            "kernel_readback_before_single_run":True,"established_marked_flow_fence_verified":True,
            "selected_init_proof":True,"same_object_restart":True,"same_object_reboot":True,"retired_reboot_denied":True,
            "generic_routes_denied":2*len(prior.ROUTES),"fresh_inventory_empty":True,"no_ports":True,
            "no_seed_or_image_injection":True,"vmm_reaped":True,"source_disk_unchanged":True,
            "no_workload_http_claim":True}

def receipt(build,vmm,checks):
    require(type(checks) is dict and health.canonical_equal(checks,expect_checks(checks.get("object_sha256"),checks.get("hosts_sha256"),checks.get("lease_seconds"))),"closed checks")
    return {"schema":1,"kind":"ironcell_numeric_echo_sealed_pinned_hosts_kvm_v1","build":build,"vmm":vmm,
            "network":{"model":"private_slirp_pinned_hosts_tls_only_timed_ipv4_sets","registry_hosts":list(HOSTS),
                       "outer_resolver":"1.1.1.1:53/tcp","guest_dns":False,"lease_max_seconds":LEASE,
                       "normal_resolver_claim":False,"causal_proof_claim":False,"host_interface_or_firewall_changes":False,
                       "slirp_reaped_after_lifecycle":True,"uplink_down_before_run":True,"no_port_forwarding":True,
                       "hostname_exclusivity_claim":False,"actual_post_revoke_vm_packet_claim":False},
            "checks":checks}

def inner():
    source,temp=hosted(os.environ);health.check_source(source)
    require(os.geteuid()==0 and os.readlink("/proc/self/ns/net")!=os.readlink("/proc/1/ns/net"),"inner namespace")
    stage("topology")
    outer_ns=prior.read_line(0,20,128).decode("ascii")
    prepared=dns_transport.decode_wire(prior.read_line(0,20,dns_transport.MAX_PIPE))
    require(type(outer_ns) is str and re.fullmatch(r"net:\[[0-9]+\]",outer_ns)
            and os.readlink("/proc/1/ns/net")==outer_ns,"outer namespace identity")
    prepare_topology()
    print("READY",flush=True)
    require(prior.read_line(0,40,8)==b"GO","parent handshake")
    stage("renderer")
    directory=Path("/tmp")/("ironcell-sealed-registry."+secrets.token_hex(4))
    directory.mkdir(mode=0o700)
    try:
        contract=load("sealed_wire","kvm-numeric-echo-sealed-wire.py")
        fence=Fence(directory,prepared,outer_ns,contract)
        build=build_evidence(os.environ,source);vmm=health.vmm_pins()
        observed=run_vm(temp,build,vmm,fence,contract)
        require(health.canonical_equal(observed,expect_checks(observed.get("object_sha256"),observed.get("hosts_sha256"),observed.get("lease_seconds"))),"closed checks")
        print(json.dumps(observed,sort_keys=True,separators=(",",":")),flush=True)
    finally:
        directories=[directory]
        if "fence" in locals() and fence.refresh_dir is not None:directories.append(fence.refresh_dir)
        for owned in directories:
            for entry in owned.iterdir():
                require(entry.name in set(RENDERER_FILES)|{"addresses.json","lease.json"} and entry.is_file()
                        and not entry.is_symlink(),"owned renderer cleanup")
                entry.unlink()
            owned.rmdir()

def outer(build,vmm):
    require(os.geteuid()==0 and Path("/dev/kvm").is_char_device() and Path("/dev/net/tun").is_char_device()
            and not Path("/var/lib/ironcell").exists() and not Path("/var/lib/ironcell").is_symlink(),"disposable runner")
    outer_ns=os.readlink("/proc/self/ns/net")
    require(outer_ns==os.readlink("/proc/1/ns/net"),"outer initial runner namespace")
    stage("dns-allowlist");prepared,raw_prepared=dns_transport.query_receipt()
    env={**health.CHILD_ENV,**{key:os.environ[key] for key in CI_KEYS}}
    help_text=direct.run(["slirp4netns","--help"],timeout=5,limit=32768,env=health.CHILD_ENV)
    require(all(x in help_text for x in (b"--disable-host-loopback",b"--disable-dns",b"--ready-fd",b"--exit-fd",b"--enable-sandbox",b"--enable-seccomp")),"required slirp flags")
    stage("namespace")
    child=slirp=None;ready_r=ready_w=exit_r=exit_w=None
    try:
        child=subprocess.Popen(["unshare","--net","--",sys.executable,"-B",str(Path(__file__).resolve()),"--inner"],
             stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=env,cwd=ROOT,start_new_session=True)
        child.stdin.write(outer_ns.encode("ascii")+b"\n"+raw_prepared+b"\n");child.stdin.flush()
        message=prior.read_line(child.stdout.fileno(),35,128)
        if message.startswith(b"FAIL "):
            name=message[5:].decode("ascii");require(name in STAGES,"inner failure");stage(name);raise ValueError("inner failure")
        require(message==b"READY" and child.poll() is None,"namespace readiness")
        require(os.readlink(f"/proc/{child.pid}/ns/net")!=outer_ns and os.getpgid(child.pid)==child.pid,"owned private namespace")
        ready_r,ready_w=os.pipe();exit_r,exit_w=os.pipe()
        slirp=subprocess.Popen(["slirp4netns","--configure","--disable-host-loopback","--disable-dns","--enable-sandbox","--enable-seccomp",
                               "--ready-fd",str(ready_w),"--exit-fd",str(exit_r),str(child.pid),UPLINK],
                               stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=health.CHILD_ENV,
                               pass_fds=(ready_w,exit_r))
        os.close(ready_w);ready_w=None;os.close(exit_r);exit_r=None
        readable,_,_=select.select([ready_r],[],[],20)
        require(readable and os.read(ready_r,1)==b"1" and slirp.poll() is None and child.poll() is None,"slirp readiness")
        child.stdin.write(b"GO\n");child.stdin.flush()
        stage("outer-result-read")
        message=prior.read_line(child.stdout.fileno(),1000,128)
        if message.startswith(b"FAIL "):
            name=message[5:].decode("ascii");require(name in STAGES,"inner failure");stage(name);raise ValueError("inner failure")
        require(message==b"RESOLVE" and child.poll() is None and slirp.poll() is None,"refresh handshake")
        stage("dns-refresh")
        refreshed,raw_refreshed=dns_transport.query_receipt()
        require(prepared.addresses()==refreshed.addresses(),"mapping drift")
        child.stdin.write(raw_refreshed+b"\n");child.stdin.flush();child.stdin.close()
        stage("outer-result-read")
        message=prior.read_line(child.stdout.fileno(),1000,4096)
        if message.startswith(b"FAIL "):
            name=message[5:].decode("ascii");require(name in STAGES,"inner failure");stage(name);raise ValueError("inner failure")
        stage("outer-result-decode")
        observed=health.decode(message)
        require(type(observed) is dict and health.canonical_equal(observed,expect_checks(observed.get("object_sha256"),observed.get("hosts_sha256"),observed.get("lease_seconds"))),"inner status")
        stage("outer-child-exit")
        require(child.wait(timeout=10)==0,"inner status")
        stage("outer-slirp-exit")
        require(slirp.poll() is None,"slirp unexpected exit")
        os.close(exit_w);exit_w=None
        require(slirp.wait(timeout=10)==0,"slirp shutdown")
        return observed
    finally:
        if exit_w is not None:os.close(exit_w)
        for fd in (ready_r,ready_w,exit_r):
            if fd is not None:os.close(fd)
        try:prior.owned_reap(child,group=True)
        finally:
            try:prior.owned_reap(slirp)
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
            verify_bundle(build,source)
            require(not SIDECAR.exists() and not SIDECAR.is_symlink(),"fresh receipt directory")
            SIDECAR.mkdir(mode=0o700);prior.write_receipt(SIDECAR/BUILD,build)
            print("Verified bounded numeric Echo sealed pinned-hosts runtime build receipt");return
        health.private_dir(SIDECAR)
        require(health.canonical_equal(health.decode(health.bounded(SIDECAR/BUILD,4096)),build),"same-run build receipt")
        stage("vmm-pins");vmm=health.vmm_pins()
        if sys.argv[1:]==["--verify-receipt"]:
            stage("receipt");observed=health.decode(health.bounded(SIDECAR/OUTPUT,4096))
            require(type(observed) is dict and health.canonical_equal(observed,receipt(build,vmm,observed.get("checks"))),"receipt mismatch")
            print("Verified bounded numeric Echo sealed pinned-hosts KVM receipt");return
        stage("bundle");verify_bundle(build,source)
        require(not (SIDECAR/OUTPUT).exists() and not (SIDECAR/OUTPUT).is_symlink(),"stale result")
        observed=outer(build,vmm)
        stage("receipt");prior.write_receipt(SIDECAR/OUTPUT,receipt(build,vmm,observed))
    except (Exception,KeyboardInterrupt):
        print("Numeric Echo sealed pinned-hosts KVM acceptance failed at "+STAGE)
        raise SystemExit(1) from None
    print("Numeric Echo sealed pinned-hosts KVM acceptance completed")
if __name__=="__main__":main()

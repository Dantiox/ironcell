#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Held read-only collector contracts using injected bounded adapters only.

No subprocess, os proc access, network operation, VM or executable entry.
The future runner must establish actual fd/namespace ownership and enforce
timeout and output bounds while collecting, not only after return.
"""
import importlib.util
import json
from pathlib import Path
import re
import time

S=importlib.util.spec_from_file_location("memos_observe",Path(__file__).with_name("kvm-memos-runtime-observe.py"))
M=importlib.util.module_from_spec(S);S.loader.exec_module(M)
D=M.D;need=D.need
TABLE="ic_app_probe"
# Fixed read-only commands in the independently owned namespace. Never
# expose a generic command interface or inspect initial host firewall state.
COMMANDS={
    "links":("/usr/sbin/ip","-j","-details","link","show"),
    "addresses":("/usr/sbin/ip","-j","addr","show"),
    "route4":("/usr/sbin/ip","-4","-j","route","show","table","all"),
    "route6":("/usr/sbin/ip","-6","-j","route","show","table","all"),
    "policy4":("/usr/sbin/ip","-4","-j","rule","show"),
    "policy6":("/usr/sbin/ip","-6","-j","rule","show"),
    "tables":("/usr/sbin/nft","-j","list","tables"),
    "guard":("/usr/sbin/nft","-j","list","table","netdev",TABLE),
}
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C","LANG":"C"}
COMMAND_MAX=65536
COMMAND_SECONDS=3
SAMPLE_SECONDS=15


def nft_objects(raw,*,diagnostic=D.no_diagnostic):
    diagnostic("binding-nft-guard-json")
    need(type(raw) is bytes and 0<len(raw)<=COMMAND_MAX)
    value=json.loads(raw.decode("utf-8","strict"),object_pairs_hook=D.unique,parse_constant=lambda _:need(False))
    need(type(value) is dict and set(value)=={"nftables"})
    rows=value["nftables"]
    need(type(rows) is list and 1<=len(rows)<=16 and all(type(x) is dict and len(x)==1 for x in rows))
    diagnostic("binding-nft-guard-meta")
    meta=rows[0].get("metainfo")
    need(type(meta) is dict and set(meta)=={"version","release_name","json_schema_version"}
         and meta["version"]=="1.0.9" and type(meta["json_schema_version"]) is int and meta["json_schema_version"]==1
         and type(meta["release_name"]) is str and 0<len(meta["release_name"])<=64)
    return rows[1:]


def table_identity(raw):
    rows=nft_objects(raw)
    need(len(rows)==1 and set(rows[0])=={"table"})
    t=rows[0]["table"]
    need(type(t) is dict and set(t)=={"family","name","handle"} and t["family"]=="netdev"
         and t["name"]==TABLE and D.integer(t["handle"]))
    return t["handle"]


def match(proto,field,value,op="=="):
    return {"match":{"op":op,"left":{"payload":{"protocol":proto,"field":field}},"right":value}}


def guard_rules():
    """Exact intended four-rule projection, no semantic broadening.

    nftables 1.0.9 removes the redundant EtherType dependency when listing
    the later ARP protocol payload match (netlink_delinearize.c and payload.c,
    see https://www.netfilter.org/projects/nftables/files/nftables-1.0.9.tar.xz).
    Kernel guard creation is unchanged; require the exact canonical listing,
    not a normalization or alternative expression list.
    """
    mac=match("ether","saddr",D.MAC)
    return [
        [mac,match("arp","saddr ip",D.GUEST),match("arp","daddr ip",D.HOST),{"accept":None}],
        [mac,match("ip","saddr",D.GUEST),match("ip","daddr",D.HOST),{"accept":None}],
        [match("ether","type","ip"),{"counter":"denied"},{"drop":None}],
        [match("ip6","daddr",{"prefix":{"addr":"fe80::","len":10}},"!="),
         match("ip6","daddr",{"prefix":{"addr":"ff02::","len":16}},"!="),
         {"counter":"denied"},{"drop":None}],
    ]


def explain_guard_mismatch(rules,expected,diagnostic):
    """Closed failure-only categories; no raw values, reads, or acceptance changes."""
    diagnostic("binding-nft-guard-expression")
    for i,(actual,wanted) in enumerate(zip(rules,expected)):
        if json.dumps(actual,sort_keys=True,separators=(",",":"))==json.dumps(wanted,sort_keys=True,separators=(",",":")):
            continue
        if type(actual) is not list or len(actual)!=len(wanted):
            match i:
                case 0:diagnostic("binding-nft-guard-rule-1-count")
                case 1:diagnostic("binding-nft-guard-rule-2-count")
                case 2:diagnostic("binding-nft-guard-rule-3-count")
                case 3:diagnostic("binding-nft-guard-rule-4-count")
            return
        for j,(value,expression) in enumerate(zip(actual,wanted)):
            if json.dumps(value,sort_keys=True,separators=(",",":"))!=json.dumps(expression,sort_keys=True,separators=(",",":")):
                match i,j:
                    case (0,0):diagnostic("binding-nft-guard-rule-1-expr-1")
                    case (0,1):diagnostic("binding-nft-guard-rule-1-expr-2")
                    case (0,2):diagnostic("binding-nft-guard-rule-1-expr-3")
                    case (0,3):diagnostic("binding-nft-guard-rule-1-expr-4")
                    case (1,0):diagnostic("binding-nft-guard-rule-2-expr-1")
                    case (1,1):diagnostic("binding-nft-guard-rule-2-expr-2")
                    case (1,2):diagnostic("binding-nft-guard-rule-2-expr-3")
                    case (1,3):diagnostic("binding-nft-guard-rule-2-expr-4")
                    case (2,0):diagnostic("binding-nft-guard-rule-3-expr-1")
                    case (2,1):diagnostic("binding-nft-guard-rule-3-expr-2")
                    case (2,2):diagnostic("binding-nft-guard-rule-3-expr-3")
                    case (3,0):diagnostic("binding-nft-guard-rule-4-expr-1")
                    case (3,1):diagnostic("binding-nft-guard-rule-4-expr-2")
                    case (3,2):diagnostic("binding-nft-guard-rule-4-expr-3")
                    case (3,3):diagnostic("binding-nft-guard-rule-4-expr-4")
                return
        return

def exact_guard(raw,table_handle,*,diagnostic=D.no_diagnostic):
    rows=nft_objects(raw,diagnostic=diagnostic)
    diagnostic("binding-nft-guard-rows")
    need(len(rows)==7 and [next(iter(x)) for x in rows].count("rule")==4)
    seen=set();rules=[];handles=[]
    for row in rows:
        kind,value=next(iter(row.items()))
        diagnostic("binding-nft-guard-row-shape")
        need(type(value) is dict and D.integer(value.get("handle")) and value.get("family")=="netdev")
        if kind=="table":
            diagnostic("binding-nft-guard-table")
            need(kind not in seen and value=={"family":"netdev","name":TABLE,"handle":table_handle})
        else:
            need(value.get("table")==TABLE)
            if kind=="chain":
                diagnostic("binding-nft-guard-chain")
                need(kind not in seen and set(value)=={"family","table","name","handle","type","hook","prio","dev","policy"}
                     and value["name"]=="ingress" and value["type"]=="filter" and value["hook"]=="ingress"
                     and type(value["prio"]) is int and value["prio"]==0 and value["dev"]==D.TAP and value["policy"]=="drop")
            elif kind=="counter":
                diagnostic("binding-nft-guard-counter-shape")
                need(kind not in seen and set(value)=={"family","table","name","handle","packets","bytes"}
                     and value["name"]=="denied" and type(value["packets"]) is int)
                diagnostic("binding-nft-guard-counter-nonzero");need(value["packets"]==0)
                diagnostic("binding-nft-guard-counter-shape");need(type(value["bytes"]) is int)
                diagnostic("binding-nft-guard-counter-nonzero");need(value["bytes"]==0)
            elif kind=="rule":
                diagnostic("binding-nft-guard-rule-shape")
                need(set(value)=={"family","table","chain","handle","expr"} and value["chain"]=="ingress")
                rules.append(value["expr"]);handles.append(value["handle"])
            else:
                need(False)
        seen.add(kind)
    diagnostic("binding-nft-guard-inventory")
    need(seen=={"table","chain","counter","rule"} and len(handles)==len(set(handles)))
    # compare JSON bytes to avoid Python bool/int equality accepting a
    # differently typed nested match value.
    actual_json=json.dumps(rules,sort_keys=True,separators=(",",":"))
    expected=guard_rules()
    expected_json=json.dumps(expected,sort_keys=True,separators=(",",":"))
    if actual_json!=expected_json:
        explain_guard_mismatch(rules,expected,diagnostic)
    need(actual_json==expected_json)
    return True


def collect_network(*,outer,current,read_command,read_forward,clock=time.monotonic,diagnostic=D.no_diagnostic):
    """Private adapter seam. Recheck actual namespace before/after each read.

    read_command receives exactly a tuple of fixed argv, timeout, stdout cap,
    fixed env and must enforce them while running. The tests use no commands.
    """
    diagnostic("binding-namespace")
    need(D.namespace(outer))
    initial=current();need(type(initial) is tuple and len(initial)==2 and D.namespace(initial[0])
                           and initial[0]!=outer and initial[1]==outer)
    start=clock();end=start+SAMPLE_SECONDS
    def read(key):
        need(current()==initial)
        remaining=end-clock();need(remaining>0)
        result=read_command(COMMANDS[key],min(COMMAND_SECONDS,remaining),COMMAND_MAX,dict(ENV))
        need(type(result) is tuple and len(result)==2 and type(result[0]) is int and result[0]==0
             and type(result[1]) is bytes and 0<len(result[1])<=COMMAND_MAX and clock()<end and current()==initial)
        return result[1]
    diagnostic("binding-net-links")
    observed_links=M.links(read("links"))
    diagnostic("binding-net-addresses")
    addr=M.addresses(read("addresses"),observed_links)
    diagnostic("binding-net-route4")
    r4=M.routes4(read("route4"),observed_links)
    diagnostic("binding-net-route6")
    need(M.load_rows(read("route6"))==[])
    diagnostic("binding-net-policy")
    M.default_policy_rules(read("policy4"),read("policy6"))
    diagnostic("binding-nft-table")
    table=table_identity(read("tables"))
    diagnostic("binding-nft-guard")
    diagnostic("binding-nft-guard-read")
    guard=exact_guard(read("guard"),table,diagnostic=diagnostic)
    # Sysctls can be read only through fixed adapter labels. No writes.
    def read_sysctl(label):
        need(current()==initial)
        remaining=end-clock();need(remaining>0)
        raw=read_forward(label,min(COMMAND_SECONDS,remaining),16)
        need(current()==initial and clock()<end)
        return M.forwarding(raw)
    diagnostic("binding-net-forward4")
    forward4=read_sysctl("ipv4")
    diagnostic("binding-net-forward6")
    forward6=read_sysctl("ipv6")
    diagnostic("binding-network-contract")
    need(current()==initial and clock()<end)
    return D.check_network({"namespace":initial[0],"pid1_namespace":initial[1],"links":observed_links,
         "addresses":addr,"routes4":r4,"routes6":[],"forward4":forward4,"forward6":forward6,
         "nft_exact":guard,"denied":0},outer)


def pidfd_identity(raw,pid):
    text=M.ascii_text(raw,4096)
    pairs={}
    for line in text.splitlines():
        p=re.fullmatch(r"([A-Za-z_]+):\t(.*)",line)
        need(p is not None and p[1] not in pairs);pairs[p[1]]=p[2]
    # v6.8 pidfd_show_fdinfo. Driver uses unshare --net only (same pidns).
    need(set(pairs)=={"pos","flags","mnt_id","ino","Pid","NSpid"}
         and pairs["Pid"]==str(pid) and pairs["NSpid"]==str(pid))
    need(re.fullmatch(r"[0-9]+",pairs["pos"]) and re.fullmatch(r"[0-7]+",pairs["flags"])
         and re.fullmatch(r"[0-9]+",pairs["mnt_id"]) and re.fullmatch(r"[1-9][0-9]*",pairs["ino"]))
    return int(pairs["ino"])


def process_anchor(sample,pid):
    """Adapter reads held pidfd info, nonblocking poll, procdir stat/ns/stat."""
    need(type(sample) is dict and set(sample)=={"pidfd_raw","pidfd_live","procdir","stat","namespace"}
         and sample["pidfd_live"] is True and D.identity(sample["procdir"]) and D.namespace(sample["namespace"]))
    return (pidfd_identity(sample["pidfd_raw"],pid),sample["procdir"],
            D.process_start(sample["stat"],pid),sample["namespace"])


def collect_process(*,pid,network,expected_argv,clone_id,exe_id,anchor,inspect,clock=time.monotonic,diagnostic=D.no_diagnostic):
    """Before/after held-pidfd process identity, no actual proc or socket open.

    The future private inspect adapter must use the held procdir FD and
    readlink/stat/FD enumeration with these exact expected immutable paths.
    It cannot accept arbitrary process IDs from a public caller.
    """
    diagnostic("binding-process-before")
    need(D.integer(pid))
    start=clock();before=process_anchor(anchor(),pid)
    need(before[3]==network[0] and clock()-start<5)
    sample=inspect()
    diagnostic("binding-process-contract")
    need(type(sample) is dict and set(sample)=={"argv","exe","clone","socket_path","socket_owner","socket_mode",
                                               "unix_raw","fds"})
    diagnostic("binding-unix-listener")
    inode=M.unix_listener(sample["unix_raw"],expected_argv[2])
    disk,socket,tap=M.owned_fds(sample["fds"],clone_id,inode,diagnostic=diagnostic)
    diagnostic("binding-process-contract")
    observed={"pid":pid,"start_ticks":before[2],"pidfd_live":True,"namespace":before[3],"tap_index":network[1],
              "argv":sample["argv"],"exe":sample["exe"],"clone":sample["clone"],"clone_fd":disk,
              "socket_path":sample["socket_path"],"socket_owner":sample["socket_owner"],"socket_mode":sample["socket_mode"],
              "socket_table_inode":inode,"socket_fd_inode":socket,"tap_fd_iff":tap}
    result=D.check_process(observed,network,expected_argv,clone_id,exe_id)
    diagnostic("binding-process-after")
    need(process_anchor(anchor(),pid)==before and clock()-start<5)
    return result

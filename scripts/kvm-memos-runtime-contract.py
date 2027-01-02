#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Inert hosted Memos runtime contract; no executable network or VM entry.

A future reviewed driver must collect the actual observations specified here
inside its owned namespace, using bounded commands and pinned process FDs.
This module does not claim that a supplied observation is a kernel proof.
"""
import hashlib
import json
from pathlib import Path
import re
import stat

HOST = "192.0.2.1"
GUEST = "192.0.2.2"
TAP = "icapp0"
MAC = "02:00:00:00:00:42"
HEALTH = "/guest/v1/health"
POST = "/guest/v1/kvm/memos-object-binding"
FIXTURE = "memos_object_binding_fixture_v1"
DESCRIPTOR = "1211fb8f5734e8160edb7f6ec25ce5a68e40cf0e58ff01afa9fc8b83a7d4b281"
MANIFEST = "sha256:5466b9cc0b652b7f93bba3a3e5f4d77fd8552420c6e98ea07508a04d4bcef86a"
CONFIG = "sha256:a950c1e80f4f9df9baf7f65a21590b076bab594045b588e2b92aea8e155a3eb3"
FLAGS = ("offline_content_verified", "exact_single_object", "owner_volume_verified",
         "guest_port_verified", "selected_init_verified")
MAX_HTTP = 4096
POST_TIMEOUT = 380
HEALTH_TIMEOUT = 5


def need(ok):
    if not ok:
        raise ValueError("fixed Memos runtime contract rejected")


def no_diagnostic(_label):
    """Default: preserve the caller's lifecycle stage."""


def sha(s, n=64):
    return type(s) is str and re.fullmatch(r"[a-f0-9]{%d}" % n, s) is not None and s != "0"*n


def integer(x):
    return type(x) is int and 0 < x < 1<<63


def namespace(s):
    return type(s) is str and re.fullmatch(r"net:\[[1-9][0-9]{0,19}\]",s) is not None


def identity(value):
    return type(value) is tuple and len(value)==2 and all(integer(x) for x in value)


def fixed_argv(root, work, source, run_id, generation, token_sha):
    """Same pinned CH stock boot contract; deliberately no guest gateway."""
    need(type(root) is Path or isinstance(root,Path))
    need(type(work) is Path or isinstance(work,Path))
    need(root.is_absolute() and work.is_absolute() and root!=work)
    need(all(re.fullmatch(r"[A-Za-z0-9_./-]+",str(p)) and ".." not in p.parts for p in (root,work)))
    need(sha(source,40) and type(run_id) is str and re.fullmatch(r"[1-9][0-9]{0,19}",run_id))
    need(work.name=="ironcell-memos-object-binding-"+run_id and sha(generation) and sha(token_sha))
    cmdline=(f"console=ttyS0 root=/dev/vda rw panic=1 rootwait ironcell.port=9444 "
             f"ironcell.ip={GUEST}/30 ironcell.memos_source={source} ironcell.memos_run_id={run_id} "
             f"ironcell.memos_run_attempt=1 ironcell.memos_generation_hash={generation} ironcell.token_hash={token_sha}")
    return (str(root/"dist/bin/cloud-hypervisor"),"--api-socket",str(work/"api.sock"),
            "--kernel",str(root/"dist/guest/vmlinux"),"--cmdline",cmdline,
            "--disk",f"path={work/'rootfs.ext4'},image_type=raw","--cpus","boot=1",
            "--memory","size=512M","--net",f"tap={TAP},mac={MAC}","--serial","null","--console","off")


def unique(pairs):
    out={}
    for k,v in pairs:
        need(k not in out)
        out[k]=v
    return out


def decode(raw):
    need(type(raw) is bytes and 0<len(raw)<=MAX_HTTP and not raw.startswith(b"\xef\xbb\xbf"))
    result=json.loads(raw.decode("utf-8","strict"),object_pairs_hook=unique,
                      parse_constant=lambda _: need(False))
    need(type(result) is dict)
    return result


def exact_reply(reply, status):
    # Future transport also enforces exact HTTP/1.1 framing, single canonical
    # length or bounded chunked body, application/json, one no-store header.
    need(type(reply) is tuple and len(reply)==3 and type(reply[0]) is int and reply[0]==status
         and reply[1]==["no-store"])
    return decode(reply[2])


def health_reply(reply,generation):
    d=exact_reply(reply,200)
    need(type(d.get("version")) is int and d=={"version":1,"fixture":FIXTURE,
          "generation_sha256":generation,"descriptor_sha256":DESCRIPTOR})


def proof_reply(reply,generation):
    d=exact_reply(reply,200)
    need(set(d)=={"version","fixture","generation_sha256","descriptor_sha256","manifest_digest",
        "config_digest","object_id_sha256",*FLAGS})
    need(type(d["version"]) is int and d["version"]==1 and d["fixture"]==FIXTURE
         and d["generation_sha256"]==generation and d["descriptor_sha256"]==DESCRIPTOR
         and d["manifest_digest"]==MANIFEST and d["config_digest"]==CONFIG and sha(d["object_id_sha256"])
         and all(d[key] is True for key in FLAGS))
    return d["object_id_sha256"]


def replay_reply(reply):
    need(exact_reply(reply,409)=={"error":"memos fixture unavailable"})


def check_network(obs,outer,initial=False):
    """Check normalized bounded actual observations, not command status.

    Expected future collector: exact ip -j link, addr, all route tables
    (not merely main), /proc scopes, nft full table/readback, and actual
    denied counter. The narrow normalized schema explicitly omits raw data.
    """
    need(type(obs) is dict and set(obs)=={"namespace","pid1_namespace","links","addresses",
         "routes4","routes6","forward4","forward6","nft_exact","denied"})
    need(namespace(outer) and namespace(obs["namespace"]) and obs["namespace"]!=outer
         and obs["pid1_namespace"]==outer and obs["forward4"] is False and obs["forward6"] is False)
    links=obs["links"]
    need(type(links) is dict and set(links)==({"lo"} if initial else {"lo",TAP}))
    lo=links["lo"]
    need(type(lo) is dict and set(lo)=={"index","kind","master","up"}
         and integer(lo["index"]) and lo["kind"]=="loopback" and lo["master"] is None and lo["up"] is True)
    if initial:
        need(obs["addresses"]=={} and obs["routes4"]==[] and obs["routes6"]==[]
             and obs["nft_exact"] is False and type(obs["denied"]) is int and obs["denied"]==0)
        return None
    tap=links[TAP]
    need(type(tap) is dict and set(tap)==set(lo) and integer(tap["index"]) and tap["index"]!=lo["index"]
         and tap["kind"]=="tap" and tap["master"] is None and tap["up"] is True)
    # IPv6 disabled; loopback local routes are separately validated by the
    # collector and omitted here. Never allow other routed interfaces.
    routes=obs["routes4"]
    expected_routes={("main","unicast","192.0.2.0/30",TAP,"link"),
        ("local","local","192.0.2.1",TAP,"host"),
        ("local","broadcast","192.0.2.0",TAP,"link"),
        ("local","broadcast","192.0.2.3",TAP,"link")}
    need(type(routes) is list and len(routes)==4 and all(type(r) is tuple and len(r)==5 and all(type(x) is str for x in r) for r in routes))
    need(obs["addresses"]=={TAP:[HOST+"/30"]} and obs["routes6"]==[]
         and set(routes)==expected_routes
         and obs["nft_exact"] is True and type(obs["denied"]) is int and obs["denied"]==0)
    return (obs["namespace"],tap["index"])


def process_start(stat_text,pid):
    need(type(stat_text) is str and 0<len(stat_text)<=8192 and integer(pid))
    close=stat_text.rfind(")")
    need(stat_text.startswith(f"{pid} (") and close>len(str(pid))+2 and stat_text[close+1:close+2]==" ")
    fields=stat_text[close+2:].split()
    need(len(fields)>=20 and fields[0] not in ("Z","X","x") and re.fullmatch(r"[1-9][0-9]{0,19}",fields[19]))
    result=int(fields[19]);need(integer(result));return result


def check_process(obs,network,expected_argv,clone_id,exe_id):
    """Projected proc/pidfd observation. Caller must prove actual FD links.

    The socket tuple is pathname stat dev/inode, Unix table socket inode,
    with equality to an owned FD inode. TAP fdinfo 'iff' and exact network
    namespace/index must also be independently observed. No arbitrary socket
    or name-only FD proof is sufficient.
    """
    need(type(obs) is dict and set(obs)=={"pid","start_ticks","pidfd_live","namespace","tap_index",
         "argv","exe","clone","clone_fd","socket_path","socket_owner","socket_mode","socket_table_inode",
         "socket_fd_inode","tap_fd_iff"})
    need(integer(obs["pid"]) and integer(obs["start_ticks"]) and obs["pidfd_live"] is True
         and (obs["namespace"],obs["tap_index"])==network and type(obs["tap_index"]) is int
         and obs["argv"]==expected_argv and identity(exe_id) and obs["exe"]==exe_id
         and identity(clone_id) and obs["clone"]==clone_id and obs["clone_fd"]==clone_id
         and identity(obs["socket_path"]) and type(obs["socket_owner"]) is int and obs["socket_owner"]==0
         and type(obs["socket_mode"]) is int and stat.S_ISSOCK(obs["socket_mode"])
         and obs["socket_mode"]&0o077==0 and integer(obs["socket_table_inode"])
         and obs["socket_table_inode"]==obs["socket_fd_inode"] and obs["tap_fd_iff"]==TAP)
    return (obs["pid"],obs["start_ticks"],network,obs["socket_path"],obs["socket_fd_inode"],clone_id,exe_id)


class OneShot:
    """No actual request implementation. Callbacks are private driver seams."""
    def __init__(self,guard,generation,observe):
        need(sha(generation) and generation==guard.generation_sha256)
        self.guard=guard;self.generation=generation;self.observe=observe
        self.phase="fresh";self.binding=None
    def _checked(self):
        self.guard.recheck()
        binding=self.observe()
        need(type(binding) is tuple and len(binding)==7)
        if self.binding is None:self.binding=binding
        else:need(binding==self.binding)
    def exercise(self,call):
        need(self.phase=="fresh")
        self.phase="uncertain"
        try:
            self._checked()
            health_reply(call("GET",HEALTH,HEALTH_TIMEOUT),self.generation)
            self._checked()
            self.guard.consume_post()
            result=proof_reply(call("POST",POST,POST_TIMEOUT),self.generation)
            self._checked()
            # No retry or second proof POST; a deliberate negative after
            # confirmed success requires a future separately reviewed gate.
            self.phase="confirmed"
            return result
        except BaseException:
            self.guard.close()
            raise

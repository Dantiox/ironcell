#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Hosted seed-only CONNECT tunnel: exact public Docker hosts, no HTTP decryption."""
import ipaddress
import os
from pathlib import Path
import re
import select
import socket
import socketserver
import struct
import subprocess
import threading
import time

HOSTS=("auth.docker.io","registry-1.docker.io","production.cloudfront.docker.com")
HOST_IP="192.0.2.1"
GUEST_IP="192.0.2.2"
PORT=3128
MAX_HEADER=8192
MAX_HELLO=32768
MAX_CONNECTS=64
MAX_ACTIVE=8
MAX_BYTES=256<<20
MAX_TUNNEL=160<<20
MIN_DOWNLOAD=145716257
IDLE=20
DEADLINE=240

def require(ok,reason):
    if not ok: raise ValueError(reason)

def authority(raw):
    require(len(raw)<=MAX_HEADER and raw.endswith(b"\r\n\r\n"),"connect-framing")
    try: lines=raw[:-4].decode("ascii").split("\r\n")
    except UnicodeError as exc:raise ValueError("connect-ascii") from exc
    match=re.fullmatch(r"CONNECT ([a-z0-9.-]+):443 HTTP/1\.[01]",lines[0])
    require(match is not None and match[1] in HOSTS,"connect-authority")
    host=match[1]
    headers={}
    for line in lines[1:]:
        m=re.fullmatch(r"([A-Za-z-]+):[ \t]*([ -~]*)",line)
        require(m is not None,"connect-header")
        name=m[1].lower();value=m[2].strip()
        require(name in ("host","user-agent","proxy-connection","connection") and name not in headers,
                "connect-header-denied")
        headers[name]=value
    require(headers.get("host")==host+":443","connect-host")
    return host

def exact_read(sock,n,deadline):
    require(0<n<=MAX_HELLO,"tls-record-bound")
    data=bytearray()
    while len(data)<n:
        remaining=deadline-time.monotonic()
        require(remaining>0,"clienthello-timeout")
        sock.settimeout(min(remaining,4))
        chunk=sock.recv(n-len(data))
        require(chunk,"tls-short")
        data.extend(chunk)
    return bytes(data)

def read_connect(sock):
    data=bytearray()
    deadline=time.monotonic()+8
    while b"\r\n\r\n" not in data:
        remaining=deadline-time.monotonic()
        require(remaining>0,"connect-timeout")
        sock.settimeout(min(remaining,4))
        chunk=sock.recv(min(1024,MAX_HEADER-len(data)+1))
        require(chunk,"connect-short")
        data.extend(chunk);require(len(data)<=MAX_HEADER,"connect-size")
    # No body, extra request or pre-200 TLS bytes accepted.
    require(data.endswith(b"\r\n\r\n") and data.count(b"\r\n\r\n")==1,"connect-extra")
    return authority(bytes(data))

def tls_sni(handshake):
    require(4<=len(handshake)<=MAX_HELLO and handshake[0]==1
            and int.from_bytes(handshake[1:4],"big")==len(handshake)-4,"clienthello-framing")
    data=memoryview(handshake)[4:]
    def take(n):
        nonlocal data
        require(0<=n<=len(data),"clienthello-length")
        value=data[:n];data=data[n:];return value
    def u8():return take(1)[0]
    def u16():return int.from_bytes(take(2),"big")
    require(bytes(take(2))[0]==3,"clienthello-version")
    take(32);take(u8())
    suites=u16();require(suites>=2 and suites%2==0,"clienthello-ciphers");take(suites)
    comp=u8();require(comp>=1,"clienthello-compression");take(comp)
    extlen=u16();require(extlen==len(data),"clienthello-extensions")
    seen=set();sni=None
    while data:
        kind=u16();length=u16();payload=bytes(take(length))
        require(kind not in seen,"clienthello-duplicate-extension");seen.add(kind)
        # No encrypted ClientHello or draft variant: visible SNI must bind
        # the complete tunnel identity, not merely an ECH outer name.
        require(kind not in (0xFE0D,0xFFCE),"clienthello-ech")
        if kind==0:
            require(length>=5 and int.from_bytes(payload[:2],"big")==length-2 and payload[2]==0,
                    "clienthello-sni")
            n=int.from_bytes(payload[3:5],"big")
            require(n==length-5 and n>0,"clienthello-single-sni")
            try:sni=payload[5:].decode("ascii")
            except UnicodeError as exc:raise ValueError("clienthello-sni-ascii") from exc
    require(sni in HOSTS,"clienthello-sni-denied")
    return sni

def read_hello(sock,host):
    raw=bytearray();handshake=bytearray();need=None
    deadline=time.monotonic()+8
    while need is None or len(handshake)<need:
        remaining=deadline-time.monotonic()
        require(remaining>0,"clienthello-timeout")
        sock.settimeout(min(remaining,4))
        header=exact_read(sock,5,deadline)
        require(header[0]==22 and header[1]==3 and header[2]<=4,"tls-record-type")
        n=int.from_bytes(header[3:5],"big")
        require(0<n<=16384 and len(raw)+5+n<=MAX_HELLO,"tls-record-size")
        block=exact_read(sock,n,deadline);raw.extend(header+block);handshake.extend(block)
        if need is None and len(handshake)>=4:
            require(handshake[0]==1,"clienthello-type")
            need=4+int.from_bytes(handshake[1:4],"big")
            require(4<need<=MAX_HELLO,"clienthello-size")
    require(len(handshake)==need and tls_sni(bytes(handshake))==host,"connect-sni-mismatch")
    return bytes(raw)

def public_ipv4(text):
    try: ip=ipaddress.IPv4Address(text)
    except ipaddress.AddressValueError as exc:raise ValueError("dns-address") from exc
    require(ip.is_global and not ip.is_multicast and not ip.is_reserved and not ip.is_loopback,
            "dns-nonpublic")
    return str(ip)

def resolve_fixed():
    # Resolve each fixed name once using only the hosted outer resolver.
    # No guest DNS, no caller hostname and no re-resolution during tunnels.
    result={}
    for host in HOSTS:
        proc=subprocess.run(["/usr/bin/getent","ahostsv4",host],stdin=subprocess.DEVNULL,
                            capture_output=True,timeout=10,check=True)
        require(0<len(proc.stdout)<=8192,"dns-result-bound")
        values=[]
        for line in proc.stdout.decode("ascii").splitlines():
            fields=line.split()
            require(len(fields)>=2,"dns-result")
            ip=public_ipv4(fields[0])
            if ip not in values:values.append(ip)
        require(0<len(values)<=16,"dns-address-count")
        result[host]=tuple(values)
    return result

class Stats:
    def __init__(self):
        self.lock=threading.Lock();self.active=0;self.attempts=0;self.denied=0
        self.hosts={name:0 for name in HOSTS};self.up=0;self.down=0
    def begin(self):
        with self.lock:
            self.attempts+=1
            if self.attempts>MAX_CONNECTS or self.active>=MAX_ACTIVE:
                self.denied+=1;return False
            self.active+=1;return True
    def end(self,failed):
        with self.lock:
            self.active-=1
            if failed:self.denied+=1
    def opened(self,host):
        with self.lock:self.hosts[host]+=1
    def account(self,n,down):
        with self.lock:
            require(n>=0 and self.up+self.down+n<=MAX_BYTES,"proxy-byte-budget")
            if down:self.down+=n
            else:self.up+=n
    def evidence(self):
        with self.lock:
            return dict(active=self.active,attempts=self.attempts,denied=self.denied,
                        tunnels=dict(self.hosts),bytes_to_registry=self.up,bytes_from_registry=self.down)

def relay(left,right,stats=None):
    """Bounded two-way stream; left is guest side, right is registry side."""
    deadline=time.monotonic()+DEADLINE
    readers=[left,right];nbytes=0
    for conn in readers:conn.settimeout(5)
    while readers:
        remain=deadline-time.monotonic()
        require(remain>0,"proxy-deadline")
        ready,_,_=select.select(readers,[],[],min(IDLE,remain))
        require(ready,"proxy-idle")
        for src in ready:
            dst=right if src is left else left
            chunk=src.recv(65536)
            if not chunk:
                readers.remove(src)
                try:dst.shutdown(socket.SHUT_WR)
                except OSError:pass
                continue
            nbytes+=len(chunk)
            require(nbytes<=MAX_TUNNEL,"proxy-tunnel-budget")
            if stats is not None:stats.account(len(chunk),src is right)
            dst.sendall(chunk)

def connect_pinned(addresses):
    deadline=time.monotonic()+15
    for address in addresses:
        remaining=deadline-time.monotonic()
        if remaining<=0:break
        peer=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        peer.settimeout(min(5,remaining))
        try:
            peer.connect((public_ipv4(address),443))
            return peer
        except OSError:peer.close()
    raise ValueError("registry-connect-failed")

class QuietThreads(socketserver.ThreadingMixIn):
    daemon_threads=True
    block_on_close=False
    def handle_error(self,request,client_address):
        # Never output traffic, TLS bytes, header values or paths.
        pass

class OuterHandler(socketserver.BaseRequestHandler):
    def handle(self):
        stats=self.server.stats
        if not stats.begin():return
        failed=True
        try:
            # Only the root-owned relay from a different host network
            # namespace may connect to the private Unix socket.
            pid,uid,_=struct.unpack("3i",self.request.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            require(uid==0 and pid>1 and
                    os.stat(f"/proc/{pid}/ns/net").st_ino!=self.server.outer_netns,"proxy-peer")
            host=read_connect(self.request)
            self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            hello=read_hello(self.request,host)
            with connect_pinned(self.server.addresses[host]) as upstream:
                stats.opened(host);stats.account(len(hello),False)
                upstream.sendall(hello)
                relay(self.request,upstream,stats)
            failed=False
        except (OSError,ValueError,TimeoutError):
            pass
        finally:stats.end(failed)

class Outer(QuietThreads,socketserver.UnixStreamServer):
    def __init__(self,path,addresses):
        require(set(addresses)==set(HOSTS),"proxy-resolve-set")
        self.addresses=addresses;self.stats=Stats()
        self.outer_netns=os.stat("/proc/self/ns/net").st_ino
        p=Path(path)
        require(p.is_absolute() and not p.exists() and not p.is_symlink() and
                p.parent.stat().st_uid==0 and p.parent.stat().st_mode&0o777==0o700,"proxy-private-path")
        super().__init__(str(p),OuterHandler)
        p.chmod(0o600)

class InnerStats:
    def __init__(self):
        self.lock=threading.Lock();self.active=0;self.attempts=0;self.failures=0
    def begin(self):
        with self.lock:
            self.attempts+=1
            if self.attempts>MAX_CONNECTS or self.active>=MAX_ACTIVE:
                self.failures+=1;return False
            self.active+=1;return True
    def end(self,failed):
        with self.lock:
            self.active-=1
            if failed:self.failures+=1
    def evidence(self):
        with self.lock:return dict(active=self.active,attempts=self.attempts,failures=self.failures)

class RelayHandler(socketserver.BaseRequestHandler):
    def handle(self):
        stats=self.server.stats
        if not stats.begin():return
        failed=True
        try:
            require(self.client_address[0]==GUEST_IP,"relay-peer")
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as peer:
                peer.settimeout(5);peer.connect(self.server.proxy_path)
                relay(self.request,peer)
            failed=False
        except (OSError,ValueError,TimeoutError):
            pass
        finally:stats.end(failed)

class Inner(QuietThreads,socketserver.TCPServer):
    allow_reuse_address=False
    def __init__(self,proxy_path):
        self.proxy_path=str(proxy_path);self.stats=InnerStats()
        super().__init__((HOST_IP,PORT),RelayHandler)

def start(server):
    thread=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.1},daemon=True)
    thread.start();return thread

def stop(server,thread):
    server.shutdown();server.server_close();thread.join(timeout=3)
    require(not thread.is_alive(),"proxy-thread-still-running")

def validate_evidence(outer,inner):
    require(type(outer) is dict and set(outer)=={"active","attempts","denied","tunnels","bytes_to_registry","bytes_from_registry"}
            and type(inner) is dict and set(inner)=={"active","attempts","failures"},"seed-egress-schema")
    require(all(type(value) is int and value>=0 for key,value in outer.items() if key!="tunnels")
            and all(type(value) is int and value>=0 for value in inner.values())
            and type(outer["tunnels"]) is dict and set(outer["tunnels"])==set(HOSTS)
            and all(type(value) is int and value>0 for value in outer["tunnels"].values()),"seed-egress-values")
    require(outer["active"]==0 and inner["active"]==0 and outer["denied"]==0 and inner["failures"]==0,
            "seed-egress-denial-or-unreaped")
    require(outer["attempts"]==inner["attempts"]==sum(outer["tunnels"].values()) and
            0<outer["attempts"]<=MAX_CONNECTS,"seed-egress-incomplete")
    require(MIN_DOWNLOAD<=outer["bytes_from_registry"]<=MAX_BYTES and
            outer["bytes_from_registry"]+outer["bytes_to_registry"]<=MAX_BYTES,
            "seed-egress-byte-evidence")

def validate_handoff_egress(meta,ci,seed_sha):
    require(type(meta) is dict and set(meta)=={"schema","kind","ci","seed_sha256","allowed_hosts","proxy",
        "public_ipv4_pinned","no_uplink","direct_denied","egress_probe","rootfs_ro_marker","vmm_exit","outer","relay"},
        "seed-egress-handoff-schema")
    require(type(meta["schema"]) is int and meta["schema"]==1 and meta["kind"]=="ironcell_app_seed_egress_v1"
            and meta["ci"]==ci and meta["seed_sha256"]==seed_sha
            and re.fullmatch(r"[0-9a-f]{64}",seed_sha) is not None
            and meta["allowed_hosts"]==list(HOSTS) and meta["proxy"]=="fixed-connect-and-sni"
            and type(meta["direct_denied"]) is int and meta["direct_denied"]==0
            and all(meta[key] is True for key in ("public_ipv4_pinned","no_uplink","egress_probe","rootfs_ro_marker","vmm_exit")),
            "seed-egress-handoff-context")
    validate_evidence(meta["outer"],meta["relay"])

#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Fixed TCP/UDP continuity and guest neighbor-cache proof in disposable namespaces."""
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time

GATEWAY="10.77.0.1"
GUEST="10.77.0.10"
PORT=18100
PHASES=5


def mark(directory,name):
    (directory/name).touch(mode=0o600,exist_ok=False)


def wait_marker(directory,name,seconds=15):
    deadline=time.monotonic()+seconds
    while time.monotonic()<deadline:
        p=directory/name
        if p.is_file() and not p.is_symlink():return
        time.sleep(.02)
    raise RuntimeError("fixed bridge MAC fixture marker timed out")


def neighbor_matches(raw,expected):
    rows=json.loads(raw)
    if type(rows) is not list:
        return False
    matches=[row for row in rows if type(row) is dict and row.get("dst")==GATEWAY and row.get("dev")=="icgmac"]
    if len(matches)!=1:return False
    row=matches[0]
    state=row.get("state")
    return (row.get("lladdr")==expected and type(state) is list and bool(state)
            and all(type(value) is str and value in {"REACHABLE","STALE","DELAY","PROBE","PERMANENT"} for value in state))


def verify_neighbor(expected):
    raw=subprocess.check_output(["ip","-j","neigh","show"],timeout=3)
    if not neighbor_matches(raw,expected):
        raise RuntimeError("fixed guest gateway neighbor identity changed")


def server(signals,expected):
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
        listener.settimeout(10);listener.bind((GUEST,PORT));listener.listen(1)
        udp.settimeout(10);udp.bind((GUEST,PORT))
        mark(signals,"listening")
        tcp,peer=listener.accept()
        with tcp:
            if peer[0]!=GATEWAY:raise RuntimeError("fixed TCP peer identity mismatch")
            tcp.settimeout(10)
            udp_peer=None
            for phase in range(PHASES):
                payload=bytes((phase+1,))
                if tcp.recv(1)!=payload:raise RuntimeError("fixed TCP continuity failed")
                tcp.sendall(payload)
                value,peer=udp.recvfrom(4)
                if value!=payload or peer[0]!=GATEWAY or (udp_peer is not None and peer!=udp_peer):
                    raise RuntimeError("fixed UDP continuity failed")
                udp_peer=peer
                udp.sendto(value,peer)
                verify_neighbor(expected)
                mark(signals,f"guest-{phase}")


def client(signals,_expected):
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as tcp, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
        tcp.settimeout(5);tcp.bind((GATEWAY,0));tcp.connect((GUEST,PORT))
        udp.settimeout(5);udp.bind((GATEWAY,0));udp.connect((GUEST,PORT))
        for phase in range(PHASES):
            if phase:wait_marker(signals,f"go-{phase}")
            payload=bytes((phase+1,))
            tcp.sendall(payload)
            if tcp.recv(1)!=payload:raise RuntimeError("fixed TCP continuity failed")
            udp.send(payload)
            if udp.recv(4)!=payload:raise RuntimeError("fixed UDP continuity failed")
            wait_marker(signals,f"guest-{phase}")
            mark(signals,f"ack-{phase}")


def main():
    outer=os.environ.get("IRONCELL_OUTER_NETNS","")
    if not outer or os.readlink("/proc/self/ns/net")==outer or os.geteuid()!=0:
        raise RuntimeError("requires explicit disposable test namespace")
    if len(sys.argv)!=4 or sys.argv[1] not in ("server","client"):
        raise RuntimeError("invalid bridge MAC fixture mode")
    path=Path(sys.argv[2]);expected=sys.argv[3]
    if not path.is_dir() or path.is_symlink() or not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}",expected):
        raise RuntimeError("invalid fixed bridge MAC fixture inputs")
    (server if sys.argv[1]=="server" else client)(path,expected)


if __name__=="__main__":main()

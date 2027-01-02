#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Held bounded read-only proc/network parser subset; no executable driver."""
import importlib.util
import json
from pathlib import Path
import re
import stat

SPEC=importlib.util.spec_from_file_location("memos_contract",Path(__file__).with_name("kvm-memos-runtime-contract.py"))
D=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(D)
need=D.need
MAX_PROC=128*1024
MAX_FDS=256


def ascii_text(raw,limit=MAX_PROC):
    need(type(raw) is bytes and 0<len(raw)<=limit and raw.endswith(b"\n") and b"\x00" not in raw)
    return raw.decode("ascii","strict")


def fdinfo_iff(raw):
    """Linux v6.8 tun_chr_show_fdinfo exports exactly iff:\t<ifname>."""
    lines=ascii_text(raw,4096).splitlines()
    fields={}
    for line in lines:
        match=re.fullmatch(r"([a-z_]+):\t([^\r\n]*)",line)
        need(match is not None and match[1] not in fields)
        fields[match[1]]=match[2]
    need(set(fields)=={"pos","flags","mnt_id","ino","iff"})
    need(re.fullmatch(r"[0-9]+",fields["pos"]) and re.fullmatch(r"[0-7]+",fields["flags"])
         and re.fullmatch(r"[1-9][0-9]*",fields["mnt_id"]) and re.fullmatch(r"[1-9][0-9]*",fields["ino"])
         and fields["iff"]==D.TAP)
    return D.TAP


def unix_listener(raw,path):
    """Linux v6.8 unix_seq_show; match the namespace-wide listener, not FD owner."""
    need(type(path) is str and path.startswith("/") and path.endswith("/api.sock")
         and re.fullmatch(r"[A-Za-z0-9_./-]+",path) and len(path.encode())<108)
    lines=ascii_text(raw).splitlines()
    need(lines[0].split()==["Num","RefCount","Protocol","Flags","Type","St","Inode","Path"])
    matched=[]
    for line in lines[1:]:
        cols=line.split(None,7)
        need(len(cols) in (7,8) and re.fullmatch(r"[0-9a-fA-F]+:",cols[0]) and all(
             re.fullmatch(r"[0-9a-fA-F]{8}",word) for word in cols[1:4])
             and re.fullmatch(r"[0-9a-fA-F]{4}",cols[4]) and re.fullmatch(r"[0-9a-fA-F]{2}",cols[5])
             and re.fullmatch(r"[0-9]{1,20}",cols[6]))
        if len(cols)==8 and cols[7]==path:
            # Listening stream only. Connected accepted sockets can share
            # pathname but never count as listener or ownership evidence.
            if cols[2:6]==["00000000","00010000","0001","01"]:
                inode=int(cols[6]);need(D.integer(inode));matched.append(inode)
            else:
                need(cols[2:6]==["00000000","00000000","0001","03"])
    need(len(matched)==1)
    return matched[0]


def owned_fds(entries,clone_identity,socket_inode,*,diagnostic=D.no_diagnostic):
    """Project actual readlink/stat/fdinfo from bounded one-process FD inventory.

    entries are internal observed tuples (fd, target, mode, dev, ino, rdev,
    fdinfo bytes or None). No claim that a fixture value is kernel evidence.
    Require all numeric FD names exactly once, actual regular disk ID, actual
    /dev/net/tun char device 10:200 and iff, and socket FD matching kernel
    listener inode (not socket pathname inode). Linux CH can clone TAP FDs,
    so multiple same fixed TAP handles are safe; any other TAP is denied.
    """
    diagnostic("binding-owned-fds")
    need(type(entries) is list and 0<len(entries)<=MAX_FDS and D.identity(clone_identity) and D.integer(socket_inode))
    seen=set();disks=0;socks=0;taps=0
    for row in entries:
        diagnostic("binding-owned-fds")
        need(type(row) is tuple and len(row)==7)
        fd,target,mode,dev,ino,rdev,info=row
        need(type(fd) is int and 0<=fd<1<<20 and fd not in seen and type(target) is str
             and 0<len(target)<=4096 and type(mode) is int and D.integer(ino)
             and type(dev) is int and dev>=0 and type(rdev) is tuple and len(rdev)==2)
        seen.add(fd)
        if (dev,ino)==clone_identity:
            diagnostic("binding-owned-disk")
            need(stat.S_ISREG(mode) and not target.endswith(" (deleted)"));disks+=1
        if target==f"socket:[{socket_inode}]":
            diagnostic("binding-owned-socket")
            need(stat.S_ISSOCK(mode) and ino==socket_inode);socks+=1
        if target=="/dev/net/tun" or rdev==(10,200):
            diagnostic("binding-owned-tap")
            need(stat.S_ISCHR(mode) and target=="/dev/net/tun" and rdev==(10,200))
            need(fdinfo_iff(info)==D.TAP);taps+=1
    diagnostic("binding-owned-disk");need(disks>0)
    diagnostic("binding-owned-socket");need(socks>0)
    diagnostic("binding-owned-tap");need(taps>0)
    return clone_identity,socket_inode,D.TAP


def load_rows(raw):
    need(type(raw) is bytes and 0<len(raw)<=65536)
    rows=json.loads(raw.decode("utf-8","strict"),object_pairs_hook=D.unique,
                    parse_constant=lambda _:need(False))
    need(type(rows) is list and len(rows)<=256 and all(type(row) is dict for row in rows))
    return rows


def links(raw):
    out={}
    for row in load_rows(raw):
        name=row.get("ifname");idx=row.get("ifindex");flags=row.get("flags")
        need(name in ("lo",D.TAP) and name not in out and D.integer(idx)
             and type(flags) is list and all(type(x) is str for x in flags) and len(set(flags))==len(flags)
             and "UP" in flags and "master" not in row)
        if name=="lo":
            need(row.get("link_type")=="loopback" and "LOOPBACK" in flags);kind="loopback"
        else:
            need(row.get("link_type")=="ether" and row.get("linkinfo",{}).get("info_kind")=="tun"
                 and row["linkinfo"].get("info_data",{}).get("type")=="tap");kind="tap"
        out[name]={"index":idx,"kind":kind,"master":None,"up":True}
    need(set(out) in ({"lo"},{"lo",D.TAP}) and len({r["index"] for r in out.values()})==len(out))
    return out


def addresses(raw,observed_links):
    out={};seen=set()
    for row in load_rows(raw):
        name=row.get("ifname")
        need(name in observed_links and name not in seen and row.get("ifindex")==observed_links[name]["index"])
        seen.add(name)
        addrs=row.get("addr_info")
        need(type(addrs) is list)
        if name=="lo":
            need(len(addrs)==1 and addrs[0].get("family")=="inet" and addrs[0].get("local")=="127.0.0.1"
                 and addrs[0].get("prefixlen")==8 and addrs[0].get("scope")=="host")
        else:
            need(len(addrs)==1 and addrs[0].get("family")=="inet" and addrs[0].get("local")==D.HOST
                 and addrs[0].get("prefixlen")==30 and addrs[0].get("scope")=="global")
            out[name]=[D.HOST+"/30"]
    need(seen==set(observed_links))
    return out


def routes4(raw,observed_links):
    """Strict all-table rows. Don't discard unknown policy/table or devices."""
    seen=set();out=[]
    for r in load_rows(raw):
        need(set(r)<={"dst","dev","type","table","protocol","scope","prefsrc","flags"}
             and r.get("dev") in observed_links and r.get("protocol")=="kernel" and r.get("flags")==[])
        dst=r.get("dst");dev=r["dev"];table=r.get("table","main");kind=r.get("type","unicast");scope=r.get("scope")
        need(all(type(v) is str for v in (dst,dev,table,kind,scope)))
        entry=(table,kind,dst,dev,scope);need(entry not in seen);seen.add(entry)
        if dev=="lo":
            need(r.get("prefsrc")=="127.0.0.1" and entry in {
                ("local","local","127.0.0.0/8","lo","host"),("local","local","127.0.0.1","lo","host"),
                ("local","broadcast","127.255.255.255","lo","link")})
        else:
            need(r.get("prefsrc")==D.HOST)
            out.append(entry)
    need({x for x in seen if x[3]=="lo"}=={
        ("local","local","127.0.0.0/8","lo","host"),("local","local","127.0.0.1","lo","host"),
        ("local","broadcast","127.255.255.255","lo","link")})
    return out


def default_policy_rules(raw4,raw6):
    """Only stock routing policy rules, no custom route lookup/redirect."""
    expected4=[{"priority":0,"src":"all","table":"local"},{"priority":32766,"src":"all","table":"main"},
               {"priority":32767,"src":"all","table":"default"}]
    expected6=expected4[:2]
    need(load_rows(raw4)==expected4 and load_rows(raw6)==expected6)


def forwarding(raw):
    need(type(raw) is bytes and raw==b"0\n")
    return False

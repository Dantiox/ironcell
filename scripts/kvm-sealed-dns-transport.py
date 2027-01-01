#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Held fixed TCP DNS transport and private receipt codec for disposable KVM.

No DNS query is issued on import or command-line execution. A reviewed
hosted outer driver must invoke query_receipt only in its initial namespace;
this module does not configure or permit traffic in a guest.
"""
import importlib.util
import json
from pathlib import Path
import secrets
import socket
import struct
import sys
import time

spec=importlib.util.spec_from_file_location("sealed_dns_receipt_transport",Path(__file__).with_name("kvm-sealed-dns-receipt.py"))
proof=importlib.util.module_from_spec(spec);sys.modules[spec.name]=proof;spec.loader.exec_module(proof)
MAX_PIPE=32768

def _remaining(start,now):
    proof.need(proof.clock(now) and start<=now and now-start<proof.QUERY_LIMIT_NS)
    return (proof.QUERY_LIMIT_NS-(now-start))/proof.NS

def _read_exact(sock,size,start,clock):
    proof.need(type(size) is int and 0<size<=proof.MAX_PACKET)
    result=bytearray()
    while len(result)<size:
        sock.settimeout(_remaining(start,clock()))
        chunk=sock.recv(size-len(result))
        proof.need(type(chunk) is bytes and 0<len(chunk)<=size-len(result))
        result.extend(chunk)
    return bytes(result)

def exchange(name,*,socket_factory=socket.socket,clock=time.monotonic_ns,transaction=None):
    """Exactly one numeric IPv4 TCP exchange, no fallback, retries or proxies."""
    xid=secrets.randbelow(65536) if transaction is None else transaction
    request=proof.query(name,xid)
    started=clock()
    proof.need(proof.clock(started))
    try:
        with socket_factory(socket.AF_INET,socket.SOCK_STREAM,socket.IPPROTO_TCP) as sock:
            # Kernel chooses a fresh ephemeral source port. This is not a
            # caller-selected server or system resolver.
            sock.settimeout(_remaining(started,clock()))
            sock.bind(("0.0.0.0",0))
            sock.connect(proof.RESOLVER)
            peer=sock.getpeername()
            proof.need(peer==proof.RESOLVER)
            sock.settimeout(_remaining(started,clock()))
            sock.sendall(struct.pack("!H",len(request))+request)
            size=struct.unpack("!H",_read_exact(sock,2,started,clock))[0]
            proof.need(12<=size<=proof.MAX_PACKET)
            packet=_read_exact(sock,size,started,clock)
            completed=clock()
            proof.need(sock.getpeername()==peer)
        answer=proof.parse_answer(packet,name=name,transaction=xid,peer=peer,
                                  started_ns=started,completed_ns=completed)
        return answer,{"name":name,"transaction":xid,"peer":list(peer),"started_ns":started,
                       "completed_ns":completed,"packet_hex":packet.hex()}
    except Exception:
        raise ValueError("fixed DNS exchange rejected") from None

def query_receipt(*,socket_factory=socket.socket,clock=time.monotonic_ns):
    """Return one independently checked receipt and private raw-wire record."""
    pairs=[exchange(name,socket_factory=socket_factory,clock=clock) for name in proof.HOSTS]
    checked=proof.receipt([answer for answer,_ in pairs])
    raw=encode_wire([wire for _,wire in pairs])
    proof.need(decode_wire(raw)==checked)
    return checked,raw

def _unique(items):
    result={}
    for k,v in items:
        proof.need(k not in result)
        result[k]=v
    return result

def _constant(_):raise ValueError("fixed DNS pipe receipt rejected")

def encode_wire(records):
    raw=json.dumps({"version":1,"answers":records},sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")
    proof.need(0<len(raw)<=MAX_PIPE and b"\\n" not in raw)
    return raw

def decode_wire(raw):
    """Reparse the actual bounded raw answer wire from the owned parent pipe."""
    proof.need(type(raw) is bytes and 0<len(raw)<=MAX_PIPE and b"\\n" not in raw)
    try:
        value=json.loads(raw.decode("ascii"),object_pairs_hook=_unique,parse_constant=_constant)
        proof.need(type(value) is dict and set(value)=={"version","answers"} and type(value["version"]) is int and value["version"]==1)
        rows=value["answers"]
        proof.need(type(rows) is list and len(rows)==len(proof.HOSTS))
        answers=[]
        for expected,row in zip(proof.HOSTS,rows):
            proof.need(type(row) is dict and set(row)=={"name","transaction","peer","started_ns","completed_ns","packet_hex"}
                       and row["name"]==expected and type(row["peer"]) is list and len(row["peer"])==2
                       and type(row["packet_hex"]) is str and 24<=len(row["packet_hex"])<=2*proof.MAX_PACKET)
            packet=bytes.fromhex(row["packet_hex"])
            proof.need(packet.hex()==row["packet_hex"])
            answers.append(proof.parse_answer(packet,name=expected,transaction=row["transaction"],
                           peer=tuple(row["peer"]),started_ns=row["started_ns"],completed_ns=row["completed_ns"]))
        result=proof.receipt(answers)
        proof.need(encode_wire(rows)==raw)
        return result
    except Exception:
        raise ValueError("fixed DNS pipe receipt rejected") from None

if __name__=="__main__":
    raise SystemExit("fixed DNS transport requires the held hosted driver")

"""Pure synthetic socket/receipt tests; never opens a real socket."""
import importlib.util
import ipaddress
import json
from pathlib import Path
import struct
import unittest

spec=importlib.util.spec_from_file_location("transport",Path(__file__).with_name("kvm-sealed-dns-transport.py"))
t=importlib.util.module_from_spec(spec);spec.loader.exec_module(t)
d=t.proof
class Fake:
    def __init__(self,*,peer=d.RESOLVER,flags=0x8180,wrong_id=False,declared=None,truncate=False):
        self.peer=peer;self.flags=flags;self.wrong_id=wrong_id;self.declared=declared;self.truncate=truncate
        self.bytes=b"";self.calls=[];self.closed=False
    def __enter__(self):return self
    def __exit__(self,*_):self.closed=True
    def settimeout(self,x):assert 0<x<=5
    def bind(self,x):assert x==("0.0.0.0",0);self.calls.append("bind")
    def connect(self,x):assert x==d.RESOLVER;self.calls.append("connect")
    def getpeername(self):return self.peer
    def sendall(self,raw):
        self.calls.append("send")
        n=struct.unpack("!H",raw[:2])[0];q=raw[2:];assert n==len(q)
        xid=struct.unpack("!H",q[:2])[0]+int(self.wrong_id)
        answer=struct.pack("!6H",xid%65536,self.flags,1,1,0,0)+q[12:]+b"\xc0\x0c"+struct.pack("!HHIH",1,1,90,4)+ipaddress.IPv4Address("8.8.4.4").packed
        size=len(answer) if self.declared is None else self.declared
        self.bytes=struct.pack("!H",size)+(answer[:-1] if self.truncate else answer)
    def recv(self,n):
        n=min(n,7);out=self.bytes[:n];self.bytes=self.bytes[n:];return out
class TestTransport(unittest.TestCase):
    def factory(self,fakes):
        def new(family,kind,proto):
            self.assertEqual((family,kind,proto),(t.socket.AF_INET,t.socket.SOCK_STREAM,t.socket.IPPROTO_TCP))
            item=Fake();fakes.append(item);return item
        return new
    def test_exact_three_queries_and_private_wire_reparse(self):
        fakes=[]
        receipt,raw=t.query_receipt(socket_factory=self.factory(fakes),clock=lambda:10*d.NS)
        self.assertEqual(len(fakes),3)
        self.assertTrue(all(f.closed and f.calls==["bind","connect","send"] for f in fakes))
        self.assertEqual(t.decode_wire(raw),receipt)
        self.assertEqual(receipt.addresses(),{host:["8.8.4.4"] for host in d.HOSTS})
        payload=json.loads(raw)
        for key,bad in (("peer",["8.8.8.8",53]),("transaction",65536),("name","arbitrary"),("packet_hex","0"*24)):
            value=json.loads(raw);value["answers"][0][key]=bad
            with self.assertRaises(ValueError):t.decode_wire(t.encode_wire(value["answers"]))
        with self.assertRaises(ValueError):t.decode_wire(raw+b"\n")
        with self.assertRaises(ValueError):t.decode_wire(raw.replace(b'"version":1',b'"version":1,"version":1'))
    def test_no_retry_wrong_peer_truncation_or_framing(self):
        for kwargs in ({"peer":("8.8.8.8",53)},{"flags":0x8380},{"wrong_id":True},{"declared":4097},{"truncate":True}):
            f=Fake(**kwargs);count=[]
            def factory(*args):count.append(args);return f
            with self.assertRaisesRegex(ValueError,"fixed DNS exchange rejected"):
                t.exchange(d.HOSTS[0],socket_factory=factory,clock=lambda:10*d.NS,transaction=42)
            self.assertEqual(len(count),1);self.assertTrue(f.closed)
    def test_hard_monotonic_deadline(self):
        f=Fake();notes=iter([10*d.NS,16*d.NS])
        with self.assertRaises(ValueError):
            t.exchange(d.HOSTS[0],socket_factory=lambda *_:f,clock=lambda:next(notes),transaction=1)
        self.assertTrue(f.closed)
        self.assertEqual(f.calls,[])
if __name__=="__main__":unittest.main()

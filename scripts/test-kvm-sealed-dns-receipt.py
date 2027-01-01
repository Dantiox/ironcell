"""Offline-only synthetic DNS receipt tests. No network or guest."""
import importlib.util
import ipaddress
from pathlib import Path
import struct
import unittest

SPEC = importlib.util.spec_from_file_location("sealed_dns_receipt", Path(__file__).with_name("kvm-sealed-dns-receipt.py"))
D = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(D)
N = D.NS
HOST = D.HOSTS[0]
ID = 0x7512
PUBLIC = "8.8.4.4"
OTHER = "9.9.9.9"
START = 10 * N


def name_wire(name):
    return b"".join(bytes((len(x),)) + x.encode("ascii") for x in name.split(".")) + b"\0"


def rr(owner, kind, ttl, data, cls=1):
    return owner + struct.pack("!HHIH", kind, cls, ttl, len(data)) + data


def a(owner=b"\xc0\x0c", address=PUBLIC, ttl=90):
    return rr(owner, 1, ttl, ipaddress.IPv4Address(address).packed)


def reply(name=HOST, records=None, *, ident=ID, flags=0x8180, authority=0, additional=0):
    records = [a()] if records is None else records
    return (struct.pack("!6H", ident, flags, 1, len(records), authority, additional)
            + D.query(name, ID)[12:] + b"".join(records))


def parse(packet, *, name=HOST, transaction=ID, peer=D.RESOLVER, start=START, finish=START+N):
    return D.parse_answer(packet, name=name, transaction=transaction, peer=peer,
                          started_ns=start, completed_ns=finish)


def receipts(start, ttl=90, changed=None):
    out=[]
    for i, host in enumerate(D.HOSTS):
        ip=OTHER if changed == i else PUBLIC
        out.append(parse(reply(host, [a(address=ip, ttl=ttl)]), name=host,
                         start=start+i*N, finish=start+i*N+N//2))
    return D.receipt(out)


class FixedDnsTests(unittest.TestCase):
    def test_exact_query_and_direct_a_order(self):
        self.assertEqual(D.query(HOST, ID),
                         struct.pack("!6H", ID, 0x0100, 1, 0, 0, 0)+name_wire(HOST)+b"\0\1\0\1")
        item=parse(reply(records=[a(address=OTHER,ttl=33),a(ttl=90)]))
        self.assertEqual(item.addresses,(PUBLIC,OTHER))
        self.assertEqual(item.expires_ns,START+33*N)
        for bad in ("auth.docker.io.", "AUTH.DOCKER.IO", "other.docker.io", None):
            with self.assertRaises(ValueError):D.query(bad, ID)

    def test_cname_compression_and_chain_minimum(self):
        alias=name_wire("cdn.example.com")
        first=rr(b"\xc0\x0c",5,15,alias)
        # Exact right RDATA label offset in first CNAME, then a second alias
        # and terminal A; compression points only to decoded boundaries.
        offset=len(reply(records=[]))+2+10
        pointer=struct.pack("!H",0xc000|offset)
        second=rr(pointer,5,21,name_wire("edge.example.com"))
        result=parse(reply(records=[first,second,a(name_wire("edge.example.com"),ttl=50)]))
        self.assertEqual(result.addresses,(PUBLIC,))
        self.assertEqual(result.expires_ns,START+15*N)

    def test_dns_shape_source_and_framing(self):
        wrong_question=reply("registry-1.docker.io")
        malformed=[wrong_question,reply(ident=ID+1),reply(flags=0x8380),reply(flags=0x8183),
                   reply(flags=0x8100),reply(flags=0x8190),reply(authority=1),reply(additional=1),
                   reply(records=[]),reply()+b"x",reply()[:-1],b"\0"*4097,
                   reply(records=[a(b"\xc0\x00")]),reply(records=[a(b"\xc0\xff")]),
                   reply(records=[a(b"\x80")]),reply(records=[a(name_wire("bad.example"))])]
        for packet in malformed:
            with self.subTest(length=len(packet)):
                with self.assertRaises(ValueError):parse(packet)
        for peer in (("8.8.8.8",53),("1.1.1.1",54),["1.1.1.1",53], ("1.1.1.1",True)):
            with self.assertRaises(ValueError):parse(reply(),peer=peer)

    def test_nonpublic_conflicts_zero_ttl_and_unrelated_owners(self):
        for address in ("127.0.0.1","10.0.0.1","100.64.0.1","169.254.169.254",
                        "192.0.2.1","192.31.196.1","224.0.0.1","240.0.0.1"):
            with self.assertRaises(ValueError):parse(reply(records=[a(address=address)]))
        self.assertRaises(ValueError,parse,reply(records=[a(),a()]))
        self.assertRaises(ValueError,parse,reply(records=[a(ttl=0)]))
        self.assertRaises(ValueError,parse,reply(records=[a(ttl=1<<31)]))
        self.assertRaises(ValueError,parse,reply(records=[a(ttl=1)]))
        alias=name_wire("cdn.example.com")
        cname=rr(b"\xc0\x0c",5,60,alias)
        for records in ([cname], [cname,a()], [cname,cname,a(alias)],
                        [cname,rr(alias,5,60,name_wire(HOST)),a(alias)],
                        [cname,a(alias),a(name_wire("other.example"))],
                        [a(),rr(name_wire("offchain.example"),5,60,alias)],
                        [rr(b"\xc0\x0c",28,90,b"\0"*16)],
                        [rr(b"\xc0\x0c",1,90,b"\x08\x08\x04\x04",2)],
                        [rr(b"\xc0\x0c",5,90,alias+b"x"),a(alias)]):
            with self.assertRaises(ValueError):parse(reply(records=records))

    def test_limits_and_monotonic_time(self):
        addresses=[f"8.8.4.{i}" for i in range(1,18)]
        self.assertRaises(ValueError,parse,reply(records=[a(address=x) for x in addresses]))
        self.assertEqual(len(parse(reply(records=[a(address=x) for x in addresses[:16]])).addresses),16)
        for start, finish in ((True,START+N),(START,START-1),(START,START+6*N),
                              (START,START+5*N+1),(D.MAX_CLOCK-N,D.MAX_CLOCK-1)):
            with self.assertRaises(ValueError):parse(reply(),start=start,finish=finish)

    def test_fresh_equality_shorter_deadline_and_rotation(self):
        prepared=receipts(START)
        fresh=receipts(100*N,ttl=17)
        now=103*N+N//2
        lease=D.fresh_lease(prepared,fresh,now)
        # earliest chain expiry is 117s; subtract 3s margin then floor.
        self.assertEqual(lease.kernel_seconds,10)
        self.assertEqual(lease.host_deadline_ns,now+10*N)
        self.assertEqual(lease.commit_deadline_ns,now+3*N)
        self.assertEqual(lease.dns_expiry_ns,117*N)
        for i in range(3):
            with self.assertRaises(ValueError):D.fresh_lease(prepared,receipts(100*N,changed=i),now)
        for stale in (prepared, receipts(START+N), receipts(START- N)):
            with self.assertRaises(ValueError):D.fresh_lease(prepared,stale, now)
        for t in (102*N,114*N+1,117*N, D.MAX_CLOCK,True):
            with self.assertRaises(ValueError):D.fresh_lease(prepared,fresh,t)
        self.assertEqual(D.fresh_lease(prepared,receipts(100*N,ttl=900),now).kernel_seconds,120)
        final=D.fresh_lease(prepared,fresh,113*N)
        self.assertEqual(final.kernel_seconds,1)
        self.assertEqual(final.commit_deadline_ns,final.host_deadline_ns)

    def test_equal_union_is_not_equal_authority_mapping(self):
        def mapped(start, choices):
            return D.receipt([parse(reply(host,[a(address=ip,ttl=40)]),name=host,
                                  start=start+i*N,finish=start+i*N+N//2)
                              for i,(host,ip) in enumerate(zip(D.HOSTS,choices))])
        before=mapped(START,(PUBLIC,OTHER,PUBLIC))
        after=mapped(100*N,(OTHER,PUBLIC,PUBLIC))
        self.assertEqual(set(x for values in before.addresses().values() for x in values),
                         set(x for values in after.addresses().values() for x in values))
        self.assertRaises(ValueError,D.fresh_lease,before,after,103*N)

    def test_compression_nonlabel_and_cname_bound(self):
        # qname byte offset 13 is a label character, not a label boundary.
        for pointer in (b"\xc0\x0d", b"\xc0\x0e"):
            self.assertRaises(ValueError,parse,reply(records=[a(pointer)]))
        records=[]
        owner=b"\xc0\x0c"
        for i in range(D.MAX_CNAME+1):
            target=name_wire(f"a{i}.example.com")
            records.append(rr(owner,5,50,target))
            owner=target
        self.assertRaises(ValueError,parse,reply(records=records+[a(owner)]))
        self.assertEqual(parse(reply(records=records[:-1]+[a(name_wire("a7.example.com"))])).addresses,(PUBLIC,))

    def test_receipt_rejects_duplicate_or_manual_invalid(self):
        valid=receipts(START)
        x=valid.answers[0]
        self.assertRaises(ValueError,D.receipt,[x,x,x])
        for addresses in ((PUBLIC,PUBLIC),("192.0.2.1",),(OTHER,PUBLIC),[PUBLIC],()):
            malformed=D.Answer(x.name,addresses,x.started_ns,x.completed_ns,x.expires_ns)
            self.assertRaises(ValueError,D.receipt,[malformed,*valid.answers[1:]])
        self.assertRaises(ValueError,D.fresh_lease,D.Receipt(()),valid,100*N)


if __name__ == "__main__":
    unittest.main()

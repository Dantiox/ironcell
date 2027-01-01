"""Pure fixture-only fixed DNS proof, not a resolver or production API.

No sockets, subprocesses, host configuration, or nft commands. A future guarded
hosted caller must supply the actual peer from its one fixed resolver exchange
and monotonic start/finish times. DNS is not authenticated image identity.
"""
from dataclasses import dataclass
import ipaddress
import re
import struct

HOSTS = ("auth.docker.io", "registry-1.docker.io", "production.cloudfront.docker.com")
RESOLVER = ("1.1.1.1", 53)
MAX_PACKET = 4096
MAX_A = 16
MAX_CNAME = 8
NS = 1_000_000_000
QUERY_LIMIT_NS = 5 * NS
LEASE_LIMIT_S = 120
COMMIT_MARGIN_NS = 3 * NS
MAX_CLOCK = 1 << 63
LABEL = re.compile(rb"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
REJECT = tuple(ipaddress.IPv4Network(x) for x in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
    "192.31.196.0/24", "192.52.193.0/24", "192.88.99.0/24", "192.168.0.0/16",
    "192.175.48.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/4", "240.0.0.0/4"))


def need(condition):
    if not condition:
        raise ValueError("fixed DNS proof rejected")


def clock(value):
    return type(value) is int and 0 <= value < MAX_CLOCK


def ident(value):
    return type(value) is int and 0 <= value <= 65535


def public_a(raw):
    address = ipaddress.IPv4Address(raw)
    need(address.is_global and not address.is_multicast and not any(address in net for net in REJECT))
    return str(address)


def query(name, transaction):
    need(type(name) is str and name in HOSTS and ident(transaction))
    labels = b"".join(bytes((len(piece),)) + piece.encode("ascii") for piece in name.split("."))
    return struct.pack("!6H", transaction, 0x0100, 1, 0, 0, 0) + labels + b"\0\0\1\0\1"


class Names:
    """Bounded DNS compression, only backward pointers to decoded label starts."""
    def __init__(self, packet):
        self.packet = packet
        self.labels = set()

    def read(self, offset, limit):
        need(12 <= offset < limit <= len(self.packet))
        pieces = []
        end = None
        hops = 0
        # The encoded field is bounded until first pointer; its pointed-to
        # prior labels are already decoded name fields, never opaque RDATA.
        while True:
            need(offset < limit)
            size = self.packet[offset]
            if size & 0xC0 == 0xC0:
                need(offset + 2 <= limit)
                target = ((size & 0x3F) << 8) | self.packet[offset + 1]
                need(12 <= target < offset and target in self.labels)
                hops += 1
                need(hops <= 16)
                self.labels.add(offset)
                if end is None:
                    end = offset + 2
                limit = offset
                offset = target
                continue
            need(size <= 63)
            self.labels.add(offset)
            offset += 1
            if size == 0:
                break
            need(offset + size <= limit and len(pieces) < 127)
            label = self.packet[offset:offset + size]
            need(LABEL.fullmatch(label) is not None)
            pieces.append(label.lower())
            offset += size
            need(sum(len(x) + 1 for x in pieces) <= 254)
        need(pieces)
        return b".".join(pieces).decode("ascii"), end if end is not None else offset


@dataclass(frozen=True)
class Answer:
    name: str
    addresses: tuple
    started_ns: int
    completed_ns: int
    expires_ns: int


def parse_answer(packet, *, name, transaction, peer, started_ns, completed_ns):
    """Project one exact NOERROR A response and the expiry of its full chain.

    DNS transaction source/ID/question must match the one synthetic query.
    Truncation, EDNS/additional/authority data, unexpected answer owners,
    duplicate/conflicting RR, nonpublic addresses or zero TTL fail closed.
    CNAME targets may differ; only the original requested name is projected.
    """
    need(type(packet) is bytes and 12 <= len(packet) <= MAX_PACKET)
    need(type(peer) is tuple and len(peer) == 2 and type(peer[0]) is str
         and type(peer[1]) is int and peer == RESOLVER)
    request = query(name, transaction)
    need(clock(started_ns) and clock(completed_ns) and
         0 <= completed_ns - started_ns <= QUERY_LIMIT_NS)
    xid, flags, questions, count, authority, additional = struct.unpack_from("!6H", packet)
    # QR/RD/RA mandatory; AA and AD optional. No TC, nonzero opcode/rcode,
    # reserved flags, CD, or other unexpected flags.
    need(xid == transaction and flags & 0x8180 == 0x8180 and flags & ~0x85A0 == 0)
    need(questions == 1 and 1 <= count <= MAX_A + MAX_CNAME and authority == additional == 0)
    names = Names(packet)
    qname, pos = names.read(12, len(packet))
    need(qname == name and pos + 4 <= len(packet) and packet[12:pos + 4] == request[12:])
    pos += 4
    cnames = {}
    records = {}
    ttl_values = {}
    for _ in range(count):
        owner, pos = names.read(pos, len(packet))
        need(pos + 10 <= len(packet))
        kind, cls, ttl, length = struct.unpack_from("!HHIH", packet, pos)
        pos += 10
        end = pos + length
        need(end <= len(packet) and cls == 1 and 0 < ttl < (1 << 31))
        if kind == 5:
            need(owner not in cnames and owner not in records and len(cnames) < MAX_CNAME)
            target, actual_end = names.read(pos, end)
            need(actual_end == end and target != owner)
            cnames[owner] = target
        elif kind == 1:
            need(length == 4 and owner not in cnames)
            address = public_a(packet[pos:end])
            found = records.setdefault(owner, set())
            need(address not in found and len(found) < MAX_A)
            found.add(address)
        else:
            need(False)
        ttl_values[owner] = min(ttl_values.get(owner, ttl), ttl)
        pos = end
    need(pos == len(packet))
    chain = set()
    terminal = name
    while terminal in cnames:
        need(terminal not in chain and len(chain) < MAX_CNAME)
        chain.add(terminal)
        terminal = cnames[terminal]
    need(set(cnames) == chain and set(records) == {terminal})
    expiry = started_ns + min(ttl_values.values()) * NS
    need(clock(expiry) and completed_ns < expiry)
    return Answer(name, tuple(sorted(records[terminal], key=ipaddress.IPv4Address)),
                  started_ns, completed_ns, expiry)


@dataclass(frozen=True)
class Receipt:
    answers: tuple

    def addresses(self):
        return {answer.name: list(answer.addresses) for answer in self.answers}

    @property
    def expires_ns(self):
        return min(answer.expires_ns for answer in self.answers)


def receipt(answers):
    need(type(answers) in (tuple, list) and len(answers) == len(HOSTS))
    entries = {}
    for answer in answers:
        need(type(answer) is Answer and type(answer.name) is str and answer.name in HOSTS
             and answer.name not in entries and type(answer.addresses) is tuple
             and 1 <= len(answer.addresses) <= MAX_A)
        converted = []
        for address in answer.addresses:
            need(type(address) is str)
            try:
                parsed = ipaddress.IPv4Address(address)
            except ValueError:
                need(False)
            need(public_a(parsed.packed) == address)
            converted.append(parsed)
        need(converted == sorted(set(converted)))
        need(clock(answer.started_ns) and clock(answer.completed_ns) and clock(answer.expires_ns)
             and 0 <= answer.completed_ns - answer.started_ns <= QUERY_LIMIT_NS
             and answer.completed_ns < answer.expires_ns
             and (answer.expires_ns - answer.started_ns) % NS == 0
             and 0 < (answer.expires_ns - answer.started_ns) // NS < (1 << 31))
        entries[answer.name] = answer
    need(set(entries) == set(HOSTS))
    return Receipt(tuple(entries[name] for name in HOSTS))


@dataclass(frozen=True)
class Lease:
    kernel_seconds: int
    host_deadline_ns: int
    commit_deadline_ns: int
    dns_expiry_ns: int


def fresh_lease(prepared, refreshed, now_ns):
    """No union, renewal or drift: require a second, fully newer exact receipt.

    Start is the host monotonic time immediately before opening. The caller
    must independently enforce the fixed commit deadline (bounded/reaped
    kernel operation), compare exact readback, and explicitly revoke/discard
    even on expiry. This value confers no workload-run permission.
    """
    need(type(prepared) is Receipt and type(refreshed) is Receipt and clock(now_ns))
    prepared = receipt(prepared.answers)
    refreshed = receipt(refreshed.answers)
    need(prepared.addresses() == refreshed.addresses())
    need(max(a.completed_ns for a in prepared.answers) < min(a.started_ns for a in refreshed.answers))
    need(max(a.completed_ns for a in refreshed.answers) <= now_ns)
    expiry = refreshed.expires_ns
    # Reserve margin for relative kernel timer installation, without extending
    # the current host hard deadline; do not round a fractional second up.
    seconds = min(LEASE_LIMIT_S, (expiry - now_ns - COMMIT_MARGIN_NS) // NS)
    need(1 <= seconds <= LEASE_LIMIT_S)
    deadline = now_ns + seconds * NS
    commit = min(now_ns + COMMIT_MARGIN_NS, deadline)
    need(clock(deadline) and clock(commit) and deadline + COMMIT_MARGIN_NS <= expiry)
    return Lease(seconds, deadline, commit, expiry)

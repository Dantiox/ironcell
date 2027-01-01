import importlib.util
import json
from pathlib import Path
import stat
import unittest

spec=importlib.util.spec_from_file_location("observe",Path(__file__).with_name("kvm-memos-runtime-observe.py"))
M=importlib.util.module_from_spec(spec);spec.loader.exec_module(M)
D=M.D
PATH="/tmp/private/api.sock"
HEADER=b"Num       RefCount Protocol Flags    Type St Inode Path\n"
LISTENER=b"0000000000000000: 00000002 00000000 00010000 0001 01 45 "+PATH.encode()+b"\n"
ACCEPTED=b"0000000000000000: 00000003 00000000 00000000 0001 03 46 "+PATH.encode()+b"\n"
TUN=b"pos:\t0\nflags:\t02004002\nmnt_id:\t13\nino:\t5\niff:\ticapp0\n"

def encoded(rows):return json.dumps(rows).encode()

class Tests(unittest.TestCase):
    def test_tun_fdinfo(self):
        self.assertEqual(M.fdinfo_iff(TUN),D.TAP)
        for raw in (TUN.replace(b"icapp0",b"other"),TUN+b"iff:\ticapp0\n",TUN[:-1],
                    TUN.replace(b"ino:\t5\n",b""),TUN+b"unknown:\tx\n"):
            self.assertRaises(ValueError,M.fdinfo_iff,raw)
    def test_socket_listener_not_path_inode(self):
        self.assertEqual(M.unix_listener(HEADER+ACCEPTED+LISTENER,PATH),45)
        for raw in (HEADER+ACCEPTED,HEADER+LISTENER+LISTENER,HEADER+LISTENER.replace(b"0001 01",b"0002 01"),
                    HEADER+LISTENER.replace(PATH.encode(),b"/other/api.sock"),HEADER+LISTENER[:-1]):
            self.assertRaises(ValueError,M.unix_listener,raw,PATH)
    def test_actual_owned_fd_projection(self):
        rows=[(3,"/tmp/private/rootfs.ext4",stat.S_IFREG|0o600,1,2,(0,0),None),
              (4,"socket:[45]",stat.S_IFSOCK|0o600,9,45,(0,0),None),
              (5,"/dev/net/tun",stat.S_IFCHR|0o600,7,5,(10,200),TUN)]
        self.assertEqual(M.owned_fds(rows,(1,2),45),((1,2),45,D.TAP))
        for bad in (rows[:-1],rows[1:],rows[:1]+rows[2:],rows+[rows[0]],
                    rows[:2]+[(*rows[2][:-1],TUN.replace(b"icapp0",b"wrong"))],
                    rows[:1]+[(4,"socket:[45]",stat.S_IFREG,9,45,(0,0),None)]+rows[2:]):
            self.assertRaises(ValueError,M.owned_fds,bad,(1,2),45)
    def test_link_address_and_routes(self):
        links=M.links(encoded([{"ifname":"lo","ifindex":1,"flags":["UP","LOOPBACK"],"link_type":"loopback"},
            {"ifname":D.TAP,"ifindex":2,"flags":["UP"],"link_type":"ether","linkinfo":{"info_kind":"tun","info_data":{"type":"tap"}}}]))
        addr=[{"ifname":"lo","ifindex":1,"addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8,"scope":"host"}]},
              {"ifname":D.TAP,"ifindex":2,"addr_info":[{"family":"inet","local":D.HOST,"prefixlen":30,"scope":"global"}]}]
        self.assertEqual(M.addresses(encoded(addr),links),{D.TAP:[D.HOST+"/30"]})
        self.assertRaises(ValueError,M.addresses,encoded(addr[:1]),links)
        addr[1]["addr_info"].append({"family":"inet6","local":"fe80::1"})
        self.assertRaises(ValueError,M.addresses,encoded(addr),links)
        base={"protocol":"kernel","flags":[]}
        rows=[{**base,"table":"local","type":"local","dst":x,"dev":"lo","scope":"host","prefsrc":"127.0.0.1"}
              for x in ("127.0.0.0/8","127.0.0.1")]
        rows.append({**base,"table":"local","type":"broadcast","dst":"127.255.255.255","dev":"lo","scope":"link","prefsrc":"127.0.0.1"})
        rows.append({**base,"dst":"192.0.2.0/30","dev":D.TAP,"scope":"link","prefsrc":D.HOST})
        self.assertEqual(M.routes4(encoded(rows),links),[("main","unicast","192.0.2.0/30",D.TAP,"link")])
        self.assertRaises(ValueError,M.routes4,encoded(rows+[dict(rows[-1],dst="default",gateway="192.0.2.2")]),links)
        self.assertRaises(ValueError,M.routes4,encoded(rows[:-1]+[dict(rows[-1],dev="uplink")]),links)
    def test_policy_forwarding_and_json(self):
        a=[{"priority":0,"src":"all","table":"local"},{"priority":32766,"src":"all","table":"main"}]
        M.default_policy_rules(encoded(a+[{"priority":32767,"src":"all","table":"default"}]),encoded(a))
        self.assertRaises(ValueError,M.default_policy_rules,encoded(a),encoded(a))
        self.assertFalse(M.forwarding(b"0\n"))
        self.assertRaises(ValueError,M.forwarding,b"1\n")
        self.assertRaises(ValueError,M.load_rows,b'[{"ifindex":1,"ifindex":2}]')

if __name__=="__main__":unittest.main()

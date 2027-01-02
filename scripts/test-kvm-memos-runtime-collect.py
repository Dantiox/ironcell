import importlib.util
import json
from pathlib import Path
import stat
import unittest

S=importlib.util.spec_from_file_location("collect",Path(__file__).with_name("kvm-memos-runtime-collect.py"))
C=importlib.util.module_from_spec(S);S.loader.exec_module(C)
D=C.D
META={"metainfo":{"version":"1.0.9","release_name":"Lester Gooch","json_schema_version":1}}
T={"table":{"family":"netdev","name":C.TABLE,"handle":1}}
COMMON={"family":"netdev","table":C.TABLE}
OUT="net:[10]";IN="net:[20]"

def enc(x):return json.dumps(x).encode()
def nft(rows):return enc({"nftables":[META,*rows]})
def canonical_expressions():
    # Hand-written listing fixture, independent of production projection.
    # nftables 1.0.9 omits the redundant EtherType dependency in rule 1.
    return json.loads("""[
        [{"match":{"op":"==","left":{"payload":{"protocol":"ether","field":"saddr"}},"right":"02:00:00:00:00:42"}},
         {"match":{"op":"==","left":{"payload":{"protocol":"arp","field":"saddr ip"}},"right":"192.0.2.2"}},
         {"match":{"op":"==","left":{"payload":{"protocol":"arp","field":"daddr ip"}},"right":"192.0.2.1"}},{"accept":null}],
        [{"match":{"op":"==","left":{"payload":{"protocol":"ether","field":"saddr"}},"right":"02:00:00:00:00:42"}},
         {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"192.0.2.2"}},
         {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"192.0.2.1"}},{"accept":null}],
        [{"match":{"op":"==","left":{"payload":{"protocol":"ether","field":"type"}},"right":"ip"}},{"counter":"denied"},{"drop":null}],
        [{"match":{"op":"!=","left":{"payload":{"protocol":"ip6","field":"daddr"}},"right":{"prefix":{"addr":"fe80::","len":10}}}},
         {"match":{"op":"!=","left":{"payload":{"protocol":"ip6","field":"daddr"}},"right":{"prefix":{"addr":"ff02::","len":16}}}},
         {"counter":"denied"},{"drop":null}]
    ]""")
def guard():
    return [{"table":dict(T["table"])},{"counter":{**COMMON,"name":"denied","handle":2,"packets":0,"bytes":0}},
       {"chain":{**COMMON,"name":"ingress","handle":3,"type":"filter","hook":"ingress","prio":0,"dev":D.TAP,"policy":"drop"}},
       *[{"rule":{**COMMON,"chain":"ingress","handle":4+i,"expr":x}} for i,x in enumerate(canonical_expressions())]]
def network():
    links=[{"ifname":"lo","ifindex":1,"flags":["UP","LOOPBACK"],"link_type":"loopback"},
      {"ifname":D.TAP,"ifindex":2,"flags":["UP"],"link_type":"ether","linkinfo":{"info_kind":"tun","info_data":{"type":"tap"}}}]
    addrs=[{"ifname":"lo","ifindex":1,"addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8,"scope":"host"}]},
      {"ifname":D.TAP,"ifindex":2,"addr_info":[{"family":"inet","local":D.HOST,"prefixlen":30,"scope":"global"}]}]
    base={"protocol":"kernel","flags":[]}
    routes=[{**base,"table":"local","type":"local","dst":x,"dev":"lo","scope":"host","prefsrc":"127.0.0.1"} for x in ("127.0.0.0/8","127.0.0.1")]
    routes.append({**base,"table":"local","type":"broadcast","dst":"127.255.255.255","dev":"lo","scope":"link","prefsrc":"127.0.0.1"})
    routes.extend([{**base,"dst":"192.0.2.0/30","dev":D.TAP,"scope":"link","prefsrc":D.HOST},
      *[{**base,"table":"local","type":kind,"dst":dst,"dev":D.TAP,"scope":scope,"prefsrc":D.HOST}
        for kind,dst,scope in (("local",D.HOST,"host"),("broadcast","192.0.2.0","link"),("broadcast","192.0.2.3","link"))]])
    policy=[{"priority":0,"src":"all","table":"local"},{"priority":32766,"src":"all","table":"main"}]
    return {"links":enc(links),"addresses":enc(addrs),"route4":enc(routes),"route6":enc([]),
      "policy4":enc(policy+[{"priority":32767,"src":"all","table":"default"}]),"policy6":enc(policy),
      "tables":nft([T]),"guard":nft(guard())}

def collect(data,current=lambda:(IN,OUT),clock=lambda:1,diagnostic=D.no_diagnostic):
    lookup={v:k for k,v in C.COMMANDS.items()}
    def read(argv,timeout,cap,env):
        assert argv in lookup and 0<timeout<=3 and cap==65536 and env==C.ENV
        return 0,data[lookup[argv]]
    return C.collect_network(outer=OUT,current=current,read_command=read,read_forward=lambda *_:b"0\n",clock=clock,diagnostic=diagnostic)

def proc():
    argv=D.fixed_argv(Path("/repo"),Path("/tmp/ironcell-memos-object-binding-12"),"a"*40,"12","b"*64,"c"*64)
    anchor={"pidfd_raw":b"pos:\t0\nflags:\t02000002\nmnt_id:\t13\nino:\t34\nPid:\t9\nNSpid:\t9\n",
            "pidfd_live":True,"procdir":(1,8),"stat":"9 (cloud-hypervisor) S "+"0 "*18+"55","namespace":IN}
    unix=b"Num RefCount Protocol Flags Type St Inode Path\n0000000000000000: 00000002 00000000 00010000 0001 01 45 "+argv[2].encode()+b"\n"
    tun=b"pos:\t0\nflags:\t02004002\nmnt_id:\t13\nino:\t5\niff:\ticapp0\n"
    sample={"argv":argv,"exe":(1,9),"clone":(1,3),"socket_path":(1,4),"socket_owner":0,
            "socket_mode":stat.S_IFSOCK|0o700,"unix_raw":unix,"fds":[
                (3,argv[8].split("=")[1],stat.S_IFREG|0o600,1,3,(0,0),None),
                (4,"socket:[45]",stat.S_IFSOCK,9,45,(0,0),None),
                (5,"/dev/net/tun",stat.S_IFCHR,7,5,(10,200),tun)]}
    return argv,anchor,sample

class Tests(unittest.TestCase):
    def test_exact_guard_no_extra_rules(self):
        self.assertTrue(C.exact_guard(nft(guard()),C.table_identity(nft([T]))))
        bad=guard();bad[2]["chain"]["policy"]="accept"
        self.assertRaises(ValueError,C.exact_guard,nft(bad),1)
        for bad in (guard()[:-1],guard()+[{"set":{}}],list(reversed(guard())),guard()+[T]):
            self.assertRaises(ValueError,C.exact_guard,nft(bad),1)
        bad=guard();bad[1]["counter"]["packets"]=1
        self.assertRaises(ValueError,C.exact_guard,nft(bad),1)
        bad=guard();bad[3]["rule"]["expr"][0]["match"]["right"]="02:00:00:00:00:33"
        self.assertRaises(ValueError,C.exact_guard,nft(bad),1)
        self.assertRaises(ValueError,C.table_identity,nft([T,T]))
    def test_network_mock_only(self):
        self.assertEqual(collect(network()),(IN,2))
        data=network();data["route6"]=b'[{"dst":"default"}]'
        self.assertRaises(ValueError,collect,data)
        observations=iter([(IN,OUT),(OUT,OUT)])
        self.assertRaises(ValueError,collect,network(),lambda:next(observations))
        times=iter([1,1,17])
        self.assertRaises(ValueError,collect,network(),lambda:(IN,OUT),lambda:next(times))
    def test_canonical_arp_projection_only(self):
        self.assertEqual(C.guard_rules(),canonical_expressions())
        self.assertTrue(C.exact_guard(nft(guard()),1))
        for index in (0,1,2):
            bad=guard();bad[3]["rule"]["expr"].pop(index)
            with self.assertRaises(ValueError):C.exact_guard(nft(bad),1)
        bad=guard();expr=bad[3]["rule"]["expr"];expr[1],expr[2]=expr[2],expr[1]
        with self.assertRaises(ValueError):C.exact_guard(nft(bad),1)
        for etype in ("arp","ip","ip6",2054):
            extra={"match":{"op":"==","left":{"payload":{"protocol":"ether","field":"type"}},"right":etype}}
            bad=guard();bad[3]["rule"]["expr"].insert(1,extra)
            with self.assertRaises(ValueError):C.exact_guard(nft(bad),1)
            bad=guard();bad[3]["rule"]["expr"][1]=extra
            with self.assertRaises(ValueError):C.exact_guard(nft(bad),1)
        bad=guard();bad[3]["rule"]["expr"][1]["match"]["right"]="192.0.2.3"
        with self.assertRaises(ValueError):C.exact_guard(nft(bad),1)

    def test_closed_nft_guard_substages_and_exact_expressions(self):
        prefix="binding-nft-guard-"
        def check(raw,expected):
            seen=[]
            with self.assertRaises((ValueError,TypeError)):
                C.exact_guard(raw,1,diagnostic=seen.append)
            self.assertEqual(seen[-1],prefix+expected)
        seen=[]
        self.assertTrue(C.exact_guard(nft(guard()),1,diagnostic=seen.append))
        self.assertEqual(seen[-1],prefix+"inventory")
        check(b"malformed","json")
        check(enc({"nftables":[{"metainfo":{}},*guard()]}),"meta")
        check(nft(guard()[:-1]),"rows")
        bad=guard();bad[0]["table"]["family"]="inet";check(nft(bad),"row-shape")
        bad=guard();bad[0]["table"]["name"]="other";check(nft(bad),"table")
        bad=guard();bad[2]["chain"]["policy"]="accept";check(nft(bad),"chain")
        bad=guard();bad[1]["counter"]["packets"]=True;check(nft(bad),"counter-shape")
        bad=guard();bad[1]["counter"]["bytes"]=1;check(nft(bad),"counter-nonzero")
        bad=guard();bad[1]["counter"]["bytes"]=False;check(nft(bad),"counter-shape")
        bad=guard();bad[1]["counter"]["packets"]=1;check(nft(bad),"counter-nonzero")
        bad=guard();bad[3]["rule"]["chain"]="other";check(nft(bad),"rule-shape")
        bad=guard();bad[4]["rule"]["handle"]=bad[3]["rule"]["handle"];check(nft(bad),"inventory")
        for i,row in enumerate(guard()[3:],1):
            with self.subTest(rule=i):
                n=len(row["rule"]["expr"])
                bad=guard();bad[2+i]["rule"]["expr"].pop();check(nft(bad),f"rule-{i}-count")
                bad=guard();bad[2+i]["rule"]["expr"]={};check(nft(bad),f"rule-{i}-count")
                for j in range(1,n+1):
                    bad=guard();bad[2+i]["rule"]["expr"][j-1]={"drop":False}
                    check(nft(bad),f"rule-{i}-expr-{j}")

    def test_closed_network_stage_each_mock_refusal(self):
        expected=("binding-namespace","binding-net-links","binding-net-addresses","binding-net-route4",
                  "binding-net-route6","binding-net-policy","binding-nft-table","binding-nft-guard",
                  "binding-nft-guard-read","binding-nft-guard-json","binding-nft-guard-meta","binding-nft-guard-rows",
                  "binding-nft-guard-row-shape","binding-nft-guard-table","binding-nft-guard-row-shape",
                  "binding-nft-guard-counter-shape","binding-nft-guard-counter-nonzero",
                  "binding-nft-guard-counter-shape","binding-nft-guard-counter-nonzero",
                  "binding-nft-guard-row-shape","binding-nft-guard-chain",
                  *("binding-nft-guard-row-shape","binding-nft-guard-rule-shape")*4,
                  "binding-nft-guard-inventory","binding-net-forward4","binding-net-forward6",
                  "binding-network-contract")
        seen=[]
        self.assertEqual(collect(network(),diagnostic=seen.append),(IN,2))
        self.assertEqual(tuple(seen),expected)
        for label in set(expected):
            with self.subTest(label=label):
                seen=[]
                def refuse(stage):
                    seen.append(stage)
                    if stage==label:raise RuntimeError("mock refusal")
                with self.assertRaises(RuntimeError):collect(network(),diagnostic=refuse)
                self.assertEqual(seen, list(expected[:expected.index(label)+1]))
        for key,label in (("links","binding-net-links"),("addresses","binding-net-addresses"),
                          ("route4","binding-net-route4"),("route6","binding-net-route6"),
                          ("policy4","binding-net-policy"),("tables","binding-nft-table"),("guard","binding-nft-guard-json")):
            data=network();data[key]=b"invalid";seen=[]
            with self.assertRaises(ValueError):collect(data,diagnostic=seen.append)
            self.assertEqual(seen[-1],label)

    def test_closed_process_and_owned_fd_stages(self):
        argv,a,s=proc()
        def run(sample=s,diagnostic=D.no_diagnostic):
            return C.collect_process(pid=9,network=(IN,2),expected_argv=argv,clone_id=(1,3),exe_id=(1,9),
                  anchor=lambda:a,inspect=lambda:sample,clock=lambda:1,diagnostic=diagnostic)
        seen=[]
        self.assertEqual(run(diagnostic=seen.append),run())
        expected={"binding-process-before","binding-unix-listener","binding-owned-fds","binding-owned-disk",
                  "binding-owned-socket","binding-owned-tap","binding-process-contract","binding-process-after"}
        self.assertEqual(set(seen),expected)
        for label in expected:
            seen=[]
            def refuse(stage):
                seen.append(stage)
                if stage==label:raise RuntimeError("mock refusal")
            with self.assertRaises(RuntimeError):run(diagnostic=refuse)
            self.assertEqual(seen[-1],label)
        for missing,label in enumerate(("binding-owned-disk","binding-owned-socket","binding-owned-tap")):
            seen=[]
            with self.assertRaises(ValueError):
                run(dict(s,fds=[row for i,row in enumerate(s["fds"]) if i!=missing]),seen.append)
            self.assertEqual(seen[-1],label)

    def test_pidfd_and_recheck(self):
        argv,a,s=proc()
        def run(anchor=lambda:a,inspect=lambda:s):
            return C.collect_process(pid=9,network=(IN,2),expected_argv=argv,clone_id=(1,3),exe_id=(1,9),
                 anchor=anchor,inspect=inspect,clock=lambda:1)
        self.assertEqual(run()[:2],(9,55))
        for bad in (dict(a,pidfd_live=False),dict(a,pidfd_raw=a["pidfd_raw"].replace(b"Pid:\t9",b"Pid:\t8")),
                    dict(a,namespace=OUT),dict(a,procdir=(1,7)),dict(a,stat=a["stat"].replace("55","56"))):
            observations=iter([a,bad])
            self.assertRaises(ValueError,run,lambda:next(observations))
        self.assertRaises(ValueError,run,lambda:a,lambda:dict(s,fds=s["fds"][:-1]))

if __name__=="__main__":unittest.main()

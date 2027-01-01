#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure driver readback and receipt tests. No nft, network or VMM invocation."""
import importlib.util
import json
import time
from pathlib import Path
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location("driver",Path(__file__).with_name("kvm-numeric-echo-sealed.py"))
d=importlib.util.module_from_spec(spec);spec.loader.exec_module(d)

def match(left,right):return {"match":{"op":"==","left":left,"right":right}}
def payload(proto,field):return {"payload":{"protocol":proto,"field":field}}
def meta(key):return {"meta":{"key":key}}
def ct(key):return {"ct":{"key":key}}
def rule(chain,expr):return {"rule":{"chain":chain,"expr":expr}}
def counter(packets=0):return {"counter":{"packets":packets,"bytes":packets*80}}
def terminal(chain):return rule(chain,[counter(),{"drop":None}])
def tuple_rule(group,proto,port,direction,new=False):
    side="oifname" if direction=="original" else "iifname"
    addr="saddr" if direction=="original" else "daddr"
    remote="daddr" if direction=="original" else "saddr"
    field="dport" if direction=="original" else "sport"
    tag="@"+d.TAG+"_"+group
    expr=[match(meta(side),d.UPLINK),match(ct("direction"),direction),
          match(payload("ip",addr),d.GUEST),match(payload("ip",remote),tag),
          match(payload(proto,field),port),
          match({"ct":{"key":"daddr","dir":"original","family":"ip"}},tag),
          match(ct("mark"),0 if new else d.MARK)]
    if new:expr.append({"mangle":{"key":ct("mark"),"value":d.MARK}})
    expr.extend([counter(2),{"accept":None}])
    return rule(d.TAG+("_out" if direction=="original" else "_in"),expr)
def table():
    rows=[]
    for direction in ("in","out"):
        side="iifname" if direction=="out" else "oifname"
        addr="saddr" if direction=="out" else "daddr"
        rows.append(rule("forward",[match(meta(side),d.BRIDGE),match(payload("ip",addr),d.GUEST),
                                   {"jump":{"target":d.TAG+"_"+direction}}]))
    for suffix in ("out","in"):
        rows.append(rule(d.TAG+"_"+suffix,[match(ct("status"),"dnat"),counter(),{"drop":None}]))
        for group,proto,port in (("tls","tcp",443),("dns","udp",53),("dns","tcp",53)):
            if suffix=="out":
                rows.append(tuple_rule(group,proto,port,"original",True))
                rows.append(tuple_rule(group,proto,port,"original"))
            else:rows.append(tuple_rule(group,proto,port,"reply"))
        rows.append(terminal(d.TAG+"_"+suffix))
    return rows

class SealedDriverContractTests(unittest.TestCase):
    def test_exact_anchor_tuple_and_counters(self):
        rows=table()
        self.assertEqual(d.registry_packets(rows),4)
        d.checked_rules(rows)
        rows[0],rows[1]=rows[1],rows[0]
        with self.assertRaises(ValueError):d.checked_rules(rows)
        rows=table();tls=d.rules(rows,d.TAG+"_out")[2]
        tls["expr"].pop(5) # missing original tuple set membership
        with self.assertRaises(ValueError):d.checked_rules(rows)
        rows=table();d.rules(rows,d.TAG+"_in")[1]["expr"][-1]={"drop":None}
        with self.assertRaises(ValueError):d.checked_rules(rows)
        rows=table();d.rules(rows,d.TAG+"_out")[-1]["expr"][-1]={"accept":None}
        with self.assertRaises(ValueError):d.checked_rules(rows)
    def test_live_and_explicit_empty_timeout_sets(self):
        a={host:["8.8.4.4"] for host in d.HOSTS}
        def entry(group,addrs):
            return {"set":{"name":d.TAG+"_"+group,"type":"ipv4_addr","flags":["timeout"],
                           "elem":[{"elem":{"val":x,"timeout":120,"expires":119}} for x in addrs]}}
        rows=[entry("tls",["8.8.4.4"]),entry("dns",list(d.DNS))]
        for group in ("tls","dns"):d.set_values(rows,group,True,a)
        with self.assertRaises(ValueError):d.set_values(rows,"tls",False,a)
        rows[0]["set"]["elem"][0]["elem"]["timeout"]=121
        with self.assertRaises(ValueError):d.set_values(rows,"tls",True,a)
        rows[0]["set"]["elem"]=[];rows[1]["set"]["elem"]=[]
        for group in ("tls","dns"):d.set_values(rows,group,False,a)
        with self.assertRaises(ValueError):d.set_values(rows+rows[:1],"tls",False,a)
    def test_normalization_does_not_hide_rule_drift(self):
        before=table()
        after=json.loads(json.dumps(before))
        d.rules(after,d.TAG+"_out")[1]["expr"][-2]["counter"]["packets"]=9
        self.assertEqual(d.normalized(before),d.normalized(after))
        d.rules(after,d.TAG+"_out")[1]["expr"][-1]={"drop":None}
        self.assertNotEqual(d.normalized(before),d.normalized(after))
    def test_closed_failure_packet_presence_and_invalid_counters(self):
        rows=table()
        self.assertEqual(d.failure_packet_presence(rows),"1111")
        out=d.rules(rows,d.TAG+"_out");inc=d.rules(rows,d.TAG+"_in")
        def set_count(rule,value):
            next(x["counter"] for x in rule["expr"] if "counter" in x)["packets"]=value
        for rule in out[1:3]+inc[2:4]:set_count(rule,0)
        self.assertEqual(d.failure_packet_presence(rows),"1001")
        for rule in out[3:7]+inc[1:2]:set_count(rule,0)
        self.assertEqual(d.failure_packet_presence(rows),"0000")
        set_count(out[3],2)
        for bad in (True,-1,1<<40,"RAW_PRIVATE"):
            set_count(out[4],bad)
            with self.assertRaises(ValueError):d.failure_packet_presence(rows)
        self.assertEqual(len(d.PULL_FAILURE_STAGES),238)
        for prefix in d.PULL_FAILURE_PREFIXES:
            for bits in d.NET_BITS:
                for close in d.NET_CLOSE:
                    self.assertIn(d.failure_network_stage(prefix,bits,close),d.STAGES)
        for stage,bits,close in (("other","1111","verified"),("acquire-guest-pull-command","00000","verified"),
                                 ("acquire-guest-pull-command","1001","raw")):
            with self.assertRaises(ValueError):d.failure_network_stage(stage,bits,close)

    def test_failed_pull_explicit_cleanup_is_failure_only_even_on_drift_or_apply_error(self):
        for bad_snapshot,bad_apply in ((False,False),(True,False),(False,True)):
            fence=object.__new__(d.Fence);fence.opened=True;fence.explicit=False;fence.failed=False
            fence.directory=object();binding=object();process=object();calls=[]
            def current(_):return binding
            fence.bind=current
            def snapshot():
                if bad_snapshot:raise ValueError("RAW_PRIVATE")
                return table()
            fence.policy_rows=snapshot
            fence.assert_policy=lambda opened: self.assertFalse(opened) or 0
            class Sysctl:
                def write_text(self,value):calls.append(("sysctl",value));return len(value)
                def read_text(self):return "0\n"
            def apply(directory,name):
                self.assertIs(directory,fence.directory);calls.append(("apply",name))
                if bad_apply:raise ValueError("RAW_PRIVATE")
            def run(args):calls.append(("run",args))
            with patch.object(d,"apply",apply),patch.object(d,"Path",lambda name:Sysctl()),patch.object(d,"run",run),\
                 patch.object(d,"read_link",lambda name:{"flags":[]}),patch.object(d.direct,"no_uplink",lambda links:None):
                bits,closed=fence.failed_pull(binding,process)
                self.assertTrue(fence.failed);self.assertFalse(fence.explicit)
                self.assertEqual(bits,"unknown" if bad_snapshot else "1111")
                self.assertEqual(closed,"unknown" if bad_apply else "verified")
                self.assertEqual(calls,[( "apply","revoke.nft"),("sysctl","0\n"),
                    ("run",["ip","route","del","default","via","10.0.2.2","dev",d.UPLINK]),
                    ("run",["ip","link","set",d.UPLINK,"down"])])
                with self.assertRaises(ValueError):fence.failed_pull(binding,process)
                with self.assertRaises(ValueError):fence.read_closed(binding,process)
    def test_receipt_limits_and_no_packet_or_http_claim(self):
        checks=d.expect_checks("a"*64)
        receipt=d.receipt({"schema":1},{"version":"v55.0"},checks)
        self.assertFalse(receipt["network"]["actual_post_revoke_vm_packet_claim"])
        self.assertTrue(checks["kernel_readback_before_single_run"])
        self.assertTrue(checks["no_workload_http_claim"])
        with self.assertRaises(ValueError):d.receipt({}, {}, {**checks,"unverified":True})
        with self.assertRaises(ValueError):d.expect_checks("0"*64)

class DriverSequenceIntegration(unittest.TestCase):
    def test_driver_order_against_exact_wire_module(self):
        # Actual strict pure verifier + fake guest/fence. This exercises the
        # integration call contract, not production network or KVM.
        if not (Path(__file__).with_name("kvm-numeric-echo-sealed-wire.py")).is_file():
            self.skipTest("held guest wire prerequisite not yet integrated")
        m=d.load("test_exact_sealed_wire","kvm-numeric-echo-sealed-wire.py")
        token="secret";cache="b"*64;obj="c"*64;events=[];state=["fresh"];fail_pull=[None]
        binding=m.GuardBinding(3,4,50,1234)
        def reply(status,value):return status,["no-store"],json.dumps(value,separators=(",",":")).encode()
        def proof():
            return {"name":m.NAME,"image":m.IMAGE,"status":"running","profile":m.PROFILE,
                    "version":1,"container_id_sha256":obj,"manifest_digest":m.MANIFEST,"config_digest":m.CONFIG,
                    "outer_uid_count":131072,"outer_gid_count":131072,"child_uid_base":65536,"child_gid_base":65536,
                    "child_uid_count":65536,"child_gid_count":65536,"guest_uid":66536,"guest_gid":66536,
                    "distinct_user_namespace":True,"zero_capabilities":True,"no_new_privileges":True,
                    "seccomp_filter":True,"pids_limit":512,"no_ports":True}
        class Fence:
            registry=7
            def __init__(self):self.closed=False
            def bind(self,_):return binding
            def open(self):
                events.append("lease");now=time.monotonic();return now,m.conservative_lease_deadline(now)
            def failed_pull(self,actual,_):
                assert actual==binding
                events.append("failure-revoke");self.closed=True
                return "1001","verified"
            def revoke(self,actual,_):
                assert actual==binding
                events.append("revoke");self.closed=True
            def read_closed(self,actual,_):
                assert self.closed and actual==binding
                events.append("readback")
                return m.ClosedGuardObservation(binding,time.monotonic(),True,True,True,True,True,True,True)
            def assert_policy(self,opened):assert not opened and self.closed;return self.registry
        fence=Fence()
        prefix=d.BASE+"/"+d.NAME
        def call(method,path,body=None,timeout=65,auth=token):
            if (method,path) in d.prior.ROUTES:return reply(404,{})
            if auth!=token:return reply(401,{})
            if path==d.health.HEALTH_PATH:
                return reply(200,m.HEALTH) if method=="GET" else reply(405,{})
            if path==d.BASE+"/admit":return reply(405,{})
            if path==d.BASE+"/acquire":
                if body!={"name":d.NAME} and body!={"name":d.OTHER}:return reply(400,{})
                if state[0]!="fresh":return reply(503,d.prior.ERROR)
                events.append("acquire")
                if fail_pull[0]:
                    state[0]="failed"
                    return reply(503,{**d.prior.ERROR,"category":fail_pull[0]})
                state[0]="acquired";return reply(200,m._acquire_expected(cache))
            if path==prefix+"/cache-proof":
                assert fence.closed and state[0]=="acquired";events.append("cache-proof")
                return reply(200,m._acquire_expected(cache))
            if path==prefix+"/run":
                assert fence.closed and state[0]=="acquired" and body=={"cache_receipt_sha256":cache}
                events.append("run");state[0]="running";return reply(200,proof())
            if path==d.BASE:
                return reply(200,m.inventory(obj,state[0]) if state[0] in ("running","stopped") else [])
            if path==prefix+"/proof":
                return reply(200,proof()) if state[0]=="running" else reply(503,d.prior.ERROR)
            if path==prefix+"/stop":
                assert state[0]=="running";state[0]="stopped";return reply(200,m.lifecycle(obj,"stopped"))
            if path==prefix+"/start":
                if state[0]!="stopped":return reply(503,d.prior.ERROR)
                state[0]="running";return reply(200,proof())
            if path==prefix and method=="DELETE":
                assert state[0]=="stopped";state[0]="retired";return reply(200,m.lifecycle(obj,"deleted"))
            if path==d.QUIESCE:return reply(200,{"synced":True})
            raise AssertionError("unexpected call")
        def boot():events.append("boot")
        def shutdown():events.append("shutdown")
        self.assertEqual(d.exercise(m,call,boot,shutdown,fence,lambda:None,token),obj)
        self.assertEqual(events.count("run"),1)
        self.assertEqual(events.count("acquire"),1)
        self.assertLess(events.index("lease"),events.index("acquire"))
        self.assertLess(events.index("acquire"),events.index("revoke"))
        self.assertLess(events.index("revoke"),events.index("cache-proof"))
        self.assertEqual(events[events.index("run")-1],"readback")
        self.assertEqual(events.count("boot"),3)
        self.assertEqual(events.count("shutdown"),3)
        # On the combined held wire, exercise every exact subtype against
        # the real sequence. On the prior wire, only legacy pull_command exists.
        for category,prefix in m.ACQUIRE_FAILURE_STAGES.items():
            if prefix not in d.PULL_FAILURE_PREFIXES:continue
            events.clear();state[0]="fresh";fail_pull[0]=category;fence=Fence()
            with self.assertRaises(ValueError):d.exercise(m,call,boot,shutdown,fence,lambda:None,token)
            self.assertEqual(d.STAGE,prefix+"-net-1001-close-verified")
            self.assertEqual(events.count("acquire"),1)
            self.assertEqual(events.count("failure-revoke"),1)
            self.assertNotIn("cache-proof",events);self.assertNotIn("run",events)
            self.assertNotIn("revoke",events)


if __name__=="__main__":unittest.main()

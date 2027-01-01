#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure driver readback and receipt tests. No nft, network or VMM invocation."""
import importlib.util
import json
from pathlib import Path
import unittest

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
    def test_receipt_limits_and_no_packet_or_http_claim(self):
        checks=d.expect_checks("a"*64)
        receipt=d.receipt({"schema":1},{"version":"v55.0"},checks)
        self.assertFalse(receipt["network"]["actual_post_revoke_vm_packet_claim"])
        self.assertTrue(checks["kernel_readback_before_single_run"])
        self.assertTrue(checks["no_workload_http_claim"])
        with self.assertRaises(ValueError):d.receipt({}, {}, {**checks,"unverified":True})
        with self.assertRaises(ValueError):d.expect_checks("0"*64)

if __name__=="__main__":unittest.main()

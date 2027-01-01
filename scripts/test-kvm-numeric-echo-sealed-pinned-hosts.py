"""Pure held pinned-hosts driver checks, never runs network/VM/renderer."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch
from types import SimpleNamespace

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(path))
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod
d=load("pinned","kvm-numeric-echo-sealed-pinned-hosts.py")
gate=load("candidate_gate","kvm-candidate-output.py")
class TestPinnedDriver(unittest.TestCase):
    def test_dynamic_tls_only_kernel_set(self):
        a={host:["8.8.4.4"] for host in d.HOSTS}
        def row(group,elements):
            return {"set":{"name":d.TAG+"_"+group,"type":"ipv4_addr","flags":["timeout"],"elem":elements}}
        tls={"elem":{"val":"8.8.4.4","timeout":31,"expires":29}}
        rows=[row("tls",[tls]),row("dns",[])]
        d.set_values(rows,"tls",True,a,31)
        d.set_values(rows,"dns",True,a,31)
        with self.assertRaises(ValueError):d.set_values(rows,"tls",True,a,120)
        rows[1]["set"]["elem"]=[{"elem":{"val":"1.1.1.1","timeout":31,"expires":29}}]
        with self.assertRaises(ValueError):d.set_values(rows,"dns",True,a,31)
    def test_open_commit_deadline_fences_uncertain_nft_before_forward(self):
        # Actual open orchestration with pure mocked effects; no procfs or
        # real process/network access. A late kernel commit is never a lease.
        f=object.__new__(d.Fence);f.opened=False;f.explicit=False;f.failed=False
        f.prepared=object();f.addresses={host:["8.8.4.4"] for host in d.HOSTS}
        f.outer_ns="net:[1]";f.directory=Path("/fixture/prepare")
        binding=object();proc=object();events=[]
        f.assert_policy=lambda opened: 0
        f.bind=lambda p:binding
        f.check_manifest=lambda *_:None
        f.failed_pull=lambda *_:events.append("explicit-close")
        lease=SimpleNamespace(kernel_seconds=30,host_deadline_ns=40_000_000_000,
                              commit_deadline_ns=13_000_000_000)
        # Drive an expiry after nft returns, but before any forwarding write.
        ticks=iter([10_000_000_000,10_100_000_000,13_000_000_001])
        with patch.object(d.prior,"read_line",return_value=b"wire"), \
             patch.object(d.dns_transport,"decode_wire",return_value=object()), \
             patch.object(d.dns_transport.proof,"fresh_lease",return_value=lease), \
             patch.object(d.time,"monotonic_ns",side_effect=lambda:next(ticks)), \
             patch.object(d,"emit",return_value={}), \
             patch.object(d.Path,"mkdir"), \
             patch.object(d.health,"bounded",return_value=b"fixed"), \
             patch.object(d.subprocess,"run",side_effect=lambda *a,**k:events.append("nft")), \
             patch.object(d,"fixed_json",return_value=[{"dst":"default","dev":d.UPLINK,"gateway":"10.0.2.2"}]), \
             patch.object(d.Path,"write_text",side_effect=lambda *a,**k:events.append("forward")):
            with patch("builtins.print"):
                with self.assertRaises(ValueError):f.open(binding,proc)
        self.assertEqual(events,["nft","explicit-close"])
        self.assertTrue(f.opened)

    def test_drift_or_pipe_failure_cannot_emit_or_open(self):
        for bad_pipe in (False,True):
            f=object.__new__(d.Fence);f.opened=False;f.explicit=False;f.failed=False
            f.prepared=object();f.addresses={host:["8.8.4.4"] for host in d.HOSTS}
            f.assert_policy=lambda opened:0
            binding=object();f.bind=lambda _:binding
            read=ValueError("pipe") if bad_pipe else b"wire"
            with patch.object(d.prior,"read_line",side_effect=read if bad_pipe else None,
                              return_value=b"wire"), \
                 patch.object(d.dns_transport,"decode_wire",return_value=object()), \
                 patch.object(d.dns_transport.proof,"fresh_lease",side_effect=ValueError("drift")), \
                 patch.object(d,"emit") as emit,patch.object(d.subprocess,"run") as nft, \
                 patch.object(d.Path,"write_text") as forward,patch("builtins.print"):
                with self.assertRaises(ValueError):f.open(binding,object())
                emit.assert_not_called();nft.assert_not_called();forward.assert_not_called()
            self.assertFalse(f.opened)

    def test_distinct_closed_receipt_has_no_normal_dns_claim(self):
        checks=d.expect_checks("a"*64,"b"*64,31)
        result=d.receipt({"schema":1},{"version":"v55.0"},checks)
        self.assertEqual(result["kind"],"ironcell_numeric_echo_sealed_pinned_hosts_kvm_v1")
        self.assertFalse(result["network"]["guest_dns"])
        self.assertFalse(result["network"]["normal_resolver_claim"])
        self.assertFalse(result["network"]["causal_proof_claim"])
        self.assertEqual(result["network"]["outer_resolver"],"1.1.1.1:53/tcp")
        for bad in (0,121,True):
            with self.assertRaises(ValueError):d.expect_checks("a"*64,"b"*64,bad)
    def test_distinct_fixed_marker_gate(self):
        import re
        success,allowed=gate.SPECS["numeric-echo-sealed-pinned-hosts"]
        self.assertEqual(success,"Numeric Echo sealed pinned-hosts KVM acceptance completed")
        prefix="Numeric Echo sealed pinned-hosts KVM acceptance failed at "
        self.assertTrue(all(re.fullmatch(allowed,prefix+stage) for stage in d.STAGES))
        for bad in ("unknown","dns-refresh raw-secret","acquire-guest-pull-foo-net-0000-close-verified"):
            self.assertIsNone(re.fullmatch(allowed,prefix+bad))
if __name__=="__main__":unittest.main()

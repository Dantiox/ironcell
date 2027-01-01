#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure/loopback-free synthetic schema5 fixtures. Never executes live kernel code."""
from dataclasses import replace
import importlib.util
import json
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location("sealed_wire",Path(__file__).with_name("kvm-numeric-echo-sealed-wire.py"))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
CACHE="a"*64
OBJECT="b"*64
BINDING=m.GuardBinding(3,4,50,1234)


def reply(status,value):
    return status,["no-store"],json.dumps(value,separators=(",",":")).encode()


def acquisition():
    return {"name":m.NAME,"profile":m.PROFILE,"version":1,"manifest_digest":m.MANIFEST,
        "config_digest":m.CONFIG,"cache_receipt_sha256":CACHE,"containers_empty":True,
        "volumes_empty":True,"image_mounts_empty":True,"sole_pinned_image":True}


def proof():
    return {"name":m.NAME,"image":m.IMAGE,"status":"running","profile":m.PROFILE,"version":1,
        "container_id_sha256":OBJECT,"manifest_digest":m.MANIFEST,"config_digest":m.CONFIG,
        "outer_uid_count":131072,"outer_gid_count":131072,"child_uid_base":65536,
        "child_gid_base":65536,"child_uid_count":65536,"child_gid_count":65536,
        "guest_uid":66536,"guest_gid":66536,"distinct_user_namespace":True,
        "zero_capabilities":True,"no_new_privileges":True,"seccomp_filter":True,
        "pids_limit":512,"no_ports":True}


class Fixture:
    def __init__(self):
        self.now=5.0
        self.session=object()
        self.seq=m.SealedSequence(self.session,BINDING,lambda:self.now)
        self.events=[]
        self.responses=[]
        self.closed=False

    def call(self,method,path,body=None,timeout=None):
        self.events.append((method,path,body,timeout))
        if not self.responses: raise AssertionError("unexpected call")
        result=self.responses.pop(0)
        if isinstance(result,BaseException):raise result
        if callable(result):return result()
        return result

    def revoke(self,binding):
        assert binding==BINDING
        self.events.append("revoke")
        self.closed=True

    def read_closed(self,binding):
        assert binding==BINDING and self.closed
        self.events.append("readback")
        return m.ClosedGuardObservation(binding,self.now,True,True,True,True,True,True,True)

    def preflight(self):
        self.responses=[reply(200,m.HEALTH),reply(200,[])]
        self.seq.preflight(self.call,self.session)

    def acquire(self):
        self.preflight()
        self.responses=[reply(200,m.HEALTH),reply(200,acquisition())]
        self.seq.acquire(self.call,self.session,self.now,self.now+120)

    def cache(self):
        self.acquire()
        self.responses=[reply(200,acquisition())]
        self.seq.revoke_and_cache(self.call,self.session,self.revoke,self.read_closed)


class TestSealedWire(unittest.TestCase):
    def test_float_lease_rounding_is_conservative_and_strict(self):
        # Actual binary64 clocks near this uptime can round a nominal
        # start+120 interval up by one ULP on subtraction.
        start=100.00000000000004
        self.assertGreater((start+m.LEASE_MAX)-start,m.LEASE_MAX)
        deadline=m.conservative_lease_deadline(start)
        self.assertLess(deadline,start+m.LEASE_MAX)
        self.assertLessEqual(deadline-start,m.LEASE_MAX)
        f=Fixture();f.now=start;f.preflight()
        f.responses=[reply(200,m.HEALTH),reply(200,acquisition())]
        f.seq.acquire(f.call,f.session,start,deadline)
        self.assertEqual(f.seq.phase,"acquired")
        for invalid in (start+m.LEASE_MAX,start+m.LEASE_MAX+1):
            f=Fixture();f.now=start;f.preflight();before=list(f.events)
            with self.assertRaises(ValueError):f.seq.acquire(f.call,f.session,start,invalid)
            self.assertEqual(f.seq.acquire_stage,"acquire-window")
            self.assertEqual(f.seq.phase,"failed")
            self.assertEqual(f.events,before)
        for start in (0.,1.,1e6):
            self.assertTrue(0<m.conservative_lease_deadline(start)-start<=m.LEASE_MAX)

    def test_acquire_fixed_diagnostic_stages_never_authorize_failure(self):
        cases=[
            ("acquire-health-transport",[TimeoutError("secret")]),
            ("acquire-health-response",[reply(503,m.ERROR)]),
            ("acquire-post-transport",[reply(200,m.HEALTH),ValueError("secret")]),
            ("acquire-post-503",[reply(200,m.HEALTH),reply(503,m.ERROR)]),
            ("acquire-post-non200",[reply(200,m.HEALTH),reply(409,{})]),
            ("acquire-receipt",[reply(200,m.HEALTH),reply(200,{"secret":"not a receipt"})]),
        ]
        for stage,responses in cases:
            with self.subTest(stage=stage):
                f=Fixture();f.preflight();f.responses=list(responses)
                with self.assertRaisesRegex(ValueError,"sealed runtime sequence failed") as err:
                    f.seq.acquire(f.call,f.session,f.now,f.now+120)
                self.assertNotIn("secret",str(err.exception))
                self.assertEqual(f.seq.acquire_stage,stage)
                self.assertEqual(f.seq.phase,"failed")
                with self.assertRaises(ValueError):f.seq.run(f.call,f.session,f.read_closed)
        f=Fixture();f.preflight()
        with self.assertRaises(ValueError):f.seq.acquire(f.call,f.session,f.now,f.now)
        self.assertEqual(f.seq.acquire_stage,"acquire-window")
        f=Fixture();f.preflight()
        def late():
            f.now+=121
            return reply(200,acquisition())
        f.responses=[reply(200,m.HEALTH),late]
        with self.assertRaises(ValueError):f.seq.acquire(f.call,f.session,f.now,f.now+120)
        self.assertEqual(f.seq.acquire_stage,"acquire-deadline")
        self.assertEqual(f.seq.phase,"failed")

    def test_exact_typed_pull_subtypes_are_closed_and_never_permission(self):
        expected={
            "pull_timeout":"acquire-guest-pull-timeout",
            "pull_spawn":"acquire-guest-pull-spawn",
            "pull_io":"acquire-guest-pull-io",
            "pull_output_limit":"acquire-guest-pull-output-limit",
            "pull_exit_nonzero":"acquire-guest-pull-exit-nonzero",
            "pull_signaled":"acquire-guest-pull-signaled",
        }
        for category, stage in expected.items():
            f=Fixture();f.preflight()
            response=reply(503,{"error":m.ERROR["error"],"category":category})
            f.responses=[reply(200,m.HEALTH),response]
            with self.assertRaises(ValueError):f.seq.acquire(f.call,f.session,f.now,f.now+120)
            self.assertEqual(f.seq.acquire_stage,stage)
            self.assertEqual(f.seq.phase,"failed")
            with self.assertRaises(ValueError):f.seq.run(f.call,f.session,f.read_closed)
        for category in ("pull-exit-nonzero","pull_exit_1","pull_signaled raw","pull_stderr","pull_timeout-secret"):
            self.assertEqual(m.acquire_failure_stage(reply(503,{"error":m.ERROR["error"],"category":category})),"acquire-post-503")

    def test_closed_guest_acquire_diagnostic_is_never_authorization(self):
        for code, stage in m.ACQUIRE_FAILURE_STAGES.items():
            f=Fixture();f.preflight()
            response=reply(503,{"error":m.ERROR["error"],"category":code})
            f.responses=[reply(200,m.HEALTH),response]
            with self.assertRaises(ValueError):f.seq.acquire(f.call,f.session,f.now,f.now+120)
            self.assertEqual(f.seq.acquire_stage,stage)
            self.assertEqual(f.seq.phase,"failed")
            with self.assertRaises(ValueError):f.seq.run(f.call,f.session,f.read_closed)
        invalid=[
            reply(503,m.ERROR),
            reply(503,{"error":m.ERROR["error"],"category":"unknown raw secret"}),
            reply(503,{"error":m.ERROR["error"],"category":"pull_command","raw":"secret"}),
            reply(503,{"error":"other","category":"pull_command"}),
            reply(503,{"error":m.ERROR["error"],"category":True}),
            (503,["no-cache"],reply(503,{"error":m.ERROR["error"],"category":"pull_command"})[2]),
            (503,["no-store"],b"x"*513),
            (503,["no-store"],b'{"error":"numeric Echo owner or proof unavailable; no retry or fallback","category":"pull_command","category":"pull_id"}'),
        ]
        for response in invalid:
            self.assertEqual(m.acquire_failure_stage(response),"acquire-post-503")
        self.assertEqual(m.acquire_failure_stage(reply(200,{"error":m.ERROR["error"],"category":"pull_command"})),"acquire-post-503")

    def test_exact_receipts_and_type_rejection(self):
        self.assertEqual(m.acquire_receipt(reply(200,acquisition())),CACHE)
        m.cache_proof(reply(200,acquisition()),CACHE)
        self.assertEqual(m.proof(reply(200,proof())),OBJECT)
        m.exact_health(reply(200,m.HEALTH))
        self.assertEqual(len(acquisition()),10)
        m.exact_denial(reply(503,m.ERROR),503)
        m.exact_denial((405,["no-store"],b""),405)
        with self.assertRaises(ValueError):m.exact_denial(reply(503,{"error":"other"}),503)
        with self.assertRaises(ValueError):m.exact_denial((405,[],b""),405)
        for key,bad in (("name","other"),("profile","http_echo_numeric_v1"),("version",True),
            ("manifest_digest","wrong"),("config_digest","wrong"),("cache_receipt_sha256","0"*64),
            ("containers_empty",1),("volumes_empty",False),("image_mounts_empty",False),("sole_pinned_image",False)):
            with self.subTest(key=key):
                with self.assertRaises(ValueError):m.acquire_receipt(reply(200,dict(acquisition(),**{key:bad})))
                missing=acquisition();missing.pop(key)
                with self.assertRaises(ValueError):m.acquire_receipt(reply(200,missing))
        for value in (dict(acquisition(),lease_revoked=True),dict(acquisition(),cache_receipt_sha256="e"*64)):
            with self.assertRaises(ValueError):m.cache_proof(reply(200,value),CACHE)
        with self.assertRaises(ValueError):m.acquire_receipt((200,["no-store"],b'{"version":1,"version":1}'))
        with self.assertRaises(ValueError):m.exact_health(reply(200,dict(m.HEALTH,guest_variant="disjoint_numeric_echo_release_v1")))
        for key,bad in (("profile","http_echo_numeric_v1"),("container_id_sha256","0"*64),("guest_uid",0),("version",True),
                        ("zero_capabilities",False),("pids_limit",513),("no_ports",False)):
            with self.assertRaises(ValueError):m.proof(reply(200,dict(proof(),**{key:bad})),OBJECT)

    def test_wire_strict_bound_no_store_and_eof(self):
        def wire(headers,body=b"{}",status=b"200 OK"):
            return b"HTTP/1.1 "+status+b"\r\n"+b"".join(x+b"\r\n" for x in headers)+b"\r\n"+body
        base=[b"Content-Type: application/json",b"Cache-Control: no-store"]
        self.assertEqual(m.parse_wire(wire(base+[b"Content-Length: 2",b"Connection: close"])),(200,["no-store"],b"{}"))
        self.assertEqual(m.parse_wire(wire(base+[b"Transfer-Encoding: chunked"],b"2\r\n{}\r\n0\r\n\r\n")),(200,["no-store"],b"{}"))
        for headers,body in ((base+[b"Content-Length: 2"],b"{}x"),
            (base+[b"Content-Length: 2",b"Content-Encoding: gzip"],b"{}"),
            (base+[b"Content-Length: 2",b"Trailer: x"],b"{}"),
            (base+[b"Content-Length: 2",b"Connection: keep-alive"],b"{}"),
            (base+[b"Content-Length: 2",b"Cache-Control: no-store"],b"{}"),
            ([b"Content-Type: application/json",b"Content-Length: 2"],b"{}"),
            (base+[b"Content-Length: 2",b"Transfer-Encoding: chunked"],b"{}"),
            (base+[b"Content-Length: 4000"],b"x"*4000),
            (base+[b"Transfer-Encoding: chunked"],b"2\r\n{}\r\n0\r\n\r\nx")):
            with self.assertRaises(ValueError):m.parse_wire(wire(headers,body))

    def test_successful_order_and_exact_object_independent_proof(self):
        f=Fixture();f.cache()
        f.responses=[reply(200,m.HEALTH),reply(200,proof()),reply(200,m.inventory(OBJECT,"running")),reply(200,proof())]
        self.assertEqual(f.seq.run(f.call,f.session,f.read_closed),OBJECT)
        self.assertEqual(f.seq.phase,"registered")
        self.assertEqual(f.events,[("GET",m.HEALTH_PATH,None,5),("GET",m.BASE,None,65),
            ("GET",m.HEALTH_PATH,None,5),("POST",m.BASE+"/acquire",{"name":m.NAME},110),
            "revoke","readback",("GET",m.PREFIX+"/cache-proof",None,65),
            ("GET",m.HEALTH_PATH,None,5),"readback",("POST",m.PREFIX+"/run",{"cache_receipt_sha256":CACHE},125),
            ("GET",m.BASE,None,65),("GET",m.PREFIX+"/proof",None,65)])
        with self.assertRaises(ValueError):f.seq.run(f.call,f.session,f.read_closed)
        self.assertEqual(f.seq.phase,"failed")

    def test_expiry_only_lost_response_and_wrong_session_never_run(self):
        for failure in ("lost","expired","other"):
            f=Fixture();f.preflight()
            f.responses=[reply(200,m.HEALTH),TimeoutError("private")]
            if failure=="expired":
                def late():
                    f.now+=121
                    return reply(200,acquisition())
                f.responses[-1]=late
            with self.assertRaises(ValueError):f.seq.acquire(f.call,object() if failure=="other" else f.session,5,125)
            prior=list(f.events)
            with self.assertRaises(ValueError):f.seq.revoke_and_cache(f.call,f.session,f.revoke,f.read_closed)
            with self.assertRaises(ValueError):f.seq.run(f.call,f.session,f.read_closed)
            self.assertEqual(f.events,prior);self.assertEqual(f.seq.phase,"failed")
        f=Fixture();f.acquire();f.now=125
        with self.assertRaises(ValueError):f.seq.revoke_and_cache(f.call,f.session,f.revoke,f.read_closed)
        self.assertNotIn("revoke",f.events)

    def test_failed_revoke_or_current_readback_never_fetches_cache_or_runs(self):
        bad_observations=(
            lambda f,b:False,
            lambda f,b:replace(f.read_closed(b),binding=replace(b,vmm_start_ticks=999)),
            lambda f,b:replace(f.read_closed(b),observed_at=f.now-1),
            lambda f,b:replace(f.read_closed(b),lease_sets_empty=False),
            lambda f,b:replace(f.read_closed(b),forwarding_disabled=1),
            lambda f,b:replace(f.read_closed(b),uplink_down=False),
            lambda f,b:replace(f.read_closed(b),default_route_absent=False),
            lambda f,b:replace(f.read_closed(b),terminal_drop_verified=False),
            lambda f,b:replace(f.read_closed(b),established_marked_flow_fence_verified=False),
            lambda f,b:replace(f.read_closed(b),input_guard_verified=False),
        )
        f=Fixture();f.acquire()
        with self.assertRaises(ValueError):f.seq.revoke_and_cache(f.call,f.session,lambda _:False,f.read_closed)
        self.assertNotIn("readback",f.events)
        for observation in bad_observations:
            f=Fixture();f.acquire()
            with self.assertRaises(ValueError):f.seq.revoke_and_cache(f.call,f.session,f.revoke,lambda b:observation(f,b))
            self.assertFalse(any(isinstance(e,tuple) and e[1].endswith("cache-proof") for e in f.events))
            f=Fixture();f.cache();f.responses=[reply(200,m.HEALTH)]
            with self.assertRaises(ValueError):f.seq.run(f.call,f.session,lambda b:observation(f,b))
            self.assertFalse(any(isinstance(e,tuple) and e[1].endswith("/run") for e in f.events))

    def test_changed_cache_wrong_object_and_cancel_fail_closed(self):
        f=Fixture();f.acquire();f.responses=[reply(200,dict(acquisition(),cache_receipt_sha256="e"*64))]
        with self.assertRaises(ValueError):f.seq.revoke_and_cache(f.call,f.session,f.revoke,f.read_closed)
        with self.assertRaises(ValueError):f.seq.run(f.call,f.session,f.read_closed)
        f=Fixture();f.cache();f.responses=[reply(200,m.HEALTH),reply(200,proof()),reply(200,m.inventory(OBJECT,"running")),reply(200,dict(proof(),container_id_sha256="c"*64))]
        with self.assertRaises(ValueError):f.seq.run(f.call,f.session,f.read_closed)
        self.assertEqual(f.seq.phase,"failed")
        f=Fixture();f.cache();f.responses=[reply(200,m.HEALTH)]
        def cancelling(b):
            value=f.read_closed(b);f.seq.cancel();return value
        with self.assertRaises(ValueError):f.seq.run(f.call,f.session,cancelling)
        self.assertFalse(any(isinstance(e,tuple) and e[1].endswith("/run") for e in f.events))
        f=Fixture();f.preflight();f.responses=[reply(200,m.HEALTH),KeyboardInterrupt()]
        with self.assertRaises(KeyboardInterrupt):f.seq.acquire(f.call,f.session,5,125)
        self.assertEqual(f.seq.phase,"failed")
        with self.assertRaises(ValueError):f.seq.run(f.call,f.session,f.read_closed)

if __name__=="__main__":
    unittest.main()

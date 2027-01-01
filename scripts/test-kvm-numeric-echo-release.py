#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure fixtures and syntax only. No local KVM, Podman, namespace or network calls."""
import hashlib
import io
import http.client
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("release","scripts/kvm-numeric-echo-release.py" if Path("scripts/kvm-numeric-echo-release.py").is_file() else ROOT/"scripts/kvm-numeric-echo-release.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
ADDR={name:[ip] for name,ip in zip(m.HOSTS,("8.8.4.4","9.9.9.9","149.112.112.112"))}
HASH="f"*64
def reply(status,value):return status,["no-store"],json.dumps(value,separators=(",",":")).encode()
def proof_data():
    return {"name":m.NAME,"image":m.IMAGE,"status":"running","profile":"http_echo_numeric_v1","version":1,"container_id_sha256":HASH,
        "manifest_digest":m.IMAGE.rsplit("@",1)[1],"config_digest":m.CONFIG,"outer_uid_count":131072,"outer_gid_count":131072,
        "child_uid_base":65536,"child_gid_base":65536,"child_uid_count":65536,"child_gid_count":65536,"guest_uid":66536,"guest_gid":66536,
        "distinct_user_namespace":True,"zero_capabilities":True,"no_new_privileges":True,"seccomp_filter":True,"pids_limit":512,"no_ports":True}

class TestRelease(unittest.TestCase):
    def test_public_allowlist_strict(self):
        self.assertEqual(m.checked_addresses(ADDR),ADDR)
        for ip in ("127.0.0.1","169.254.169.254","10.0.0.1","172.16.0.1","192.168.0.1","100.64.0.1","198.51.100.1","192.88.99.1","224.0.0.1","240.0.0.1","::1"):
            with self.assertRaises((ValueError,TypeError)):m.public_ipv4(ip)
        for data in ({**ADDR,"evil.example":["1.1.1.1"]},{**ADDR,m.HOSTS[0]:["8.8.4.4"]*2},{**ADDR,m.HOSTS[0]:[]}):
            with self.assertRaises(ValueError):m.checked_addresses(data)
    def test_network_closed_rules(self):
        guard=m.guard_rules(m.TAP,ADDR).decode()
        enabled=m.forwarding(ADDR,True).decode()
        disabled=m.forwarding(ADDR,False).decode()
        self.assertIn("policy drop",guard)
        self.assertIn("ether saddr "+m.direct.GUEST_MAC,guard)
        self.assertIn("tcp dport 443",guard)
        self.assertIn("ip daddr { 8.8.4.4, 9.9.9.9, 149.112.112.112 }",guard.replace("149.112.112.112, 8.8.4.4, 9.9.9.9","8.8.4.4, 9.9.9.9, 149.112.112.112"))
        self.assertIn("ct direction reply ct state established",enabled)
        self.assertIn("ct direction original counter name registry",enabled)
        self.assertNotIn("accept",disabled)
        self.assertNotIn("established",disabled)
        self.assertNotIn("443",disabled)
        self.assertIn("forward_denied drop",disabled)
        self.assertLess(len(guard),4096);self.assertLess(len(enabled),4096)
        frame=m.packet("169.254.169.254")
        self.assertEqual(len(frame),54);self.assertEqual(frame[23],6)
        self.assertEqual(m.direct.checksum(frame[14:34]),0)
        self.assertEqual(m.direct.checksum(frame[26:34]+b"\x00\x06\x00\x14"+frame[34:]),0)
    def test_exact_proof_and_receipt(self):
        value=proof_data()
        self.assertEqual(m.proof(reply(200,value),200),HASH)
        for bad in (dict(value,guest_uid=0),dict(value,version=True),dict(value,pids_limit=513),dict(value,no_ports=False),dict(value,container_id_sha256="b"*64),dict(value,container_id_sha256="0"*64),dict(value,unknown=True)):
            with self.assertRaises(ValueError):m.proof(reply(200,bad),200,HASH)
        with self.assertRaises(ValueError):m.proof(reply(201,value),200,HASH)
        with self.assertRaises(ValueError):m.proof((200,[],reply(200,value)[2]),200,HASH)
        with self.assertRaises(ValueError):m.proof((200,["no-store"],b'{"version":1,"version":1}'),200,HASH)
        checks=m.expect_checks(HASH);r=m.receipt({}, {}, checks)
        self.assertFalse(r["network"]["hostname_exclusivity_claim"])
        self.assertEqual(r["network"]["registry_hosts"],list(m.HOSTS))
        with self.assertRaises(ValueError):m.receipt({}, {}, dict(checks,egress_revoked_before_start=False))
        with self.assertRaises(ValueError):m.receipt({}, {}, dict(checks,unrecognized=True))
        with self.assertRaises(ValueError):m.receipt({}, {}, dict(checks,object_sha256="0"*64))
        with self.assertRaises(ValueError):m.proof(reply(200,dict(value,container_id_sha256="0"*64)),200)
    def test_strict_http_wire_framing(self):
        def wire(status,headers,body=b""):
            return b"HTTP/1.1 "+status+b"\r\n"+b"".join(x+b"\r\n" for x in headers)+b"\r\n"+body
        def parsed(status,headers,body=b""):
            return m.parse_wire(io.BytesIO(wire(status,headers,body)))
        base=[b"Content-Type: application/json",b"Cache-Control: no-store"]
        self.assertEqual(parsed(b"200 OK",base+[b"Content-Length: 2"],b"{}"),(200,["no-store"],b"{}"))
        self.assertEqual(parsed(b"503 Service Unavailable",base+[b"Transfer-Encoding: chunked"],b"1\r\n{\r\n1\r\n}\r\n0\r\n\r\n"),(503,["no-store"],b"{}"))
        self.assertEqual(parsed(b"404 Not Found",[b"Content-Length: 0",b"Cache-Control: no-store"]),(404,["no-store"],b""))
        self.assertEqual(parsed(b"405 Method Not Allowed",[b"Content-Type: text/plain",b"Content-Length: 1",b"Cache-Control: no-store"],b"x"),(405,["no-store"],b"x"))
        for headers,body in (
            (base+[b"Content-Length: 2",b"content-length: 2"],b"{}"),
            (base+[b"Content-Length: 2",b"Transfer-Encoding: chunked"],b"{}"),
            (base+[b"Content-Length: 02"],b"{}"),(base+[b"Content-Length: +2"],b"{}"),
            (base+[b"Content-Length: 2"],b"{"),(base+[b"Content-Length: 4097"],b""),
            (base+[b"Content-Length: 2",b"content-type: application/json"],b"{}"),
            (base+[b"Content-Length: 2",b"cache-control: no-store"],b"{}"),
            ([b"Content-Length: 2"],b"{}"),([b"Content-Type: text/plain",b"Content-Length: 2"],b"{}"),
            (base+[b"Transfer-Encoding: chunked",b"transfer-encoding: chunked"],b"0\r\n\r\n"),
            (base+[b"Transfer-Encoding: gzip, chunked"],b"0\r\n\r\n"),
            (base+[b"Transfer-Encoding: chunked"],b"2;a=b\r\n{}\r\n0\r\n\r\n"),
            (base+[b"Transfer-Encoding: chunked"],b"2\r\n{}\n0\r\n\r\n"),
            (base+[b"Transfer-Encoding: chunked"],b"2\r\n{}\r\n0\r\nTrailer: x\r\n\r\n"),
            (base+[b"Transfer-Encoding: chunked"],b"1001\r\n"),
            (base+[b"Content-Length: 2",b" folded value"],b"{}"),
        ):
            with self.subTest(headers=headers,body=body):
                with self.assertRaises(ValueError):parsed(b"200 OK",headers,body)
        for status in (b"100 Continue",b"302 Found",b"204 No Content"):
            with self.assertRaises(ValueError):parsed(status,[b"Content-Length: 0"])
        with self.assertRaises(ValueError):m.parse_wire(io.BytesIO(b"HTTP/1.0 200 OK\r\n"))
        with self.assertRaises(http.client.RemoteDisconnected):m.parse_wire(io.BytesIO(b""))
        self.assertEqual((m.LIFECYCLE_TIMEOUT,m.ADMIT_TIMEOUT,m.HEALTH_TIMEOUT),(65,245,5))

    def test_schema4_receipt_from_small_evidence(self):
        source="a"*40
        with tempfile.TemporaryDirectory() as work:
            folder=Path(work)/"guest-remap-numeric-echo-v1";folder.mkdir()
            kernel="e9ddc7a90e57e9b193b8b00c9ab2d4df979f161277db9a912104f2e4c6330cdf"
            values={"vmlinux":b"kernel","rootfs.ext4":b"disk"+bytes(1048572),"GUEST-RPMS.txt":b"rpms\n",
                    "GUEST-BUILD.txt":("schema=4\nsource_commit="+source+"\nguest_variant="+m.VARIANT+
                        "\nouter_uid_count=131072\nouter_gid_count=131072\nguest_arch=amd64\nguest_base_original_tag=quay.io/fedora/fedora-minimal:45"
                        "\nkernel_release=ch-release-v7.2.8-20261223\nkernel_sha256="+kernel+
                        "\nguest_base=quay.io/fedora/fedora-minimal@sha256:"+"a"*64+"\nguestd_sha256="+"b"*64+
                        "\ninit_sha256="+"c"*64+"\nrootfs_size_mib=1\n").encode()}
            for name,data in values.items():(folder/name).write_bytes(data)
            # Tiny evidence parser binds manifest's exact kernel pin; real
            # full verifier separately hashes executable payload bytes.
            (folder/"SHA256SUMS.txt").write_text("".join((kernel if name=="vmlinux" else hashlib.sha256(data).hexdigest())+"  "+name+"\n" for name,data in values.items()))
            env={"GITHUB_REF":"refs/heads/feat/ironcell-roadmap","GITHUB_RUN_ID":"1","GITHUB_RUN_ATTEMPT":"1"}
            with patch.object(m,"BUNDLE",folder):
                value=m.build_evidence(env,source)
                self.assertEqual(value["guest_variant"],m.VARIANT)
                self.assertEqual(value["guest_build_schema"],4)
                self.assertEqual(value["source_commit"],source)
                self.assertEqual(value["asset_directory"],"dist/guest-remap-numeric-echo-v1")
                (folder/"GUEST-BUILD.txt").write_bytes(values["GUEST-BUILD.txt"].replace(b"schema=4",b"schema=3"))
                with self.assertRaises(ValueError):m.build_evidence(env,source)
    def test_fake_lifecycle_exact_order_no_egress_on_restart(self):
        state="fresh";online=False;egress=True;boots=0;registry=0
        def boot():
            nonlocal online,boots
            self.assertFalse(online);online=True;boots+=1
            if boots>1:self.assertFalse(egress)
        def shutdown():
            nonlocal online
            self.assertTrue(online);online=False
        def revoke(_):
            nonlocal egress
            self.assertTrue(egress);egress=False
        def call(method,path,body=None,timeout=m.LIFECYCLE_TIMEOUT,auth="good"):
            nonlocal state,registry
            self.assertTrue(online)
            if (method,path) in m.ROUTES:return reply(404,{})
            if auth in (None,"0"*64):return reply(401,{})
            if path==m.health.HEALTH_PATH:return reply(405,{})
            if path==m.BASE and method=="GET":return reply(200,m.inventory(HASH,state) if state in ("running","stopped") else [])
            if path==m.BASE+"/admit":
                if set(body)!={"name"}:return reply(400,{})
                if state!="fresh" or body["name"]!=m.NAME:return reply(503,m.ERROR)
                self.assertTrue(egress);self.assertEqual(timeout,m.ADMIT_TIMEOUT);registry+=1;state="running";return reply(200,proof_data())
            if path==m.QUIESCE:return reply(200,{"synced":True})
            if path.endswith("/proof"):
                return reply(200,proof_data()) if state=="running" else reply(503,m.ERROR)
            if path.endswith("/stop"):
                self.assertFalse(egress);self.assertEqual(timeout,m.LIFECYCLE_TIMEOUT);self.assertEqual(state,"running");state="stopped";return reply(200,m.stopped(HASH,"stopped"))
            if path.endswith("/start"):
                self.assertFalse(egress);self.assertEqual(timeout,m.LIFECYCLE_TIMEOUT)
                if state!="stopped":return reply(503,m.ERROR)
                state="running";return reply(200,proof_data())
            if method=="DELETE":
                self.assertEqual(state,"stopped");state="retired";return reply(200,m.stopped(HASH,"deleted"))
            self.fail("unexpected request")
        with patch.object(m,"revoke_network",revoke),patch.object(m,"counter",lambda *_:registry):
            self.assertEqual(m.exercise(call,boot,shutdown,ADDR,"good"),HASH)
        self.assertEqual((state,online,egress,boots,registry),("retired",False,False,3,1))
    def test_local_refusal_before_any_driver_actions(self):
        for args in ([],["--inner"],["--capture-build-receipt"],["--verify-receipt"]):
            result=subprocess.run(["python3","-B",str(ROOT/"scripts/kvm-numeric-echo-release.py"),*args],
                                  env={"PATH":"/usr/bin:/bin"},capture_output=True,timeout=10)
            self.assertNotEqual(result.returncode,0)
            self.assertEqual(result.stdout,b"FAIL preflight\n" if args==["--inner"] else b"Numeric Echo release KVM acceptance failed at preflight\n")
            self.assertEqual(result.stderr,b"")
if __name__=="__main__":unittest.main()

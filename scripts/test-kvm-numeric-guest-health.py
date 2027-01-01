#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Offline contract tests. Never call actual_probe, create a TAP or run a VMM."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("numeric_health", Path(__file__).with_name("kvm-numeric-guest-health.py"))
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


def health(value=probe.HEALTH, code=200, cache=None):
    return code, ["no-store"] if cache is None else cache, json.dumps(value).encode("ascii")


class Contract(unittest.TestCase):
    def test_exact_health_no_admission_or_ambiguous_json(self):
        probe.exact_health(health())
        for wrong in (
            health({**probe.HEALTH,"http_echo_remap_profile":1}),
            health({**probe.HEALTH,"guest_variant":"workload_root_remap_v1"}),
            health({**probe.HEALTH,"guest_variant":"standard"}),
            health({"status":"ok","agent":"ironcell-guestd"}),
            health(code=503), health(cache=[]), health(cache=["no-store","no-store"]),
            (200,["no-store"],b'{"status":"ok","status":"ok","agent":"ironcell-guestd","guest_variant":"disjoint_numeric_v1"}'),
            (200,["no-store"],b"x"*4097), (200,["no-store"],b"NaN"),
        ):
            with self.assertRaises((ValueError,TypeError)):
                probe.exact_health(wrong)

    def test_complete_denials_and_exact_counts(self):
        token="a"*64
        calls=[]
        def fake(method,path,auth):
            calls.append((method,path,auth))
            if path==probe.HEALTH_PATH:
                return (401,["no-store"],b"") if method=="GET" else (405,[],b"")
            return 404,[],b""
        probe.probe_auth_and_routes(fake,token)
        self.assertEqual(len(probe.ROUTES),18)
        self.assertEqual(len(set(probe.ROUTES)),18)
        self.assertEqual(len(calls),39)
        self.assertEqual(calls[:3],[
            ("GET",probe.HEALTH_PATH,None),("GET",probe.HEALTH_PATH,"0"*64),
            ("POST",probe.HEALTH_PATH,token)])
        self.assertEqual(calls[3:],[(m,p,a) for m,p in probe.ROUTES for a in (None,token)])

    def test_any_wrong_status_fails_no_false_acceptance(self):
        token="a"*64
        for wrong in range(39):
            index=0
            def fake(method,path,auth):
                nonlocal index
                current=index;index+=1
                status=401 if current<2 else 405 if current==2 else 404
                return (200 if current==wrong else status),["no-store"],b""
            with self.assertRaises(ValueError):
                probe.probe_auth_and_routes(fake,token)
            self.assertEqual(index,wrong+1)

    def test_ready_retries_connection_only_not_wrong_authenticated_response(self):
        class Alive:
            def poll(self):
                return None
        call_count=0
        def fake(*_):
            nonlocal call_count
            call_count+=1
            if call_count==1: raise ConnectionRefusedError()
            return health()
        with patch.object(probe.time,"sleep"):
            probe.ready(Alive(),fake,"a"*64)
        self.assertEqual(call_count,2)
        def wrong(*_):
            return health(code=503)
        with self.assertRaises(ValueError):
            probe.ready(Alive(),wrong,"a"*64)

    def test_receipt_type_bound_exclusive_and_no_secrets(self):
        value=probe.receipt({"source_commit":"a"*40},{"version":"v55.0"})
        self.assertEqual(value["checks"]["prohibited_route_pairs"],18)
        self.assertEqual(value["checks"]["prohibited_route_denials"],36)
        self.assertNotIn("token",json.dumps(value))
        wrong=json.loads(json.dumps(value));wrong["checks"]["vmm_reaped"]=1
        self.assertFalse(probe.canonical_equal(value,wrong))
        with tempfile.TemporaryDirectory() as work:
            path=Path(work)/probe.OUTPUT
            probe.write_receipt(path,value)
            self.assertTrue(probe.canonical_equal(probe.decode(probe.bounded(path,4096)),value))
            self.assertEqual(path.stat().st_mode&0o777,0o644)
            with self.assertRaises(FileExistsError):
                probe.write_receipt(path,value)
            other=Path(work)/"alias"
            os.link(path,other)
            with self.assertRaises(ValueError):
                probe.bounded(path,4096)
            other.unlink()
            path.unlink()
            path.symlink_to(other)
            with self.assertRaises(FileExistsError):
                probe.write_receipt(path,value)

    def test_vmm_pins_exact_and_duplicate_or_tampered_rejected(self):
        with tempfile.TemporaryDirectory() as work:
            root=Path(work);bins=root/"dist/bin";bins.mkdir(parents=True)
            data={"cloud-hypervisor":b"synthetic-vmm","ch-remote":b"synthetic-remote"}
            for name,raw in data.items():
                path=bins/name;path.write_bytes(raw);path.chmod(0o700)
            hashes={k:hashlib.sha256(v).hexdigest() for k,v in data.items()}
            source=(f"ARG CH_VERSION=v55.0\nARG CH_SHA256={hashes['cloud-hypervisor']}\n"
                    f"ARG CH_REMOTE_SHA256={hashes['ch-remote']}\n")
            containerfile=root/"Containerfile";containerfile.write_text(source)
            with patch.object(probe,"ROOT",root),patch.object(probe,"BIN_DIR",bins):
                self.assertEqual(probe.vmm_pins(),{"version":"v55.0","sha256":hashes["cloud-hypervisor"],
                    "remote_sha256":hashes["ch-remote"]})
                containerfile.write_text(source+"ARG CH_VERSION=v55.0\n")
                with self.assertRaises(ValueError): probe.vmm_pins()
                containerfile.write_text(source)
                (bins/"ch-remote").write_bytes(b"tampered")
                with self.assertRaises(ValueError): probe.vmm_pins()

    def test_actual_off_host_failure_survives_closed_output_gate(self):
        import subprocess
        import sys
        import os
        gate = probe.ROOT / "scripts/kvm-candidate-output.py"
        script = probe.ROOT / "scripts/kvm-numeric-guest-health.py"
        result = subprocess.run([sys.executable, "-B", str(gate), "numeric-health", "--",
                                 sys.executable, "-B", str(script)],
                                env={"PATH": os.environ["PATH"]}, capture_output=True, text=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stderr, "")
        self.assertEqual(result.stdout, "Numeric guest health-only KVM acceptance failed at preflight\n"
                                         "Dedicated KVM acceptance did not produce one verified success marker\n")
        forged = subprocess.run([sys.executable, "-B", str(gate), "numeric-health", "--", sys.executable, "-c",
                                 "import sys; print('Numeric guest health-only KVM acceptance completed'); sys.exit(1)"],
                                capture_output=True, text=True, timeout=5)
        self.assertNotEqual(forged.returncode, 0)
        self.assertEqual(forged.stderr, "")
        self.assertEqual(forged.stdout, "Dedicated KVM acceptance did not produce one verified success marker\n")

    def test_hosted_manual_gate_checks_before_paths(self):
        with self.assertRaises(ValueError):
            probe.hosted({})
        flags={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","GITHUB_EVENT_NAME":"workflow_dispatch",
               "GITHUB_REPOSITORY":"Dantiox/ironcell","GITHUB_REF":"refs/heads/feat/ironcell-roadmap",
               "GITHUB_REF_TYPE":"branch","NUMERIC_HEALTH_ONLY":"true","GITHUB_SHA":"a"*40,
               "EXPECTED_NUMERIC_SOURCE":"a"*40,"GITHUB_RUN_ID":"1","GITHUB_RUN_ATTEMPT":"1",
               "GITHUB_WORKSPACE":str(probe.ROOT)}
        with tempfile.TemporaryDirectory() as work:
            flags["RUNNER_TEMP"]=work
            with patch.object(probe.Path,"cwd",return_value=probe.ROOT):
                self.assertEqual(probe.hosted(flags),("a"*40,Path(work)))
            for key in ("GITHUB_ACTIONS","RUNNER_ENVIRONMENT","GITHUB_EVENT_NAME","GITHUB_REPOSITORY",
                        "GITHUB_REF","GITHUB_REF_TYPE","NUMERIC_HEALTH_ONLY","GITHUB_SHA",
                        "EXPECTED_NUMERIC_SOURCE","GITHUB_RUN_ID","GITHUB_RUN_ATTEMPT"):
                with self.assertRaises(ValueError):
                    probe.hosted({**flags,key:"invalid"})


if __name__=="__main__":
    unittest.main()

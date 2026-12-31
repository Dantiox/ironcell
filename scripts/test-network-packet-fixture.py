#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Offline packet fixture guard, framing, and proof contracts; no nft or network."""
import ast
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT=Path(__file__).resolve().parents[1]
SCRIPT=ROOT/"scripts/network-packet-session.py"
spec=importlib.util.spec_from_file_location("session",SCRIPT)
session=importlib.util.module_from_spec(spec);spec.loader.exec_module(session)
COUNTER=ROOT/"scripts/network-packet-counter.py"
counter_spec=importlib.util.spec_from_file_location("counter",COUNTER)
counter=importlib.util.module_from_spec(counter_spec);counter_spec.loader.exec_module(counter)
BRIDGE=ROOT/"scripts/network-bridge-mac-session.py"
bridge_spec=importlib.util.spec_from_file_location("bridge",BRIDGE)
bridge=importlib.util.module_from_spec(bridge_spec);bridge_spec.loader.exec_module(bridge)


class OfflinePacketFixture(unittest.TestCase):
    def test_refuse_direct_host_session(self):
        env={**os.environ,"IRONCELL_OUTER_NETNS":os.readlink("/proc/self/ns/net")}
        result=subprocess.run([sys.executable,"-B",SCRIPT,"original-server","/tmp"],env=env,
                              capture_output=True,timeout=5)
        self.assertNotEqual(result.returncode,0)
        self.assertIn(b"requires explicit disposable test namespace",result.stderr)

    def test_no_byte_proof_requires_actual_timeout(self):
        connection=Mock()
        connection.recv.side_effect=TimeoutError
        session.prove_no_byte(connection)
        connection.settimeout.assert_called_once_with(3)
        for value in (b"",b"B"):
            connection=Mock();connection.recv.return_value=value
            with self.assertRaises(RuntimeError):session.prove_no_byte(connection)
        connection=Mock();connection.recv.side_effect=ConnectionResetError
        with self.assertRaises(ConnectionResetError):session.prove_no_byte(connection)

    def test_marker_and_initial_exchange_exact(self):
        with tempfile.TemporaryDirectory() as work:
            folder=Path(work)
            session.mark(folder,"ready");session.wait_marker(folder,"ready",0.1)
            with self.assertRaises(FileExistsError):session.mark(folder,"ready")
            (folder/"bad").symlink_to(folder/"ready")
            with self.assertRaises(RuntimeError):session.wait_marker(folder,"bad",0.01)
        connection=Mock();connection.recv.return_value=b"A";session.read_byte(connection,b"A")
        connection.recv.return_value=b"B"
        with self.assertRaises(RuntimeError):session.read_byte(connection,b"A")

    def test_counter_projection_reports_only_fixed_booleans(self):
        def doc(values):
            return {"nftables":[{"rule":{"comment":"fixture-udp-"+name,
                    "expr":[{"counter":{"packets":value,"bytes":42}}]}} for name,value in values.items()]}
        values={name:1 for name in counter.NAMES}
        values["reply-dnat"]=0
        body=doc(values)
        body["nftables"].append({"rule":{"comment":"private arbitrary label","expr":[]}})
        raw=json.dumps(body).encode()
        expected={name:value>0 for name,value in values.items()}
        self.assertEqual(counter.observations(raw),expected)
        result=subprocess.run([sys.executable,"-B",COUNTER,"--require-exchange"],input=raw,capture_output=True,timeout=5)
        self.assertEqual(result.returncode,0)
        self.assertNotIn(b"private",result.stdout)
        values["reply-after"]=0
        raw=json.dumps(doc(values)).encode()
        result=subprocess.run([sys.executable,"-B",COUNTER,"--require-exchange"],input=raw,capture_output=True,timeout=5)
        self.assertNotEqual(result.returncode,0)
        self.assertIn(b"reply-after=false",result.stdout)
        for malformed in (doc({}),{"nftables":body["nftables"]+[body["nftables"][0]]},
                          doc({**values,"reply-after":True}),doc({**values,"query-before":-1})):
            with self.assertRaises((ValueError,TypeError,KeyError,AttributeError)):
                counter.observations(json.dumps(malformed).encode())
        with self.assertRaises(ValueError):counter.observations(b"x"*(counter.LIMIT+1))

    def test_bridge_neighbor_exact_and_guarded(self):
        expected="06:12:34:56:78:9a"
        valid={"dst":"10.77.0.1","dev":"icgmac","lladdr":expected,"state":["REACHABLE"]}
        self.assertTrue(bridge.neighbor_matches(json.dumps([valid]),expected))
        for bad in ([{**valid,"lladdr":"02:00:00:00:00:01"}],[{**valid,"state":["FAILED"]}],
                    [{**valid,"state":["INCOMPLETE"]}],[{**valid,"dev":"other"}],[valid,valid],[]):
            self.assertFalse(bridge.neighbor_matches(json.dumps(bad),expected))
        env={**os.environ,"IRONCELL_OUTER_NETNS":os.readlink("/proc/self/ns/net")}
        result=subprocess.run([sys.executable,"-B",BRIDGE,"server","/tmp",expected],env=env,
                              capture_output=True,timeout=5)
        self.assertNotEqual(result.returncode,0)
        self.assertIn(b"requires explicit disposable test namespace",result.stderr)

    def test_bridge_fixture_phase_and_topology_contract(self):
        rust=(ROOT/"crates/ironcelld/src/network.rs").read_text()
        start=rust.index("async fn real_network_namespace_bridge_mac()")
        end=rust.index("fn bridge_mac_pin_preserves_bytes_and_checks_ownership()",start)
        test=rust[start:end]
        for label in ("fresh managed bridge MAC pinned","established TCP/UDP and guest gateway neighbor",
                      "unregistered non-TAP restart refused","registered TAP restart preserves pinned fresh identity",
                      "legacy inherited identity preserved","unrelated nft policy unchanged"):
            self.assertIn(label,test)
        self.assertEqual(bridge.PHASES,5)
        for phase in range(1,5):self.assertIn(f'go-{phase}',test)
        self.assertIn("fixture_tap",test)
        self.assertIn('known.insert("irtap-macold"',test)
        self.assertIn("real_network_namespace_bridge_mac",(ROOT/"scripts/test-network-namespace.sh").read_text())
        subprocess.run(["bash","-n",ROOT/"scripts/network-bridge-mac-fixture.sh"],check=True)

    def test_fixture_script_guards_and_embedded_python_syntax(self):
        script=(ROOT/"scripts/network-packet-fixture.sh").read_text()
        wrapper=(ROOT/"scripts/test-network-namespace.sh").read_text()
        workflow=(ROOT/".github/workflows/kvm.yml").read_text()
        for path in ("scripts/network-packet-fixture.sh","scripts/test-network-namespace.sh"):
            subprocess.run(["bash","-n",ROOT/path],check=True)
        for chunk in re.findall(r"<<'PY'[^\n]*\n(.*?)\nPY\n",script,re.S):
            ast.parse(chunk)
        self.assertGreaterEqual(script.count("<<'PY'"),3)
        self.assertIn('$(readlink /proc/self/ns/net)',script)
        self.assertIn('IRONCELL_OUTER_NETNS',script)
        self.assertIn('[[ -n "$outer" && "$(id -u)" != 0 ]]',wrapper)
        self.assertIn("sudo unshare -n env IRONCELL_OUTER_NETNS",wrapper)
        self.assertIn("unshare -Urn env IRONCELL_OUTER_NETNS",wrapper)
        self.assertIn('--exact "network::tests::$fixture"',wrapper)
        self.assertIn("real_network_namespace_policy real_network_namespace_internet_only",wrapper)
        self.assertIn("bash scripts/test-network-namespace.sh",workflow)
        self.assertLess(script.index('ip link add icunknown'),script.index('serve "$guest1"'))
        self.assertGreaterEqual(script.count('link show icbrtest'),3)
        for label in counter.NAMES:self.assertIn("fixture-udp-"+label,script)
        self.assertIn("UDP echo observed query_received=",script)
        self.assertIn("network-packet-counter.py",script)
        self.assertNotIn("sudo cargo",wrapper)
        for required in ("169.254.169.254","100.64.0.2","11.0.0.2","fixture-original-private",
                         "fixture-translated-private","fixture-private-preexisting","original-ready",
                         "publication-attempted","publication-drop","IRONCELL_TEST_PUBLICATION_SIGNAL_DIR"):
            self.assertIn(required,script)
        # No shell code that flushes unrelated nftables state.
        self.assertNotIn("flush ruleset",script)


if __name__=="__main__":unittest.main()

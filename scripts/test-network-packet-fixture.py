#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Offline packet fixture guard, framing, and proof contracts; no nft or network."""
import ast
import importlib.util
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
        self.assertNotIn("sudo cargo",wrapper)
        for required in ("169.254.169.254","100.64.0.2","11.0.0.2","fixture-original-private",
                         "fixture-translated-private","fixture-private-preexisting","original-ready",
                         "publication-attempted","publication-drop","IRONCELL_TEST_PUBLICATION_SIGNAL_DIR"):
            self.assertIn(required,script)
        # No shell code that flushes unrelated nftables state.
        self.assertNotIn("flush ruleset",script)


if __name__=="__main__":unittest.main()

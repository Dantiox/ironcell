#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure guard and receipt tests. No KVM, Podman, network or host state."""
import copy
import json
import os
from pathlib import Path
import re
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/kvm-production-remap-candidate.sh"

class ProductionRemapContract(unittest.TestCase):
    def test_preflight_denial_has_fixed_text(self):
        result = subprocess.run(["bash", str(SCRIPT)], env={"PATH": os.environ["PATH"]},
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), "Production remap KVM acceptance failed at preflight")

    def test_exact_live_proof_predicate(self):
        text = SCRIPT.read_text()
        match = re.search(r"jq -e '(\(\.container_id_sha256 .*?\}\))' <<<\"\$proof\"", text, re.S)
        self.assertIsNotNone(match)
        predicate = match.group(1)
        receipt = dict(profile="http_echo_remap_v1",version=1,container_id_sha256="a"*64,
            manifest_digest="sha256:2c213d6c05a0f68adfe9c7fe1a78a314e5c4fee783e2ee8592d49f10d0c4513f",
            config_digest="sha256:04fa556e62bddac2a783622a3cccc35d6d5c599199eecf75b6b4f2bc76c8c825",
            outer_uid_count=131072,outer_gid_count=131072,child_uid_base=65536,child_gid_base=65536,
            child_uid_count=65536,child_gid_count=65536,guest_uid=65536,guest_gid=65536,
            distinct_user_namespace=True,zero_capabilities=True,no_new_privileges=True,seccomp_filter=True,pids_limit=512)
        def run(value):
            return subprocess.run(["jq", "-e", predicate], input=json.dumps(value), text=True, capture_output=True).returncode
        self.assertEqual(run(receipt), 0)
        for key in receipt:
            incomplete = copy.copy(receipt)
            incomplete.pop(key)
            self.assertNotEqual(run(incomplete), 0, key)
        for key, wrong in {"outer_uid_count":65536,"child_uid_base":0,"guest_gid":0,
            "zero_capabilities":False,"pids_limit":513,"container_id_sha256":"a"*63}.items():
            changed = dict(receipt, **{key:wrong})
            self.assertNotEqual(run(changed),0,key)
        self.assertNotEqual(run(dict(receipt, unknown=True)),0)

    def test_stopped_snapshot_probe_requires_remap_specific_denial(self):
        text = SCRIPT.read_text()
        stop = text.index("ctl cell stop iso-remap-production")
        start = text.index("ctl cell start iso-remap-production")
        fixture = text[stop:start]
        for marker in ('state=="stopped"', 'and (.desired_cells|index("iso-remap-production")|not)',
                       'and (.port_forwards|length==1 and all(.active==false))',
                       'snapshots/fixture/restore', 'api_status POST "$route" \'{}\'',
                       '.error=="remap cell snapshots and restore are unsupported"',
                       'test "$(sha256sum "$state_file")" = "$snapshot_before"',
                       'test "$(stat -c \'%d:%i\' /var/lib/ironcell/vms/iso-remap-production/rootfs.ext4)" = "$snapshot_disk_identity"',
                       'test ! -e "$snapshot_path"; test ! -L "$snapshot_path"'):
            self.assertIn(marker,fixture)
        self.assertNotIn("snapshots/fixture",text[:stop])
        self.assertLess(stop,start)

    def test_release_only_and_no_config_override(self):
        workflow = (ROOT / ".github/workflows/kvm.yml").read_text()
        start = workflow.index("      - name: Build exact opt-in production remap-v1 release guest")
        end = workflow.index("      - name: Build separate opt-in CyberChef", start)
        block = workflow[start:end]
        for marker in ('steps.kvm.outcome == \'success\' && steps.timing_evidence.outcome == \'success\'',
            "--release -p ironcell-guestd --features guest-remap-v1",
            "--production-variant workload_root_remap_v1 --expected-source", "python3 -B scripts/kvm-candidate-output.py production-remap --",
            "steps.production_remap_fixture.outcome != 'success'"):
            self.assertIn(marker, block)
        self.assertNotIn("kvm-remap-observer", block)
        self.assertNotIn("IRONCELL_KVM_REMAP_BUILD", block)
        text = SCRIPT.read_text()
        self.assertNotIn("sed -i",text)
        self.assertIn('cmp -s "dist/guest-remap-v1/$name" "$installed/$name"',text)
        self.assertIn('test "$(sha256sum /etc/ironcell/config.toml)" = "$config_sha"',text)

if __name__ == "__main__":
    unittest.main()

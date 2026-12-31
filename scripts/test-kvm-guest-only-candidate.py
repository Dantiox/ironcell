#!/usr/bin/env python3
"""Offline guest-only candidate guard, predicate and exact witness contract."""
import json
import os
import pathlib
import re
import subprocess
import unittest

ROOT=pathlib.Path(__file__).resolve().parents[1]
SCRIPT=ROOT/"scripts/kvm-guest-only-candidate.sh"
SOURCE=SCRIPT.read_text()
WORKFLOW=(ROOT/".github/workflows/kvm.yml").read_text()

class Fixture(unittest.TestCase):
    def test_denies_nonhosted_before_mutations(self):
        for env in ({},{"GITHUB_ACTIONS":"true"},{"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","GITHUB_EVENT_NAME":"push"}):
            result=subprocess.run(["bash",str(SCRIPT)],env={"PATH":os.environ["PATH"],**env},capture_output=True,timeout=5,text=True)
            self.assertNotEqual(result.returncode,0)
            self.assertEqual(result.stdout.strip(),"Guest-only KVM acceptance failed at preflight")
    def test_passive_exact_routed_syn_witness(self):
        rules=SOURCE.split("nft -f - <<NFT\n",1)[1].split("\nNFT",1)[0]
        self.assertIn("hook forward priority -1; policy accept;",rules)
        self.assertIn("hook forward priority 1; policy accept;",rules)
        self.assertIn("hook prerouting priority -101; policy accept;",rules)
        lines=[l for l in rules.splitlines() if l.startswith("add rule ")]
        self.assertEqual(len(lines),3)
        for l in lines[:2]:
            self.assertIn('iifname "ic-host" oifname "irbr0" ip saddr 10.66.0.2 ip daddr $private_ip tcp dport $port tcp flags & (syn | ack) == syn',l)
        self.assertIn('ip saddr 10.66.0.2 ip daddr 192.0.2.1 tcp dport $port',lines[2])
        self.assertTrue(all(re.search(r"counter name \w+$",l) for l in lines))
        self.assertNotRegex(rules,r"\b(dnat to|snat to|masquerade|jump|drop|queue)\b")
        self.assertIn("(( $(counter direct_before) > before ))",SOURCE)
        self.assertIn('test "$(counter direct_after)" = "$after"',SOURCE)
        self.assertIn('[[ "$status" = 7 || "$status" = 28 ]]',SOURCE)
    def test_exact_json_nft_scope_predicate(self):
        expression=SOURCE.split('nft -j list table inet ironcell | jq -e --argjson public "$public" --arg ip "$private_ip" --arg public_ip "$public_ip" \'\n',1)[1].split("' >/dev/null",1)[0]
        def rule(chain,comment,ip):
            return {"rule":{"chain":chain,"comment":comment,"expr":[{"match":{"left":{"payload":{"protocol":"ip","field":"daddr"}},"right":ip,"op":"=="}}]}}
        public=[rule(c,"ic:iso-guest-public:guest-public:tcp:23031","10.77.0.11") for c in ("prerouting","published")]
        def ok(rules,enabled):
            return subprocess.run(["jq","-e","--argjson","public",str(enabled).lower(),"--arg","ip","10.77.0.10","--arg","public_ip","10.77.0.11",expression],input=json.dumps({"nftables":rules}),text=True,capture_output=True,timeout=5).returncode==0
        self.assertTrue(ok([],False))
        self.assertTrue(ok(public,True))
        self.assertFalse(ok(public,False))
        self.assertFalse(ok(public[:1],True))
        self.assertFalse(ok(public+[rule("published_reply","unrelated","10.77.0.12")],True))
        self.assertFalse(ok([rule(c,"ic:iso-guest-public:guest-public:tcp:23031","10.77.0.12") for c in ("prerouting","published")],True))
        self.assertFalse(ok(public+[rule("published_reply","ic:iso-guest-only:guest-only:tcp:23031","10.77.0.10")],True))
        self.assertFalse(ok(public+[rule("prerouting","unrelated","10.77.0.10")],True))
    def test_owner_promotion_and_cleanup_contract(self):
        self.assertIn('publication_scope:"guest_only"',SOURCE)
        self.assertIn('del(.publication_scope)|.ports[0].host_port=23032',SOURCE)
        api=(ROOT/"crates/ironcelld/src/api.rs").read_text()
        selection=api.split("fn check_guest_only_selection(",1)[1].split("fn check_guest_only_owner(",1)[0]
        error=re.search(r'StatusCode::CONFLICT,"(guest-only cell retained by its canonical owner; public promotion or alternate cell is unsupported)"',selection)
        self.assertIsNotNone(error)
        self.assertIn('.error=="'+error.group(1)+'"',SOURCE)
        self.assertIn('.restored_sha256==$digest',SOURCE)
        self.assertIn('.deleted==true and .cell_name==$cell and .snapshot_id=="scope-before"',SOURCE)
        self.assertIn('plan_apply "$private" false',SOURCE)
        self.assertIn('.schema_version==9 and ((.guest_only_owners//{})|length==0)',SOURCE)
        self.assertLess(SOURCE.index("stage='routed peer denial before public'"),SOURCE.index("stage='unrelated same tuple public HTTP'"))
        self.assertIn('ip netns exec client ip route add 10.77.0.0/24 via 192.0.2.1 dev ic-peer src 10.66.0.2',SOURCE)
        self.assertIn('ip netns exec client ip route del 10.77.0.0/24 via 192.0.2.1 dev ic-peer',SOURCE)
    def test_exclusive_fixed_gated_workflow(self):
        flag="inputs.guest_only_candidate"
        self.assertTrue(all(flag in line for line in WORKFLOW.splitlines() if "OTHER_CANDIDATE:" in line))
        self.assertTrue(all(flag in line for line in WORKFLOW.splitlines() if "always() && !(" in line))
        step=WORKFLOW.split("      - name: Run dedicated guest-only publication acceptance",1)[1].split("      - name:",1)[0]
        self.assertIn("steps.kvm.outcome == 'success' && steps.timing_evidence.outcome == 'success'",step)
        self.assertIn("python3 -B scripts/kvm-candidate-output.py guest-only --",step)
        self.assertIn("timeout --foreground --kill-after=90 1200",step)
        subprocess.run(["bash","-n",str(SCRIPT)],check=True)

if __name__=="__main__": unittest.main()

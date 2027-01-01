#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure isolated contract tests, never run KVM, Podman, nft or daemon."""
import itertools
import json
import os
from pathlib import Path
import re
import subprocess
import textwrap
import unittest

ROOT=Path(__file__).resolve().parents[1]
SCRIPT=ROOT/"scripts/kvm-container-start-candidate.sh"
FLAGS={"STATEFUL":"uptime-kuma","PUBLIC":"http-echo","PROVIDER":"nginx-dual",
       "READONLY":"nginx-readonly","REMAP":"fixture-v1","WHOAMI_READONLY":"whoami-readonly",
       "PRODUCTION_REMAP":"production-v1","CYBERCHEF_READONLY":"cyberchef-readonly",
       "CONTAINER_START":"typed-start-v1","EGRESS":"internet-only-v1","INTERRUPTED_LAUNCH":"fixture-v1","GUEST_ONLY":"guest-only-v1","MEMOS_PHASE_ONE":"memos-phase1-v1","MEMOS_PHASE_TWO":"memos-phase2-v1"}
class Contract(unittest.TestCase):
    def test_preflight_is_fail_closed(self):
        result=subprocess.run(["bash",str(SCRIPT)],env={"PATH":os.environ["PATH"]},capture_output=True,text=True)
        self.assertNotEqual(result.returncode,0)
        self.assertEqual(result.stdout.strip(),"Typed container start KVM acceptance failed at preflight")
    def test_all_91_pairs_and_hosted_gate(self):
        script=(ROOT/"scripts/kvm-test.sh").read_text()
        guards=script[script.index("stateful_candidate="):script.index("# Timing is optional")]
        env={"PATH":os.environ["PATH"],"RUNNER_ENVIRONMENT":"github-hosted","GITHUB_EVENT_NAME":"workflow_dispatch"}
        pairs=list(itertools.combinations(FLAGS,2))
        self.assertEqual(len(pairs),91)
        for a,b in pairs:
            supplied=dict(env,**{f"IRONCELL_KVM_{key}_ACCEPTANCE":FLAGS[key] for key in (a,b)})
            self.assertNotEqual(subprocess.run(["bash","-ec",guards],env=supplied,capture_output=True).returncode,0,(a,b))
        supplied=dict(env,IRONCELL_KVM_CONTAINER_START_ACCEPTANCE="typed-start-v1")
        self.assertEqual(subprocess.run(["bash","-ec",guards],env=supplied).returncode,0)
        for key in ("RUNNER_ENVIRONMENT","GITHUB_EVENT_NAME","IRONCELL_KVM_CONTAINER_START_ACCEPTANCE"):
            self.assertNotEqual(subprocess.run(["bash","-ec",guards],env=dict(supplied,**{key:"invalid"}),capture_output=True).returncode,0)
        for trial in ("stock","hardened"):
            self.assertNotEqual(subprocess.run(["bash","-ec",guards],env=dict(supplied,IRONCELL_KVM_KERNEL_TRIAL=trial),capture_output=True).returncode,0)

    def test_workflow_all_application_pairs_and_kernel_dispatch_exclusion(self):
        workflow=(ROOT/".github/workflows/kvm.yml").read_text()
        names=("stateful_candidate","public_catalog_candidate","provider_catalog_candidate","readonly_nginx_candidate",
               "remap_candidate","whoami_readonly_candidate","production_remap_candidate","cyberchef_readonly_candidate",
               "container_start_candidate","egress_internet_only_candidate","interrupted_launch_candidate","guest_only_candidate","memos_phase1_candidate","memos_phase2_candidate")
        kernel=("guest_kernel_candidate","guest_kernel_performance")
        compile_only=("guest_kernel_compile_check",)
        reuse_only=("guest_kernel_pinned_reuse",)
        recheck_only=("guest_kernel_readonly_recheck",)
        min_only=("guest_kernel_min_performance",)
        secureblue_only=("guest_kernel_secureblue_performance",)
        cpu128_only=("guest_kernel_secureblue_cpu128_performance",)
        direct_only=("guest_kernel_direct_app_probe",)
        allocator_only=("guest_kernel_stock_init_free_diagnostic",)
        oracle_only=("ch_v55_config_oracle",)
        inputs=workflow.split("  workflow_dispatch:",1)[1].split("  workflow_call:",1)[0].split("    inputs:",1)[1]
        self.assertEqual(set(re.findall(r"^      ([a-z][a-z0-9_]*):$",inputs,re.M)),set(names+kernel+compile_only+reuse_only+recheck_only+min_only+secureblue_only+cpu128_only+direct_only+allocator_only+oracle_only))
        self.assertEqual(len(re.findall(r"^        type: boolean$",inputs,re.M)),25)
        self.assertEqual(len(re.findall(r"^        default: false$",inputs,re.M)),25)
        # Execute only the workflow's small shell guard, not a workflow/job.
        gate=workflow.split("      - name: Require independent candidate dispatch",1)[1].split("      - name: Check hardware virtualization",1)[0]
        guard=textwrap.dedent(gate.split("          # Existing direct-dispatch application exclusion.\n",1)[1]).strip()
        atom=r'test -z "\$IRONCELL_KVM_[A-Z_]+_ACCEPTANCE"'
        clause=atom+r" \|\| (?:"+atom+r"|\{ "+atom+r"(?: && "+atom+r")*; \}) \|\| exit 1"
        self.assertTrue(all(re.fullmatch(clause,line.strip()) for line in guard.splitlines() if line.strip()))
        env={"PATH":os.environ["PATH"]}
        def run_flags(selected):
            supplied=dict(env,**{f"IRONCELL_KVM_{name}_ACCEPTANCE":FLAGS[name] for name in selected})
            return subprocess.run(["bash","-ec",guard],env=supplied,capture_output=True,timeout=5).returncode
        self.assertEqual(run_flags([]),0)
        for flag in FLAGS:self.assertEqual(run_flags([flag]),0,flag)
        pairs=list(itertools.combinations(FLAGS,2))
        self.assertEqual(len(pairs),91)
        for pair in pairs:self.assertNotEqual(run_flags(pair),0,pair)
        # Each kernel job's actual OTHER_CANDIDATE expression is a strict OR
        # of all fourteen app flags plus the other exclusive kernel modes. This
        # permits both boot/performance lanes to share a build while
        # rejecting app or standalone compile-only overlap.
        expected={
            "kernel-build":"${{ github.event_name == 'workflow_dispatch' && (inputs.guest_kernel_candidate || inputs.guest_kernel_performance) && !inputs.ch_v55_config_oracle }}",
            "kernel-comparison":"${{ github.event_name == 'workflow_dispatch' && inputs.guest_kernel_candidate && !inputs.ch_v55_config_oracle }}",
            "kernel-paired-performance":"${{ github.event_name == 'workflow_dispatch' && inputs.guest_kernel_performance && !inputs.ch_v55_config_oracle }}",
            "kernel-compile-check":"${{ github.event_name == 'workflow_dispatch' && inputs.guest_kernel_compile_check && !inputs.ch_v55_config_oracle }}",
            "kernel-pinned-reuse-performance":"${{ github.event_name == 'workflow_dispatch' && inputs.guest_kernel_pinned_reuse && !inputs.ch_v55_config_oracle }}",
            "kernel-secureblue-cpu128-build":"${{ github.event_name == 'workflow_dispatch' && inputs.guest_kernel_secureblue_cpu128_performance && !inputs.ch_v55_config_oracle }}",
            "kernel-secureblue-cpu128-performance":"${{ github.event_name == 'workflow_dispatch' && inputs.guest_kernel_secureblue_cpu128_performance && !inputs.ch_v55_config_oracle }}",
            "kernel-secureblue-build":"${{ github.event_name == 'workflow_dispatch' && inputs.guest_kernel_secureblue_performance && !inputs.ch_v55_config_oracle }}",
            "kernel-secureblue-performance":"${{ github.event_name == 'workflow_dispatch' && inputs.guest_kernel_secureblue_performance && !inputs.ch_v55_config_oracle }}",
            "kernel-fixed-min-performance":"${{ github.event_name == 'workflow_dispatch' && inputs.guest_kernel_min_performance && !inputs.ch_v55_config_oracle }}",
            "kernel-fixed-readonly-recheck":"${{ github.event_name == 'workflow_dispatch' && inputs.guest_kernel_readonly_recheck && !inputs.ch_v55_config_oracle }}",
            "kernel-stock-init-free-diagnostic":"${{ github.event_name == 'workflow_dispatch' && inputs.guest_kernel_stock_init_free_diagnostic && !inputs.ch_v55_config_oracle }}",
            "kernel-direct-app-probe":"${{ github.event_name == 'workflow_dispatch' && inputs.guest_kernel_direct_app_probe && !inputs.ch_v55_config_oracle }}",
        }
        self.assertIn("integration:\n    if: ${{ !(github.event_name == 'workflow_dispatch' && (inputs.guest_kernel_candidate || inputs.guest_kernel_performance || inputs.guest_kernel_compile_check || inputs.guest_kernel_pinned_reuse || inputs.guest_kernel_readonly_recheck || inputs.guest_kernel_min_performance || inputs.guest_kernel_secureblue_performance || inputs.guest_kernel_secureblue_cpu128_performance || inputs.guest_kernel_direct_app_probe || inputs.guest_kernel_stock_init_free_diagnostic || inputs.ch_v55_config_oracle)) }}",workflow)
        for job,selector in expected.items():
            block=workflow.split(f"  {job}:\n",1)[1]
            first=block.split("        run: |",1)[0]
            self.assertIn(f"    if: {selector}",first)
            expression=re.search(r"OTHER_CANDIDATE: \$\{\{ \(([^)]+)\) && 'selected' \|\| '' \}\}",first).group(1)
            actual=expression.split(" || ")
            exclusive={"kernel-compile-check":compile_only,"kernel-pinned-reuse-performance":reuse_only,"kernel-fixed-readonly-recheck":recheck_only,"kernel-fixed-min-performance":min_only,"kernel-secureblue-build":secureblue_only,"kernel-secureblue-performance":secureblue_only,"kernel-secureblue-cpu128-build":cpu128_only,"kernel-secureblue-cpu128-performance":cpu128_only,"kernel-direct-app-probe":direct_only,"kernel-stock-init-free-diagnostic":allocator_only}
            excluded=names+tuple(flag for flag in kernel+compile_only+reuse_only+recheck_only+min_only+secureblue_only+cpu128_only+direct_only+allocator_only+oracle_only if flag not in exclusive.get(job,kernel))
            self.assertEqual(len(actual),len(excluded))
            self.assertEqual(set(actual),{"inputs."+name for name in excluded})
            before_checkout=block.split("      - uses:",1)[0]
            self.assertIn('test -z "$OTHER_CANDIDATE"',before_checkout)
            guard=textwrap.dedent(before_checkout.split("        run: |",1)[1]).strip()
            allowed={'test "$GITHUB_ACTIONS" = true','test "$RUNNER_ENVIRONMENT" = github-hosted',
                     'test "$GITHUB_EVENT_NAME" = workflow_dispatch','test -z "$OTHER_CANDIDATE"',
                     'test "$(uname -m)" = x86_64',
                     '[[ "$KERNEL_TRIAL" = stock || "$KERNEL_TRIAL" = hardened ]]',
                     '[[ "$KERNEL_FIXTURE" = readonly || "$KERNEL_FIXTURE" = remap ]]',
                     '[[ "$KERNEL_FIXTURE" = readonly ]]'}
            self.assertTrue(all(line.strip() in allowed for line in guard.splitlines() if line.strip()))
            def kernel_guard(selected):
                # Feed the actual OR expression truth value to the real
                # pre-checkout shell, including compile-only conflicts.
                other="selected" if any("inputs."+value in actual for value in selected) else ""
                supplied=dict(env,GITHUB_ACTIONS="true",RUNNER_ENVIRONMENT="github-hosted",
                              GITHUB_EVENT_NAME="workflow_dispatch",OTHER_CANDIDATE=other,
                              KERNEL_TRIAL="stock",KERNEL_FIXTURE="readonly")
                return subprocess.run(["bash","-ec",guard],env=supplied,capture_output=True,timeout=5).returncode
            lanes=(exclusive[job],) if job in exclusive else (kernel[:1],kernel[1:],kernel)
            for lane in lanes:
                self.assertFalse(any("inputs."+flag in actual for flag in lane),lane)
                self.assertEqual(kernel_guard(lane),0,(job,lane))
                for flag in excluded:
                    self.assertNotEqual(kernel_guard((*lane,flag)),0,(job,lane,flag))
    def test_ch_oracle_registered_manual_mode_is_exclusive_before_checkout(self):
        workflow=(ROOT/".github/workflows/kvm.yml").read_text()
        self.assertFalse((ROOT/".github/workflows/ch-v55-config-oracle.yml").exists())
        inputs=workflow.split("  workflow_dispatch:",1)[1].split("  workflow_call:",1)[0].split("    inputs:",1)[1]
        all_flags=set(re.findall(r"^      ([a-z][a-z0-9_]*):$",inputs,re.M))
        self.assertEqual(len(all_flags),25)
        other_flags=all_flags-{"ch_v55_config_oracle"}
        self.assertEqual(len(other_flags),24)
        jobs=workflow.split("jobs:\n",1)[1]
        blocks=dict(re.findall(r"^  ([a-z][a-z0-9-]*):\n(.*?)(?=^  [a-z][a-z0-9-]*:\n|\Z)",jobs,re.M|re.S))
        self.assertEqual(len(blocks),16)
        integration=blocks.pop("integration")
        self.assertIn("|| inputs.ch_v55_config_oracle)) }}",integration.splitlines()[0])
        oracle=blocks.pop("ch-v55-config-oracle")
        self.assertEqual(oracle.splitlines()[0],"    if: ${{ github.event_name == 'workflow_dispatch' && inputs.ch_v55_config_oracle }}")
        for job,block in blocks.items():
            self.assertTrue(block.splitlines()[0].endswith("&& !inputs.ch_v55_config_oracle }}"),job)
            if "OTHER_CANDIDATE:" in block:
                self.assertIn("inputs.ch_v55_config_oracle",next(line for line in block.splitlines() if "OTHER_CANDIDATE:" in line))
        expression=re.search(r"OTHER_CANDIDATE: \$\{\{ \(([^)]+)\) && 'selected' \|\| '' \}\}",oracle).group(1).split(" || ")
        self.assertEqual(len(expression),24)
        self.assertEqual(set(expression),{"inputs."+name for name in other_flags})
        checkout=oracle.split("      - uses:",1)[0]
        guard=textwrap.dedent(checkout.split("        run: |",1)[1]).strip()
        allowed={'test "$GITHUB_ACTIONS" = true','test "$RUNNER_ENVIRONMENT" = github-hosted',
                 'test "$GITHUB_EVENT_NAME" = workflow_dispatch','test "$GITHUB_JOB" = ch-v55-config-oracle',
                 'test "$IRONCELL_CH_V55_CONFIG_ORACLE" = parser-v1','test -z "$OTHER_CANDIDATE"',
                 'test "$(uname -m)" = x86_64'}
        self.assertEqual(set(guard.splitlines()),allowed)
        env={"PATH":os.environ["PATH"],"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted",
             "GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_JOB":"ch-v55-config-oracle",
             "IRONCELL_CH_V55_CONFIG_ORACLE":"parser-v1"}
        def run(selected=(), **override):
            other="selected" if any("inputs."+name in expression for name in selected) else ""
            supplied=dict(env,OTHER_CANDIDATE=other,**override)
            return subprocess.run(["bash","-ec",guard],env=supplied,capture_output=True,timeout=5).returncode
        self.assertEqual(run(),0)
        for flag in other_flags:
            self.assertNotEqual(run([flag]),0,flag)
        for key in env.keys()-{"PATH"}:
            self.assertNotEqual(run(**{key:"invalid"}),0,key)
        self.assertNotIn("/dev/kvm",oracle)
        self.assertNotIn("scripts/kvm-test.sh",oracle)
        self.assertNotIn("upload-artifact",oracle)
        self.assertIn("persist-credentials: false",oracle)
        self.assertIn("bash scripts/ch-v55-oracle-hosted.sh",oracle)

    def test_registry_predicate(self):
        script=SCRIPT.read_text()
        expression=re.search(r"jq -e --arg name .*?--argjson active.*? '\n(.*?)\n  '",script,re.S).group(1)
        def run(state,active):
            return subprocess.run(["jq","-e","--arg","name","app","--arg","cell","iso-app",
                                   "--arg","expected","running" if active else "stopped",
                                   "--argjson","port","23014","--argjson","target","8080",
                                   "--argjson","active",json.dumps(active),expression],
                                  input=json.dumps(state),text=True,capture_output=True).returncode
        for active in (True,False):
            rule=dict(host_port=23014,container_port=8080,protocol="tcp",cell_name="iso-app",
                      target_ip="10.77.0.2",container_name="app",active=active)
            state=dict(containers={"app":{"state":"running" if active else "stopped"}},
                       pending_deployments={},desired_containers=["app"] if active else [],
                       port_forwards=[rule],cells={"iso-app":{"ip_address":"10.77.0.2"}})
            self.assertEqual(run(state,active),0)
            for key,wrong in (("active",not active),("protocol","udp"),("target_ip","10.77.0.9")):
                self.assertNotEqual(run(dict(state,port_forwards=[dict(rule,**{key:wrong})]),active),0)
            self.assertNotEqual(run(dict(state,pending_deployments={"app":{}}),active),0)
            self.assertNotEqual(run(dict(state,desired_containers=[] if active else ["app"]),active),0)
    def test_production_assets_and_log_guard(self):
        text=(ROOT/".github/workflows/kvm.yml").read_text()
        block=text[text.index("      - name: Build separate production release guest bundles for typed start"):
                   text.index("      - name: Summarize opted-in candidate acceptance")]
        for marker in ("steps.kvm.outcome == 'success' && steps.timing_evidence.outcome == 'success'",
                       "--production-variant standard","--production-variant workload_root_remap_v1",
                       "cargo build --locked --release","python3 -B scripts/kvm-candidate-output.py typed-start --",
                       "steps.container_start_fixture.outcome != 'success'"):
            self.assertIn(marker,block)
        self.assertNotIn("observer --target-dir",block)
        self.assertEqual(sum("always()" in line and "inputs.container_start_candidate" in line for line in text.splitlines()),2)
if __name__=="__main__":
    unittest.main()

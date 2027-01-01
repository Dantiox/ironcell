#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Static workflow routing and read-only preflight tests; no runner build."""
import os
import hashlib
import itertools
import importlib.util
from pathlib import Path
import subprocess
import stat
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
PREFLIGHT = ROOT / "scripts/ci-numeric-guest-build-preflight.sh"
HEALTH_PREFLIGHT = ROOT / "scripts/ci-numeric-guest-health-preflight.sh"
WORKFLOW = ROOT / ".github/workflows/build.yml"
NUMERIC = "github.event_name == 'workflow_dispatch' && inputs.vikunja_private_candidate != true && inputs.numeric_echo_sealed_pinned_hosts_only != true && inputs.numeric_echo_sealed_runtime_only != true && inputs.numeric_echo_sealed_build_only != true && inputs.registry_packet_fixture_only != true && inputs.numeric_echo_release_runtime_only != true && inputs.numeric_echo_release_build_only != true && inputs.numeric_echo_proof_only != true && (inputs.numeric_guest_build_only == true || (inputs.numeric_guest_health_only != true && inputs.expected_numeric_source != ''))"
HEALTH = "github.event_name == 'workflow_dispatch' && inputs.vikunja_private_candidate != true && inputs.numeric_echo_sealed_pinned_hosts_only != true && inputs.numeric_echo_sealed_runtime_only != true && inputs.numeric_echo_sealed_build_only != true && inputs.registry_packet_fixture_only != true && inputs.numeric_echo_release_runtime_only != true && inputs.numeric_echo_release_build_only != true && inputs.numeric_echo_proof_only != true && inputs.numeric_guest_health_only == true && inputs.numeric_guest_build_only != true"
ORDINARY = "github.event_name != 'workflow_dispatch' || (inputs.numeric_guest_build_only != true && inputs.numeric_guest_health_only != true && inputs.numeric_echo_proof_only != true && inputs.numeric_echo_release_build_only != true && inputs.numeric_echo_release_runtime_only != true && inputs.registry_packet_fixture_only != true && inputs.numeric_echo_sealed_build_only != true && inputs.numeric_echo_sealed_runtime_only != true && inputs.numeric_echo_sealed_pinned_hosts_only != true && inputs.vikunja_private_candidate != true && inputs.expected_numeric_source == '')"
def old_guard(expression):
    return "(github.event_name != 'workflow_dispatch' || (inputs.memos_object_binding_only != true && inputs.memos_seed_prerequisite_only != true && inputs.memos_runtime_only != true)) && ("+expression+")"


PUBLICATION = "github.event_name != 'pull_request' && (github.ref == 'refs/heads/main' || startsWith(github.ref, 'refs/tags/v'))"


class NumericGateTest(unittest.TestCase):
    def test_exact_workflow_route_and_permissions(self):
        workflow = yaml.load(WORKFLOW.read_text(), Loader=yaml.BaseLoader)
        dispatch = workflow["on"]["workflow_dispatch"]["inputs"]
        self.assertEqual(dispatch["numeric_guest_build_only"]["type"], "boolean")
        self.assertEqual(dispatch["numeric_guest_build_only"]["default"], "false")
        self.assertEqual(set(dispatch), {"numeric_guest_build_only", "numeric_guest_health_only", "numeric_echo_proof_only", "numeric_echo_release_build_only", "numeric_echo_release_runtime_only", "registry_packet_fixture_only", "numeric_echo_sealed_build_only", "numeric_echo_sealed_runtime_only", "numeric_echo_sealed_pinned_hosts_only", "vikunja_private_candidate", "memos_object_binding_only", "memos_seed_prerequisite_only", "memos_runtime_only", "expected_numeric_source"})
        self.assertEqual(dispatch["numeric_guest_health_only"]["type"], "boolean")
        self.assertEqual(dispatch["numeric_guest_health_only"]["default"], "false")
        self.assertTrue(all(i["required"] == "false" for i in dispatch.values()))
        self.assertEqual(dispatch["expected_numeric_source"]["type"], "string")
        self.assertEqual(dispatch["expected_numeric_source"]["default"], "")
        jobs = workflow["jobs"]
        self.assertEqual(set(jobs), {"numeric-guest-build-only", "numeric-guest-health-only", "numeric-echo-proof-only", "numeric-echo-release-build-only", "numeric-echo-release-runtime-only", "registry-packet-fixture-only", "numeric-echo-sealed-build-only", "numeric-echo-sealed-runtime-only", "numeric-echo-sealed-pinned-hosts-only", "vikunja-private-preflight", "vikunja-private-candidate", "memos-object-binding-only", "rust-build", "build-image-and-iso", "publish-release"})
        for name in ("rust-build", "build-image-and-iso"):
            self.assertEqual(jobs[name]["if"], old_guard(ORDINARY))
        self.assertEqual(jobs["build-image-and-iso"]["needs"], "rust-build")
        self.assertEqual(jobs["publish-release"]["needs"], "build-image-and-iso")
        self.assertEqual(jobs["publish-release"]["if"], old_guard(f"({ORDINARY}) && {PUBLICATION}"))
        self.assertEqual(next(step for step in jobs["build-image-and-iso"]["steps"]
                              if step.get("id") == "push-candidate")["if"], PUBLICATION)
        gate = jobs["numeric-guest-build-only"]
        self.assertEqual(gate["if"], old_guard(NUMERIC))
        self.assertEqual(gate["permissions"], {"contents": "read"})
        self.assertNotIn("needs", gate)
        self.assertEqual(gate["runs-on"], "ubuntu-24.04")
        self.assertEqual(gate["defaults"]["run"]["shell"], "bash")
        steps = gate["steps"]
        self.assertEqual(steps[0]["with"], {"ref": "$"+"{{ github.sha }}", "persist-credentials": "false"})
        self.assertEqual(steps[0]["uses"], "actions/checkout@11d5960a326750d5838078e36cf38b85af677262")
        self.assertEqual(steps[1]["run"], "bash scripts/ci-numeric-guest-build-preflight.sh")
        self.assertEqual(set(steps[1]["env"]), {"NUMERIC_BUILD_ONLY", "NUMERIC_HEALTH_ONLY", "EXPECTED_NUMERIC_SOURCE"})
        self.assertEqual(steps[-1]["uses"], "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02")
        self.assertEqual(steps[-1]["with"]["if-no-files-found"], "error")
        self.assertEqual(steps[-1]["with"]["path"].splitlines(), [
            "dist/guest-remap-numeric-v1/GUEST-BUILD.txt",
            "dist/guest-remap-numeric-v1/GUEST-RPMS.txt",
            "dist/guest-remap-numeric-v1/SHA256SUMS.txt",
            "dist/guest-remap-numeric-v1/NUMERIC-BUILD-CI.json",
        ])
        for step in steps:
            if "run" in step:
                run = step["run"]
                self.assertNotIn("$"+"{{", run)
                self.assertNotIn("secrets.", run)
                self.assertNotIn("podman push", run)
                self.assertNotIn("podman login", run)
                self.assertNotIn("kvm-test", run)
                self.assertNotIn("kvm-numeric-guest-health.py", run)
                self.assertNotIn("/dev/kvm", run)
                subprocess.run(["bash", "-n"], input=run, text=True, check=True)

    def test_distinct_health_only_job_scope(self):
        workflow = yaml.load(WORKFLOW.read_text(), Loader=yaml.BaseLoader)
        gate = workflow["jobs"]["numeric-guest-health-only"]
        self.assertEqual(gate["if"], old_guard(HEALTH))
        self.assertEqual(gate["permissions"], {"contents": "read"})
        self.assertNotIn("needs", gate)
        self.assertEqual(gate["runs-on"], "ubuntu-24.04")
        self.assertEqual(gate["defaults"]["run"]["shell"], "bash")
        steps = gate["steps"]
        self.assertEqual(steps[0]["with"], {"ref": "$"+"{{ github.sha }}", "persist-credentials": "false"})
        self.assertEqual(steps[1]["run"], "bash scripts/ci-numeric-guest-health-preflight.sh")
        self.assertEqual(set(steps[1]["env"]), {"NUMERIC_BUILD_ONLY", "NUMERIC_HEALTH_ONLY", "EXPECTED_NUMERIC_SOURCE"})
        names = [step.get("name", "") for step in steps]
        ordered = ["Build separate numeric guest release binary", "Build and verify distinct numeric guest bundle before KVM",
                   "Prepare exact pinned VMM and disposable hardware", "Run dedicated numeric guest health-only KVM probe",
                   "Independently verify bounded numeric health-only receipt", "Upload numeric health-only evidence (no rootfs or kernel)"]
        positions = [names.index(name) for name in ordered]
        self.assertEqual(positions, sorted(positions))
        offline = steps[names.index("Verify exclusive numeric gate and asset contracts")]["run"]
        self.assertIn("scripts/test-kvm-candidate-output.py", offline)
        self.assertIn("scripts/test-kvm-numeric-guest-health.py", offline)
        build = steps[positions[1]]["run"]
        self.assertIn("dist/guest-remap-numeric-v1 target/numeric-health-guest-release/release/ironcell-guestd disjoint_numeric_v1", build)
        self.assertIn('--production-variant disjoint_numeric_v1 --expected-source "$GITHUB_SHA"', build)
        self.assertIn("scripts/numeric-guest-ci-evidence.py", build)
        vmm = steps[positions[2]]["run"]
        self.assertIn("cloud-hypervisor:CH_SHA256 ch-remote:CH_REMOTE_SHA256", vmm)
        self.assertIn("sha256sum -c -", vmm)
        probe = steps[positions[3]]
        self.assertEqual(set(probe["env"]), {"NUMERIC_HEALTH_ONLY", "EXPECTED_NUMERIC_SOURCE"})
        self.assertIn("scripts/kvm-candidate-output.py numeric-health --", probe["run"])
        self.assertIn("timeout --foreground --kill-after=60 600 unshare --net -- python3 -B scripts/kvm-numeric-guest-health.py", probe["run"])
        self.assertIn("ulimit -c 0", probe["run"])
        self.assertIn("set -o pipefail", probe["run"])
        self.assertEqual(steps[positions[4]]["run"], "python3 -B scripts/kvm-numeric-guest-health.py --verify-receipt")
        self.assertEqual(steps[-1]["uses"], "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02")
        self.assertEqual(steps[-1]["with"]["if-no-files-found"], "error")
        self.assertEqual(steps[-1]["with"]["path"].splitlines(), [
            "dist/guest-remap-numeric-v1/GUEST-BUILD.txt",
            "dist/guest-remap-numeric-v1/GUEST-RPMS.txt",
            "dist/guest-remap-numeric-v1/SHA256SUMS.txt",
            "dist/guest-remap-numeric-v1/NUMERIC-BUILD-CI.json",
            "dist/guest-remap-numeric-v1/NUMERIC-HEALTH-CI.json",
        ])
        for step in steps:
            if "run" in step:
                run = step["run"]
                for forbidden in ("$"+"{{", "secrets.", "GITHUB_TOKEN", "podman push", "podman login", "scripts/kvm-test.sh", "target/debug/ironcelld", "bootc-image-builder"):
                    self.assertNotIn(forbidden, run)
                subprocess.run(["bash", "-n"], input=run, text=True, check=True)

    def test_schema4_release_build_lane_exclusive_and_private(self):
        workflow=yaml.load(WORKFLOW.read_text(),Loader=yaml.BaseLoader)
        gate=workflow["jobs"]["numeric-echo-release-build-only"]
        self.assertEqual(gate["if"],old_guard("github.event_name == 'workflow_dispatch' && inputs.vikunja_private_candidate != true && inputs.numeric_echo_sealed_pinned_hosts_only != true && inputs.numeric_echo_sealed_runtime_only != true && inputs.numeric_echo_sealed_build_only != true && inputs.registry_packet_fixture_only != true && inputs.numeric_echo_release_runtime_only != true && inputs.numeric_echo_release_build_only == true"))
        self.assertEqual(gate["permissions"],{"contents":"read"})
        self.assertNotIn("needs",gate)
        self.assertEqual(gate["runs-on"],"ubuntu-24.04")
        self.assertEqual(gate["defaults"]["run"]["shell"],"bash")
        self.assertEqual(workflow["on"]["workflow_dispatch"]["inputs"]["numeric_echo_release_build_only"]["default"],"false")
        steps=gate["steps"]
        self.assertEqual(steps[0]["with"],{"ref":"$"+"{{ github.sha }}","persist-credentials":"false"})
        self.assertEqual(steps[1]["run"],"bash scripts/ci-numeric-echo-release-build-preflight.sh")
        self.assertEqual(set(steps[1]["env"]),{"NUMERIC_BUILD_ONLY","NUMERIC_HEALTH_ONLY","NUMERIC_ECHO_PROOF_ONLY",
                                              "NUMERIC_ECHO_RELEASE_BUILD_ONLY","EXPECTED_NUMERIC_SOURCE"})
        names=[step.get("name","") for step in steps]
        binary=steps[names.index("Build separate numeric Echo release binary")]["run"]
        self.assertIn("cargo build --locked --release -p ironcell-guestd --features guest-remap-numeric-echo-v1 --target-dir target/numeric-echo-release-v1",binary)
        asset=steps[names.index("Build and verify distinct numeric Echo release bundle (no VM)")]["run"]
        self.assertIn("dist/guest-remap-numeric-echo-v1 target/numeric-echo-release-v1/release/ironcell-guestd disjoint_numeric_echo_release_v1",asset)
        self.assertIn("--production-variant disjoint_numeric_echo_release_v1",asset)
        self.assertIn("scripts/numeric-echo-release-build-evidence.py",asset)
        self.assertEqual(steps[-1]["uses"],"actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02")
        self.assertEqual(steps[-1]["with"]["path"].splitlines(),[
            "dist/guest-remap-numeric-echo-v1/GUEST-BUILD.txt",
            "dist/guest-remap-numeric-echo-v1/GUEST-RPMS.txt",
            "dist/guest-remap-numeric-echo-v1/SHA256SUMS.txt",
            "dist/guest-remap-numeric-echo-v1/NUMERIC-ECHO-RELEASE-BUILD-CI.json",
        ])
        for step in steps:
            if "run" in step:
                run=step["run"]
                for forbidden in ("$"+"{{","secrets.","podman push","podman login","bootc-image-builder","/dev/kvm","scripts/kvm-"):
                    self.assertNotIn(forbidden,run)
                subprocess.run(["bash","-n"],input=run,text=True,check=True)
        for build in (False,True):
            for health in (False,True):
                for echo in (False,True):
                    for release in (False,True):
                        for source in ("","a"*40):
                            normal=not build and not health and not echo and not release and not source
                            build_lane=not release and not echo and (build or (not health and bool(source)))
                            health_lane=not release and not echo and health and not build
                            echo_lane=not release and echo
                            self.assertEqual(sum((normal,build_lane,health_lane,echo_lane,release)),1)

    def test_schema4_release_runtime_lane_exact_and_exclusive(self):
        workflow=yaml.load(WORKFLOW.read_text(),Loader=yaml.BaseLoader)
        jobs=workflow["jobs"]
        gate=jobs["numeric-echo-release-runtime-only"]
        self.assertEqual(gate["if"],old_guard("github.event_name == 'workflow_dispatch' && inputs.vikunja_private_candidate != true && inputs.numeric_echo_sealed_pinned_hosts_only != true && inputs.numeric_echo_sealed_runtime_only != true && inputs.numeric_echo_sealed_build_only != true && inputs.registry_packet_fixture_only != true && inputs.numeric_echo_release_runtime_only == true"))
        self.assertEqual(gate["permissions"],{"contents":"read"})
        self.assertNotIn("needs",gate)
        self.assertEqual(gate["runs-on"],"ubuntu-24.04")
        self.assertEqual(gate["defaults"]["run"]["shell"],"bash")
        self.assertEqual(workflow["on"]["workflow_dispatch"]["inputs"]["numeric_echo_release_runtime_only"]["default"],"false")
        steps=gate["steps"]
        self.assertEqual(steps[0]["uses"],"actions/checkout@11d5960a326750d5838078e36cf38b85af677262")
        self.assertEqual(steps[0]["with"],{"ref":"$"+"{{ github.sha }}","persist-credentials":"false"})
        self.assertEqual(steps[1]["run"],"bash scripts/ci-numeric-echo-release-runtime-preflight.sh")
        self.assertEqual(set(steps[1]["env"]),{"NUMERIC_BUILD_ONLY","NUMERIC_HEALTH_ONLY","NUMERIC_ECHO_PROOF_ONLY",
                                              "NUMERIC_ECHO_RELEASE_BUILD_ONLY","NUMERIC_ECHO_RELEASE_ONLY","EXPECTED_NUMERIC_SOURCE"})
        names=[s.get("name","") for s in steps]
        order=["Install pinned Rust toolchain","Install disposable build runner tools","Verify runtime-only guard and numeric asset contracts",
               "Build separate numeric Echo release binary","Build and verify distinct numeric Echo release bundle before KVM",
               "Prepare exact pinned VMM and disposable hardware","Run dedicated numeric Echo release lifecycle KVM acceptance",
               "Independently verify bounded numeric Echo release lifecycle receipt",
               "Upload numeric Echo release lifecycle evidence (no rootfs or kernel)"]
        positions=[names.index(name) for name in order]
        self.assertEqual(positions,sorted(positions));self.assertEqual(positions[0],2)
        old=jobs["numeric-echo-release-build-only"]["steps"]
        old_binary=next(x["run"] for x in old if x.get("name")=="Build separate numeric Echo release binary")
        self.assertEqual(steps[positions[3]]["run"],old_binary)
        tools=steps[positions[1]]["run"]
        self.assertIn("slirp4netns",tools);self.assertIn("nftables",tools);self.assertIn("iproute2",tools)
        build=steps[positions[4]]
        self.assertEqual(set(build["env"]),{"NUMERIC_ECHO_RELEASE_ONLY","EXPECTED_NUMERIC_SOURCE"})
        self.assertIn("dist/guest-remap-numeric-echo-v1 target/numeric-echo-release-v1/release/ironcell-guestd disjoint_numeric_echo_release_v1",build["run"])
        self.assertIn("scripts/kvm-numeric-echo-release.py --capture-build-receipt",build["run"])
        self.assertNotIn("scripts/numeric-echo-release-build-evidence.py",build["run"])
        vmm=steps[positions[5]]["run"]
        for literal in ("test -c /dev/kvm","test -c /dev/net/tun","cloud-hypervisor:CH_SHA256 ch-remote:CH_REMOTE_SHA256","sha256sum -c -"):
            self.assertIn(literal,vmm)
        run=steps[positions[6]]["run"]
        self.assertIn("scripts/kvm-candidate-output.py numeric-echo-release --",run)
        self.assertIn("sudo -n env -i",run)
        self.assertIn("timeout --foreground --kill-after=90 1100 python3 -B scripts/kvm-numeric-echo-release.py",run)
        self.assertNotIn("unshare",run)
        self.assertIn("ulimit -c 0",run);self.assertIn("set -o pipefail",run)
        self.assertEqual(steps[positions[7]]["run"],"python3 -B scripts/kvm-numeric-echo-release.py --verify-receipt")
        self.assertEqual(steps[-1]["uses"],"actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02")
        self.assertEqual(steps[-1]["with"]["if-no-files-found"],"error")
        self.assertEqual(steps[-1]["with"]["path"].splitlines(),[
            "dist/guest-remap-numeric-echo-v1/GUEST-BUILD.txt","dist/guest-remap-numeric-echo-v1/GUEST-RPMS.txt",
            "dist/guest-remap-numeric-echo-v1/SHA256SUMS.txt","dist/guest-remap-numeric-echo-v1/NUMERIC-ECHO-RELEASE-BUILD-CI.json",
            "dist/guest-remap-numeric-echo-v1/NUMERIC-ECHO-RELEASE-CI.json"])
        for step in steps:
            if "run" in step:
                run=step["run"]
                for forbidden in ("$"+"{{","secrets.","GITHUB_TOKEN","podman push","podman login","bootc-image-builder","scripts/kvm-test.sh",
                                  "scripts/ci-prepare-numeric-echo-seed.sh","scripts/stage-numeric-echo-fixture.sh","--features kvm-numeric-echo-proof","target/debug/ironcelld"):
                    self.assertNotIn(forbidden,run)
                subprocess.run(["bash","-n"],input=run,text=True,check=True)
        # Exact known predicates, all events, all ten boolean inputs, both
        # empty and supplied SHA and feature/main/tag refs. Runtime wins the
        # routing only; its preflight rejects every dual/missing/wrong input.
        flags=("numeric_guest_build_only","numeric_guest_health_only","numeric_echo_proof_only",
               "numeric_echo_release_build_only","numeric_echo_release_runtime_only","registry_packet_fixture_only","numeric_echo_sealed_build_only","numeric_echo_sealed_runtime_only","numeric_echo_sealed_pinned_hosts_only","vikunja_private_candidate","memos_object_binding_only","memos_seed_prerequisite_only","memos_runtime_only")
        keys=("github.event_name","github.ref","inputs.expected_numeric_source",*("inputs."+key for key in flags))
        predicates={}
        for name,job in jobs.items():
            expr=job["if"].replace("&&"," and ").replace("||"," or ").replace("true","True").replace("false","False")
            for key in keys:expr=expr.replace(key,"env["+repr(key)+"]")
            predicates[name]=compile(expr,"<closed workflow predicate>","eval")
        evaluation={"__builtins__":{},"startsWith":lambda text,prefix:text.startswith(prefix)}
        for event,values,source,ref in itertools.product(("workflow_dispatch","push","pull_request"),
                  itertools.product((False,True),repeat=13),("","a"*40),("refs/heads/feat/ironcell-roadmap","refs/tags/v1","refs/heads/main")):
            build,health,echo,release,runtime,registry,sealed,sealed_runtime,pinned_hosts,vikunja,memos,memos_seed,memos_runtime=values
            env=dict(zip(keys,(event,ref,source,*values)))
            enabled=[name for name,test in predicates.items() if eval(test,evaluation,{"env":env})]
            if event!="workflow_dispatch" or not any(values) and not source:
                expected={"rust-build","build-image-and-iso"}
                if event!="pull_request" and (ref=="refs/heads/main" or ref.startswith("refs/tags/v")):expected.add("publish-release")
            elif memos or memos_seed or memos_runtime:expected={"memos-object-binding-only"}
            elif vikunja:expected={"vikunja-private-preflight","vikunja-private-candidate"}
            elif pinned_hosts:expected={"numeric-echo-sealed-pinned-hosts-only"}
            elif sealed_runtime:expected={"numeric-echo-sealed-runtime-only"}
            elif sealed:expected={"numeric-echo-sealed-build-only"}
            elif registry:expected={"registry-packet-fixture-only"}
            elif runtime:expected={"numeric-echo-release-runtime-only"}
            elif release:expected={"numeric-echo-release-build-only"}
            elif echo:expected={"numeric-echo-proof-only"}
            elif build or not health and source:expected={"numeric-guest-build-only"}
            else:expected={"numeric-guest-health-only"}
            self.assertEqual(set(enabled),expected,(event,values,source,ref))

    def test_registry_packet_lane_exact_scope_and_singleton(self):
        workflow=yaml.load(WORKFLOW.read_text(),Loader=yaml.BaseLoader)
        gate=workflow["jobs"]["registry-packet-fixture-only"]
        self.assertEqual(gate["if"],old_guard("github.event_name == 'workflow_dispatch' && inputs.vikunja_private_candidate != true && inputs.numeric_echo_sealed_pinned_hosts_only != true && inputs.numeric_echo_sealed_runtime_only != true && inputs.numeric_echo_sealed_build_only != true && inputs.registry_packet_fixture_only == true"))
        self.assertEqual(gate["permissions"],{"contents":"read"});self.assertNotIn("needs",gate)
        self.assertEqual(gate["runs-on"],"ubuntu-24.04")
        self.assertEqual(gate["defaults"]["run"]["shell"],"bash")
        self.assertEqual(workflow["on"]["workflow_dispatch"]["inputs"]["registry_packet_fixture_only"]["default"],"false")
        steps=gate["steps"]
        self.assertEqual(steps[0]["uses"],"actions/checkout@11d5960a326750d5838078e36cf38b85af677262")
        self.assertEqual(steps[0]["with"],{"ref":"$"+"{{ github.sha }}","persist-credentials":"false"})
        names=[s.get("name","") for s in steps]
        order=["Require exact registry packet-only dispatch and source","Install pinned Rust toolchain","Install disposable packet runner tools",
               "Verify pure registry fixture and routing contracts","Run dedicated registry acquisition kernel packet fixture",
               "Independently verify exact packet singleton and write bounded CI receipt",
               "Upload bounded registry packet fixture evidence (no packet or raw logs)"]
        positions=[names.index(x) for x in order];self.assertEqual(positions,list(range(1,8)))
        pre=steps[1]
        flags=("NUMERIC_BUILD_ONLY","NUMERIC_HEALTH_ONLY","NUMERIC_ECHO_PROOF_ONLY","NUMERIC_ECHO_RELEASE_BUILD_ONLY",
               "NUMERIC_ECHO_RELEASE_ONLY","REGISTRY_PACKET_ONLY")
        self.assertEqual(set(pre["env"]),set(flags)|{"EXPECTED_NUMERIC_SOURCE"})
        self.assertIn("nftables iproute2 util-linux python3-yaml",steps[3]["run"])
        run=steps[5]["run"]
        self.assertIn("timeout --foreground --kill-after=20 900 bash scripts/test-registry-acquisition-namespace.sh",run)
        self.assertEqual(set(steps[5]["env"]),{"IRONCELL_REGISTRY_PACKET_FIXTURE","EXPECTED_NUMERIC_SOURCE"})
        self.assertEqual(steps[5]["env"]["IRONCELL_REGISTRY_PACKET_FIXTURE"],"fixture-v1")
        self.assertIn("REGISTRY-PACKET-CI.json",steps[6]["run"])
        self.assertEqual(steps[-1]["uses"],"actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02")
        self.assertEqual(steps[-1]["with"]["path"],"$"+"{{ runner.temp }}/ironcell-registry-packet-ci/REGISTRY-PACKET-CI.json")
        self.assertEqual(steps[-1]["with"]["if-no-files-found"],"error")
        for step in steps:
            if "run" in step:
                raw=step["run"]
                for forbidden in ("$"+"{{","secrets.","GITHUB_TOKEN","podman","/dev/kvm","bootc-image-builder","scripts/kvm-test.sh"):
                    self.assertNotIn(forbidden,raw)
                subprocess.run(["bash","-n"],input=raw,text=True,check=True)
        # Execute actual embedded singleton parser on bounded synthetic bytes;
        # never execute the workflow command or access a real network.
        marker=b"Registry acquisition packet fixture completed\n"
        failure=b"Registry acquisition packet fixture failed at physical-spoof\n"
        check=run.split("<<'PY'\n",1)[1].rsplit("\nPY",1)[0]
        independent=steps[6]["run"].split("<<'PY'\n",1)[1].rsplit("\nPY",1)[0]
        with tempfile.TemporaryDirectory() as work:
            folder=Path(work)/"ironcell-registry-packet-ci";folder.mkdir()
            result=folder/"result"
            for data,status,ok in ((marker,"0",True),(marker,"1",False),(marker+marker,"0",False),(failure,"1",False),
                                   (failure+marker,"0",False),(b"raw-secret\n","1",False),(b"x"*257,"0",False)):
                result.write_bytes(data)
                p=subprocess.run(["python3","-B","-",str(result),status],input=check,text=True,capture_output=True,timeout=5)
                self.assertEqual(p.returncode==0,ok)
                self.assertEqual(marker.decode() in p.stdout,ok)
                self.assertNotIn("raw-secret",p.stdout)
            for stage in ("renderer-invoke","renderer-output","render-base","render-identities",
                          "render-closed","render-physical","network-setup","witness","service-ready"):
                failure=("Registry acquisition packet fixture failed at "+stage+"\n").encode()
                result.write_bytes(failure)
                rejected=subprocess.run(["python3","-B","-",str(result),"1"],input=check,text=True,capture_output=True,timeout=5)
                self.assertNotEqual(rejected.returncode,0)
                self.assertIn(failure.decode(),rejected.stdout)
            env=dict(os.environ,RUNNER_TEMP=work,GITHUB_SHA="a"*40,EXPECTED_NUMERIC_SOURCE="a"*40,
                     GITHUB_REF="refs/heads/feat/ironcell-roadmap",GITHUB_RUN_ID="1",GITHUB_RUN_ATTEMPT="1")
            result.write_bytes(marker)
            p=subprocess.run(["python3","-B","-"],input=independent,text=True,env=env,capture_output=True,timeout=5)
            self.assertEqual(p.returncode,0)
            import json
            receipt=json.loads((folder/"REGISTRY-PACKET-CI.json").read_text())
            self.assertEqual((receipt["positive_markers"],receipt["failure_markers"],receipt["phases"]),(1,0,["revoke","expiry"]))
            self.assertEqual(receipt["source_commit"],"a"*40)
            (folder/"REGISTRY-PACKET-CI.json").unlink()
            result.write_bytes(marker+failure)
            p=subprocess.run(["python3","-B","-"],input=independent,text=True,env=env,capture_output=True,timeout=5)
            self.assertNotEqual(p.returncode,0)
            self.assertFalse((folder/"REGISTRY-PACKET-CI.json").exists())
        # Exact preflight runs only against synthetic git repo and mock id
        # when this test is run as root. No apt, network or root actions.
        with tempfile.TemporaryDirectory() as work:
            folder=Path(work)
            def git(*args):
                return subprocess.check_output(["git","-C",str(folder),*args],stderr=subprocess.DEVNULL).decode().strip()
            git("init","-q");(folder/"Cargo.lock").write_text("fixture lock\n")
            git("add","Cargo.lock");git("-c","user.name=fixture","-c","user.email=fixture@localhost",
                "-c","commit.gpgsign=false","commit","-qm","fixture")
            sha=git("rev-parse","HEAD")
            env=dict(os.environ,GITHUB_ACTIONS="true",RUNNER_ENVIRONMENT="github-hosted",
                     GITHUB_EVENT_NAME="workflow_dispatch",GITHUB_REPOSITORY="Dantiox/ironcell",
                     GITHUB_REF="refs/heads/feat/ironcell-roadmap",GITHUB_REF_TYPE="branch",
                     EXPECTED_NUMERIC_SOURCE=sha,GITHUB_SHA=sha)
            # Avoid any real uid change: the preflight is tested as an
            # unprivileged user in CI; local root tests may mock only id -u.
            if os.geteuid()==0:
                bindir=folder/"bin";bindir.mkdir();ident=bindir/"id"
                ident.write_text("#!/bin/sh\nprintf '1000\\n'\n");ident.chmod(0o700)
                env["PATH"]=str(bindir)+":"+env["PATH"]
            env.update(dict(zip(flags,("false","false","false","false","false","true"))))
            for values in itertools.product(("false","true"),repeat=6):
                p=subprocess.run(["bash","-e","-c",pre["run"]],cwd=folder,env=env|dict(zip(flags,values)),capture_output=True,timeout=5)
                self.assertEqual(p.returncode==0,values==("false","false","false","false","false","true"))
            for key,value in (("GITHUB_REF","refs/heads/main"),("GITHUB_EVENT_NAME","push"),("GITHUB_REPOSITORY","fork/ironcell"),
                              ("EXPECTED_NUMERIC_SOURCE","b"*40),("RUNNER_ENVIRONMENT","self-hosted")):
                p=subprocess.run(["bash","-e","-c",pre["run"]],cwd=folder,env=env|{key:value},capture_output=True,timeout=5)
                self.assertNotEqual(p.returncode,0)

    def test_schema5_sealed_build_only_exact_scope_and_preflight(self):
        workflow=yaml.load(WORKFLOW.read_text(),Loader=yaml.BaseLoader)
        gate=workflow["jobs"]["numeric-echo-sealed-build-only"]
        self.assertEqual(gate["if"],old_guard("github.event_name == 'workflow_dispatch' && inputs.vikunja_private_candidate != true && inputs.numeric_echo_sealed_pinned_hosts_only != true && inputs.numeric_echo_sealed_runtime_only != true && inputs.numeric_echo_sealed_build_only == true"))
        self.assertEqual(gate["permissions"],{"contents":"read"});self.assertNotIn("needs",gate)
        self.assertEqual(gate["runs-on"],"ubuntu-24.04")
        self.assertEqual(gate["defaults"]["run"]["shell"],"bash")
        self.assertEqual(workflow["on"]["workflow_dispatch"]["inputs"]["numeric_echo_sealed_build_only"]["default"],"false")
        steps=gate["steps"]
        self.assertEqual(steps[0]["uses"],"actions/checkout@11d5960a326750d5838078e36cf38b85af677262")
        self.assertEqual(steps[0]["with"],{"ref":"$"+"{{ github.sha }}","persist-credentials":"false"})
        names=[s.get("name","") for s in steps]
        order=["Require exact sealed numeric Echo build-only dispatch and source","Install pinned Rust toolchain","Install disposable build runner tools",
               "Verify sealed build-only guard and schema5 asset contracts","Build separate sealed numeric Echo release binary",
               "Build and verify distinct sealed numeric Echo schema5 bundle (no VM)",
               "Upload sealed numeric Echo build-only evidence (no rootfs or kernel)"]
        positions=[names.index(x) for x in order];self.assertEqual(positions,list(range(1,8)))
        pre=steps[1]
        flags=("NUMERIC_BUILD_ONLY","NUMERIC_HEALTH_ONLY","NUMERIC_ECHO_PROOF_ONLY","NUMERIC_ECHO_RELEASE_BUILD_ONLY",
               "NUMERIC_ECHO_RELEASE_ONLY","REGISTRY_PACKET_ONLY","NUMERIC_ECHO_SEALED_BUILD_ONLY")
        self.assertEqual(set(pre["env"]),set(flags)|{"EXPECTED_NUMERIC_SOURCE"})
        binary=steps[5]["run"]
        self.assertIn("cargo build --locked --release -p ironcell-guestd --features guest-remap-numeric-echo-sealed-v1 --target-dir target/numeric-echo-sealed-v1",binary)
        for marker in ("disjoint_numeric_echo_sealed_v1","numeric_echo_sealed_profile","http_echo_numeric_sealed_v1",
                       "/guest/v1/numeric-echo/acquire","/guest/v1/numeric-echo/{name}/cache-proof","/guest/v1/numeric-echo/{name}/run"):
            self.assertIn(marker,binary)
        bundle=steps[6]
        self.assertEqual(set(bundle["env"]),{"NUMERIC_ECHO_SEALED_BUILD_ONLY","EXPECTED_NUMERIC_SOURCE"})
        self.assertIn("dist/guest-remap-numeric-echo-sealed-v1 target/numeric-echo-sealed-v1/release/ironcell-guestd disjoint_numeric_echo_sealed_v1",bundle["run"])
        self.assertIn("--production-variant disjoint_numeric_echo_sealed_v1 --expected-source",bundle["run"])
        self.assertIn("scripts/numeric-echo-sealed-build-evidence.py",bundle["run"])
        self.assertEqual(steps[-1]["uses"],"actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02")
        self.assertEqual(steps[-1]["with"]["if-no-files-found"],"error")
        self.assertEqual(steps[-1]["with"]["path"].splitlines(),[
            "dist/guest-remap-numeric-echo-sealed-v1/GUEST-BUILD.txt","dist/guest-remap-numeric-echo-sealed-v1/GUEST-RPMS.txt",
            "dist/guest-remap-numeric-echo-sealed-v1/SHA256SUMS.txt","dist/guest-remap-numeric-echo-sealed-v1/NUMERIC-ECHO-SEALED-BUILD-CI.json"])
        for step in steps:
            if "run" in step:
                raw=step["run"]
                for forbidden in ("$"+"{{","secrets.","GITHUB_TOKEN","podman push","podman login","bootc-image-builder","/dev/kvm",
                                  "scripts/kvm-","--features kvm-numeric-echo-proof","scripts/test-registry-acquisition-namespace.sh"):
                    self.assertNotIn(forbidden,raw)
                subprocess.run(["bash","-n"],input=raw,text=True,check=True)
        with tempfile.TemporaryDirectory() as work:
            folder=Path(work)
            def git(*args):
                return subprocess.check_output(["git","-C",str(folder),*args],stderr=subprocess.DEVNULL).decode().strip()
            git("init","-q");(folder/"Cargo.lock").write_text("fixture lock\n")
            git("add","Cargo.lock");git("-c","user.name=fixture","-c","user.email=fixture@localhost",
                "-c","commit.gpgsign=false","commit","-qm","fixture")
            sha=git("rev-parse","HEAD")
            env=dict(os.environ,GITHUB_ACTIONS="true",RUNNER_ENVIRONMENT="github-hosted",
                     GITHUB_EVENT_NAME="workflow_dispatch",GITHUB_REPOSITORY="Dantiox/ironcell",
                     GITHUB_REF="refs/heads/feat/ironcell-roadmap",GITHUB_REF_TYPE="branch",
                     EXPECTED_NUMERIC_SOURCE=sha,GITHUB_SHA=sha)
            if os.geteuid()==0:
                bindir=folder/"bin";bindir.mkdir();ident=bindir/"id"
                ident.write_text("#!/bin/sh\nprintf '1000\\n'\n");ident.chmod(0o700)
                env["PATH"]=str(bindir)+":"+env["PATH"]
            env.update(dict(zip(flags,("false","false","false","false","false","false","true"))))
            for values in itertools.product(("false","true"),repeat=7):
                p=subprocess.run(["bash","-e","-c",pre["run"]],cwd=folder,env=env|dict(zip(flags,values)),capture_output=True,timeout=5)
                self.assertEqual(p.returncode==0,values==("false","false","false","false","false","false","true"))
            for key,value in (("GITHUB_REF","refs/heads/main"),("GITHUB_EVENT_NAME","push"),("GITHUB_REPOSITORY","fork/ironcell"),
                              ("EXPECTED_NUMERIC_SOURCE","b"*40),("RUNNER_ENVIRONMENT","self-hosted"),("GITHUB_REF_TYPE","tag")):
                p=subprocess.run(["bash","-e","-c",pre["run"]],cwd=folder,env=env|{key:value},capture_output=True,timeout=5)
                self.assertNotEqual(p.returncode,0)

    def test_schema5_sealed_runtime_exact_scope_renderer_and_preflight(self):
        import json
        workflow=yaml.load(WORKFLOW.read_text(),Loader=yaml.BaseLoader)
        gate=workflow["jobs"]["numeric-echo-sealed-runtime-only"]
        self.assertEqual(gate["if"],old_guard("github.event_name == 'workflow_dispatch' && inputs.vikunja_private_candidate != true && inputs.numeric_echo_sealed_pinned_hosts_only != true && inputs.numeric_echo_sealed_runtime_only == true"))
        self.assertEqual(gate["permissions"],{"contents":"read"});self.assertNotIn("needs",gate)
        self.assertEqual(gate["runs-on"],"ubuntu-24.04")
        self.assertEqual(gate["defaults"]["run"]["shell"],"bash")
        self.assertEqual(workflow["on"]["workflow_dispatch"]["inputs"]["numeric_echo_sealed_runtime_only"]["default"],"false")
        steps=gate["steps"]
        self.assertEqual(steps[0]["uses"],"actions/checkout@11d5960a326750d5838078e36cf38b85af677262")
        self.assertEqual(steps[0]["with"],{"ref":"$"+"{{ github.sha }}","persist-credentials":"false"})
        names=[s.get("name","") for s in steps]
        order=["Require exact sealed numeric Echo runtime-only dispatch and source","Install pinned Rust toolchain","Install disposable build runner tools",
               "Verify sealed runtime-only guard and schema5 asset contracts","Build exact sealed registry renderer test executable",
               "Build separate sealed numeric Echo release binary","Build and verify pristine sealed numeric Echo schema5 bundle before KVM",
               "Prepare exact pinned VMM and disposable hardware","Run dedicated sealed numeric Echo lifecycle KVM acceptance",
               "Independently verify bounded sealed numeric Echo lifecycle receipt","Upload sealed numeric Echo lifecycle evidence (no rootfs or kernel)"]
        positions=[names.index(x) for x in order];self.assertEqual(positions,list(range(1,12)))
        pre=steps[1]
        flags=("NUMERIC_BUILD_ONLY","NUMERIC_HEALTH_ONLY","NUMERIC_ECHO_PROOF_ONLY","NUMERIC_ECHO_RELEASE_BUILD_ONLY",
               "NUMERIC_ECHO_RELEASE_ONLY","REGISTRY_PACKET_ONLY","NUMERIC_ECHO_SEALED_BUILD_ONLY","NUMERIC_ECHO_SEALED_RUNTIME_ONLY")
        self.assertEqual(set(pre["env"]),set(flags)|{"EXPECTED_NUMERIC_SOURCE"})
        renderer=steps[5]["run"]
        self.assertIn("cargo test --locked -p ironcelld --no-run --message-format=json --target-dir target",renderer)
        self.assertIn("real_sealed_registry_acquisition_renderer",renderer)
        self.assertIn('row.get("profile",{}).get("test") is True',renderer)
        self.assertNotIn("glob",renderer)
        old=workflow["jobs"]["numeric-echo-sealed-build-only"]["steps"]
        old_binary=next(x["run"] for x in old if x.get("name")=="Build separate sealed numeric Echo release binary")
        self.assertEqual(steps[6]["run"],old_binary)
        bundle=steps[7]
        self.assertEqual(set(bundle["env"]),{"NUMERIC_ECHO_SEALED_RUNTIME_ONLY","EXPECTED_NUMERIC_SOURCE"})
        self.assertIn("dist/guest-remap-numeric-echo-sealed-v1 target/numeric-echo-sealed-v1/release/ironcell-guestd disjoint_numeric_echo_sealed_v1",bundle["run"])
        self.assertIn("scripts/kvm-numeric-echo-sealed.py --capture-build-receipt",bundle["run"])
        self.assertIn("numeric-echo-sealed-runtime-evidence",bundle["run"])
        self.assertNotIn("scripts/numeric-echo-sealed-build-evidence.py",bundle["run"])
        vmm=steps[8]["run"]
        for literal in ("test -c /dev/kvm","test -c /dev/net/tun","cloud-hypervisor:CH_SHA256 ch-remote:CH_REMOTE_SHA256","sha256sum -c -"):
            self.assertIn(literal,vmm)
        run=steps[9]["run"]
        self.assertIn("scripts/kvm-candidate-output.py numeric-echo-sealed --",run)
        self.assertIn("sudo -n env -i",run)
        self.assertIn('IRONCELL_SEALED_RENDERER_BINARY="$IRONCELL_SEALED_RENDERER_BINARY"',run)
        self.assertIn("timeout --foreground --kill-after=90 1200 python3 -B scripts/kvm-numeric-echo-sealed.py",run)
        self.assertNotIn("unshare",run)
        self.assertEqual(steps[10]["run"],"python3 -B scripts/kvm-numeric-echo-sealed.py --verify-receipt")
        self.assertEqual(steps[-1]["uses"],"actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02")
        self.assertEqual(steps[-1]["with"]["if-no-files-found"],"error")
        self.assertEqual(steps[-1]["with"]["path"].splitlines(),[
            "dist/guest-remap-numeric-echo-sealed-v1/GUEST-BUILD.txt","dist/guest-remap-numeric-echo-sealed-v1/GUEST-RPMS.txt",
            "dist/guest-remap-numeric-echo-sealed-v1/SHA256SUMS.txt",
            "dist/numeric-echo-sealed-runtime-evidence/NUMERIC-ECHO-SEALED-BUILD-CI.json",
            "dist/numeric-echo-sealed-runtime-evidence/NUMERIC-ECHO-SEALED-CI.json"])
        for step in steps:
            if "run" in step:
                raw=step["run"]
                for forbidden in ("$"+"{{","secrets.","GITHUB_TOKEN","podman push","podman login","bootc-image-builder","scripts/kvm-test.sh",
                                  "scripts/ci-prepare-numeric-echo-seed.sh","scripts/stage-numeric-echo-fixture.sh","--features kvm-numeric-echo-proof","target/debug/ironcelld"):
                    self.assertNotIn(forbidden,raw)
                subprocess.run(["bash","-n"],input=raw,text=True,check=True)
        parser=renderer.split("<<'PY'\n",1)[1].rsplit("\nPY",1)[0]
        with tempfile.TemporaryDirectory() as work:
            folder=Path(work).resolve();deps=folder/"target/debug/deps";deps.mkdir(parents=True)
            test_name="network::registry_acquisition::tests::real_sealed_registry_acquisition_renderer"
            binary=deps/"ironcelld-123abc"
            binary.write_text("#!/bin/sh\nprintf '%s\\n' '"+test_name+": test'\n");binary.chmod(0o700)
            compiler=folder/"compiler.json";envfile=folder/"env"
            env=dict(os.environ,GITHUB_WORKSPACE=str(folder),GITHUB_ENV=str(envfile))
            row={"reason":"compiler-artifact","target":{"name":"ironcelld"},"profile":{"test":True},"executable":str(binary)}
            def attempt(rows,ok=False):
                compiler.write_text("".join(json.dumps(x)+"\n" for x in rows))
                envfile.unlink(missing_ok=True)
                result=subprocess.run(["python3","-B","-",str(compiler)],input=parser,text=True,env=env,capture_output=True,timeout=8)
                self.assertEqual(result.returncode==0,ok)
                if ok:self.assertEqual(envfile.read_text(),"IRONCELL_SEALED_RENDERER_BINARY="+str(binary)+"\n")
                else:self.assertFalse(envfile.exists())
            attempt([row],True)
            attempt([row,row]);attempt([dict(row,profile={"test":False})]);attempt([dict(row,executable="target/debug/deps/ironcelld-123abc")])
            alias=deps/"ironcelld-456def";alias.symlink_to(binary)
            attempt([dict(row,executable=str(alias))]);alias.unlink()
            os.link(binary,alias);attempt([row]);alias.unlink()
            binary.write_text("#!/bin/sh\nprintf 'wrong: test\\n'\n");binary.chmod(0o700);attempt([row])
        with tempfile.TemporaryDirectory() as work:
            folder=Path(work)
            def git(*args):
                return subprocess.check_output(["git","-C",str(folder),*args],stderr=subprocess.DEVNULL).decode().strip()
            git("init","-q");(folder/"Cargo.lock").write_text("fixture lock\n")
            git("add","Cargo.lock");git("-c","user.name=fixture","-c","user.email=fixture@localhost",
                "-c","commit.gpgsign=false","commit","-qm","fixture")
            sha=git("rev-parse","HEAD")
            env=dict(os.environ,GITHUB_ACTIONS="true",RUNNER_ENVIRONMENT="github-hosted",
                     GITHUB_EVENT_NAME="workflow_dispatch",GITHUB_REPOSITORY="Dantiox/ironcell",
                     GITHUB_REF="refs/heads/feat/ironcell-roadmap",GITHUB_REF_TYPE="branch",
                     EXPECTED_NUMERIC_SOURCE=sha,GITHUB_SHA=sha)
            if os.geteuid()==0:
                bindir=folder/"bin";bindir.mkdir();ident=bindir/"id"
                ident.write_text("#!/bin/sh\nprintf '1000\\n'\n");ident.chmod(0o700)
                env["PATH"]=str(bindir)+":"+env["PATH"]
            env.update(dict(zip(flags,("false",)*7+("true",))))
            for values in itertools.product(("false","true"),repeat=8):
                p=subprocess.run(["bash","-e","-c",pre["run"]],cwd=folder,env=env|dict(zip(flags,values)),capture_output=True,timeout=5)
                self.assertEqual(p.returncode==0,values==("false",)*7+("true",))
            for key,value in (("GITHUB_REF","refs/heads/main"),("GITHUB_EVENT_NAME","push"),("GITHUB_REPOSITORY","fork/ironcell"),
                              ("EXPECTED_NUMERIC_SOURCE","b"*40),("RUNNER_ENVIRONMENT","self-hosted"),("GITHUB_REF_TYPE","tag")):
                p=subprocess.run(["bash","-e","-c",pre["run"]],cwd=folder,env=env|{key:value},capture_output=True,timeout=5)
                self.assertNotEqual(p.returncode,0)

    def test_schema5_sealed_pinned_hosts_exact_scope_renderer_and_preflight(self):
        import json
        workflow=yaml.load(WORKFLOW.read_text(),Loader=yaml.BaseLoader)
        gate=workflow["jobs"]["numeric-echo-sealed-pinned-hosts-only"]
        self.assertEqual(gate["if"],old_guard("github.event_name == 'workflow_dispatch' && inputs.vikunja_private_candidate != true && inputs.numeric_echo_sealed_pinned_hosts_only == true"))
        self.assertEqual(gate["permissions"],{"contents":"read"});self.assertNotIn("needs",gate)
        self.assertEqual(gate["runs-on"],"ubuntu-24.04")
        self.assertEqual(gate["defaults"]["run"]["shell"],"bash")
        self.assertEqual(workflow["on"]["workflow_dispatch"]["inputs"]["numeric_echo_sealed_pinned_hosts_only"]["default"],"false")
        steps=gate["steps"]
        self.assertEqual(steps[0]["uses"],"actions/checkout@11d5960a326750d5838078e36cf38b85af677262")
        self.assertEqual(steps[0]["with"],{"ref":"$"+"{{ github.sha }}","persist-credentials":"false"})
        names=[s.get("name","") for s in steps]
        order=["Require exact sealed numeric Echo pinned-hosts-only dispatch and source","Install pinned Rust toolchain","Install disposable build runner tools",
               "Verify sealed pinned-hosts guard and schema5 asset contracts","Build exact sealed registry renderer test executable",
               "Build separate sealed numeric Echo release binary","Build and verify pristine sealed numeric Echo schema5 bundle before KVM",
               "Prepare exact pinned VMM and disposable hardware","Run dedicated sealed numeric Echo pinned-hosts lifecycle KVM acceptance",
               "Independently verify bounded sealed numeric Echo pinned-hosts lifecycle receipt","Upload sealed numeric Echo pinned-hosts lifecycle evidence (no rootfs or kernel)"]
        positions=[names.index(x) for x in order];self.assertEqual(positions,list(range(1,12)))
        pre=steps[1]
        flags=("NUMERIC_BUILD_ONLY","NUMERIC_HEALTH_ONLY","NUMERIC_ECHO_PROOF_ONLY","NUMERIC_ECHO_RELEASE_BUILD_ONLY",
               "NUMERIC_ECHO_RELEASE_ONLY","REGISTRY_PACKET_ONLY","NUMERIC_ECHO_SEALED_BUILD_ONLY","NUMERIC_ECHO_SEALED_RUNTIME_ONLY","NUMERIC_ECHO_SEALED_PINNED_HOSTS_ONLY")
        self.assertEqual(set(pre["env"]),set(flags)|{"EXPECTED_NUMERIC_SOURCE"})
        tests=steps[4]["run"]
        for file in ("test-numeric-guest-build-gate.py","test-guest-assets.py","test-numeric-echo-sealed-build-evidence.py",
                     "test-kvm-numeric-echo-sealed.py","test-kvm-numeric-echo-sealed-wire.py","test-kvm-candidate-output.py",
                     "test-kvm-numeric-echo-sealed-hosts.py","test-kvm-sealed-dns-receipt.py","test-kvm-sealed-dns-transport.py",
                     "test-kvm-numeric-echo-sealed-pinned-hosts.py"):
            self.assertIn("python3 -B scripts/"+file,tests)
        self.assertIn("git show",tests)
        self.assertEqual(steps[-1]["with"]["name"],"numeric-echo-sealed-pinned-hosts-evidence-attempt-"+ "$"+"{{ github.run_attempt }}")
        renderer=steps[5]["run"]
        self.assertIn("cargo test --locked -p ironcelld --no-run --message-format=json --target-dir target",renderer)
        self.assertIn("real_sealed_registry_acquisition_pinned_dns_renderer",renderer)
        self.assertIn('row.get("profile",{}).get("test") is True',renderer)
        self.assertNotIn("glob",renderer)
        old=workflow["jobs"]["numeric-echo-sealed-build-only"]["steps"]
        old_binary=next(x["run"] for x in old if x.get("name")=="Build separate sealed numeric Echo release binary")
        self.assertEqual(steps[6]["run"],old_binary)
        bundle=steps[7]
        self.assertEqual(set(bundle["env"]),{"NUMERIC_ECHO_SEALED_PINNED_HOSTS_ONLY","EXPECTED_NUMERIC_SOURCE"})
        self.assertIn("dist/guest-remap-numeric-echo-sealed-v1 target/numeric-echo-sealed-v1/release/ironcell-guestd disjoint_numeric_echo_sealed_v1",bundle["run"])
        self.assertIn("scripts/kvm-numeric-echo-sealed-pinned-hosts.py --capture-build-receipt",bundle["run"])
        self.assertIn("numeric-echo-sealed-pinned-hosts-evidence",bundle["run"])
        self.assertNotIn("scripts/numeric-echo-sealed-build-evidence.py",bundle["run"])
        vmm=steps[8]["run"]
        for literal in ("test -c /dev/kvm","test -c /dev/net/tun","cloud-hypervisor:CH_SHA256 ch-remote:CH_REMOTE_SHA256","sha256sum -c -"):
            self.assertIn(literal,vmm)
        run=steps[9]["run"]
        self.assertIn("scripts/kvm-candidate-output.py numeric-echo-sealed-pinned-hosts --",run)
        self.assertIn("sudo -n env -i",run)
        self.assertIn('IRONCELL_SEALED_RENDERER_BINARY="$IRONCELL_SEALED_RENDERER_BINARY"',run)
        self.assertIn("timeout --foreground --kill-after=90 1200 python3 -B scripts/kvm-numeric-echo-sealed-pinned-hosts.py",run)
        self.assertNotIn("unshare",run)
        self.assertEqual(steps[10]["run"],"python3 -B scripts/kvm-numeric-echo-sealed-pinned-hosts.py --verify-receipt")
        self.assertEqual(steps[-1]["uses"],"actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02")
        self.assertEqual(steps[-1]["with"]["if-no-files-found"],"error")
        self.assertEqual(steps[-1]["with"]["path"].splitlines(),[
            "dist/guest-remap-numeric-echo-sealed-v1/GUEST-BUILD.txt","dist/guest-remap-numeric-echo-sealed-v1/GUEST-RPMS.txt",
            "dist/guest-remap-numeric-echo-sealed-v1/SHA256SUMS.txt",
            "dist/numeric-echo-sealed-pinned-hosts-evidence/NUMERIC-ECHO-SEALED-BUILD-CI.json",
            "dist/numeric-echo-sealed-pinned-hosts-evidence/NUMERIC-ECHO-SEALED-PINNED-HOSTS-CI.json"])
        for step in steps:
            if "run" in step:
                raw=step["run"]
                for forbidden in ("$"+"{{","secrets.","GITHUB_TOKEN","podman push","podman login","bootc-image-builder","scripts/kvm-test.sh",
                                  "scripts/ci-prepare-numeric-echo-seed.sh","scripts/stage-numeric-echo-fixture.sh","--features kvm-numeric-echo-proof","target/debug/ironcelld"):
                    self.assertNotIn(forbidden,raw)
                subprocess.run(["bash","-n"],input=raw,text=True,check=True)
        parser=renderer.split("<<'PY'\n",1)[1].rsplit("\nPY",1)[0]
        with tempfile.TemporaryDirectory() as work:
            folder=Path(work).resolve();deps=folder/"target/debug/deps";deps.mkdir(parents=True)
            test_name="network::registry_acquisition::tests::real_sealed_registry_acquisition_pinned_dns_renderer"
            binary=deps/"ironcelld-123abc"
            binary.write_text("#!/bin/sh\nprintf '%s\\n' '"+test_name+": test'\n");binary.chmod(0o700)
            compiler=folder/"compiler.json";envfile=folder/"env"
            env=dict(os.environ,GITHUB_WORKSPACE=str(folder),GITHUB_ENV=str(envfile))
            row={"reason":"compiler-artifact","target":{"name":"ironcelld"},"profile":{"test":True},"executable":str(binary)}
            def attempt(rows,ok=False):
                compiler.write_text("".join(json.dumps(x)+"\n" for x in rows))
                envfile.unlink(missing_ok=True)
                result=subprocess.run(["python3","-B","-",str(compiler)],input=parser,text=True,env=env,capture_output=True,timeout=8)
                self.assertEqual(result.returncode==0,ok)
                if ok:self.assertEqual(envfile.read_text(),"IRONCELL_SEALED_RENDERER_BINARY="+str(binary)+"\n")
                else:self.assertFalse(envfile.exists())
            attempt([row],True)
            attempt([row,row]);attempt([dict(row,profile={"test":False})]);attempt([dict(row,executable="target/debug/deps/ironcelld-123abc")])
            alias=deps/"ironcelld-456def";alias.symlink_to(binary)
            attempt([dict(row,executable=str(alias))]);alias.unlink()
            os.link(binary,alias);attempt([row]);alias.unlink()
            binary.write_text("#!/bin/sh\nprintf 'wrong: test\\n'\n");binary.chmod(0o700);attempt([row])
        with tempfile.TemporaryDirectory() as work:
            folder=Path(work)
            def git(*args):
                return subprocess.check_output(["git","-C",str(folder),*args],stderr=subprocess.DEVNULL).decode().strip()
            git("init","-q");(folder/"Cargo.lock").write_text("fixture lock\n")
            git("add","Cargo.lock");git("-c","user.name=fixture","-c","user.email=fixture@localhost",
                "-c","commit.gpgsign=false","commit","-qm","fixture")
            sha=git("rev-parse","HEAD")
            env=dict(os.environ,GITHUB_ACTIONS="true",RUNNER_ENVIRONMENT="github-hosted",
                     GITHUB_EVENT_NAME="workflow_dispatch",GITHUB_REPOSITORY="Dantiox/ironcell",
                     GITHUB_REF="refs/heads/feat/ironcell-roadmap",GITHUB_REF_TYPE="branch",
                     EXPECTED_NUMERIC_SOURCE=sha,GITHUB_SHA=sha)
            if os.geteuid()==0:
                bindir=folder/"bin";bindir.mkdir();ident=bindir/"id"
                ident.write_text("#!/bin/sh\nprintf '1000\\n'\n");ident.chmod(0o700)
                env["PATH"]=str(bindir)+":"+env["PATH"]
            env.update(dict(zip(flags,("false",)*8+("true",))))
            for values in itertools.product(("false","true"),repeat=9):
                p=subprocess.run(["bash","-e","-c",pre["run"]],cwd=folder,env=env|dict(zip(flags,values)),capture_output=True,timeout=5)
                self.assertEqual(p.returncode==0,values==("false",)*8+("true",))
            for key,value in (("GITHUB_REF","refs/heads/main"),("GITHUB_EVENT_NAME","push"),("GITHUB_REPOSITORY","fork/ironcell"),
                              ("EXPECTED_NUMERIC_SOURCE","b"*40),("RUNNER_ENVIRONMENT","self-hosted"),("GITHUB_REF_TYPE","tag")):
                p=subprocess.run(["bash","-e","-c",pre["run"]],cwd=folder,env=env|{key:value},capture_output=True,timeout=5)
                self.assertNotEqual(p.returncode,0)

    def test_schema4_runtime_preflight_refuses_all_invalid_dispatches(self):
        script=ROOT/"scripts/ci-numeric-echo-release-runtime-preflight.sh"
        with tempfile.TemporaryDirectory() as work:
            folder=Path(work)
            def git(*args):
                return subprocess.check_output(["git","-C",str(folder),*args],stderr=subprocess.DEVNULL).decode().strip()
            git("init","-q")
            (folder/"Cargo.lock").write_text("fixture lock\n")
            git("add","Cargo.lock");git("-c","user.name=fixture","-c","user.email=fixture@localhost",
                "-c","commit.gpgsign=false","commit","-qm","fixture")
            sha=git("rev-parse","HEAD")
            env=dict(os.environ,GITHUB_ACTIONS="true",RUNNER_ENVIRONMENT="github-hosted",
                     GITHUB_EVENT_NAME="workflow_dispatch",GITHUB_REPOSITORY="Dantiox/ironcell",
                     GITHUB_REF="refs/heads/feat/ironcell-roadmap",GITHUB_REF_TYPE="branch",
                     EXPECTED_NUMERIC_SOURCE=sha,GITHUB_SHA=sha)
            flags=("NUMERIC_BUILD_ONLY","NUMERIC_HEALTH_ONLY","NUMERIC_ECHO_PROOF_ONLY",
                   "NUMERIC_ECHO_RELEASE_BUILD_ONLY","NUMERIC_ECHO_RELEASE_ONLY")
            env.update(dict(zip(flags,("false","false","false","false","true"))))
            def attempt(overrides=None,ok=False):
                result=subprocess.run(["bash",str(script)],cwd=folder,env=env|(overrides or {}),capture_output=True,timeout=5)
                self.assertEqual(result.returncode==0,ok)
                if not ok:self.assertIn(b"Numeric Echo release runtime-only dispatch/source refused",result.stderr)
            for values in itertools.product(("false","true"),repeat=5):
                attempt(dict(zip(flags,values)),ok=values==("false","false","false","false","true"))
            for key,value in (("EXPECTED_NUMERIC_SOURCE",""),("EXPECTED_NUMERIC_SOURCE","b"*40),("GITHUB_REF","refs/heads/main"),
                              ("GITHUB_REF","refs/heads/beta"),("GITHUB_EVENT_NAME","push"),("GITHUB_REF_TYPE","tag"),
                              ("RUNNER_ENVIRONMENT","self-hosted"),("GITHUB_REPOSITORY","fork/ironcell"),("GITHUB_ACTIONS","false")):
                attempt({key:value})
            (folder/"Cargo.lock").write_text("changed\n");attempt()
            self.assertFalse((folder/"dist").exists())

    def test_schema4_exact_preflight_refuses_invalid_flags_or_source(self):
        script=ROOT/"scripts/ci-numeric-echo-release-build-preflight.sh"
        with tempfile.TemporaryDirectory() as work:
            folder=Path(work)
            def git(*args):
                return subprocess.check_output(["git","-C",str(folder),*args],stderr=subprocess.DEVNULL).decode().strip()
            git("init","-q")
            (folder/"Cargo.lock").write_text("fixture lock\n")
            git("add","Cargo.lock")
            git("-c","user.name=fixture","-c","user.email=fixture@localhost",
                "-c","commit.gpgsign=false","commit","-qm","fixture")
            sha=git("rev-parse","HEAD")
            env=dict(os.environ,GITHUB_ACTIONS="true",RUNNER_ENVIRONMENT="github-hosted",
                     GITHUB_EVENT_NAME="workflow_dispatch",GITHUB_REPOSITORY="Dantiox/ironcell",
                     GITHUB_REF="refs/heads/feat/ironcell-roadmap",GITHUB_REF_TYPE="branch",
                     NUMERIC_BUILD_ONLY="false",NUMERIC_HEALTH_ONLY="false",NUMERIC_ECHO_PROOF_ONLY="false",
                     NUMERIC_ECHO_RELEASE_BUILD_ONLY="true",EXPECTED_NUMERIC_SOURCE=sha,GITHUB_SHA=sha)
            def attempt(overrides=None,ok=False):
                result=subprocess.run(["bash",str(script)],cwd=folder,env=env|(overrides or {}),capture_output=True,timeout=5)
                self.assertEqual(result.returncode==0,ok)
                if not ok:self.assertIn(b"Numeric Echo release build-only dispatch/source refused",result.stderr)
            attempt(ok=True)
            for key,value in (("NUMERIC_BUILD_ONLY","true"),("NUMERIC_HEALTH_ONLY","true"),("NUMERIC_ECHO_PROOF_ONLY","true"),
                              ("NUMERIC_ECHO_RELEASE_BUILD_ONLY","false"),("EXPECTED_NUMERIC_SOURCE",""),
                              ("EXPECTED_NUMERIC_SOURCE","b"*40),("GITHUB_REF","refs/heads/main"),
                              ("GITHUB_REF","refs/heads/beta"),("GITHUB_EVENT_NAME","push"),
                              ("RUNNER_ENVIRONMENT","self-hosted"),("GITHUB_REPOSITORY","fork/ironcell")):
                attempt({key:value})
            (folder/"Cargo.lock").write_text("changed\n")
            attempt()
            self.assertFalse((folder/"dist").exists())

    def test_echo_lane_exclusive_and_private(self):
        workflow=yaml.load(WORKFLOW.read_text(),Loader=yaml.BaseLoader)
        gate=workflow["jobs"]["numeric-echo-proof-only"]
        self.assertEqual(gate["if"],old_guard("github.event_name == 'workflow_dispatch' && inputs.vikunja_private_candidate != true && inputs.numeric_echo_sealed_pinned_hosts_only != true && inputs.numeric_echo_sealed_runtime_only != true && inputs.numeric_echo_sealed_build_only != true && inputs.registry_packet_fixture_only != true && inputs.numeric_echo_release_runtime_only != true && inputs.numeric_echo_release_build_only != true && inputs.numeric_echo_proof_only == true"))
        self.assertEqual(gate["permissions"],{"contents":"read"})
        self.assertEqual(gate["runs-on"],"ubuntu-24.04")
        self.assertEqual(gate["defaults"]["run"]["shell"],"bash")
        self.assertEqual(workflow["on"]["workflow_dispatch"]["inputs"]["numeric_echo_proof_only"]["default"],"false")
        steps=gate["steps"]
        self.assertEqual(steps[0]["with"],{"ref":"$"+"{{ github.sha }}","persist-credentials":"false"})
        self.assertEqual(steps[1]["run"],"bash scripts/ci-numeric-echo-proof-preflight.sh")
        self.assertEqual(set(steps[1]["env"]),{"NUMERIC_BUILD_ONLY","NUMERIC_HEALTH_ONLY","NUMERIC_ECHO_PROOF_ONLY","EXPECTED_NUMERIC_SOURCE"})
        names=[s.get("name","") for s in steps]
        self.assertLess(names.index("Prepare fixed signed Skopeo and anonymous offline image seed"),
                        names.index("Run dedicated numeric Echo selected-init KVM proof"))
        self.assertIn("scripts/kvm-candidate-output.py numeric-echo --",steps[names.index("Run dedicated numeric Echo selected-init KVM proof")]["run"])
        fixture_build=steps[names.index("Build separate numeric guest release binary")]["run"]
        fixture_command=[line.strip() for line in fixture_build.splitlines()
                         if line.strip().startswith("cargo build ") and "--features kvm-numeric-echo-proof" in line]
        self.assertEqual(fixture_command,["cargo build --locked -p ironcell-guestd --features kvm-numeric-echo-proof --target-dir target/numeric-echo-proof-fixture"])
        self.assertIn("bash scripts/stage-numeric-echo-fixture.sh",fixture_build)
        self.assertLess(fixture_build.index(fixture_command[0]),fixture_build.index("bash scripts/stage-numeric-echo-fixture.sh"))
        self.assertIn("target/numeric-echo-proof-fixture/staged/ironcell-guestd",
                      (ROOT/"scripts/kvm-numeric-echo-proof.py").read_text())
        self.assertIn('source="$base/debug/ironcell-guestd"',
                      (ROOT/"scripts/stage-numeric-echo-fixture.sh").read_text())
        self.assertNotIn("target/numeric-echo-proof-fixture/release/ironcell-guestd",
                         (ROOT/"scripts/kvm-numeric-echo-proof.py").read_text())
        self.assertEqual(steps[-1]["with"]["path"].splitlines()[-1],"dist/guest-remap-numeric-v1/NUMERIC-ECHO-CI.json")
        for item in steps:
            if "run" in item:
                self.assertNotIn("$"+"{{",item["run"])
                for forbidden in ("podman push","podman login","bootc-image-builder","scripts/kvm-test.sh","secrets."):
                    self.assertNotIn(forbidden,item["run"])
                subprocess.run(["bash","-n"],input=item["run"],text=True,check=True)
        for build in (False,True):
            for health in (False,True):
                for echo in (False,True):
                    for source in ("","a"*40):
                        ordinary=not build and not health and not echo and not source
                        build_lane=not echo and (build or (not health and bool(source)))
                        health_lane=not echo and health and not build
                        self.assertEqual(sum((ordinary,build_lane,health_lane,echo)),1)

    def test_health_parent_created_unprivileged_before_privileged_build(self):
        workflow = yaml.load(WORKFLOW.read_text(), Loader=yaml.BaseLoader)
        jobs = workflow["jobs"]
        steps = jobs["numeric-guest-health-only"]["steps"]
        build = next(s["run"] for s in steps if s.get("name") == "Build and verify distinct numeric guest bundle before KVM")
        prefix, privileged = build.split("sudo env IRONCELL_BUILD_COMMIT=", 1)
        self.assertEqual(prefix.splitlines()[1:], ["test ! -e dist", "test ! -L dist", "mkdir -m 700 dist"])
        self.assertIn('sudo chown -R "$(id -u):$(id -g)" dist/guest-remap-numeric-v1', privileged)
        self.assertNotIn('sudo chown -R "$(id -u):$(id -g)" dist\n', privileged)
        old = next(s["run"] for s in jobs["numeric-guest-build-only"]["steps"]
                   if s.get("name") == "Build and verify distinct numeric guest bundle (no VM)")
        self.assertTrue(old.startswith("sudo env "))
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            def run_prefix(ok):
                result = subprocess.run(["bash", "-e", "-o", "pipefail", "-c", prefix],
                                        cwd=folder, capture_output=True, timeout=5)
                self.assertEqual(result.returncode == 0, ok)
            run_prefix(True)
            dist = folder / "dist"
            info = dist.stat()
            self.assertEqual(info.st_uid, os.geteuid())
            self.assertEqual(stat.S_IMODE(info.st_mode), 0o700)
            # Simulate the already validated child without invoking sudo. Its
            # existence does not preclude the runner creating a VMM sibling.
            (dist / "guest-remap-numeric-v1").mkdir()
            (dist / "bin").mkdir(mode=0o700)
            run_prefix(False)
            (dist / "bin").rmdir()
            (dist / "guest-remap-numeric-v1").rmdir()
            dist.rmdir()
            dist.symlink_to(folder / "absent")
            run_prefix(False)
            self.assertTrue(dist.is_symlink())
            dist.unlink()
            target = folder / "target"
            target.mkdir()
            dist.symlink_to(target, target_is_directory=True)
            run_prefix(False)
            self.assertEqual(list(target.iterdir()), [])

    def test_health_devices_checked_independently_before_vmm_preparation(self):
        workflow = yaml.load(WORKFLOW.read_text(), Loader=yaml.BaseLoader)
        steps = workflow["jobs"]["numeric-guest-health-only"]["steps"]
        vmm = next(s["run"] for s in steps if s.get("name") == "Prepare exact pinned VMM and disposable hardware")
        self.assertEqual(vmm.splitlines()[:2], ["test -c /dev/kvm", "test -c /dev/net/tun"])
        with tempfile.TemporaryDirectory() as work:
            missing = str(Path(work) / "missing")
            # Substitute existing /dev/null and a missing fixture path only;
            # never open or access KVM/TUN or execute VMM preparation commands.
            prefix = "\n".join(vmm.splitlines()[:2])
            for first, second, ok in (("/dev/null", "/dev/null", True),
                                       (missing, "/dev/null", False),
                                       ("/dev/null", missing, False)):
                check = prefix.replace("/dev/kvm", first).replace("/dev/net/tun", second)
                result = subprocess.run(["bash", "-e", "-o", "pipefail", "-c", check + "\necho reached"],
                                        capture_output=True, timeout=5)
                self.assertEqual(result.returncode == 0, ok)
                self.assertEqual(result.stdout == b"reached\n", ok)

    def test_route_truth_table_preserves_ordinary_and_denies_incomplete_opt_in(self):
        # The exact selectors are checked above. For dual true, only
        # build-only preflight runs and fails before build/KVM; source-only
        # is similarly routed to the closed build-only refusal.
        for event, ref, build, health, source, expected in [
            ("push", "refs/heads/main", False, False, "", (False, False, True, True)),
            ("push", "refs/tags/v1", False, False, "", (False, False, True, True)),
            ("pull_request", "refs/pull/1/merge", False, False, "", (False, False, True, False)),
            ("workflow_dispatch", "refs/heads/feat/ironcell-roadmap", False, False, "", (False, False, True, False)),
            ("workflow_dispatch", "refs/heads/main", False, False, "", (False, False, True, True)),
            ("workflow_dispatch", "refs/heads/beta", False, False, "", (False, False, True, False)),
            ("workflow_dispatch", "refs/heads/feat/ironcell-roadmap", True, False, "", (True, False, False, False)),
            ("workflow_dispatch", "refs/heads/main", True, False, "a"*40, (True, False, False, False)),
            ("workflow_dispatch", "refs/heads/feat/ironcell-roadmap", False, False, "a"*40, (True, False, False, False)),
            ("workflow_dispatch", "refs/heads/feat/ironcell-roadmap", True, False, "a"*40, (True, False, False, False)),
            ("workflow_dispatch", "refs/heads/feat/ironcell-roadmap", False, True, "", (False, True, False, False)),
            ("workflow_dispatch", "refs/heads/main", False, True, "a"*40, (False, True, False, False)),
            ("workflow_dispatch", "refs/heads/feat/ironcell-roadmap", False, True, "a"*40, (False, True, False, False)),
            ("workflow_dispatch", "refs/heads/feat/ironcell-roadmap", True, True, "a"*40, (True, False, False, False)),
            ("workflow_dispatch", "refs/heads/main", True, True, "", (True, False, False, False)),
        ]:
            with self.subTest(event=event, ref=ref, build=build, health=health, source=source):
                build_lane = event == "workflow_dispatch" and (build or (not health and source != ""))
                health_lane = event == "workflow_dispatch" and health and not build
                ordinary = event != "workflow_dispatch" or (not build and not health and source == "")
                publish = ordinary and event != "pull_request" and (ref == "refs/heads/main" or ref.startswith("refs/tags/v"))
                self.assertEqual((build_lane, health_lane, ordinary, publish), expected)

    def test_bounded_same_run_evidence_metadata_is_not_a_payload_proof(self):
        spec = importlib.util.spec_from_file_location("receipt", ROOT / "scripts/numeric-guest-ci-evidence.py")
        receipt = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(receipt)
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work) / receipt.BUNDLE.name
            directory.mkdir()
            sha = "a"*40
            build = ("schema=3\nsource_commit=" + sha + "\nguest_variant=disjoint_numeric_v1\n"
                     "outer_uid_count=131072\nouter_gid_count=131072\n").encode()
            rpms = b"synthetic\n"
            entries = {"GUEST-BUILD.txt": hashlib.sha256(build).hexdigest(),
                       "GUEST-RPMS.txt": hashlib.sha256(rpms).hexdigest(),
                       "vmlinux": "b"*64, "rootfs.ext4": "c"*64}
            manifest = "".join(f"{digest}  {name}\n" for name, digest in entries.items()).encode()
            (directory / "GUEST-BUILD.txt").write_bytes(build)
            (directory / "GUEST-RPMS.txt").write_bytes(rpms)
            checksum = directory / "SHA256SUMS.txt"
            checksum.write_bytes(manifest)
            def capture(source=sha, ref=receipt.SOURCE_REF, run="12", attempt="1"):
                return receipt.capture(directory, source, ref, run, attempt)
            result = capture()
            self.assertEqual(result["assets"], entries)
            self.assertEqual(result["manifest_sha256"], hashlib.sha256(manifest).hexdigest())
            self.assertEqual((result["source_commit"], result["source_ref"], result["run_id"], result["run_attempt"]),
                             (sha, receipt.SOURCE_REF, "12", "1"))
            # The fixture contains no kernel/rootfs: capture is only a same-run
            # metadata receipt after the distinct full verifier step.
            self.assertFalse((directory / "rootfs.ext4").exists())
            for kwargs in ({"source": "d"*40}, {"ref": "refs/heads/main"}, {"run": "0"}, {"attempt": "01"}):
                with self.assertRaises(ValueError):
                    capture(**kwargs)
            for changed in (manifest + manifest.splitlines(keepends=True)[0], b"x"*4097,
                            manifest.replace(b"  rootfs.ext4", b"  ../rootfs.ext4")):
                checksum.write_bytes(changed)
                with self.assertRaises(ValueError):
                    capture()
            checksum.write_bytes(manifest)
            (directory / "GUEST-RPMS.txt").write_bytes(b"x")
            with self.assertRaises(ValueError):
                capture()

    def test_preflight_exact_context_and_negative_inputs(self):
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work)
            def git(*args):
                return subprocess.check_output(["git", "-C", str(directory), *args],
                                               stderr=subprocess.DEVNULL).decode().strip()
            git("init", "-q")
            (directory / "Cargo.lock").write_text("synthetic lock\n")
            git("add", "Cargo.lock")
            git("-c", "user.name=fixture", "-c", "user.email=fixture@localhost",
                "-c", "commit.gpgsign=false", "commit", "-qm", "fixture")
            sha = git("rev-parse", "HEAD")
            env = dict(os.environ, GITHUB_ACTIONS="true", RUNNER_ENVIRONMENT="github-hosted",
                       GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REPOSITORY="Dantiox/ironcell",
                       GITHUB_REF="refs/heads/feat/ironcell-roadmap", GITHUB_REF_TYPE="branch",
                       NUMERIC_BUILD_ONLY="true", NUMERIC_HEALTH_ONLY="false", EXPECTED_NUMERIC_SOURCE=sha, GITHUB_SHA=sha)
            def attempt(overrides=None, ok=False, script=PREFLIGHT):
                result = subprocess.run(["bash", str(script)], cwd=directory, env=env | (overrides or {}),
                                        capture_output=True, timeout=5, check=False)
                self.assertEqual(result.returncode == 0, ok)
                if not ok:
                    self.assertIn(b"Numeric guest build-only dispatch/source refused" if script == PREFLIGHT else b"Numeric guest health-only dispatch/source refused", result.stderr)
            attempt(ok=True)
            for key, value in [
                ("GITHUB_ACTIONS", "false"), ("RUNNER_ENVIRONMENT", "self-hosted"),
                ("GITHUB_EVENT_NAME", "push"), ("GITHUB_REPOSITORY", "untrusted/fork"),
                ("GITHUB_REF", "refs/heads/main"), ("GITHUB_REF", "refs/heads/beta"),
                ("GITHUB_REF", "refs/tags/v1"), ("GITHUB_REF_TYPE", "tag"),
                ("NUMERIC_BUILD_ONLY", "false"), ("EXPECTED_NUMERIC_SOURCE", ""),
                ("EXPECTED_NUMERIC_SOURCE", "$(false)"), ("EXPECTED_NUMERIC_SOURCE", sha.upper()),
                ("GITHUB_SHA", "b"*40),
            ]:
                with self.subTest(key=key, value=value):
                    attempt({key: value})
            # A syntactically valid but different source and SHA still fails
            # against the checked-out git object.
            attempt({"EXPECTED_NUMERIC_SOURCE": "b"*40, "GITHUB_SHA": "b"*40})
            attempt({"NUMERIC_HEALTH_ONLY": "true"})
            attempt({"NUMERIC_HEALTH_ONLY": ""})
            health = {"NUMERIC_BUILD_ONLY": "false", "NUMERIC_HEALTH_ONLY": "true"}
            attempt(health, ok=True, script=HEALTH_PREFLIGHT)
            for overrides in ({"NUMERIC_BUILD_ONLY": "true"}, {"NUMERIC_HEALTH_ONLY": "false"},
                              {"NUMERIC_BUILD_ONLY": ""}, {"EXPECTED_NUMERIC_SOURCE": ""},
                              {"GITHUB_REF": "refs/heads/main"}, {"GITHUB_EVENT_NAME": "push"},
                              {"RUNNER_ENVIRONMENT": "self-hosted"}, {"GITHUB_REPOSITORY": "untrusted/fork"},
                              {"GITHUB_SHA": "b"*40}):
                attempt(health | overrides, script=HEALTH_PREFLIGHT)
            (directory / "Cargo.lock").write_text("changed lock\n")
            attempt()


if __name__ == "__main__":
    unittest.main()

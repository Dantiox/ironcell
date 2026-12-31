#!/usr/bin/env python3
"""Offline boundary tests only: no live daemon, nft or KVM."""
import hashlib
import importlib.util
import os
import pathlib
import subprocess
import sys
import unittest
from unittest import mock

ROOT=pathlib.Path(__file__).resolve().parents[1]
SCRIPT=ROOT/"scripts/kvm-interrupted-launch.py"
WRAPPER=ROOT/"scripts/kvm-interrupted-launch-wrapper.py"
def load(path):
    spec=importlib.util.spec_from_file_location(path.stem,path);mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod
w=load(WRAPPER)
h=load(SCRIPT)
class Fixture(unittest.TestCase):
    def test_denies_nonhosted_before_any_resource_change(self):
        for env in ({},{"GITHUB_ACTIONS":"true"},{"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","GITHUB_EVENT_NAME":"push"}):
            result=subprocess.run([sys.executable,"-B",str(SCRIPT)],env={"PATH":os.environ["PATH"],**env},capture_output=True,timeout=5,text=True)
            self.assertNotEqual(result.returncode,0)
            self.assertEqual(result.stdout.strip(),"Interrupted launch KVM acceptance failed at preflight")
            result=subprocess.run([sys.executable,"-B",str(WRAPPER)],env={"PATH":os.environ["PATH"],**env},capture_output=True,timeout=5,text=True)
            self.assertNotEqual(result.returncode,0)
            self.assertEqual(result.stdout,"")
    def test_pidfd_identity_fail_closed_before_signal(self):
        item=object.__new__(h.Owned);item.pid=99;item.fd=7;item.start=100
        with mock.patch.object(h.Owned,"alive",return_value=True), mock.patch.object(h,"proc_stat",return_value=("S",1,101)), mock.patch.object(h.signal,"pidfd_send_signal") as send:
            with self.assertRaises(RuntimeError): item.send(h.signal.SIGKILL)
            send.assert_not_called()
        with mock.patch.object(h.Owned,"alive",return_value=True), mock.patch.object(h,"proc_stat",return_value=("S",1,100)), mock.patch.object(h.signal,"pidfd_send_signal") as send:
            item.send(h.signal.SIGSTOP)
            send.assert_called_once_with(7,h.signal.SIGSTOP)

    def test_only_exact_launcher_paths(self):
        digest=hashlib.sha256(b"iso-crash-fence").hexdigest()
        net="tap=irtap-"+digest[:8]+",mac=02:49:43:"+":".join(digest[k:k+2] for k in (0,2,4))
        args=["--api-socket","/run/ironcell/vms/iso-crash-fence.sock","--kernel",str(ROOT/"dist/guest/vmlinux"),"--cmdline","console=ttyS0 root=/dev/vda rw panic=1 rootwait ironcell.port=9444 ironcell.ip=10.77.0.10/24 ironcell.gw=10.77.0.1 ironcell.token_hash="+"a"*64,
              "--disk","path=/var/lib/ironcell/vms/iso-crash-fence/rootfs.ext4,image_type=raw",
              "--cpus","boot=2","--memory","size=1024M","--net",net,
              "--serial","file=/var/lib/ironcell/vms/iso-crash-fence/serial.log","--console","off"]
        self.assertEqual(w.permitted(args),"iso-crash-fence")
        for index,replacement in ((1,"/tmp/other.sock"),(7,"path=/tmp/a,image_type=raw"),(15,"file=/tmp/log"),(16,"--unapproved"),(3,"bad"),(5,"private"),(9,"boot=9"),(11,"size=2048M"),(13,"tap=bad,mac=bad")):
            wrong=args.copy();wrong[index]=replacement
            with self.assertRaises(ValueError): w.permitted(wrong)
        with self.assertRaises(ValueError): w.permitted(args+["--extra","true"])
    def test_source_has_only_owned_pidfd_signals(self):
        src=SCRIPT.read_text()
        self.assertNotIn("os.kill(",src)
        self.assertNotIn("killpg(",src)
        self.assertNotIn("pkill",src)
        self.assertIn("signal.pidfd_send_signal(self.fd,sig)",src)
        self.assertIn("socket.SO_PEERCRED",src)
        self.assertIn("self.daemon.send(signal.SIGSTOP)",src.replace("fixture.daemon.send","self.daemon.send"))
        self.assertIn('cell["pid"] is None and cell["process_identity"] is None',src)
        self.assertLess(src.index("fixture.daemon.send(signal.SIGSTOP)"),src.index("fixture.release.set()"))
        self.assertLess(src.index("fixture.release.set()"),src.index('eventually(lambda:fixture.vm_running(child,TARGET)'))
        self.assertIn("require(read_state()==interrupted and stopped())",src)
        self.assertIn("require(STATE.read_bytes()==before",src)
        self.assertNotIn("STATE.write",src)
    def test_bounded_fixed_utility_output(self):
        self.assertEqual(h.command([sys.executable,"-c","print('fixture')"],5),b"fixture\n")
        with self.assertRaises(RuntimeError):
            h.command([sys.executable,"-c","import sys; sys.stdout.buffer.write(b'x'*(1024*1024+1))"],5)
        with self.assertRaises(subprocess.CalledProcessError):
            h.command([sys.executable,"-c","raise SystemExit(7)"],5)

    def test_no_new_launch_and_exact_peer_before_retained_pidfd(self):
        src=SCRIPT.read_text()
        self.assertLess(src.index("_wrapper.permitted"),src.index("self.owned.append(child)"))
        self.assertLess(src.index("self.no_new_launches or"),src.index('conn.sendall(b"G")'))
        self.assertIn("fixture.no_new_launches=True",src)
        self.assertEqual(src.count("fixture.daemon_start(True,expect_fence=True)"),2)
        self.assertIn('fixture.launch_counts=={TARGET:2,SIBLING:1}',src)
        self.assertIn('code==(503 if frozen else 409)',src)
        self.assertIn('"/v1/containers/crash-fence/start"',src)
        self.assertIn("code==401",src)
        self.assertIn('not interrupted["pending_deployments"]',src)
        self.assertIn("LIMIT+1-len(output)",src)
        self.assertIn('proc.wait(timeout=10)',src)

    def test_workflow_independence_and_sanitized_output(self):
        workflow=(ROOT/".github/workflows/kvm.yml").read_text()
        flag="inputs.interrupted_launch_candidate"
        self.assertTrue(all(flag in line for line in workflow.splitlines() if "OTHER_CANDIDATE:" in line))
        self.assertTrue(all(flag in line for line in workflow.splitlines() if "always() && !(" in line))
        step=workflow.split("      - name: Run dedicated interrupted launch recovery fence",1)[1].split("      - name:",1)[0]
        self.assertIn("steps.kvm.outcome == 'success' && steps.timing_evidence.outcome == 'success'",step)
        self.assertIn("python3 -B scripts/kvm-candidate-output.py interrupted-launch --",step)
        self.assertIn("timeout --foreground --kill-after=60 1200",step)
if __name__=="__main__": unittest.main()

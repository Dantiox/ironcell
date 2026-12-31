#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure offline stock allocator diagnostic guards and closed projection tests."""
import importlib.util
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("allocator",ROOT/"scripts/kvm-stock-init-free-benchmark.py")
allocator=importlib.util.module_from_spec(spec);spec.loader.exec_module(allocator)
paired=allocator.paired
A=b"[    0.000000] mem auto-init: stack:off, heap alloc:off, heap free:off"
B=A[:-3]+b"on"
NOTICE=b"[    0.000000] mem auto-init: clearing system memory may take some time..."
MEM=b"[    0.000000] Memory: 407000K/524288K available (10000K kernel code, 3000K rwdata, 4000K rodata, 2000K init, 1000K bss, 40000K reserved, 0K cma-reserved)"
class StockAllocator(unittest.TestCase):
    def sample(self,mode,duration=100000000,stack=b"off"):
        projection=allocator.AllocatorProjection(mode)
        projection.observe((A if mode=="stock-default" else B).replace(b"stack:off",b"stack:"+stack))
        if mode=="stock-wipe":projection.observe(NOTICE)
        projection.observe(MEM)
        return {**{key:duration for key in paired.METRICS},"linux_release":"7.2.8+",
                "boot_projection":projection.finish(duration//2,duration)}
    def pairs(self):
        return [{"pair":i+1,"order":list(order),"stock-default":self.sample("stock-default"),
                 "stock-wipe":self.sample("stock-wipe",120000000)} for i,order in enumerate(allocator.ORDERS)]
    def report(self):
        ci=allocator.bench.expected_ci("a"*40,"42","1")
        expected={"stock_kernel":allocator.STOCK,"stock_rootfs":{"bytes":100,"sha256":"a"*64}}
        host={"os_id":"ubuntu","os_version":"24.04","architecture":"x86_64","kernel_release":"6.8.0",
              "logical_cpu_count":4,"available_cpu_count":4,"memory_total_bytes":4<<30,
              "cpu_model":"synthetic CPU","virtualization":"workflow KVM device probe; bare-metal versus nested depth not measured"}
        pairs=self.pairs()
        result={"schema":1,"kind":"ironcell_stock_allocator_init_on_free_paired","complete":True,"ci":ci,
                "inputs":expected,"host_environment":host,
                "instrumented_rootfs":{"sha256":"b"*64,"bytes":100},"init_binary_sha256":"c"*64,
                "conditions":allocator.CONDITIONS,"warmups":{mode:self.sample(mode) for mode in allocator.MODES},
                "pairs":pairs,"comparison":allocator.summarize(pairs)}
        return result,ci,expected

    def test_exact_status_and_notice_separate_no_raw(self):
        for mode,line in (("stock-default",A),("stock-wipe",B)):
            p=allocator.AllocatorProjection(mode);p.observe(b"unrelated private line");p.observe(line)
            if mode=="stock-wipe":p.observe(NOTICE)
            p.observe(MEM)
            result=p.finish(1000,2000)
            self.assertEqual(result["auto_init"],{"status":"observed","stack":"off","heap_alloc":False,"heap_free":mode=="stock-wipe"})
            self.assertEqual(result["clearing_notice_observed"],mode=="stock-wipe")
            self.assertEqual(result["memory_layout_kib"]["total"],524288)
            self.assertNotIn("private",str(result))
            self.assertEqual(result["vmm_hwm_at_ready_bytes"],1000)
        # Exact known notice does not count as a duplicate status row:
        # source emits it following the free=on status independently.
        p=allocator.AllocatorProjection("stock-wipe");p.observe(B)
        self.assertFalse(p.finish(1000,2000)["clearing_notice_observed"])

    def test_missing_duplicate_override_and_wrong_status_denied(self):
        p=allocator.AllocatorProjection("stock-default")
        with self.assertRaisesRegex(ValueError,"required allocator status row missing"):p.finish(1000,2000)
        p.observe(A)
        with self.assertRaisesRegex(ValueError,"duplicate allocator status row"):p.observe(A)
        with self.assertRaisesRegex(ValueError,"allocator READY memory observation unavailable"):p.finish(None,2000)
        for mode,line in (("stock-default",B),("stock-wipe",A),
                          ("stock-wipe",B.replace(b"heap alloc:off",b"heap alloc:on")),
                          ("stock-wipe",b"mem auto-init: CONFIG_PAGE_POISONING is on, will take precedence over init_on_alloc and init_on_free"),
                          ("stock-wipe",b"mem auto-init: please make sure init_on_alloc and init_on_free are disabled when running KMSAN"),
                          ("stock-wipe",b"mem auto-init: "+b"unexpected"*70)):
            with self.subTest(mode=mode,line=line[:30]):
                with self.assertRaisesRegex(ValueError,"unexpected allocator status or override"):
                    allocator.AllocatorProjection(mode).observe(line)
        p=allocator.AllocatorProjection("stock-default");p.observe(A)
        with self.assertRaises(ValueError):p.observe(NOTICE)
        p=allocator.AllocatorProjection("stock-wipe");p.observe(B);p.observe(NOTICE)
        with self.assertRaises(ValueError):p.observe(NOTICE)

    def test_complete_report_recomputes_pairs_and_same_stack(self):
        report,ci,expected=self.report()
        allocator.validate_report(report,ci,expected)
        self.assertEqual(report["comparison"]["metrics"]["cpu_ns"]["classification"],"material_regression_observed")
        self.assertEqual(report["comparison"]["metrics"]["cpu_ns"]["median_effect_percent"],20.0)
        with tempfile.TemporaryDirectory() as work:
            path=Path(work)/"report.json";allocator.bench.write_report(path,report)
            allocator.validate_report(allocator.bench.load_report(path),ci,expected)
        bad=self.pairs();bad[0]["stock-wipe"]=self.sample("stock-wipe",stack=b"all(zero)")
        with self.assertRaises(ValueError):allocator.summarize(bad)
        bad=self.pairs();bad[0]["stock-wipe"]["boot_projection"]["auto_init"]["heap_free"]=False
        with self.assertRaises(ValueError):allocator.summarize(bad)
        bad=self.pairs();bad[0]["stock-default"]["boot_projection"]["auto_init"]={"status":"unavailable"}
        with self.assertRaises(ValueError):allocator.summarize(bad)
        report["warmups"]["stock-default"]=self.sample("stock-default",stack=b"all(pattern)")
        with self.assertRaises(ValueError):allocator.validate_report(report,ci,expected)

    def test_exact_commandline_and_owned_teardown_both_modes(self):
        real_popen=subprocess.Popen
        with tempfile.TemporaryDirectory() as work:
            root=Path(work);base=root/"base";base.write_bytes(b"synthetic")
            (root/"dist/guest").mkdir(parents=True)
            kernel=root/"dist/guest/vmlinux";kernel.write_bytes(b"stock fixture")
            sha,n=paired.digest(kernel,1024);ident={"sha256":sha,"bytes":n}
            env={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","GITHUB_EVENT_NAME":"workflow_dispatch",
                 "IRONCELL_KVM_STOCK_INIT_FREE":"v1"}
            children=[];cmdlines=[]
            for treatment in (False,True):
                mode="stock-wipe" if treatment else "stock-default"
                def fake_popen(args,**kw):
                    cmdlines.append(args[args.index("--cmdline")+1]);trial=Path(kw["cwd"])
                    result=f"IRONCELL_BENCH_RESULT v1 1 2 3 4 5 {paired.CPU_SUM} {paired.MEMORY_SUM}\n".encode()
                    serial=(B+b"\n"+NOTICE+b"\n" if treatment else A+b"\n")+MEM+b"\nIRONCELL_BENCH_READY v1 7.2.8+\n"+result
                    code=("import socket,pathlib,sys; p=pathlib.Path(sys.argv[1]); "
                          "s=socket.socket(socket.AF_UNIX);s.bind(str(p/'api.sock'));s.listen(1);"
                          f"(p/'serial.log').write_bytes({serial!r});"
                          "exec(\"while True:\\n c,_=s.accept(); command=c.recv(16); c.close()\\n if command==b'vmm-exit': break\");s.close()")
                    child=real_popen([sys.executable,"-c",code,str(trial)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                    children.append(child);return child
                def fake_checked(args,**kw):
                    if args[0]=="cp":shutil.copyfile(args[-2],args[-1])
                    else:
                        self.assertEqual(args[-1],"shutdown-vmm")
                        with socket.socket(socket.AF_UNIX) as connection:
                            connection.connect(args[-2]);connection.sendall(b"vmm-exit")
                with patch.object(paired,"ROOT",root),patch.object(paired.live,"STOCK_SHA",sha),patch.dict(os.environ,env,clear=False), \
                     patch.object(paired.subprocess,"Popen",side_effect=fake_popen),patch.object(paired,"checked",side_effect=fake_checked):
                    result=paired._run_verified_trial(root,base,paired.digest(base,1024),"stock",ident,[0,1],kernel,
                         boot_projection=allocator.AllocatorProjection(mode),stock_init_on_free=treatment)
                    allocator.validate_trial(result,mode)
            self.assertEqual(cmdlines,["console=ttyS0 root=/dev/vda rw panic=1 rootwait init=/ironcell-kernel-bench",
                                       "console=ttyS0 root=/dev/vda rw panic=1 rootwait init=/ironcell-kernel-bench init_on_free=1"])
            self.assertTrue(all(child.poll()==0 for child in children))
            self.assertFalse(list(root.glob("vm-*")))
            # The private treatment cannot be applied to non-stock kernel
            # or outside the exact hosted allocator experiment.
            with patch.object(paired,"ROOT",root),patch.object(paired.live,"STOCK_SHA",sha),patch.dict(os.environ,env,clear=False):
                with self.assertRaises(paired.PhaseFailure):
                    paired._run_verified_trial(root,base,paired.digest(base,1024),"hardened",ident,[0,1],kernel,
                         boot_projection=allocator.AllocatorProjection("stock-wipe"),stock_init_on_free=True)
            with patch.object(paired,"ROOT",root),patch.object(paired.live,"STOCK_SHA",sha),patch.dict(os.environ,{"GITHUB_ACTIONS":"false"},clear=False):
                with self.assertRaises(paired.PhaseFailure):
                    paired._run_verified_trial(root,base,paired.digest(base,1024),"stock",ident,[0,1],kernel,
                         boot_projection=allocator.AllocatorProjection("stock-wipe"),stock_init_on_free=True)

    def test_cli_no_arbitrary_kernel_arg_or_local_execution(self):
        env={**os.environ,"GITHUB_ACTIONS":"false"}
        command=[sys.executable,"-B",str(ROOT/"scripts/kvm-stock-init-free-benchmark.py"),"run",
                 "--source-commit","a"*40,"--run-id","42","--run-attempt","1","--report","/tmp/not-created.json"]
        for extra,code in (([],1),(["--kernel-path","/tmp/fake"],2),(["--kernel-arg","init_on_free=0"],2)):
            result=subprocess.run(command+extra,env=env,capture_output=True,timeout=5)
            self.assertEqual(result.returncode,code)

    def test_workflow_no_kernel_build_or_artifact_download(self):
        workflow=(ROOT/".github/workflows/kvm.yml").read_text()
        block=workflow.split("  kernel-stock-init-free-diagnostic:\n",1)[1]
        self.assertIn("inputs.guest_kernel_stock_init_free_diagnostic",block)
        self.assertIn('test -z "$OTHER_CANDIDATE"',block)
        self.assertIn("scripts/verify-guest-assets.py dist/guest --production-variant standard",block)
        self.assertIn("guest-stock-init-free-diagnostic-attempt-",block)
        for rejected in ("needs:","build-hardened-guest-kernel.sh","build-secureblue-guest-kernel.sh",
                         "actions/download-artifact","GITHUB_TOKEN:","diagnostics/"):
            self.assertNotIn(rejected,block)

if __name__=="__main__":unittest.main()

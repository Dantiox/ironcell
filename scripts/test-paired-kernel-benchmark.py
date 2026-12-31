#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure/ephemeral fixture validation, no live KVM or actual kernel performance."""
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("paired",ROOT/"scripts/kvm-paired-kernel-benchmark.py")
paired=importlib.util.module_from_spec(spec);spec.loader.exec_module(paired)


class PairedBenchmark(unittest.TestCase):
    def sample(self,mode,value=100000000):
        return {**{metric:value for metric in paired.METRICS},"linux_release":
                "7.2.8+" if mode=="stock" else paired.live.CANDIDATE_RELEASE}

    def pairs(self,effects):
        return [{"pair":i+1,"order":paired.order(i),"stock":self.sample("stock"),
                 "hardened":self.sample("hardened",int(100000000*(1+effect)))} for i,effect in enumerate(effects)]

    def test_paired_statistics_direction_and_variability(self):
        result=paired.summarize(self.pairs([.2]*6))
        self.assertEqual(result["cpu_ns"]["classification"],"material_regression_observed")
        self.assertEqual(result["cpu_ns"]["median_effect_percent"],20.0)
        self.assertEqual(result["disk_write_ns"]["median_paired_throughput_effect_percent"],-16.7)
        self.assertEqual(result["disk_write_ns"]["throughput_unit"],"MiB/s")
        self.assertEqual(result["http_ns"]["throughput_unit"],"requests/s")
        self.assertEqual(paired.summarize(self.pairs([-.2]*6))["cpu_ns"]["classification"],"material_improvement_observed")
        self.assertEqual(paired.summarize(self.pairs([.2,.2,.2,.2,-.2,-.2]))["cpu_ns"]["classification"],"noise_dependent_or_inconclusive")
        self.assertEqual(paired.summarize(self.pairs([.05]*6))["cpu_ns"]["classification"],"no_clear_material_regression_observed")
        bad=self.pairs([.2]*6);bad[1]["order"]=["stock","hardened"]
        with self.assertRaises(ValueError):paired.summarize(bad)
        with self.assertRaises(ValueError):paired.summarize(bad[:5])

    def test_deterministic_checksum_and_strict_serial_projection(self):
        x=0x9e3779b97f4a7c15
        for _ in range(1024):x=paired.xorshift(x)
        self.assertEqual(paired.cpu_checksum(1024),f"{x:016x}")
        self.assertEqual(paired.CPU_SUM,"e50168cc87923160")
        self.assertEqual(paired.parse_serial(b"IRONCELL_BENCH_READY v1 7.2.8+","stock"),("ready","7.2.8+"))
        self.assertIsNone(paired.parse_serial(b"unrelated private boot log","stock"))
        line=f"IRONCELL_BENCH_RESULT v1 1 2 3 4 5 {paired.CPU_SUM} {paired.MEMORY_SUM}".encode()
        self.assertEqual(paired.parse_serial(line,"stock"),("result",dict(zip(paired.METRICS[1:6],range(1,6)))))
        for bad in (line.replace(b" 1 2",b" 0 2"),line.replace(paired.CPU_SUM.encode(),b"a"*16),
                    line.replace(str(paired.MEMORY_SUM).encode(),b"1"),b"IRONCELL_BENCH_FAILED v1",
                    b"IRONCELL_BENCH_READY v1 7.3.99"):
            with self.assertRaises(ValueError):paired.parse_serial(bad,"stock")

    def test_fixed_phase_and_guest_subphase_do_not_expose_raw_input(self):
        for phase in paired.GUEST_FAILURE_PHASES:
            with self.assertRaises(paired.PhaseFailure) as failure:
                with paired.diagnostic_phase("trial-serial"):
                    paired.parse_serial(f"IRONCELL_BENCH_FAILED v1 {phase}".encode(),"stock")
            self.assertEqual(failure.exception.attach("broad",2).diagnostic(),
                             f"phase=trial-serial cause=guest-{phase} mode=broad block=2")
        with self.assertRaises(paired.PhaseFailure) as failure:
            with paired.diagnostic_phase("stock-compiler-provenance"):
                raise ValueError("private/token/arbitrary raw diagnostic")
        self.assertEqual(failure.exception.diagnostic(),"phase=stock-compiler-provenance cause=contract-rejected")
        self.assertNotIn("private",failure.exception.diagnostic())
        with self.assertRaises(paired.PhaseFailure) as failure:
            with paired.diagnostic_phase("trial-serial"):
                paired.parse_serial(b"IRONCELL_BENCH_FAILED v1 private/token","stock")
        self.assertEqual(failure.exception.diagnostic(),"phase=trial-serial cause=guest-failure-marker-invalid")

    def test_elf_header_no_interpreter(self):
        with tempfile.TemporaryDirectory() as work:
            path=Path(work)/"fixture"
            header=bytearray(64);header[:6]=bytes((0x7f,0x45,0x4c,0x46,2,1))
            header[18:20]=(62).to_bytes(2,"little");header[32:40]=(64).to_bytes(8,"little")
            header[54:56]=(56).to_bytes(2,"little");header[56:58]=(1).to_bytes(2,"little")
            table=bytearray(56);table[:4]=(1).to_bytes(4,"little")
            path.write_bytes(header+table);paired.static_x86_elf(path)
            table[:4]=(3).to_bytes(4,"little");path.write_bytes(header+table)
            with self.assertRaises(ValueError):paired.static_x86_elf(path)

    def test_compile_refuse_host_and_exact_tiny_selftest(self):
        with tempfile.TemporaryDirectory() as work:
            target=Path(work)/"init"
            # Explicit fortified regression for libc's write()
            # warn_unused_result; no -Werror relaxation.
            paired.compile_guest(Path(work)/"fortified.o",static=False,fortified=True,object_only=True)
            try:
                paired.compile_guest(target)
                paired.static_x86_elf(target)
            except paired.CompileFailed as error:
                if os.environ.get("GITHUB_ACTIONS")=="true":
                    self.fail(f"static CI guest fixture build failed ({error.category})")
                # Local source-only fallback is allowed only for a proven
                # missing static link prerequisite, never a compiler failure.
                if error.category!="static-link-prerequisite":raise
                paired.compile_guest(target,static=False)
                with self.assertRaises(ValueError):paired.static_x86_elf(target)
            self.assertEqual(subprocess.check_output([target,"--selftest"],timeout=5).decode().strip(),paired.cpu_checksum(1024))
            self.assertEqual(subprocess.run([target],timeout=5).returncode,2)
            if os.environ.get("GITHUB_ACTIONS")=="true":
                print("Verified hosted static fixture SHA256",paired.digest(target,16<<20)[0],
                      "compiler",paired.tool_version(["/usr/bin/cc","-dumpfullversion","-dumpversion"]),
                      "selftest",paired.cpu_checksum(1024),"non-PID1 refusal")

    def test_compile_diagnostic_categories_are_fixed_and_bounded(self):
        for raw,want in ((b"secret/path: [-Werror=unused-result]", "fortified-unused-result"),
                         (b"private: cannot find -lc", "static-link-prerequisite"),
                         (b"fatal error: secret: No such file or directory", "missing-header-or-tool"),
                         (b"private warning [-Werror=other]", "strict-compiler-warning"),
                         (b"undefined reference to private_symbol", "static-link-symbol"),
                         (b"unknown argument private", "compiler-option"),
                         (b"private arbitrary error", "compiler-or-linker-failure"),
                         (b"x"*paired.COMPILE_DIAGNOSTIC_LIMIT+b"cannot find -lc", "compiler-or-linker-failure")):
            got=paired.compile_category(raw)
            self.assertEqual(got,want)
            self.assertNotIn("private",got)

    def test_synthetic_ext4_injection_preserves_original(self):
        with tempfile.TemporaryDirectory() as work:
            root=Path(work);base=root/"stock.ext4";base.write_bytes(b"")
            with base.open("r+b") as f:f.truncate(16<<20)
            subprocess.run(["mkfs.ext4","-q","-F",str(base)],check=True,timeout=20)
            original=paired.digest(base,32<<20)
            binary=root/"fixed";binary.write_bytes(b"synthetic executable bytes");binary.chmod(0o755)
            image,identity,init_sha=paired.inject_benchmark(base,root,binary)
            self.assertEqual(paired.digest(base,32<<20),original)
            self.assertEqual(identity[1],original[1])
            self.assertNotEqual(identity[0],original[0])
            self.assertEqual(init_sha,hashlib.sha256(binary.read_bytes()).hexdigest())
            self.assertEqual((root/"extracted-init").read_bytes(),binary.read_bytes())
            self.assertTrue(image.is_file())

    def test_owned_synthetic_child_teardown_success_and_failure(self):
        real_popen=subprocess.Popen
        with tempfile.TemporaryDirectory() as work:
            root=Path(work);base=root/"base";base.write_bytes(b"synthetic rootfs")
            (root/"dist/guest").mkdir(parents=True)
            kernel=root/"dist/guest/vmlinux";kernel.write_bytes(b"synthetic kernel")
            sha,n=paired.digest(kernel,1024)
            ident={"sha256":sha,"bytes":n}
            children=[]
            for malformed in (False,True):
                def fake_popen(args,**kw):
                    trial=Path(kw["cwd"])
                    result=(b"IRONCELL_BENCH_RESULT invalid\n" if malformed else
                            f"IRONCELL_BENCH_RESULT v1 1 2 3 4 5 {paired.CPU_SUM} {paired.MEMORY_SUM}\n".encode())
                    code=("import socket,pathlib,sys; p=pathlib.Path(sys.argv[1]); "
                          "s=socket.socket(socket.AF_UNIX);s.bind(str(p/'api.sock'));s.listen(1);"
                          f"(p/'serial.log').write_bytes(b'IRONCELL_BENCH_READY v1 7.2.8+\\n'+{result!r});"
                          "exec(\"while True:\\n c,_=s.accept(); command=c.recv(16); c.close()\\n if command==b'vmm-exit': break\");s.close()")
                    child=real_popen([sys.executable,"-c",code,str(trial)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                    children.append(child);return child
                def fake_checked(args,**kw):
                    if args[0]=="cp":shutil.copyfile(args[-2],args[-1])
                    else:
                        self.assertIn(args[-1],("shutdown","shutdown-vmm"))
                        with socket.socket(socket.AF_UNIX) as connection:
                            connection.connect(args[-2])
                            connection.sendall(b"vmm-exit" if args[-1]=="shutdown-vmm" else b"vm-only")
                        if args[-1]=="shutdown":
                            # VM-only shutdown leaves the owned VMM alive.
                            self.assertIsNone(children[-1].poll())
                            self.fail("VM-only shutdown cannot satisfy strict VMM exit")
                with patch.object(paired,"ROOT",root),patch.object(paired.subprocess,"Popen",side_effect=fake_popen),patch.object(paired,"checked",side_effect=fake_checked):
                    if malformed:
                        with self.assertRaises(paired.PhaseFailure) as failure:
                            paired.run_trial(root,base,paired.digest(base,1024),"stock",ident,[0,1])
                        self.assertEqual(failure.exception.diagnostic(),"phase=trial-serial cause=result-marker-invalid")
                    else:
                        result=paired.run_trial(root,base,paired.digest(base,1024),"stock",ident,[0,1])
                        self.assertEqual(result["cpu_ns"],1)
                        self.assertGreater(result["boot_ns"],0)
                    self.assertFalse(list(root.glob("vm-*")))
                    self.assertIsNotNone(children[-1].poll())

    def test_cancelled_and_unreaped_paths_never_start_another_trial(self):
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as work:
            root=Path(work);base=root/"base";base.write_bytes(b"synthetic")
            (root/"dist/guest").mkdir(parents=True)
            kernel=root/"dist/guest/vmlinux";kernel.write_bytes(b"kernel")
            sha,n=paired.digest(kernel,1024)
            ident={"sha256":sha,"bytes":n}
            fake=Mock();fake.poll.return_value=None
            fake.wait.side_effect=subprocess.TimeoutExpired("synthetic-vmm",5)
            def fake_spawn(*args,**kw):
                paired.cancel(None,None)
                return fake
            def fake_checked(args,**kw):
                self.assertEqual(args[0],"cp")
                shutil.copyfile(args[-2],args[-1])
            with patch.object(paired,"ROOT",root),patch.object(paired,"CANCELLED",False),patch.object(paired.subprocess,"Popen",side_effect=fake_spawn),patch.object(paired,"checked",side_effect=fake_checked):
                with self.assertRaises(paired.UnreapedVMM):
                    paired.run_trial(root,base,paired.digest(base,1024),"stock",ident,[0,1])
                self.assertEqual(len(list(root.glob("vm-*"))),1)
                fake.terminate.assert_called_once()
                fake.kill.assert_called_once()
                with self.assertRaises(ValueError):
                    paired.run_trial(root,base,paired.digest(base,1024),"stock",ident,[0,1])
                self.assertEqual(len(list(root.glob("vm-*"))),1)

    def test_complete_report_recomputes_all_metrics_and_context(self):
        ci=paired.bench.expected_ci("a"*40,"42","1")
        expected={"stock_rootfs":{"bytes":100,"sha256":"a"*64},"inventories":"synthetic"}
        pairs=self.pairs([.2]*6)
        environment={"os_id":"ubuntu","os_version":"24.04","architecture":"x86_64","kernel_release":"6.8.0",
                     "logical_cpu_count":4,"available_cpu_count":4,"memory_total_bytes":4<<30,
                     "cpu_model":"synthetic CPU","virtualization":"workflow KVM device probe; bare-metal versus nested depth not measured"}
        report={"schema":1,"kind":"ironcell_paired_guest_kernel_microbenchmark","complete":True,"ci":ci,
                "inputs":expected,"host_environment":environment,"instrumented_rootfs":{"sha256":"b"*64,"bytes":100},
                "init_binary_sha256":"c"*64,"conditions":paired.CONDITIONS,
                "warmups":{"stock":self.sample("stock"),"hardened":self.sample("hardened")},
                "pairs":pairs,"metrics":paired.summarize(pairs)}
        paired.validate_report(report,ci,expected)
        report["metrics"]["cpu_ns"]["median_effect_percent"]=0
        with self.assertRaises(ValueError):paired.validate_report(report,ci,expected)

    def test_offline_run_guard_and_workflow_isolation(self):
        env={**os.environ,"GITHUB_ACTIONS":"false"}
        result=subprocess.run([sys.executable,"-B",str(ROOT/"scripts/kvm-paired-kernel-benchmark.py"),"run",
                               "--source-commit","a"*40,"--run-id","42","--run-attempt","1","--report","/tmp/not-created.json"],
                              env=env,capture_output=True,timeout=5)
        self.assertEqual(result.returncode,1)
        workflow=(ROOT/".github/workflows/kvm.yml").read_text()
        self.assertIn("guest_kernel_performance:",workflow)
        self.assertIn("needs: kernel-build",workflow)
        block=workflow.split("  kernel-paired-performance:",1)[1]
        self.assertIn("inputs.guest_kernel_performance",block.split("run: |",1)[0])
        for flag in ("stateful_candidate","public_catalog_candidate","provider_catalog_candidate","readonly_nginx_candidate",
                     "remap_candidate","whoami_readonly_candidate","production_remap_candidate","cyberchef_readonly_candidate","container_start_candidate","egress_internet_only_candidate","interrupted_launch_candidate","guest_only_candidate","memos_phase1_candidate","memos_phase2_candidate"):
            self.assertIn("inputs."+flag,block.split("run: |",1)[0])
        self.assertIn('test -z "$OTHER_CANDIDATE"',block)
        self.assertIn("guest-paired-kernel-performance-attempt-",block)
        self.assertNotIn("name: guest-kernel-paired-performance-attempt-",block)
        self.assertNotIn("diagnostics/",block)
        self.assertIn("guest-hardened-kernel-build-attempt-",block)
        self.assertNotIn("kernel-paired-performance",workflow.split("  kernel-comparison:",1)[1].split("  kernel-comparison-evidence:",1)[0])
        compile_only=re.split(r"(?m)^  [a-z][a-z0-9-]*:[ \t]*$",workflow.split("  kernel-compile-check:",1)[1],maxsplit=1)[0]
        self.assertIn("inputs.guest_kernel_compile_check",compile_only.split("run: |",1)[0])
        self.assertIn("inputs.guest_kernel_candidate || inputs.guest_kernel_performance",compile_only.split("run: |",1)[0])
        self.assertIn("inputs.container_start_candidate",compile_only.split("run: |",1)[0])
        self.assertIn('test -z "$OTHER_CANDIDATE"',compile_only)
        self.assertIn("scripts/test-paired-kernel-benchmark.py",compile_only)
        for forbidden in ("needs: kernel-build","build-hardened-guest-kernel.sh","/dev/kvm","scripts/kvm-paired-kernel-benchmark.py run","actions/download-artifact"):
            self.assertNotIn(forbidden,compile_only)


if __name__=="__main__":unittest.main()

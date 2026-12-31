#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Offline synthetic fixtures exercise actual verifier entrypoint and parser."""
import importlib.util
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).parent
EXE = HERE / "verify-config.py"
spec = importlib.util.spec_from_file_location("verify_config", EXE)
ver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ver)

POLICY = ver.parse(ver.FRAGMENT.read_bytes(), generated=False)
HEADER = "#\n# Automatically generated file; DO NOT EDIT.\n# Linux/x86 test configuration\n#\n"

def fixture(overrides=None, *, omit=()):
    values = dict(POLICY)
    values["CONFIG_LSM"] = '"lockdown,yama,selinux,landlock,bpf"'
    values["CONFIG_FONT_8x8"] = "y"  # legitimate mixed-case Linux symbol
    values.update(overrides or {})
    return (
        HEADER + "".join(
            f"# {k} is not set\n" if v == "n" else f"{k}={v}\n"
            for k, v in values.items() if k not in omit
        )
    ).encode()

class Contract(unittest.TestCase):
    def assert_invalid(self, data, message=None):
        with self.assertRaises(ver.InvalidConfig, msg=message):
            ver.verify(data, POLICY)

    def test_exact_contract_and_dependent_disabled_absence(self):
        digest, enabled, disabled = ver.verify(fixture(), POLICY)
        self.assertEqual(len(digest), 64)
        self.assertGreaterEqual(enabled, 80)
        self.assertGreaterEqual(disabled, 15)
        ver.verify(fixture(omit=("CONFIG_WLAN", "CONFIG_BLK_DEV_NVME")), POLICY)
        # Explicit independent critical requirements guard policy regressions.
        for symbol in (
            "CONFIG_X86_64", "CONFIG_PCI", "CONFIG_VIRTIO_BLK", "CONFIG_VIRTIO_NET",
            "CONFIG_VIRTIO_CONSOLE", "CONFIG_HW_RANDOM_VIRTIO", "CONFIG_SERIAL_8250_CONSOLE",
            "CONFIG_NET_CORE", "CONFIG_INPUT", "CONFIG_ACPI_BUTTON", "CONFIG_RTC_CLASS", "CONFIG_RTC_DRV_CMOS",
            "CONFIG_EXT4_FS", "CONFIG_OVERLAY_FS", "CONFIG_FUSE_FS", "CONFIG_TMPFS", "CONFIG_PROC_FS", "CONFIG_SYSCTL",
            "CONFIG_USER_NS", "CONFIG_NET_NS", "CONFIG_CGROUP_PIDS", "CONFIG_MEMCG",
            "CONFIG_CGROUP_BPF", "CONFIG_SECCOMP_FILTER", "CONFIG_TUN", "CONFIG_INET",
            "CONFIG_SECURITY_SELINUX", "CONFIG_HARDENED_USERCOPY", "CONFIG_IKCONFIG",
            "CONFIG_IKCONFIG_PROC", "CONFIG_KERNEL_GZIP",
        ):
            self.assertEqual(POLICY[symbol], "y")
            self.assert_invalid(fixture(omit=(symbol,)), symbol)
            self.assert_invalid(fixture({symbol: "m"}), symbol)
        for symbol in ("CONFIG_MODULES","CONFIG_NETFILTER","CONFIG_IPV6","CONFIG_DEVMEM",
                       "CONFIG_KVM","CONFIG_DEBUG_FS","CONFIG_USB_SUPPORT","CONFIG_KEXEC_FILE",
                       "CONFIG_KEXEC_HANDOVER","CONFIG_PAGE_OWNER","CONFIG_SUNRPC_DEBUG",
                       "CONFIG_BLK_DEV_IO_TRACE","CONFIG_GPIO_VIRTUSER","CONFIG_VCAP_KUNIT_TEST",
                       "CONFIG_KUNIT_ALL_TESTS","CONFIG_ETHERNET","CONFIG_INPUT_KEYBOARD","CONFIG_INPUT_MOUSE",
                       "CONFIG_INPUT_JOYSTICK","CONFIG_INPUT_TABLET","CONFIG_INPUT_TOUCHSCREEN","CONFIG_SERIO_I8042"):
            self.assertEqual(POLICY[symbol], "n")
            self.assert_invalid(fixture({symbol: "y"}), symbol)

    def test_reports_all_resolved_policy_failures(self):
        with self.assertRaises(ver.InvalidConfig) as failure:
            ver.verify(fixture({"CONFIG_USER_NS": "n", "CONFIG_TUN": "m"}, omit=("CONFIG_SYSCTL",)), POLICY)
        text = str(failure.exception)
        for symbol in ("CONFIG_USER_NS", "CONFIG_TUN", "CONFIG_SYSCTL", "loadable modules"):
            self.assertIn(symbol, text)

    def test_malformed_duplicate_modules_lsm_and_cmdline(self):
        good = fixture()
        for bad in (
            good + b"CONFIG_USER_NS=y\n",
            good + b"# CONFIG_USER_NS is not set\n",
            good + b"CONFIG_UNUSED=m\n",
            good + b"CONFIG_UNKNOWN=maybe\n",
            good + b"# CONFIG_MALFORMED is set\n",
            good + b"CONFIG_UNKNOWN=\"unterminated\n",
            good[:-1], good + b"\x00\n", good + b"\xff\n",
            good.replace(b"Automatically generated file", b"unmerged fragment"),
            fixture({"CONFIG_LSM": '"yama,landlock,lockdown"'}),
            fixture({"CONFIG_LSM": '"yama,landlock,lockdown,selinux,selinux"'}),
            fixture({"CONFIG_CMDLINE_OVERRIDE": "y"}),
            fixture({"CONFIG_LOCALVERSION": '"-wrong"'}),
            fixture({"CONFIG_SYSTEM_TRUSTED_KEYS": '"foreign.pem"'}),
        ):
            self.assert_invalid(bad)

    def test_module_normalization_is_exact_and_fail_closed(self):
        raw = (b"# signed base comment CONFIG_UNUSED=m\nCONFIG_MODULES=y\nCONFIG_DRIVER=m\n"
               b"CONFIG_FONT_8x8=m\nCONFIG_VIRTIO=y\nCONFIG_STRING=\"m\"\n# CONFIG_UNUSED is not set\n")
        expected = (b"# signed base comment CONFIG_UNUSED=m\nCONFIG_MODULES=y\n# CONFIG_DRIVER is not set\n"
                    b"# CONFIG_FONT_8x8 is not set\nCONFIG_VIRTIO=y\nCONFIG_STRING=\"m\"\n# CONFIG_UNUSED is not set\n")
        self.assertEqual(ver.normalize_modules(raw), (expected, 2))
        for bad in (raw + b"CONFIG_DRIVER=y\n", raw + b"CONFIG_UNKNOWN=maybe\n", raw[:-1],
                    raw.replace(b"CONFIG_DRIVER=m", b"CONFIG_DRIVER=y").replace(b"CONFIG_FONT_8x8=m", b"CONFIG_FONT_8x8=y")):
            with self.assertRaises(ver.InvalidConfig):
                ver.normalize_modules(bad)
        with tempfile.TemporaryDirectory() as tmp:
            directory = pathlib.Path(tmp)
            source, output = directory / "base", directory / "out"
            source.write_bytes(raw)
            pins = directory / "source-pins.json"
            pins.write_text(json.dumps({"base_config_sha256": hashlib.sha256(raw).hexdigest()}))
            with mock.patch.object(ver, "FRAGMENT", directory / "ironcell.fragment"):
                digest, count = ver.normalize_signed_base(source, output)
                self.assertEqual((digest, count), (hashlib.sha256(expected).hexdigest(), 2))
                self.assertEqual(output.read_bytes(), expected)
                with self.assertRaises(FileExistsError):
                    ver.normalize_signed_base(source, output)
                source.write_bytes(raw + b"CONFIG_NEW=y\n")
                with self.assertRaises(ver.InvalidConfig):
                    ver.normalize_signed_base(source, directory / "untrusted")
                self.assertFalse((directory / "untrusted").exists())
                source.write_bytes(raw)
                link = directory / "link"
                link.symlink_to(output)
                with self.assertRaises(OSError):
                    ver.normalize_signed_base(source, link)
                self.assertEqual(output.read_bytes(), expected)

    def test_cli_regular_bound_no_symlink_or_fifo(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = pathlib.Path(tmp)
            config = directory / "config"
            config.write_bytes(fixture())
            def run(path):
                return subprocess.run([sys.executable, "-B", str(EXE), str(path)],
                                      capture_output=True, timeout=5, check=False)
            result = run(config)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(b"guest kernel config verified: sha256=", result.stdout)
            config.write_bytes(fixture({"CONFIG_USER_NS": "n"}))
            result = run(config)
            self.assertEqual(result.returncode, 2)
            self.assertIn(b"CONFIG_USER_NS", result.stderr)
            config.write_bytes(b"x" * (ver.MAX_BYTES + 1))
            self.assertEqual(run(config).returncode, 2)
            symlink = directory / "symlink"
            symlink.symlink_to(config)
            self.assertEqual(run(symlink).returncode, 2)
            fifo = directory / "fifo"
            os.mkfifo(fifo)
            self.assertEqual(run(fifo).returncode, 2)

if __name__ == "__main__":
    unittest.main()

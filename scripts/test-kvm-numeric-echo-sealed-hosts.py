#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure parser and actual disposable offline ext4 tests; no VM or mount."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

spec=importlib.util.spec_from_file_location("sealed_hosts",Path(__file__).with_name("kvm-numeric-echo-sealed-hosts.py"))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
ADDR={name:[ip] for name,ip in zip(m.prior.HOSTS,("8.8.4.4","9.9.9.9","149.112.112.112"))}

class TestMapping(unittest.TestCase):
    def test_strict_original_mapping_and_nss(self):
        data=m.mapping_bytes(m.BASE_LOCAL,ADDR)
        for name,ips in ADDR.items():
            self.assertIn(f"{ips[0]} {name}\n".encode(),data)
        self.assertEqual(m.mapping_bytes(None,ADDR),data)
        for original in (b"127.0.0.1 localhost\n10.0.0.1 other\n",
                         b"127.0.0.1 localhost "+m.prior.HOSTS[0].encode()+b"\n",
                         b"127.0.0.1 localhost localhost\n",b"::1 localhost\n"):
            with self.assertRaises(ValueError):m.mapping_bytes(original,ADDR)
        for nss in (b"hosts: files dns\n",b"hosts: files myhostname resolve [!UNAVAIL=return] dns\n"):
            self.assertTrue(m.checked_nss(nss))
        for nss in (b"hosts: dns files\n",b"hosts: files [SUCCESS=continue] dns\n",
                    b"hosts: files dns\nhosts: files dns\n",b"hosts: files custom dns\n"):
            with self.assertRaises(ValueError):m.checked_nss(nss)
        with self.assertRaises(ValueError):m.mapping_bytes(m.BASE_LOCAL,{**ADDR,m.prior.HOSTS[0]:["10.1.1.1"]})

    def fixture(self,root,hosts=m.BASE_LOCAL,nss=b"hosts: files dns\n",link=False):
        files=root/"files";files.mkdir()
        for relative in ("etc","sbin","usr","usr/local","usr/local/bin"):
            p=files/relative;p.mkdir(mode=0o755);p.chmod(0o755)
        (files/"etc/nsswitch.conf").write_bytes(nss)
        (files/"etc/nsswitch.conf").chmod(0o644)
        if link:
            (files/"etc/hosts").symlink_to("nsswitch.conf")
        elif hosts is not None:
            (files/"etc/hosts").write_bytes(hosts)
            (files/"etc/hosts").chmod(0o644)
        for relative in ("sbin/init","usr/local/bin/ironcell-guestd"):
            p=files/relative;p.write_bytes(b"synthetic inert executable bytes\n");p.chmod(0o755)
        image=root/"stock.ext4"
        with image.open("xb") as file:file.truncate(16<<20)
        m.seed.run(["mke2fs","-q","-t","ext4","-F","-d",str(files),str(image)],30)
        for path in ("/etc","/sbin","/usr","/usr/local","/usr/local/bin","/etc/nsswitch.conf",
                     "/sbin/init","/usr/local/bin/ironcell-guestd")+((m.HOSTS,) if hosts is not None or link else ()):
            for field in ("uid","gid"):
                m.seed.debug(image,f"sif {path} {field} 0",write=True)
        m.seed.fsck(image)
        return image

    def test_actual_private_ext4_success_and_source_unchanged(self):
        for hosts in (m.BASE_LOCAL,None):
            with tempfile.TemporaryDirectory(prefix="ironcell-hosts-test-") as tmp:
                root=Path(tmp).resolve();stock=self.fixture(root,hosts)
                expected=m.seed.digest(stock,m.MAX_DISK)
                work=root/"work";work.mkdir(mode=0o700)
                disk,receipt=m.prepare_hosts_clone(stock,work,expected,ADDR)
                self.assertEqual(m.seed.digest(stock,m.MAX_DISK),expected)
                self.assertNotEqual(m.seed.digest(disk,m.MAX_DISK),expected)
                self.assertEqual((work/"hosts-after/hosts").read_bytes(),m.mapping_bytes(hosts,ADDR))
                self.assertEqual(receipt,__import__("hashlib").sha256(m.mapping_bytes(hosts,ADDR)).hexdigest())

    def test_actual_ext4_rejects_noncanonical_hosts_or_nss_and_preserves_source(self):
        for hosts,nss,link in ((b"127.0.0.1 localhost\n1.1.1.1 injected\n",b"hosts: files dns\n",False),
                               (m.BASE_LOCAL,b"hosts: dns files\n",False),
                               (m.BASE_LOCAL,b"hosts: files dns\n",True)):
            with tempfile.TemporaryDirectory(prefix="ironcell-hosts-bad-") as tmp:
                root=Path(tmp).resolve();stock=self.fixture(root,hosts,nss,link)
                expected=m.seed.digest(stock,m.MAX_DISK)
                work=root/"work";work.mkdir(mode=0o700)
                with self.assertRaises(ValueError):m.prepare_hosts_clone(stock,work,expected,ADDR)
                self.assertEqual(m.seed.digest(stock,m.MAX_DISK),expected)

if __name__=="__main__":unittest.main()

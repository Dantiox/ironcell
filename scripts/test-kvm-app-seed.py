#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure proxy, init and unmounted synthetic ext4 seed tests; no KVM/network."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/"scripts"/file)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
proxy=load("test_proxy","kvm-app-seed-proxy.py")
disk=load("test_disk","kvm-app-seed-disk.py")
seed=load("test_seed","kvm-prepare-app-seed.py")
INIT=b"#!/usr/bin/env bash\nset -euo pipefail\n\nmount -t proc proc /proc || true\n"+disk.INIT_TAIL
AGENT=b"ordinary fixture bytes"

class SeedProxy(unittest.TestCase):
    def request(self,host,extra=b""):
        return b"CONNECT "+host.encode()+b":443 HTTP/1.1\r\nHost: "+host.encode()+b":443\r\n"+extra+b"\r\n"
    def test_exact_authority_only(self):
        for host in proxy.HOSTS:self.assertEqual(proxy.authority(self.request(host)),host)
        for bad in (self.request("example.invalid"),self.request("127.0.0.1"),
                    self.request(proxy.HOSTS[0],b"Proxy-Authorization: Basic no\r\n"),
                    self.request(proxy.HOSTS[0],b"Host: "+proxy.HOSTS[0].encode()+b":443\r\n"),
                    self.request(proxy.HOSTS[0]).replace(b":443",b":80"),
                    self.request(proxy.HOSTS[0]).replace(b"CONNECT ",b"GET https://"),
                    self.request(proxy.HOSTS[0])+b"body",
                    self.request(proxy.HOSTS[0]).replace(b"Host: auth",b"Host: otherauth")):
            with self.assertRaises(ValueError):proxy.authority(bad)
    def hello(self,host):
        inp=ssl.MemoryBIO();out=ssl.MemoryBIO()
        ctx=ssl.create_default_context()
        obj=ctx.wrap_bio(inp,out,server_hostname=host)
        with self.assertRaises(ssl.SSLWantReadError):obj.do_handshake()
        return out.read()
    def test_actual_tls_clienthello_sni(self):
        raw=self.hello(proxy.HOSTS[1])
        for expected,ok in ((proxy.HOSTS[1],True),(proxy.HOSTS[0],False)):
            a,b=socket.socketpair()
            try:
                a.sendall(raw)
                if ok:self.assertEqual(proxy.read_hello(b,expected),raw)
                else:
                    with self.assertRaises(ValueError):proxy.read_hello(b,expected)
            finally:a.close();b.close()
        bad=self.hello("example.invalid")
        a,b=socket.socketpair()
        try:
            a.sendall(bad)
            with self.assertRaises(ValueError):proxy.read_hello(b,proxy.HOSTS[1])
        finally:a.close();b.close()
    def test_dns_and_budget(self):
        self.assertEqual(proxy.public_ipv4("8.8.8.8"),"8.8.8.8")
        for bad in ("127.0.0.1","10.0.0.1","169.254.1.1","192.0.2.1","224.0.0.1","0.0.0.0","::1","not-an-ip"):
            with self.assertRaises(ValueError):proxy.public_ipv4(bad)
        stats=proxy.Stats();self.assertTrue(stats.begin())
        stats.opened(proxy.HOSTS[0]);stats.account(1,True);stats.end(False)
        with self.assertRaises(ValueError):stats.account(proxy.MAX_BYTES,True)
        outer=dict(active=0,attempts=3,denied=0,tunnels={h:1 for h in proxy.HOSTS},
                   bytes_to_registry=1024,bytes_from_registry=proxy.MIN_DOWNLOAD)
        inner=dict(active=0,attempts=3,failures=0)
        proxy.validate_evidence(outer,inner)
        for changes in (dict(denied=1),dict(active=1),dict(bytes_from_registry=1),dict(attempts=4)):
            with self.assertRaises(ValueError):proxy.validate_evidence(dict(outer,**changes),inner)

class SeedDisk(unittest.TestCase):
    def test_exact_stock_init_tail_and_halt(self):
        stock=(ROOT/"scripts/build-guest.sh").read_text()
        self.assertIn(disk.INIT_TAIL.decode(),stock)
        wrapper=disk.transform_init(INIT)
        self.assertEqual(subprocess.run(["bash","-n"],input=wrapper,capture_output=True).returncode,0)
        self.assertIn(b"mount -o remount,ro /",wrapper)
        self.assertLess(wrapper.index(b"wait \"$seed_child\""),wrapper.index(b"mount -o remount,ro /"))
        self.assertLess(wrapper.index(b"mount -o remount,ro /"),wrapper.index(disk.HALT_SERIAL))
        for bad in (INIT.replace(b"65536",b"131072"),INIT+b"x",wrapper,INIT.replace(b"set -euo pipefail",b"set +e")):
            with self.assertRaises(ValueError):disk.transform_init(bad)
    def image(self,root,usrmerged=False,link_target="usr/sbin",second_link=None):
        tree=root/"tree";tree.mkdir()
        if usrmerged:
            if second_link is None:
                (tree/link_target).mkdir(parents=True)
            else:
                (tree/"usr"/second_link).mkdir(parents=True)
                (tree/link_target).symlink_to(second_link)
            (tree/"sbin").symlink_to(link_target)
        else:
            (tree/"sbin").mkdir()
        (tree/"usr/local/bin").mkdir(parents=True)
        (tree/"usr/share/containers").mkdir(parents=True)
        (tree/"usr/share/containers/seccomp.json").write_text("{}")
        (tree/"sbin/init").write_bytes(INIT);(tree/"sbin/init").chmod(0o755)
        (tree/"usr/local/bin/ironcell-guestd").write_bytes(AGENT);(tree/"usr/local/bin/ironcell-guestd").chmod(0o755)
        store=tree/"var/lib/containers/storage"
        (store/"vfs-containers").mkdir(parents=True);(store/"volumes").mkdir()
        (store/"vfs-images").mkdir()
        (store/"vfs-containers/containers.json").write_text("[]")
        (store/"vfs-images/images.json").write_text(json.dumps([
            {"id":item["config_sha256"],"digest":"sha256:"+item["manifest_sha256"]}
            for item in disk.direct.ev.IMAGES.values()]))
        (tree/"root").mkdir();(tree/"run").mkdir()
        image=root/"stock.ext4"
        with image.open("wb") as f:f.truncate(16<<20)
        subprocess.run(["mkfs.ext4","-q","-F","-d",str(tree),str(image)],check=True,capture_output=True)
        for path in (disk.INIT,disk.AGENT):
            for field in ("uid","gid"):disk.debug(image,f"sif {path} {field} 0",write=True)
        return image
    def test_real_private_ext4_inject_restore_inventory(self):
        with tempfile.TemporaryDirectory() as work:
            root=Path(work);stock=self.image(root);clone=root/"clone.ext4"
            original=hashlib.sha256(stock.read_bytes()).hexdigest()
            shutil.copyfile(stock,clone)
            orig=root/"original";orig.mkdir()
            init=disk.capture(stock,disk.INIT,orig,"init")
            agent=disk.capture(stock,disk.AGENT,orig,"guestd")
            wrapper=root/"wrapper";wrapper.write_bytes(disk.transform_init(INIT));wrapper.chmod(0o755)
            fixture=root/"fixture";fixture.write_bytes(b"synthetic fixture");fixture.chmod(0o755)
            verify=root/"verified";verify.mkdir()
            disk.replace_file(clone,disk.INIT,wrapper,init,verify,"seed-init")
            disk.replace_file(clone,disk.AGENT,fixture,agent,verify,"seed-guestd")
            disk.verify_storage(clone,verify)
            restored=root/"restored";restored.mkdir()
            result1=disk.replace_file(clone,disk.INIT,init["file"],init,restored,"init")
            result2=disk.replace_file(clone,disk.AGENT,agent["file"],agent,restored,"guestd")
            self.assertEqual(result1["sha"],init["sha"]);self.assertEqual(result2["sha"],agent["sha"])
            self.assertEqual(result1["label"],init["label"]);self.assertEqual(result2["label"],agent["label"])
            disk.fsck(clone)
            self.assertEqual(hashlib.sha256(stock.read_bytes()).hexdigest(),original)
    def assert_full_prepare_restore(self,second_link):
        # Actual mkfs/debugfs/fsck, no mount/VM/network. The fake ELF and
        # prepopulated two-image inventory only exercise the offline stage.
        canonical="/usr/bin/init" if second_link else "/usr/sbin/init"
        with tempfile.TemporaryDirectory() as work:
            root=Path(work);stock=self.image(root,usrmerged=True,second_link=second_link)
            original=disk.digest(stock)
            self.assertEqual(disk.mutation_path(stock,disk.INIT),canonical)
            self.assertEqual(disk.inode_kind(stock,disk.INIT)[:2],
                             disk.inode_kind(stock,canonical)[:2])
            if second_link:
                self.assertEqual(disk.inode_kind(stock,"/usr/sbin/init")[:2],
                                 disk.inode_kind(stock,canonical)[:2])
            fixture=root/"prefetch";header=bytearray(64)
            header[:6]=b"\x7fELF\x02\x01";header[18:20]=b"\x3e\x00"
            fixture.write_bytes(bytes(header)+b"\n".join(disk.FIXTURE_MARKERS))
            fixture.chmod(0o755)
            scratch=root/"scratch";scratch.mkdir(mode=0o700)
            with mock.patch.object(disk.direct,"DISK_BYTES",32<<20):
                clone,init,agent,sec,fixture_sha=disk.prepare(stock,fixture,scratch,original)
                self.assertEqual(clone.stat().st_size,32<<20)
                self.assertEqual(disk.mutation_path(clone,disk.INIT),canonical)
                injected=scratch/"injected"
                self.assertEqual((injected/"init").read_bytes(),disk.transform_init(INIT))
                self.assertEqual((injected/"guestd").read_bytes(),fixture.read_bytes())
                files=disk.restore(stock,clone,scratch,init,agent,sec,fixture_sha,original)
                self.assertEqual(files[disk.INIT],init["sha"])
                self.assertEqual(files[disk.AGENT],agent["sha"])
                self.assertEqual(disk.mutation_path(clone,disk.INIT),canonical)
                final=scratch/"restored"
                self.assertEqual((final/"init").read_bytes(),INIT)
                self.assertEqual((final/"guestd").read_bytes(),AGENT)
                self.assertEqual(disk.file_info(clone,disk.INIT,disk.LIMITS[disk.INIT])[:4],(0o755,0,0,0))
                self.assertEqual(disk.file_info(clone,disk.AGENT,disk.LIMITS[disk.AGENT])[:4],(0o755,0,0,0))
                disk.fsck(clone)
            self.assertEqual(disk.digest(stock),original)
    def test_real_usrmerge_full_prepare_restore(self):
        self.assert_full_prepare_restore(None)
    def test_real_fedora_unified_bin_sbin_full_prepare_restore(self):
        self.assert_full_prepare_restore("bin")
    def test_unexpected_second_alias_rejected_without_write(self):
        with tempfile.TemporaryDirectory() as work:
            stock=self.image(Path(work),usrmerged=True,second_link="other")
            original=disk.digest(stock)
            with self.assertRaisesRegex(ValueError,"seed-mutation-link"):
                disk.mutation_path(stock,disk.INIT)
            self.assertEqual(disk.digest(stock),original)
    def test_unexpected_usrmerge_alias_rejected_without_write(self):
        with tempfile.TemporaryDirectory() as work:
            stock=self.image(Path(work),usrmerged=True,link_target="usr/other")
            original=disk.digest(stock)
            with self.assertRaisesRegex(ValueError,"seed-mutation-link"):
                disk.mutation_path(stock,disk.INIT)
            self.assertEqual(disk.digest(stock),original)

    def test_offline_store_rejects_workload_or_auth(self):
        with tempfile.TemporaryDirectory() as work:
            root=Path(work);image=self.image(root);verify=root/"verify";verify.mkdir()
            disk.debug(image,"mkdir /var/lib/containers/storage/volumes/unknown",write=True)
            with self.assertRaises(ValueError):disk.verify_storage(image,verify)

class SeedGuard(unittest.TestCase):
    def test_guard_and_local_preflight(self):
        rules=seed.rules(seed.direct.TAP).decode()
        self.assertIn("tcp dport 3128 accept",rules)
        self.assertIn("tcp sport 9444 accept",rules)
        self.assertIn("ether type ip counter name denied drop",rules)
        self.assertNotIn("masquerade",rules);self.assertNotIn("forward",rules)
        result=subprocess.run(["python3","-B",str(ROOT/"scripts/kvm-prepare-app-seed.py")],
                              env={"PATH":os.environ["PATH"]},capture_output=True,timeout=5)
        self.assertNotEqual(result.returncode,0)
        self.assertEqual(result.stdout,b"")
        self.assertEqual(result.stderr.strip(),b"held app seed: phase=host-preflight cause=explicit-seed-only")


class SeedDiagnostic(unittest.TestCase):
    def test_fixed_codes_and_no_raw_data(self):
        seed.stage("outer-disk")
        d=seed.diagnostic(ValueError("seed-file-metadata"))
        self.assertEqual((d.phase,d.cause),("outer-disk","seed-file-metadata"))
        for e in (ValueError("private-token /path"),RuntimeError("secret"),OSError("private-file")):
            d=seed.diagnostic(e)
            self.assertEqual(d.phase,"outer-disk")
            self.assertNotIn("private",d.cause)
            self.assertNotIn("secret",d.cause)
        d=seed.diagnostic(seed.paired.PhaseFailure("stock-vmm-pins","stock-pin-mismatch"))
        self.assertEqual((d.phase,d.cause),("stock-vmm-pins","stock-pin-mismatch"))
    def test_inner_record_is_strict(self):
        with tempfile.TemporaryDirectory() as work:
            root=Path(work);path=root/"inner-failure.json"
            for data in ({"phase":"inner-halt","cause":"secret-token"},
                         {"phase":"outer-disk","cause":"seed-file-metadata"},
                         {"phase":"inner-halt","cause":"seed-halt-receipt","extra":"secret"},
                         {"phase":[],"cause":"seed-halt-receipt"}):
                self.assertIsNone(seed.decode_inner_failure(data))
                path.write_text(json.dumps(data));path.chmod(0o600)
                self.assertIsNone(seed.inner_failure(root))
            valid=seed.decode_inner_failure({"phase":"inner-halt","cause":"seed-halt-receipt"})
            self.assertEqual((valid.phase,valid.cause),("inner-halt","seed-halt-receipt"))
            path.unlink()
            target=root/"other";target.write_text('{"phase":"inner-halt","cause":"seed-halt-receipt"}')
            path.symlink_to(target)
            self.assertIsNone(seed.inner_failure(root))


class SeedHttpDiagnostic(unittest.TestCase):
    def setUp(self):seed.stage("inner-prefetch")
    def error(self,category):
        return json.dumps({"error":seed.PREFETCH_ERROR_TEXT,"category":category}).encode()
    def test_exact_guest_category_and_status(self):
        for category,cause in seed.PREFETCH_ERROR_CODES.items():
            failure=seed.seed_http_failure(503,self.error(category),"prefetch")
            self.assertEqual((failure.phase,failure.cause),("inner-prefetch",cause))
            self.assertEqual(seed.decode_inner_failure({"phase":failure.phase,"cause":cause}).cause,cause)
            self.assertIsNone(seed.decode_inner_failure({"phase":"inner-halt","cause":cause}))
        for status,cause in ((400,"seed-http-400"),(401,"seed-http-401"),(409,"seed-http-409"),
                             (404,"seed-http-other"),(500,"seed-http-other")):
            self.assertEqual(seed.seed_http_failure(status,self.error("namespace"),"prefetch").cause,cause)
        self.assertEqual(seed.seed_http_failure(503,self.error("namespace"),"halt").cause,"seed-http-503")
    def test_unknown_or_malformed_error_never_echoed(self):
        for data in (self.error("secret/path/token"),self.error(["namespace"]),
                     b'{"error":"secret","category":"namespace"}',
                     b'{"error":"fixed app prefetch not verified; discard preparation VM","category":"namespace","extra":"secret"}',
                     b'{"error":"fixed app prefetch not verified; discard preparation VM","category":"namespace","category":"ambient"}',
                     b'{"error":"fixed app prefetch not verified; discard preparation VM","category":NaN}',
                     b'bad private reply',self.error("namespace")+b" "*513):
            failure=seed.seed_http_failure(503,data,"prefetch")
            self.assertEqual(failure.cause,"seed-http-503")
            self.assertNotIn("secret",str(failure))
    def test_one_request_fixed_empty_and_failure_closed(self):
        token="not-printed"
        cases=((None,(503,self.error("pre_mounts")),"seed-prefetch-pre-mounts"),
               (TimeoutError("secret"),None,"seed-http-timeout"),
               (ConnectionError("secret"),None,"seed-http-transport"),
               (seed.http.client.BadStatusLine("secret"),None,"seed-http-protocol"),
               (ValueError("response-bound"),None,"seed-http-response-bound"),
               (None,(200,b'{"result":1,"result":2}'),"seed-http-json"),
               (None,(200,b'{"result":NaN}'),"seed-http-json"))
        for raised,response,cause in cases:
            with mock.patch.object(seed.direct,"http_raw",side_effect=raised,return_value=response) as http:
                with self.assertRaises(seed.SeedFailure) as result:seed.seed_post(token,"prefetch")
                self.assertEqual(result.exception.cause,cause)
                http.assert_called_once_with(9444,"/guest/v1/kvm/app-prefetch","POST",token=token,timeout=365)
        with mock.patch.object(seed.direct,"http_raw",return_value=(200,b'{"halt_ready":true}')) as http:
            self.assertEqual(seed.seed_post(token,"halt"),{"halt_ready":True})
            http.assert_called_once_with(9444,"/guest/v1/kvm/app-prefetch-halt","POST",token=token,timeout=8)
        with mock.patch.object(seed.direct,"http_raw") as http:
            with self.assertRaises(ValueError):seed.seed_post(token,"other")
            http.assert_not_called()

if __name__=="__main__":unittest.main()

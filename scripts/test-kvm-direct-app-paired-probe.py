#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure driver contract tests, no network/namespace/VM commands."""
import copy
import hashlib
import importlib.util
import ipaddress
from pathlib import Path
import struct
import unittest
from unittest import mock

path=Path(__file__).with_name("kvm-direct-app-paired-probe.py")
spec=importlib.util.spec_from_file_location("probe",path)
probe=importlib.util.module_from_spec(spec);spec.loader.exec_module(probe)
CI={"source_commit":"a"*40,"run_id":"100","run_attempt":"1"}
STOCK="a"*64;MIN="b"*64;SEED="c"*64
INPUTS={"stock_kernel":{"sha256":STOCK},"hardened_kernel":{"sha256":MIN}}

def h(x):return hashlib.sha256(x.encode()).hexdigest()

def sample(mode):
    release="7.2.8+" if mode=="stock" else probe.ev.MIN_RELEASE
    cluster=h(mode)
    return {"kernel_sha256":STOCK if mode=="stock" else MIN,
            "linux_releases":[release]*3,"metrics":{k:100 for k in probe.DIRECT_METRICS},
            "fresh_clone_sha256":[SEED,SEED],"seed_after_sha256":SEED,
            "nginx_body_sha256":h("body"),"nginx_body_bytes":100,"nginx_verified_requests":128,
            "db_fresh_cluster_sha256":cluster,"db_retained_cluster_sha256":cluster,
            "db_rows":256,"db_sum":32896,"db_data_sha256":probe.DB_DATA_SHA,
            "db_retained_disk_sha256":h("disk"+mode),"zero_external_egress":True,"cleanup_verified":True,
            "ordinary_guest_authenticated":True,"named_volume_metadata_verified":True}


class Tests(unittest.TestCase):
    def test_seed_exact_receipt_and_source(self):
        files={key:h(key) for key in probe.FIXED_FILES}
        meta={"schema":1,"kind":"ironcell_app_seed_handoff_v1","ci":CI,
              "stock_rootfs_sha256":h("base"),"seed_rootfs_sha256":SEED,"seed_bytes":probe.DISK_BYTES,
              "release_guestd_sha256":files[probe.GUESTD],"init_sha256":files["/sbin/init"],
              "seccomp_sha256":files["/usr/share/containers/seccomp.json"],"seed_fixture_sha256":h("fixture"),
              "receipt":probe.seed_receipt(),"clean_shutdown":True,"empty_seed":True,"auth_files_absent":True}
        probe.compare_seed_evidence(meta,CI,h("base"),SEED,probe.DISK_BYTES,files)
        for mutate in (
            lambda m:m["receipt"]["images"]["postgres"].update(declared_volumes=0),
            lambda m:m["receipt"].update(anonymous_pull=False),
            lambda m:m["receipt"].update(version=True),
            lambda m:m["receipt"]["images"]["nginx"].update(config_digest="sha256:"+"f"*64),
            lambda m:m.update(empty_seed=False),
            lambda m:m.update(seed_bytes=1024),
            lambda m:m.update(ci={**CI,"run_attempt":"2"}),
        ):
            candidate=copy.deepcopy(meta);mutate(candidate)
            with self.assertRaises(ValueError):probe.compare_seed_evidence(candidate,CI,h("base"),SEED,probe.DISK_BYTES,files)

    def test_fixed_guest_policy(self):
        nginx=probe.guest_request("nginx")
        db=probe.guest_request("postgres","synthetic")
        self.assertEqual(nginx["user"],"101:101");self.assertEqual(db["user"],"70:70")
        self.assertEqual(nginx["env"],{});self.assertEqual(db["env"],{"POSTGRES_PASSWORD":"synthetic"})
        self.assertEqual(db["volumes"],["data:/var/lib/postgresql/data"])
        for request in (nginx,db):
            self.assertEqual(request["command"],[]);self.assertEqual(request["cap_add"],[])
            self.assertFalse(request["privileged"]);self.assertEqual(request["identity_policy"],"non_root_numeric")
            self.assertEqual(len(request["ports"]),1)
            self.assertEqual(request["ports"][0]["host_port"],request["ports"][0]["container_port"])

    def test_egress_frame_and_fixed_rules(self):
        raw=probe.probe_frame()
        self.assertEqual(raw[6:12].hex(),probe.GUEST_MAC.replace(":",""))
        self.assertEqual(raw[12:14],b"\x08\x00")
        self.assertEqual(probe.checksum(raw[14:34]),0)
        self.assertEqual(str(ipaddress.ip_address(raw[30:34])),"198.51.100.1")
        self.assertEqual(struct.unpack("!HHHH",raw[34:]),(12345,443,8,0))
        rules=probe.guard_rules(probe.TAP).decode()
        self.assertIn('policy drop',rules)
        self.assertIn('ip saddr 192.0.2.2 ip daddr 192.0.2.1 accept',rules)
        self.assertIn('ether type ip counter name denied drop',rules)
        with self.assertRaises(ValueError):probe.guard_rules("eth0")

    def test_actual_guest_health_shape_rejects_seed_or_weak_policy(self):
        v={"status":"ok","agent":"ironcell-guestd","admission_inventory":1,"minimal_capabilities":1,
           "volume_observation":1,"managed_image_volume_policy":1,"explicit_identity_policy":1,
           "fixed_pids_limit":512,"vendor_seccomp_policy":1,"named_volume_mounts":1}
        probe.health(v)
        for change in ({"fixture":"paired_app_prefetch_v1"},{"fixed_pids_limit":0},{"minimal_capabilities":True}):
            with self.assertRaises(ValueError):probe.health(v|change)

    def test_sql_exact_data_check(self):
        actual=b"123456789\n256,32896,"+probe.DB_DATA_SHA.encode()+b"\n"
        with mock.patch.object(probe,"psql",return_value=actual) as sql:
            self.assertEqual(probe.db_proof("test-only",True),hashlib.sha256(b"123456789").hexdigest())
            self.assertIn("CREATE TABLE",sql.call_args.args[1])
            probe.db_proof("test-only",False)
            self.assertNotIn("CREATE TABLE",sql.call_args.args[1])
        for bad in (b"123456789\n256,32896,"+b"0"*64+b"\n",b"123\n255,32896,"+probe.DB_DATA_SHA.encode()+b"\n"):
            with mock.patch.object(probe,"psql",return_value=bad):
                with self.assertRaises(ValueError):probe.db_proof("test-only",False)

    def test_single_pair_rejects_drift_and_unproved_gates(self):
        pair={"stock":sample("stock"),"min":sample("min")}
        probe.validate_pair(pair,SEED,INPUTS)
        for mutate in (
            lambda p:p["min"].update(zero_external_egress=False),
            lambda p:p["min"].update(cleanup_verified=False),
            lambda p:p["min"].update(db_retained_cluster_sha256=h("other")),
            lambda p:p["min"].update(db_data_sha256=h("other")),
            lambda p:p["min"].update(nginx_body_sha256=h("other")),
            lambda p:p["min"].update(kernel_sha256=STOCK),
            lambda p:p["min"].update(named_volume_metadata_verified=False),
            lambda p:p["min"].update(observed_kernel_security=True),
            lambda p:p["min"].update(db_fresh_cluster_sha256=p["stock"]["db_fresh_cluster_sha256"],
                                    db_retained_cluster_sha256=p["stock"]["db_fresh_cluster_sha256"]),
            lambda p:p["min"]["metrics"].update(db_retained_boot_through_sql_ns=0),
        ):
            bad=copy.deepcopy(pair);mutate(bad)
            with self.assertRaises(ValueError):probe.validate_pair(bad,SEED,INPUTS)

    def test_sanitized_artifact_exact_historical_min_and_seed_egress(self):
        files={key:h(key) for key in probe.FIXED_FILES}
        seed={"schema":1,"kind":"ironcell_app_seed_handoff_v1","ci":CI,
              "stock_rootfs_sha256":h("base"),"seed_rootfs_sha256":SEED,"seed_bytes":probe.DISK_BYTES,
              "release_guestd_sha256":files[probe.GUESTD],"init_sha256":files["/sbin/init"],
              "seccomp_sha256":files["/usr/share/containers/seccomp.json"],"seed_fixture_sha256":h("fixture"),
              "receipt":probe.seed_receipt(),"clean_shutdown":True,"empty_seed":True,"auth_files_absent":True}
        px=probe.seed_proxy
        egress={"schema":1,"kind":"ironcell_app_seed_egress_v1","ci":CI,"seed_sha256":SEED,
                "allowed_hosts":list(px.HOSTS),"proxy":"fixed-connect-and-sni",
                "public_ipv4_pinned":True,"no_uplink":True,"direct_denied":0,"egress_probe":True,
                "rootfs_ro_marker":True,"vmm_exit":True,
                "outer":{"active":0,"attempts":3,"denied":0,"tunnels":dict.fromkeys(px.HOSTS,1),
                         "bytes_to_registry":1024,"bytes_from_registry":px.MIN_DOWNLOAD},
                "relay":{"active":0,"attempts":3,"failures":0}}
        pin=probe.reuse.PINNED["min"]
        pair={"stock":sample("stock"),"min":sample("min")}
        pair["stock"]["kernel_sha256"]=probe.ev.STOCK_SHA
        pair["min"]["kernel_sha256"]=pin["kernel_sha256"]
        report={"schema":1,"kind":probe.KIND,"ci":CI,"complete":True,"pair_order":["stock","min"],
                "scope":"single_direct_guest_runtime_pair_no_host_api_or_kernel_policy_observation",
                "seed_sha256":SEED,"guestd_sha256":files[probe.GUESTD],"init_sha256":files["/sbin/init"],
                "seccomp_file_sha256":files["/usr/share/containers/seccomp.json"],"images":copy.deepcopy(probe.ev.IMAGES),
                "stock_kernel_sha256":probe.ev.STOCK_SHA,"historical_min":copy.deepcopy(pin),"vmm_sha256":probe.expected_vmm_pin(),
                "host_environment":{"os_id":"ubuntu","os_version":"24.04","architecture":"x86_64","kernel_release":"6.8.0",
                    "logical_cpu_count":2,"available_cpu_count":2,"memory_total_bytes":4<<30,"cpu_model":"Synthetic CPU",
                    "virtualization":"workflow KVM device probe; bare-metal versus nested depth not measured"},
                "seed_handoff_sha256":probe.metadata_digest(seed),"seed_egress_sha256":probe.metadata_digest(egress),
                "conditions":{"vcpus":2,"memory_mib":1024,"disk_gib":8,"affinity":[0,1],"requests":128,
                     "no_uplink":True,"egress_counter_probe":True,"warmups":0,"rest_seconds":1,
                     "scope":"requested numeric identity, actual guest API/image policy and volume metadata; not observed kernel UID/GID/cap/NNP or host owner pin"},
                "pair":pair}
        probe.verify_report(report,seed,egress,CI)
        for modify in (
            lambda r,s,e:r["historical_min"].update(artifact_id=1),
            lambda r,s,e:r.update(seed_egress_sha256=h("wrong")),
            lambda r,s,e:r.update(vmm_sha256=h("wrong")),
            lambda r,s,e:e.update(direct_denied=1),
            lambda r,s,e:e.update(seed_sha256=h("wrong")),
            lambda r,s,e:s.update(empty_seed=False),
            lambda r,s,e:r["conditions"].update(warmups=1),
            lambda r,s,e:r.update(material_regression=True),
            lambda r,s,e:r["pair"]["min"].update(kernel_sha256=probe.ev.STOCK_SHA),
        ):
            r,s,e=copy.deepcopy((report,seed,egress));modify(r,s,e)
            with self.assertRaises(ValueError):probe.verify_report(r,s,e,CI)

    def test_workflow_private_seed_and_only_sanitized_artifact(self):
        workflow=(path.parent.parent/".github/workflows/kvm.yml").read_text()
        block=workflow.split("  kernel-direct-app-probe:\n",1)[1]
        import re
        block=re.split(r"^  [a-z0-9_-]+:\s*$",block,maxsplit=1,flags=re.M)[0]
        self.assertIn("github.event_name == 'workflow_dispatch' && inputs.guest_kernel_direct_app_probe",block)
        self.assertIn("cargo build --locked --release -p ironcell-guestd",block)
        self.assertIn("cargo build --locked -p ironcell-guestd --features kvm-app-prefetch --target-dir",block)
        self.assertIn("kvm-fixed-kernel-reuse.py download-min",block)
        self.assertIn("IRONCELL_KVM_APP_SEED=v1 timeout 1700",block)
        self.assertIn("IRONCELL_KVM_DIRECT_APP_PROBE=v1 timeout 1700 unshare --net",block)
        self.assertEqual(block.count("GITHUB_TOKEN:"),1)
        self.assertNotIn("always()",block)
        self.assertNotIn("guest-kernel-hardened/bzImage",block)
        upload=block.split("name: guest-direct-app-probe-attempt-",1)[1]
        self.assertIn("/report.json",upload);self.assertIn("/seed.json",upload);self.assertIn("/seed-egress.json",upload)
        for unavailable in ("prepared.ext4","prefetch-guestd","serial.log","diagnostics/"):
            self.assertNotIn(unavailable,upload)

    def test_local_activation_denied_before_run(self):
        with mock.patch.object(probe,"run") as run:
            with self.assertRaises(ValueError):probe.hosted({})
            run.assert_not_called()


if __name__=="__main__":
    unittest.main()

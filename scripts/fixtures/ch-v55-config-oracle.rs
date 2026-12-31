// SPDX-License-Identifier: AGPL-3.0-only
// Test-only, injected into a PRIVATE COPY of pinned CH v55 main.rs.
// No calls to start_vmm, Vm::new, KVM, real paths, networking or device I/O.
#[cfg(test)]
mod ironcell_config_oracle {
    use super::{Cli, VmConfig, VmParams};
    use clap::Parser;
    use serde_json::{Value, json};

    const KERNEL: &str = "/ironcell-oracle-fixture/vmlinux";
    const DISK: &str = "/ironcell-oracle-fixture/rootfs.ext4";
    const SERIAL: &str = "/ironcell-oracle-fixture/serial.log";
    const API: &str = "/ironcell-oracle-fixture/vmm.sock";
    const TAP: &str = "ic-oracle0";
    const MAC: &str = "02:49:43:01:02:03";
    // A fixed synthetic digest, never a real credential or cell.
    const CMDLINE: &str = "console=ttyS0 root=/dev/vda rw panic=1 rootwait ironcell.port=9444 ironcell.ip=10.77.0.10/24 ironcell.gw=10.77.0.1 ironcell.token_hash=0000000000000000000000000000000000000000000000000000000000000000";

    fn config_json(cpus: u32, memory_mib: u64) -> Value {
        // This is the independently authored candidate shape. In particular,
        // never obtain it from the CLI parser result or modify an API readback.
        json!({
            "cpus": {"boot_vcpus":cpus,"max_vcpus":cpus,"nested":false,
                     "kvm_hyperv":false,"kvm_hint_realtime":false},
            "memory": {"size":memory_mib.checked_mul(1<<20).unwrap(),"mergeable":false,
                       "shared":false,"hugepages":false,"prefault":false,"thp":true},
            "payload": {"kernel":KERNEL,"cmdline":CMDLINE},
            "disks": [{"path":DISK,"image_type":"Raw","readonly":false,"direct":false,
                       "num_queues":1,"queue_size":128,"backing_files":false,"sparse":true,
                       "vhost_user":false,"disable_io_uring":false,"disable_aio":false}],
            "net": [{"tap":TAP,"mac":MAC,"num_queues":2,"queue_size":256,
                     "vhost_user":false,"offload_tso":false,"offload_ufo":false,"offload_csum":false}],
            "rng": {"src":"/dev/urandom"},
            "serial": {"mode":"File","file":SERIAL},
            "console": {"mode":"Off"},
            "debug_console": {"mode":"Off","iobase":233},
            "landlock_enable":false
        })
    }

    fn assert_closed_input(value: &Value) {
        let obj = value.as_object().unwrap();
        let expected = ["cpus","memory","payload","disks","net","rng","serial","console",
                        "debug_console","landlock_enable"];
        assert_eq!(obj.len(), expected.len());
        assert!(expected.iter().all(|key| obj.contains_key(*key)));
        // No API-supplied arbitrary FD, optional device, backing path or
        // dynamic config fields are permitted by this test fixture.
        assert_eq!(value["disks"].as_array().unwrap().len(), 1);
        assert_eq!(value["net"].as_array().unwrap().len(), 1);
        assert!(value["net"][0].get("fds").is_none());
        assert!(value["disks"][0].get("vhost_socket").is_none());
    }

    fn normalize(value: Value) -> Value {
        let mut cfg: VmConfig = serde_json::from_value(value).expect("fixed candidate JSON");
        // CLI parse validates before returning; the production HTTP create
        // handler does not do this same validation before storing the config.
        cfg.validate().expect("fixed candidate validates");
        serde_json::to_value(&cfg).expect("serialize normalized candidate")
    }

    fn rejects_drift(oracle: &Value, candidate: Value) {
        let Ok(mut cfg) = serde_json::from_value::<VmConfig>(candidate) else { return };
        if cfg.validate().is_err() { return; }
        assert_ne!(*oracle, serde_json::to_value(&cfg).unwrap(), "missed configuration drift");
    }

    #[test]
    fn exact_cli_vs_manually_typed_api_json() {
        for (cpu, mem) in [(1u32,128u64),(2,512),(4,1024)] {
            let args = [
                "cloud-hypervisor".to_string(),"--api-socket".into(),API.into(),
                "--kernel".into(),KERNEL.into(),"--cmdline".into(),CMDLINE.into(),
                "--disk".into(),format!("path={DISK},image_type=raw"),
                "--cpus".into(),format!("boot={cpu}"),
                "--memory".into(),format!("size={mem}M"),
                "--net".into(),format!("tap={TAP},mac={MAC}"),
                "--serial".into(),format!("file={SERIAL}"),"--console".into(),"off".into()
            ];
            let cli = Cli::try_parse_from(args).expect("actual pinned CLI parse");
            let empty = Cli::try_parse_from(["cloud-hypervisor","--api-socket",API])
                .expect("actual pinned API-only CLI parse");
            assert!(empty.kernel.is_none() && empty.firmware.is_none() && empty.restore.is_none());
            assert!(matches!(seccompiler::SeccompAction::from(cli.seccomp), seccompiler::SeccompAction::Trap));
            assert!(matches!(seccompiler::SeccompAction::from(empty.seccomp), seccompiler::SeccompAction::Trap));
            // No inherited fd arguments are present. This is the real pinned
            // CLI calling sequence, not a reconstruction of its defaults.
            let oracle = unsafe { VmConfig::parse(VmParams::from(&cli)) }
                .expect("actual pinned VmConfig CLI parser");
            let oracle = serde_json::to_value(&oracle).expect("serialize actual oracle");
            let candidate = config_json(cpu,mem);
            assert_closed_input(&candidate);
            assert_eq!(oracle, normalize(candidate.clone()), "full normalized VmConfig mismatch");
            // Sensitivity checks: the comparison must detect semantic drift
            // even where upstream deserialization offers a default.
            for (field, val) in [("shared",json!(true)),("prefault",json!(true)),("thp",json!(false))] {
                let mut changed=candidate.clone();
                changed["memory"][field]=val;
                rejects_drift(&oracle, changed);
            }
            let mut changed=candidate.clone();
            changed["net"][0]["offload_tso"]=json!(true);
            rejects_drift(&oracle, changed);
            let mut changed=candidate.clone();
            changed["disks"][0]["image_type"]=json!("Unknown");
            rejects_drift(&oracle, changed);
            let mut invalid=candidate.clone();
            invalid["disks"][0]["image_type"]=json!("raw");
            assert!(serde_json::from_value::<VmConfig>(invalid).is_err(),"accepted wrong serde enum case");
            assert!(oracle["vsock"].is_null() && oracle["balloon"].is_null());
        }
        println!("IRONCELL_CH_V55_CONFIG_ORACLE_PASS_V1");
    }
}

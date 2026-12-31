// SPDX-License-Identifier: AGPL-3.0-only
//! Fixed, authenticated observation for an explicitly instrumented disposable
//! KVM guest. This module and route are not compiled in ordinary releases.
//! Never execute a workload command or read application contents.
use super::{check_auth, err_resp, AppState};
use super::kvm_readonly_devices::{standard_device,StandardDevice,flags_valid,verify_bound_device,DeviceContract};
#[cfg(test)]
use super::kvm_readonly_devices::{DeviceIdentity,exact_bound_device};
use anyhow::{ensure, Context, Result};
use axum::{extract::State, http::{HeaderMap, StatusCode}, response::{IntoResponse, Response}, Json};
use serde::Deserialize;
use std::{collections::BTreeSet, fs::File, io::Read, os::unix::{ffi::OsStrExt, fs::{FileTypeExt, MetadataExt}}, path::{Path, PathBuf}, process::Stdio};
use tokio::{io::AsyncReadExt, process::Command};

pub(super) const NAME: &str = "whoami-ro";
pub(super) const LABEL_ARG: &str = "--label=io.ironcell.kvm.whoami-readonly=whoami_readonly_v1";
const MANIFEST: &str = "sha256:4f90b33ddca9c4d4f06527070d6e503b16d71016edea036842be2a84e60c91cb";
const CONFIG: &str = "6fee7566e4273ee6078f08e167e36434b35f72152232a5e6f1446288817dabe5";
const MAX_PROC: usize = 64 * 1024;
const MAX_INSPECT: usize = 16 * 1024;

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Mount {
    #[serde(rename = "Type")]
    kind: String,
    #[serde(rename = "Destination")]
    destination: String,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Identity {
    id: String,
    name: String,
    digest: String,
    image_id: String,
    pid: u32,
    running: bool,
    readonly: bool,
    user: String,
    label: Option<String>,
    mounts: Option<Vec<Mount>>,
}

fn valid_identity(identity: &Identity) -> Result<()> {
    ensure!(identity.name == NAME && identity.id.len() == 64
        && identity.id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && identity.digest == MANIFEST
        && identity.image_id.strip_prefix("sha256:").unwrap_or(&identity.image_id) == CONFIG
        && identity.pid > 1 && identity.pid <= i32::MAX as u32 && identity.running
        && identity.readonly && identity.user == "65534:65534"
        && identity.label.as_deref() == Some("whoami_readonly_v1"), "candidate identity not verified");
    ensure!(identity.mounts.as_ref().is_some_and(Vec::is_empty),
        "candidate has unexpected OCI mounts");
    Ok(())
}

async fn inspect() -> Result<Identity> {
    // Request selected fields only; never obtain full inspect containing env.
    // The projected mount JSON is assembled with only the fields we validate.
    const FORMAT: &str = r#"{"id":{{json .ID}},"name":{{json .Name}},"digest":{{json .ImageDigest}},"image_id":{{json .Image}},"pid":{{.State.Pid}},"running":{{json .State.Running}},"readonly":{{json .HostConfig.ReadonlyRootfs}},"user":{{json .Config.User}},"label":{{json (index .Config.Labels "io.ironcell.kvm.whoami-readonly")}},"mounts":[{{range $i, $m := .Mounts}}{{if $i}},{{end}}{"Type":{{json $m.Type}},"Destination":{{json $m.Destination}}}{{end}}]}"#;
    let mut child = Command::new("podman")
        .args(["container", "inspect", "--format", FORMAT, NAME])
        .stdin(Stdio::null()).stderr(Stdio::null()).stdout(Stdio::piped())
        .kill_on_drop(true).spawn()?;
    let stdout = child.stdout.take().context("missing inspect output")?;
    let mut bytes = Vec::new();
    stdout.take(MAX_INSPECT as u64 + 1).read_to_end(&mut bytes).await?;
    ensure!(bytes.len() <= MAX_INSPECT, "inspect output exceeds fixture bound");
    ensure!(child.wait().await?.success(), "candidate inspect failed");
    let identity: Identity = serde_json::from_slice(&bytes)?;
    valid_identity(&identity)?;
    Ok(identity)
}

fn read_proc(path: &Path) -> Result<String> {
    let mut bytes = Vec::new();
    File::open(path)?.take(MAX_PROC as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= MAX_PROC && bytes.last() == Some(&b'\n'), "invalid proc observation");
    Ok(String::from_utf8(bytes)?)
}

fn start_time(pid: u32, text: &str) -> Result<u64> {
    let prefix = format!("{pid} (");
    ensure!(text.starts_with(&prefix), "process identity mismatch");
    let end = text.rfind(')').context("bad process stat")?;
    let tail = text.get(end + 1..).context("bad process stat")?;
    let mut parts = tail.split_whitespace();
    let state = parts.next().context("missing process state")?;
    ensure!(!matches!(state, "Z" | "X" | "x"), "process not running");
    let ticks = parts.nth(18).context("missing process start ticks")?.parse::<u64>()?;
    ensure!(ticks > 0, "missing process start ticks");
    Ok(ticks)
}

fn field<'a>(text: &'a str, key: &str) -> Result<&'a str> {
    let mut fields=text.lines().filter_map(|line| line.strip_prefix(key));
    let value=fields.next().context("missing process status field")?.trim();
    ensure!(fields.next().is_none(),"duplicate process status field");
    Ok(value)
}
fn process_security(text: &str) -> Result<()> {
    for key in ["Uid:", "Gid:"] {
        ensure!(field(text,key)?.split_whitespace().eq(["65534";4]),"candidate identity mismatch");
    }
    for key in ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"] {
        ensure!(u64::from_str_radix(field(text,key)?,16)?==0,"capability present");
    }
    ensure!(field(text,"NoNewPrivs:")?=="1" && field(text,"Seccomp:")?=="2"
        && field(text,"Seccomp_filters:")?.parse::<u32>()?>0,"filter missing");
    Ok(())
}

#[derive(Debug, Default)]
struct WritableExceptions {
    generated_files: Vec<String>,
    masked_devices: Vec<String>,
    standard_devices: Vec<StandardDevice>,
}

fn mount_contract(text: &str) -> Result<WritableExceptions> {
    let mut targets = BTreeSet::new();
    let mut root = false;
    let mut proc_sys = false;
    let mut cgroup = false;
    let mut extras = WritableExceptions::default();
    for line in text.lines() {
        let f: Vec<_> = line.split_whitespace().collect();
        ensure!(f.len() >= 10, "malformed mountinfo");
        let sep = f.iter().position(|v| *v == "-").context("missing mount separator")?;
        ensure!(sep >= 6 && sep + 4 == f.len(), "malformed mountinfo");
        let target = f[4];
        ensure!(target.starts_with('/') && !target.contains('\\') && targets.insert(target), "ambiguous mount target");
        let opts: Vec<_> = f[5].split(',').collect();
        let ro = opts.iter().filter(|v| **v == "ro").count();
        let rw = opts.iter().filter(|v| **v == "rw").count();
        let kind = f[sep + 1];
        ensure!(ro + rw == 1, "ambiguous mount access");
        match target {
            "/" => {
                ensure!(ro == 1, "image root is writable");
                root = true;
            }
            "/tmp" | "/run" | "/var/tmp" => {
                ensure!(ro == 1, "application scratch directory writable");
            }
            "/proc/sys" => {
                ensure!(ro == 1 && kind == "proc", "proc sys mount mismatch");
                proc_sys = true;
            }
            "/sys/fs/cgroup" => {
                ensure!(ro == 1 && kind == "cgroup2", "cgroup mount mismatch");
                cgroup = true;
            }
            _ if rw == 0 => (),
            _ => match (target, kind) {
                ("/proc", "proc") | ("/dev", "tmpfs") | ("/dev/pts", "devpts")
                    | ("/dev/shm", "tmpfs") | ("/dev/mqueue", "mqueue") => (),
                ("/etc/hostname" | "/etc/hosts" | "/etc/resolv.conf" | "/run/.containerenv", _) =>
                    extras.generated_files.push(target.to_owned()),
                ("/proc/kcore" | "/proc/keys" | "/proc/timer_list" | "/proc/sched_debug"
                    | "/proc/latency_stats" | "/proc/timer_stats" | "/proc/interrupts", _) =>
                    extras.masked_devices.push(target.to_owned()),
                (path,_) if standard_device(path).is_some() => {
                    let device=standard_device(path).ok_or(DeviceContract)?;
                    ensure!(flags_valid(kind,&opts),DeviceContract);
                    extras.standard_devices.push(device);
                },
                _ => anyhow::bail!("unexpected writable mount"),
            },
        }
    }
    ensure!(root && proc_sys && cgroup, "root/kernel mount observation incomplete");
    Ok(extras)
}

fn readonly_fs(path: &Path) -> Result<()> {
    let c_path=std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let mut info=std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: NUL-terminated fixed process-root path, statvfs fills the struct.
    ensure!(unsafe {libc::statvfs(c_path.as_ptr(),info.as_mut_ptr())}==0,"statvfs failed");
    let info=unsafe {info.assume_init()};
    ensure!(info.f_flag & libc::ST_RDONLY != 0,"filesystem is not read-only");
    Ok(())
}
fn scratch_contract(root: &Path, components: &[&str]) -> Result<()> {
    let mut path=root.to_path_buf();
    for component in components {
        path.push(component);
        match std::fs::symlink_metadata(&path) {
            Ok(meta)=>ensure!(meta.is_dir(),"ambiguous scratch directory identity"),
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(()),
            Err(e)=>return Err(e.into()),
        }
    }
    readonly_fs(&path)
}

fn process_observation(identity: &Identity) -> Result<u64> {
    let proc = PathBuf::from(format!("/proc/{}", identity.pid));
    let before = start_time(identity.pid, &read_proc(&proc.join("stat"))?)?;
    process_security(&read_proc(&proc.join("status"))?)?;
    let mounts = read_proc(&proc.join("mountinfo"))?;
    let extras = mount_contract(&mounts)?;
    let root = proc.join("root");
    readonly_fs(&root)?;
    for scratch in [&["tmp"][..], &["run"][..], &["var","tmp"][..]] {
        scratch_contract(&root,scratch)?;
    }
    // Generated runtime files must really be regular files, never a writable
    // directory mounted over image data. Paths are fixed by the allowlist.
    for path in extras.generated_files {
        ensure!(std::fs::symlink_metadata(root.join(path.trim_start_matches('/')))?.is_file(),
            "generated runtime mount is not a regular file");
    }
    for device in &extras.standard_devices {
        verify_bound_device(&root,*device)?;
    }
    let null = std::fs::symlink_metadata(root.join("dev/null"))?;
    ensure!(null.file_type().is_char_device() && null.rdev() == libc::makedev(1, 3),
        "null device identity mismatch");
    for path in extras.masked_devices {
        let object = std::fs::symlink_metadata(root.join(path.trim_start_matches('/')))?;
        ensure!(object.file_type().is_char_device() && object.rdev() == null.rdev(),
            "unexpected writable pseudo mount");
    }
    process_security(&read_proc(&proc.join("status"))?)?;
    for device in &extras.standard_devices {
        verify_bound_device(&root,*device)?;
    }
    ensure!(read_proc(&proc.join("mountinfo"))? == mounts &&
        start_time(identity.pid, &read_proc(&proc.join("stat"))?)? == before,
        "process mount observation changed");
    Ok(before)
}

async fn verified() -> Result<()> {
    let first = inspect().await?;
    let ticks = process_observation(&first)?;
    let second = inspect().await?;
    ensure!(first == second && ticks == start_time(second.pid, &read_proc(&PathBuf::from(
        format!("/proc/{}/stat", second.pid)))?)?, "candidate identity changed");
    Ok(())
}

#[derive(Clone, Copy)]
enum Failure {
    Device,
    Contract,
    Timeout,
}
fn observation_failure(stage: Failure) -> Response {
    let category=match stage {
        Failure::Device=>"mount_standard_device_contract",
        Failure::Contract=>"observation_contract",
        Failure::Timeout=>"timeout",
    };
    (StatusCode::SERVICE_UNAVAILABLE,Json(serde_json::json!({
        "error":"readonly fixture observation not verified","category":category
    }))).into_response()
}

fn failed_contract(error: &anyhow::Error) -> Failure {
    if error.downcast_ref::<DeviceContract>().is_some() {
        Failure::Device
    } else {
        Failure::Contract
    }
}

pub(super) async fn observe(headers: HeaderMap, State(state): State<AppState>) -> Response {
    if let Err(response) = check_auth(&headers, &state) { return response; }
    let Ok(_guard) = state.mutation_lock.try_lock() else {
        return err_resp(StatusCode::CONFLICT, "guest operation busy".into());
    };
    match tokio::time::timeout(std::time::Duration::from_secs(8), verified()).await {
        Ok(Ok(()))=>(),
        Ok(Err(error))=>return observation_failure(failed_contract(&error)),
        Err(_)=>return observation_failure(Failure::Timeout),
    }
    Json(serde_json::json!({"verified":true,"root_readonly":true,
        "no_writable_application_mounts":true,"tmp_run_var_tmp_readonly_or_absent":true,
        "uid_gid_65534":true,"zero_capabilities":true,"no_new_privileges":true,
        "seccomp_filter":true,"cgroup_readonly":true,
        "write_probe_performed":false})).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    const ROOT:&str="1 0 0:1 / / ro - ext4 root rw\n";
    const KERNEL:&str="8 1 0:7 /sys /proc/sys ro - proc proc rw\n9 1 0:8 / /sys/fs/cgroup ro - cgroup2 cgroup rw\n";
    #[tokio::test]
    async fn fixed_diagnostics_never_expose_raw_errors() {
        for (stage,category) in [(failed_contract(&DeviceContract.into()),"mount_standard_device_contract"),
            (failed_contract(&anyhow::anyhow!("sensitive /private/path")),"observation_contract"),
            (Failure::Timeout,"timeout")] {
            let response=observation_failure(stage);
            assert_eq!(response.status(),StatusCode::SERVICE_UNAVAILABLE);
            let bytes=axum::body::to_bytes(response.into_body(),4096).await.unwrap();
            assert_eq!(serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),serde_json::json!({
                "error":"readonly fixture observation not verified","category":category
            }));
        }
    }
    #[test]
    fn rejects_writable_application_mounts() {
        assert!(mount_contract(&format!("{ROOT}{KERNEL}")).is_ok());
        let file="3 1 0:1 /hosts /etc/hosts rw - ext4 root rw\n";
        assert_eq!(mount_contract(&format!("{ROOT}{KERNEL}{file}")).unwrap().generated_files, ["/etc/hosts"]);
        for dest in ["/tmp","/run","/var/tmp","/app","/tmp/child","/"] {
            let mount=format!("3 1 0:2 / {dest} rw - tmpfs tmpfs rw\n");
            assert!(mount_contract(&format!("{ROOT}{KERNEL}{mount}")).is_err());
        }
        assert!(mount_contract(&format!("{ROOT}{}", KERNEL.replace("/proc/sys ro","/proc/sys rw"))).is_err());
    }
    #[test]
    fn exact_crun_standard_device_bindings_only() {
        let good=format!("{ROOT}{KERNEL}");
        let mut mounted=good.clone();
        let paths=["/dev/null","/dev/zero","/dev/full","/dev/tty","/dev/random","/dev/urandom"];
        for (i,path) in paths.iter().enumerate() {
            mounted.push_str(&format!("{} 1 0:9 /{} {path} rw,nosuid,noexec - devtmpfs udev rw\n", i+20, path.trim_start_matches("/dev/")));
        }
        let extras=mount_contract(&mounted).unwrap();
        assert_eq!(extras.standard_devices.iter().map(|d|d.path).collect::<Vec<_>>(),paths);
        for device in extras.standard_devices {
            let identity=DeviceIdentity{character:true,rdev:libc::makedev(device.major,device.minor),dev:9,inode:123};
            assert!(exact_bound_device(device,identity,identity));
            for bad in [DeviceIdentity{character:false,..identity}, DeviceIdentity{rdev:libc::makedev(8,0),..identity},
                DeviceIdentity{dev:10,..identity},DeviceIdentity{inode:124,..identity}] {
                assert!(!exact_bound_device(device,identity,bad));
                assert!(!exact_bound_device(device,bad,identity));
            }
        }
        for (kind,flags) in [("ext4","rw,nosuid,noexec"),("devtmpfs","rw,nosuid"),
            ("devtmpfs","rw,noexec"),("devtmpfs","rw,nosuid,noexec,suid"),("devtmpfs","rw,nosuid,noexec,exec")] {
            let text=format!("{good}20 1 0:9 /null /dev/null {flags} - {kind} none rw\n");
            let err=mount_contract(&text).unwrap_err();
            assert!(err.downcast_ref::<DeviceContract>().is_some());
        }
        for path in ["/dev/sda","/dev/net/tun","/dev/null/child","/dev/kvm","/proc/acpi","/sys/kernel"] {
            let text=format!("{good}20 1 0:9 /other {path} rw,nosuid,noexec - devtmpfs none rw\n");
            assert!(mount_contract(&text).is_err());
        }
        let duplicate=format!("{mounted}30 1 0:9 /null /dev/null rw,nosuid,noexec - devtmpfs none rw\n");
        assert!(mount_contract(&duplicate).is_err());
        assert!(mount_contract(&mounted.replace(" - devtmpfs ", " - tmpfs ")).is_ok());
    }
    #[test]
    fn exact_process_security() {
        let status="Uid: 65534 65534 65534 65534\nGid: 65534 65534 65534 65534\nCapInh: 0\nCapPrm: 0\nCapEff: 0\nCapBnd: 0\nCapAmb: 0\nNoNewPrivs: 1\nSeccomp: 2\nSeccomp_filters: 1\n";
        assert!(process_security(status).is_ok());
        for (old,new) in [("Gid: 65534","Gid: 0"),("CapEff: 0","CapEff: 1"),("NoNewPrivs: 1","NoNewPrivs: 0"),("Seccomp: 2","Seccomp: 0")] {
            assert!(process_security(&status.replace(old,new)).is_err());
        }
        assert!(process_security(&format!("{status}Uid: 0\n")).is_err());
    }
    #[test]
    fn exact_identity_rejects_mounts_and_other_image() {
        let valid=serde_json::json!({"id":"a".repeat(64),"name":NAME,
            "digest":MANIFEST,"image_id":CONFIG,"pid":42,"running":true,"readonly":true,
            "user":"65534:65534","label":"whoami_readonly_v1","mounts":[]});
        assert!(valid_identity(&serde_json::from_value(valid.clone()).unwrap()).is_ok());
        for (field,bad) in [("digest",serde_json::json!("wrong")),("image_id",serde_json::json!("wrong")),
            ("user",serde_json::json!("0:0")),("mounts",serde_json::json!([{"Type":"tmpfs","Destination":"/tmp"}])),
            ("mounts",serde_json::Value::Null),("readonly",serde_json::json!(false))] {
            let mut item=valid.clone();
            item[field]=bad;
            assert!(valid_identity(&serde_json::from_value(item).unwrap()).is_err());
        }
    }
}

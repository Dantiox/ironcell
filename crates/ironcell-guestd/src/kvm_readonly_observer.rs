// SPDX-License-Identifier: AGPL-3.0-only
//! Fixed, authenticated observation for an explicitly instrumented disposable
//! KVM guest. This module and route are not compiled in ordinary releases.
//! Never execute a workload command or read application contents.
use super::{check_auth, err_resp, AppState};
use anyhow::{ensure, Context, Result};
use axum::{extract::State, http::{HeaderMap, StatusCode}, response::{IntoResponse, Response}, Json};
use serde::Deserialize;
use std::{collections::BTreeSet, fs::File, io::Read, os::unix::{ffi::OsStrExt, fs::{FileTypeExt, MetadataExt}}, path::{Path, PathBuf}, process::Stdio};
use tokio::{io::AsyncReadExt, process::Command};

// Two mutually exclusive build-time fixtures share only the fixed
// observation implementation, never a caller-selectable profile or path.
#[cfg(not(feature="kvm-cyberchef-readonly-observer"))]
pub(super) const NAME: &str = "readonly-demo";
#[cfg(feature="kvm-cyberchef-readonly-observer")]
pub(super) const NAME: &str = "cyberchef-ro";
#[cfg(not(feature="kvm-cyberchef-readonly-observer"))]
pub(super) const LABEL_ARG: &str = "--label=io.ironcell.kvm.readonly=nginx_readonly_v1";
#[cfg(feature="kvm-cyberchef-readonly-observer")]
pub(super) const LABEL_ARG: &str = "--label=io.ironcell.kvm.cyberchef-readonly=cyberchef_readonly_v1";
#[cfg(not(feature="kvm-cyberchef-readonly-observer"))]
const LABEL_KEY:&str="io.ironcell.kvm.readonly";
#[cfg(feature="kvm-cyberchef-readonly-observer")]
const LABEL_KEY:&str="io.ironcell.kvm.cyberchef-readonly";
#[cfg(not(feature="kvm-cyberchef-readonly-observer"))]
const PROFILE:ironcell_core::RuntimeProfile=ironcell_core::RuntimeProfile::NginxReadonlyV1;
#[cfg(feature="kvm-cyberchef-readonly-observer")]
const PROFILE:ironcell_core::RuntimeProfile=ironcell_core::RuntimeProfile::CyberchefReadonlyV1;
#[cfg(not(feature="kvm-cyberchef-readonly-observer"))]
const INSPECT_USER:&str="101";
#[cfg(feature="kvm-cyberchef-readonly-observer")]
const INSPECT_USER:&str="101:101";
const MAX_PROC: usize = 64 * 1024;
const MAX_INSPECT: usize = 16 * 1024;
const TMP_BYTES: u64 = 16 * 1024 * 1024;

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
    let spec=PROFILE.spec();
    let (_,manifest)=spec.image.rsplit_once('@').context("fixed image not pinned")?;
    let config=spec.config_digest.strip_prefix("sha256:").context("fixed config invalid")?;
    ensure!(identity.name == NAME && identity.id.len() == 64
        && identity.id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && identity.digest == manifest
        && identity.image_id.strip_prefix("sha256:").unwrap_or(&identity.image_id) == config
        && identity.pid > 1 && identity.pid <= i32::MAX as u32 && identity.running
        && identity.readonly && identity.user == INSPECT_USER
        && identity.label.as_deref() == Some(spec.name), "candidate identity not verified");
    // Podman may report a null/empty mount list for tmpfs (also recorded in
    // HostConfig). Never accept a declared volume or bind here. Kernel
    // mountinfo below independently verifies the actual mount tree.
    let mounts = identity.mounts.as_deref().unwrap_or(&[]);
    ensure!(mounts.len() <= 1 && mounts.iter().all(|m| m.kind == "tmpfs" && m.destination == "/tmp"),
        "candidate has unexpected OCI mounts");
    Ok(())
}

async fn inspect() -> Result<Identity> {
    // Request selected fields only; never obtain full inspect containing env.
    // The projected mount JSON is assembled with only the fields we validate.
    const FORMAT: &str = r#"{"id":{{json .ID}},"name":{{json .Name}},"digest":{{json .ImageDigest}},"image_id":{{json .Image}},"pid":{{.State.Pid}},"running":{{json .State.Running}},"readonly":{{json .HostConfig.ReadonlyRootfs}},"user":{{json .Config.User}},"label":{{json (index .Config.Labels "FIXED_LABEL_KEY")}},"mounts":[{{range $i, $m := .Mounts}}{{if $i}},{{end}}{"Type":{{json $m.Type}},"Destination":{{json $m.Destination}}}{{end}}]}"#;
    let format=FORMAT.replace("FIXED_LABEL_KEY",LABEL_KEY);
    let mut child = Command::new("podman")
        .args(["container", "inspect", "--format", &format, NAME])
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

fn uid_101(text: &str) -> Result<()> {
    let fields: Vec<_> = text.lines().filter_map(|s| s.strip_prefix("Uid:")).collect();
    ensure!(fields.len() == 1 && fields[0].split_whitespace().eq(["101", "101", "101", "101"]),
        "observed uid is not 101 in guest namespace");
    Ok(())
}

// crun 1.32's needed_devs table binds these exact character devices in
// a user namespace (src/libcrun/linux.c:2637-2643, 4249-4260). The guest
// already exposes them through its private /dev. A writable device bind
// is not writable image data, but only if both endpoint identities and
// the kernel mount flags are verified. No arbitrary device is accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StandardDevice {
    path: &'static str,
    major: u32,
    minor: u32,
}

fn standard_device(target:&str)->Option<StandardDevice> {
    let (path,major,minor)=match target {
        "/dev/null"=>("/dev/null",1,3),
        "/dev/zero"=>("/dev/zero",1,5),
        "/dev/full"=>("/dev/full",1,7),
        "/dev/tty"=>("/dev/tty",5,0),
        "/dev/random"=>("/dev/random",1,8),
        "/dev/urandom"=>("/dev/urandom",1,9),
        _=>return None,
    };
    Some(StandardDevice{path,major,minor})
}

#[derive(Clone, Copy)]
struct DeviceIdentity {
    character:bool,
    rdev:u64,
    dev:u64,
    inode:u64,
}

impl From<std::fs::Metadata> for DeviceIdentity {
    fn from(m:std::fs::Metadata)->Self {
        Self{character:m.file_type().is_char_device(),rdev:m.rdev(),dev:m.dev(),inode:m.ino()}
    }
}

fn exact_bound_device(device:StandardDevice,guest:DeviceIdentity,workload:DeviceIdentity)->bool {
    guest.character && workload.character
        && guest.rdev==libc::makedev(device.major,device.minor)
        && workload.rdev==guest.rdev && guest.dev==workload.dev
        && guest.inode!=0 && guest.inode==workload.inode
}

fn verify_bound_device(root:&Path,device:StandardDevice)->ObservationResult<()> {
    use ObservationStage as Stage;
    let guest=at(std::fs::symlink_metadata(device.path),Stage::MountStandardDeviceContract)?.into();
    let workload=at(std::fs::symlink_metadata(root.join(device.path.trim_start_matches('/'))),Stage::MountStandardDeviceContract)?.into();
    if !exact_bound_device(device,guest,workload) {
        return Err(Stage::MountStandardDeviceContract);
    }
    Ok(())
}

#[derive(Debug, Default)]
struct WritableExceptions {
    generated_files: Vec<String>,
    masked_devices: Vec<String>,
    standard_devices: Vec<StandardDevice>,
}

fn mount_contract(text: &str) -> ObservationResult<WritableExceptions> {
    use ObservationStage as Stage;
    let mut targets = BTreeSet::new();
    let mut root = false;
    let mut tmp = false;
    let mut proc_sys = false;
    let mut cgroup = false;
    let mut extras = WritableExceptions::default();
    for line in text.lines() {
        let f: Vec<_> = line.split_whitespace().collect();
        if f.len() < 10 {
            return Err(Stage::MountinfoMalformed);
        }
        let sep = f.iter().position(|v| *v == "-").ok_or(Stage::MountinfoMalformed)?;
        if sep < 6 || sep + 4 != f.len() {
            return Err(Stage::MountinfoMalformed);
        }
        let target = f[4];
        if !target.starts_with('/') || target.contains('\\') || !targets.insert(target) {
            return Err(Stage::MountTargetAmbiguous);
        }
        let opts: Vec<_> = f[5].split(',').collect();
        let ro = opts.iter().filter(|v| **v == "ro").count();
        let rw = opts.iter().filter(|v| **v == "rw").count();
        let kind = f[sep + 1];
        if ro + rw != 1 {
            return Err(Stage::MountAccessAmbiguous);
        }
        match target {
            "/" => {
                if ro != 1 { return Err(Stage::MountRootWritable); }
                root = true;
            }
            "/tmp" => {
                if kind != "tmpfs" || rw != 1
                    || !["nosuid", "nodev", "noexec"].iter().all(|flag| opts.contains(flag))
                    || ["suid", "dev", "exec"].iter().any(|flag| opts.contains(flag)) {
                    return Err(Stage::MountTmpfsFlags);
                }
                tmp = true;
            }
            "/proc/sys" => {
                if ro != 1 || kind != "proc" { return Err(Stage::MountProcSys); }
                proc_sys = true;
            }
            "/sys/fs/cgroup" => {
                if ro != 1 || kind != "cgroup2" { return Err(Stage::MountCgroup); }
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
                    let device=standard_device(path).ok_or(Stage::MountStandardDeviceContract)?;
                    if !matches!(kind,"devtmpfs"|"tmpfs")
                        || !["nosuid","noexec"].iter().all(|flag|opts.contains(flag))
                        || ["suid","exec"].iter().any(|flag|opts.contains(flag)) {
                        return Err(Stage::MountStandardDeviceContract);
                    }
                    extras.standard_devices.push(device);
                },
                _ => {
                    // This is a fixed diagnostic family, NOT an allowlist
                    // expansion. All unapproved writable mounts still deny.
                    // Never return the target, fs type or mount text.
                    if ["/proc", "/sys", "/dev"].iter().any(|root| target == *root
                        || target.strip_prefix(*root).is_some_and(|tail| tail.starts_with('/'))) {
                        return Err(Stage::MountUnexpectedWritableKernel);
                    }
                    return Err(Stage::MountUnexpectedWritable);
                },
            },
        }
    }
    if !root { return Err(Stage::MountRootMissing); }
    if !tmp { return Err(Stage::MountTmpMissing); }
    if !proc_sys { return Err(Stage::MountProcSysMissing); }
    if !cgroup { return Err(Stage::MountCgroupMissing); }
    Ok(extras)
}

fn tmp_contract(path: &Path) -> Result<()> {
    let metadata = std::fs::symlink_metadata(path)?;
    ensure!(metadata.is_dir() && metadata.mode() & 0o7777 == 0o1777, "tmpfs mode mismatch");
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: NUL-terminated fixed process-root path, statfs writes this struct.
    ensure!(unsafe { libc::statfs(c_path.as_ptr(), info.as_mut_ptr()) } == 0, "tmpfs statfs failed");
    let info = unsafe { info.assume_init() };
    ensure!(info.f_type == 0x0102_1994 &&
        info.f_blocks.checked_mul(info.f_bsize.try_into()?) == Some(TMP_BYTES), "tmpfs size mismatch");
    Ok(())
}

#[cfg(feature="kvm-cyberchef-readonly-observer")]
fn status_field<'a>(value:&'a str,key:&str)->Result<&'a str>{
    let mut fields=value.lines().filter_map(|line|line.strip_prefix(key));
    let field=fields.next().context("missing process status field")?.trim();
    ensure!(fields.next().is_none(),"duplicate process status field");Ok(field)
}
#[cfg(feature="kvm-cyberchef-readonly-observer")]
fn cyberchef_security(value:&str)->Result<()>{
    uid_101(value)?;
    ensure!(status_field(value,"Gid:")?.split_whitespace().eq(["101";4]),"observed gid mismatch");
    for key in ["CapInh:","CapPrm:","CapEff:","CapBnd:","CapAmb:"]{
        ensure!(u64::from_str_radix(status_field(value,key)?,16)?==0,"capability present");
    }
    ensure!(status_field(value,"NoNewPrivs:")?=="1"&&status_field(value,"Seccomp:")?=="2"
        &&status_field(value,"Seccomp_filters:")?.parse::<u32>()?>0,"filter missing");
    Ok(())
}
#[cfg(feature="kvm-cyberchef-readonly-observer")]
fn cgroup_path(value:&str)->Result<PathBuf>{
    let row=value.strip_suffix('\n').context("missing cgroup line")?;
    let relative=row.strip_prefix("0::/").context("not unified cgroup")?;
    ensure!(!relative.is_empty()&&relative.len()<=1024,"invalid workload cgroup path");
    let mut path=PathBuf::from("/sys/fs/cgroup");
    for part in relative.split('/'){
        ensure!(!part.is_empty()&&part!="."&&part!=".."&&part.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_'|b'.'|b':')),"invalid cgroup component");
        path.push(part);
    }
    Ok(path)
}
#[cfg(feature="kvm-cyberchef-readonly-observer")]
fn cyberchef_pids(proc:&Path)->Result<PathBuf>{
    let path=cgroup_path(&read_proc(&proc.join("cgroup"))?)?;
    ensure!(std::fs::symlink_metadata(&path)?.is_dir(),"invalid workload cgroup");
    ensure!(read_proc(&path.join("pids.max"))?=="512\n","actual pids limit mismatch");
    Ok(path)
}
#[cfg(feature="kvm-cyberchef-readonly-observer")]
fn root_readonly(path:&Path)->Result<()>{
    let c_path=std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let mut info=std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: NUL-terminated fixed process-root path, statvfs writes this struct.
    ensure!(unsafe {libc::statvfs(c_path.as_ptr(),info.as_mut_ptr())}==0,"root statvfs failed");
    let info=unsafe {info.assume_init()};
    ensure!(info.f_flag & libc::ST_RDONLY!=0,"root filesystem is not read-only");Ok(())
}

// A closed stage code is the only diagnostic carried out of the disposable
// observer. Never retain or serialize underlying inspect/proc/IO errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ObservationStage {
    InspectFirst,
    ProcessStatBefore,
    ProcessUid,
    ProcessMountinfo,
    MountinfoMalformed,
    MountTargetAmbiguous,
    MountAccessAmbiguous,
    MountRootWritable,
    MountTmpfsFlags,
    MountProcSys,
    MountCgroup,
    MountUnexpectedWritable,
    MountUnexpectedWritableKernel,
    MountStandardDeviceContract,
    MountRootMissing,
    MountTmpMissing,
    MountProcSysMissing,
    MountCgroupMissing,
    TmpfsContract,
    GeneratedFileIdentity,
    MaskedDeviceIdentity,
    ProcessStability,
    InspectSecond,
    IdentityStability,
    Timeout,
}

impl ObservationStage {
    #[cfg(feature="kvm-readonly-observer")]
    fn code(self) -> &'static str {
        match self {
            Self::InspectFirst => "inspect_first",
            Self::ProcessStatBefore => "process_stat_before",
            Self::ProcessUid => "process_uid",
            Self::ProcessMountinfo => "process_mountinfo",
            Self::MountinfoMalformed => "mountinfo_malformed",
            Self::MountTargetAmbiguous => "mount_target_ambiguous",
            Self::MountAccessAmbiguous => "mount_access_ambiguous",
            Self::MountRootWritable => "mount_root_writable",
            Self::MountTmpfsFlags => "mount_tmpfs_flags",
            Self::MountProcSys => "mount_proc_sys",
            Self::MountCgroup => "mount_cgroup",
            Self::MountUnexpectedWritable => "mount_unexpected_writable",
            Self::MountUnexpectedWritableKernel => "mount_unexpected_writable_kernel",
            Self::MountStandardDeviceContract => "mount_standard_device_contract",
            Self::MountRootMissing => "mount_root_missing",
            Self::MountTmpMissing => "mount_tmp_missing",
            Self::MountProcSysMissing => "mount_proc_sys_missing",
            Self::MountCgroupMissing => "mount_cgroup_missing",
            Self::TmpfsContract => "tmpfs_contract",
            Self::GeneratedFileIdentity => "generated_file_identity",
            Self::MaskedDeviceIdentity => "masked_device_identity",
            Self::ProcessStability => "process_stability",
            Self::InspectSecond => "inspect_second",
            Self::IdentityStability => "identity_stability",
            Self::Timeout => "timeout",
        }
    }
}

type ObservationResult<T> = std::result::Result<T, ObservationStage>;

fn at<T,E>(result: std::result::Result<T,E>, stage: ObservationStage) -> ObservationResult<T> {
    result.map_err(|_| stage)
}

fn process_observation(identity: &Identity) -> ObservationResult<u64> {
    use ObservationStage as Stage;
    let proc = PathBuf::from(format!("/proc/{}", identity.pid));
    let before = at(start_time(identity.pid, &at(read_proc(&proc.join("stat")), Stage::ProcessStatBefore)?), Stage::ProcessStatBefore)?;
    #[cfg(not(feature="kvm-cyberchef-readonly-observer"))]
    at(uid_101(&at(read_proc(&proc.join("status")), Stage::ProcessUid)?), Stage::ProcessUid)?;
    #[cfg(feature="kvm-cyberchef-readonly-observer")]
    at(cyberchef_security(&at(read_proc(&proc.join("status")), Stage::ProcessUid)?), Stage::ProcessUid)?;
    #[cfg(feature="kvm-cyberchef-readonly-observer")]
    let cgroup = at(cyberchef_pids(&proc), Stage::ProcessMountinfo)?;
    let mounts = at(read_proc(&proc.join("mountinfo")), Stage::ProcessMountinfo)?;
    let extras = mount_contract(&mounts)?;
    let root = proc.join("root");
    at(tmp_contract(&root.join("tmp")), Stage::TmpfsContract)?;
    #[cfg(feature="kvm-cyberchef-readonly-observer")]
    at(root_readonly(&root), Stage::MountRootWritable)?;
    // Generated runtime files must really be regular files, never a writable
    // directory mounted over image data. Paths are fixed by the allowlist.
    for path in extras.generated_files {
        if !at(std::fs::symlink_metadata(root.join(path.trim_start_matches('/'))), Stage::GeneratedFileIdentity)?.is_file() {
            return Err(Stage::GeneratedFileIdentity);
        }
    }
    for device in &extras.standard_devices {
        verify_bound_device(&root,*device)?;
    }
    let null = at(std::fs::symlink_metadata(root.join("dev/null")), Stage::MaskedDeviceIdentity)?;
    if !null.file_type().is_char_device() || null.rdev() != libc::makedev(1, 3) {
        return Err(Stage::MaskedDeviceIdentity);
    }
    for path in extras.masked_devices {
        let object = at(std::fs::symlink_metadata(root.join(path.trim_start_matches('/'))), Stage::MaskedDeviceIdentity)?;
        if !object.file_type().is_char_device() || object.rdev() != null.rdev() {
            return Err(Stage::MaskedDeviceIdentity);
        }
    }
    #[cfg(feature="kvm-cyberchef-readonly-observer")]
    {
        at(cyberchef_security(&at(read_proc(&proc.join("status")), Stage::ProcessStability)?), Stage::ProcessStability)?;
        if at(cyberchef_pids(&proc), Stage::ProcessStability)? != cgroup {
            return Err(Stage::ProcessStability);
        }
    }
    for device in &extras.standard_devices {
        verify_bound_device(&root,*device)?;
    }
    if at(read_proc(&proc.join("mountinfo")), Stage::ProcessStability)? != mounts ||
        at(start_time(identity.pid, &at(read_proc(&proc.join("stat")), Stage::ProcessStability)?), Stage::ProcessStability)? != before {
        return Err(Stage::ProcessStability);
    }
    Ok(before)
}

async fn verified() -> ObservationResult<()> {
    use ObservationStage as Stage;
    let first = at(inspect().await, Stage::InspectFirst)?;
    let ticks = process_observation(&first)?;
    let second = at(inspect().await, Stage::InspectSecond)?;
    if first != second || ticks != at(start_time(second.pid, &at(read_proc(&PathBuf::from(
        format!("/proc/{}/stat", second.pid))), Stage::IdentityStability)?), Stage::IdentityStability)? {
        return Err(Stage::IdentityStability);
    }
    Ok(())
}

fn observation_failure(stage: ObservationStage) -> Response {
    #[cfg(feature="kvm-readonly-observer")]
    {
        (StatusCode::SERVICE_UNAVAILABLE, Json(serde_json::json!({
            "error": "readonly fixture observation not verified", "category": stage.code()
        }))).into_response()
    }
    #[cfg(feature="kvm-cyberchef-readonly-observer")]
    {
        let _ = stage;
        err_resp(StatusCode::SERVICE_UNAVAILABLE, "readonly fixture observation not verified".into())
    }
}

pub(super) async fn observe(headers: HeaderMap, State(state): State<AppState>) -> Response {
    if let Err(response) = check_auth(&headers, &state) { return response; }
    let Ok(_guard) = state.mutation_lock.try_lock() else {
        return err_resp(StatusCode::CONFLICT, "guest operation busy".into());
    };
    match tokio::time::timeout(std::time::Duration::from_secs(8), verified()).await {
        Ok(Ok(())) => (),
        Ok(Err(stage)) => return observation_failure(stage),
        Err(_) => return observation_failure(ObservationStage::Timeout),
    }
    #[cfg(feature="kvm-cyberchef-readonly-observer")]
    { Json(serde_json::json!({"verified":true,"root_readonly":true,
        "tmpfs_rw_nosuid_nodev_noexec":true,"tmpfs_bytes":TMP_BYTES,
        "tmpfs_mode":"1777","no_unapproved_writable_mounts":true,"uid_gid_101":true,
        "zero_capabilities":true,"no_new_privileges":true,"seccomp_filter":true,
        "cgroup_readonly":true,"pids_limit":512,"write_probe_performed":false})).into_response() }
    #[cfg(not(feature="kvm-cyberchef-readonly-observer"))]
    Json(serde_json::json!({"verified":true,"root_readonly":true,
        "tmpfs_rw_nosuid_nodev_noexec":true,"tmpfs_bytes":TMP_BYTES,
        "tmpfs_mode":"1777","no_unapproved_writable_mounts":true,"uid101":true,
        "write_probe_performed":false})).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    const ROOT: &str = "1 0 0:1 / / ro - ext4 root rw\n";
    const TMP: &str = "2 1 0:2 / /tmp rw,nosuid,nodev,noexec - tmpfs tmpfs rw,size=16384k\n";
    const KERNEL: &str = "8 1 0:7 /sys /proc/sys ro - proc proc rw\n9 1 0:8 / /sys/fs/cgroup ro - cgroup2 cgroup rw\n";
    #[cfg(feature="kvm-readonly-observer")]
    #[tokio::test]
    async fn diagnostic_shape_is_fixed_and_never_returns_raw_error() {
        use ObservationStage as Stage;
        for (stage, expected) in [(Stage::InspectFirst,"inspect_first"),(Stage::ProcessStatBefore,"process_stat_before"),
            (Stage::ProcessUid,"process_uid"),(Stage::ProcessMountinfo,"process_mountinfo"),
            (Stage::MountinfoMalformed,"mountinfo_malformed"),(Stage::MountTargetAmbiguous,"mount_target_ambiguous"),
            (Stage::MountAccessAmbiguous,"mount_access_ambiguous"),(Stage::MountRootWritable,"mount_root_writable"),
            (Stage::MountTmpfsFlags,"mount_tmpfs_flags"),(Stage::MountProcSys,"mount_proc_sys"),
            (Stage::MountCgroup,"mount_cgroup"),(Stage::MountUnexpectedWritable,"mount_unexpected_writable"),
            (Stage::MountUnexpectedWritableKernel,"mount_unexpected_writable_kernel"),
            (Stage::MountStandardDeviceContract,"mount_standard_device_contract"),
            (Stage::MountRootMissing,"mount_root_missing"),(Stage::MountTmpMissing,"mount_tmp_missing"),
            (Stage::MountProcSysMissing,"mount_proc_sys_missing"),(Stage::MountCgroupMissing,"mount_cgroup_missing"),
            (Stage::TmpfsContract,"tmpfs_contract"),(Stage::GeneratedFileIdentity,"generated_file_identity"),
            (Stage::MaskedDeviceIdentity,"masked_device_identity"),(Stage::ProcessStability,"process_stability"),
            (Stage::InspectSecond,"inspect_second"),(Stage::IdentityStability,"identity_stability"),(Stage::Timeout,"timeout")] {
            let result: ObservationResult<()> = at(Err(anyhow::anyhow!("private path, token and proc text")), stage);
            let response = observation_failure(result.unwrap_err());
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            let bytes = axum::body::to_bytes(response.into_body(), 4096).await.unwrap();
            assert_eq!(serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(), serde_json::json!({
                "error":"readonly fixture observation not verified","category":expected
            }));
        }
    }

    #[test]
    fn exact_crun_standard_device_bindings_only() {
        use ObservationStage as Stage;
        let good=format!("{ROOT}{TMP}{KERNEL}");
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
            assert_eq!(mount_contract(&text).unwrap_err(),Stage::MountStandardDeviceContract);
        }
        for path in ["/dev/sda","/dev/net/tun","/dev/null/child","/dev/kvm","/proc/acpi","/sys/kernel"] {
            let text=format!("{good}20 1 0:9 /other {path} rw,nosuid,noexec - devtmpfs none rw\n");
            assert_eq!(mount_contract(&text).unwrap_err(),Stage::MountUnexpectedWritableKernel);
        }
        let duplicate=format!("{mounted}30 1 0:9 /null /dev/null rw,nosuid,noexec - devtmpfs none rw\n");
        assert_eq!(mount_contract(&duplicate).unwrap_err(),Stage::MountTargetAmbiguous);
        assert!(mount_contract(&mounted.replace(" - devtmpfs ", " - tmpfs ")).is_ok());
    }
    #[test]
    fn mount_diagnostic_families_still_deny_every_failed_contract() {
        use ObservationStage as Stage;
        let good = format!("{ROOT}{TMP}{KERNEL}");
        let proc = "8 1 0:7 /sys /proc/sys ro - proc proc rw\n";
        let cgroup = "9 1 0:8 / /sys/fs/cgroup ro - cgroup2 cgroup rw\n";
        let cases = [
            (format!("{good}malformed\n"), Stage::MountinfoMalformed),
            (format!("{good}{TMP}"), Stage::MountTargetAmbiguous),
            (good.replace(" / ro -", " / ro,rw -"), Stage::MountAccessAmbiguous),
            (good.replace(" / ro -", " / rw -"), Stage::MountRootWritable),
            (good.replace("noexec", "exec"), Stage::MountTmpfsFlags),
            (good.replace("/proc/sys ro", "/proc/sys rw"), Stage::MountProcSys),
            (good.replace("/sys/fs/cgroup ro", "/sys/fs/cgroup rw"), Stage::MountCgroup),
            (format!("{good}3 1 0:1 /data /app/private rw - ext4 root rw\n"), Stage::MountUnexpectedWritable),
            (format!("{good}3 1 0:1 /x /proc/private rw - tmpfs root rw\n"), Stage::MountUnexpectedWritableKernel),
            (good.replace(ROOT, ""), Stage::MountRootMissing),
            (good.replace(TMP, ""), Stage::MountTmpMissing),
            (good.replace(proc, ""), Stage::MountProcSysMissing),
            (good.replace(cgroup, ""), Stage::MountCgroupMissing),
        ];
        for (text, category) in cases {
            assert_eq!(mount_contract(&text).unwrap_err(), category);
        }
        assert!(mount_contract(&good).is_ok());
    }
    #[test]
    fn actual_mount_contract_rejects_writable_or_duplicate_image_paths() {
        assert!(mount_contract(&format!("{ROOT}{TMP}{KERNEL}")).is_ok());
        let host = "3 1 0:1 /hosts /etc/hosts rw - ext4 root rw\n";
        let result = mount_contract(&format!("{ROOT}{TMP}{KERNEL}{host}")).unwrap();
        assert_eq!(result.generated_files, ["/etc/hosts"]);
        for extra in ["3 1 0:1 /data /app/data rw - ext4 root rw\n",
            "3 1 0:1 /tmp /tmp rw - tmpfs tmpfs rw\n",
            "3 1 0:1 / / rw - ext4 root rw\n",
            "3 1 0:1 /sys /proc/sys rw - proc proc rw\n",
            "3 1 0:1 / /tmp/key rw - tmpfs tmpfs rw\n"] {
            assert!(mount_contract(&format!("{ROOT}{TMP}{KERNEL}{extra}")).is_err());
        }
        assert!(mount_contract(&format!("{ROOT}{KERNEL}{}", TMP.replace("noexec", "exec"))).is_err());
        assert!(mount_contract(TMP).is_err());
        assert!(mount_contract(ROOT).is_err());
    }
    #[cfg(feature="kvm-cyberchef-readonly-observer")]
    #[test]
    fn cyberchef_exact_security_and_cgroup_reject_unknown() {
        let status="Uid: 101 101 101 101\nGid: 101 101 101 101\nCapInh: 0\nCapPrm: 0\nCapEff: 0\nCapBnd: 0\nCapAmb: 0\nNoNewPrivs: 1\nSeccomp: 2\nSeccomp_filters: 1\n";
        assert!(cyberchef_security(status).is_ok());
        for (old,new) in [("Gid: 101","Gid: 0"),("CapEff: 0","CapEff: 1"),("CapBnd: 0","CapBnd: 1"),
            ("NoNewPrivs: 1","NoNewPrivs: 0"),("Seccomp: 2","Seccomp: 0"),("Seccomp_filters: 1","Seccomp_filters: 0")]{
            assert!(cyberchef_security(&status.replace(old,new)).is_err());
        }
        assert!(cyberchef_security(&format!("{status}Gid: 0\n")).is_err());
        assert_eq!(cgroup_path("0::/libpod/a.scope\n").unwrap(),Path::new("/sys/fs/cgroup/libpod/a.scope"));
        for invalid in ["0::/\n","0::/x/..\n","0::/x//b\n","0::/x/./b\n","1:pids:/x\n","0::/x\n0::/y\n","0::/x"]{
            assert!(cgroup_path(invalid).is_err());
        }
    }

    #[test]
    fn process_start_identity_matches_field_22() {
        let mut fields = vec!["S"; 20];
        fields[19] = "12345";
        let line = format!("42 (name with ) parens) {}\n", fields.join(" "));
        assert_eq!(start_time(42, &line).unwrap(), 12345);
        assert!(start_time(41, &line).is_err());
        assert!(start_time(42, "42 (name) Z 0\n").is_err());
    }
    #[test]
    fn exact_inspected_identity_and_profile_metadata() {
        let identity = serde_json::json!({"id":"a".repeat(64),"name":NAME,
            "digest":PROFILE.spec().image.rsplit_once('@').unwrap().1,"image_id":PROFILE.spec().config_digest,"pid":42,"running":true,"readonly":true,
            "user":INSPECT_USER,"label":PROFILE.spec().name,"mounts":[{"Type":"tmpfs","Destination":"/tmp"}]});
        assert!(valid_identity(&serde_json::from_value(identity.clone()).unwrap()).is_ok());
        for (field, bad) in [("digest", serde_json::json!("sha256:wrong")),
            ("image_id", serde_json::json!("wrong")), ("pid",serde_json::json!(1)),
            ("label",serde_json::Value::Null), ("readonly",serde_json::json!(false)),
            ("mounts",serde_json::json!([{"Type":"volume","Destination":"/data"}]))] {
            let mut candidate = identity.clone();
            candidate[field] = bad;
            assert!(valid_identity(&serde_json::from_value(candidate).unwrap()).is_err());
        }
        assert!(uid_101("Name: nginx\nUid:\t101\t101\t101\t101\n").is_ok());
        assert!(uid_101("Uid:\t101\t0\t101\t101\n").is_err());
        assert!(uid_101("Name: nginx\n").is_err());
    }
}

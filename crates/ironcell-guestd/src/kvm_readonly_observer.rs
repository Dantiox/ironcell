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

pub(super) const NAME: &str = "readonly-demo";
pub(super) const LABEL_ARG: &str = "--label=io.ironcell.kvm.readonly=nginx_readonly_v1";
const MANIFEST: &str = "sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8";
const CONFIG: &str = "005e8888e201134b2cc14026d226638eb1ff8e3f011360b3cdd707c4c66cf4f1";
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
    ensure!(identity.name == NAME && identity.id.len() == 64
        && identity.id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && identity.digest == MANIFEST
        && identity.image_id.strip_prefix("sha256:").unwrap_or(&identity.image_id) == CONFIG
        && identity.pid > 1 && identity.pid <= i32::MAX as u32 && identity.running
        && identity.readonly && identity.user == "101"
        && identity.label.as_deref() == Some("nginx_readonly_v1"), "candidate identity not verified");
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
    const FORMAT: &str = r#"{"id":{{json .ID}},"name":{{json .Name}},"digest":{{json .ImageDigest}},"image_id":{{json .Image}},"pid":{{.State.Pid}},"running":{{json .State.Running}},"readonly":{{json .HostConfig.ReadonlyRootfs}},"user":{{json .Config.User}},"label":{{json (index .Config.Labels "io.ironcell.kvm.readonly")}},"mounts":[{{range $i, $m := .Mounts}}{{if $i}},{{end}}{"Type":{{json $m.Type}},"Destination":{{json $m.Destination}}}{{end}}]}"#;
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

fn uid_101(text: &str) -> Result<()> {
    let fields: Vec<_> = text.lines().filter_map(|s| s.strip_prefix("Uid:")).collect();
    ensure!(fields.len() == 1 && fields[0].split_whitespace().eq(["101", "101", "101", "101"]),
        "observed uid is not 101 in guest namespace");
    Ok(())
}

#[derive(Debug, Default)]
struct WritableExceptions {
    generated_files: Vec<String>,
    masked_devices: Vec<String>,
}

fn mount_contract(text: &str) -> Result<WritableExceptions> {
    let mut targets = BTreeSet::new();
    let mut root = false;
    let mut tmp = false;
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
            "/tmp" => {
                ensure!(kind == "tmpfs" && rw == 1
                    && ["nosuid", "nodev", "noexec"].iter().all(|flag| opts.contains(flag))
                    && !["suid", "dev", "exec"].iter().any(|flag| opts.contains(flag)),
                    "tmpfs flags mismatch");
                tmp = true;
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
                _ => anyhow::bail!("unexpected writable mount"),
            },
        }
    }
    ensure!(root && tmp && proc_sys && cgroup, "root/tmp/kernel mount observation incomplete");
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

fn process_observation(identity: &Identity) -> Result<u64> {
    let proc = PathBuf::from(format!("/proc/{}", identity.pid));
    let before = start_time(identity.pid, &read_proc(&proc.join("stat"))?)?;
    uid_101(&read_proc(&proc.join("status"))?)?;
    let mounts = read_proc(&proc.join("mountinfo"))?;
    let extras = mount_contract(&mounts)?;
    let root = proc.join("root");
    tmp_contract(&root.join("tmp"))?;
    // Generated runtime files must really be regular files, never a writable
    // directory mounted over image data. Paths are fixed by the allowlist.
    for path in extras.generated_files {
        ensure!(std::fs::symlink_metadata(root.join(path.trim_start_matches('/')))?.is_file(),
            "generated runtime mount is not a regular file");
    }
    let null = std::fs::symlink_metadata(root.join("dev/null"))?;
    ensure!(null.file_type().is_char_device() && null.rdev() == libc::makedev(1, 3),
        "null device identity mismatch");
    for path in extras.masked_devices {
        let object = std::fs::symlink_metadata(root.join(path.trim_start_matches('/')))?;
        ensure!(object.file_type().is_char_device() && object.rdev() == null.rdev(),
            "unexpected writable pseudo mount");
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

pub(super) async fn observe(headers: HeaderMap, State(state): State<AppState>) -> Response {
    if let Err(response) = check_auth(&headers, &state) { return response; }
    let Ok(_guard) = state.mutation_lock.try_lock() else {
        return err_resp(StatusCode::CONFLICT, "guest operation busy".into());
    };
    if !matches!(tokio::time::timeout(std::time::Duration::from_secs(8), verified()).await, Ok(Ok(()))) {
        return err_resp(StatusCode::SERVICE_UNAVAILABLE, "readonly fixture observation not verified".into());
    }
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
            "digest":MANIFEST,"image_id":CONFIG,"pid":42,"running":true,"readonly":true,
            "user":"101","label":"nginx_readonly_v1","mounts":[{"Type":"tmpfs","Destination":"/tmp"}]});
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

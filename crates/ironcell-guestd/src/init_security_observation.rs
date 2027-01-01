// SPDX-License-Identifier: AGPL-3.0-only
//! Read-only point-in-time facts about the selected ordinary Podman init
//! process, not all descendants, the original request, or vendor BPF identity.
use super::{check_auth, err_resp, AppState};
use anyhow::{ensure, Context, Result};
use axum::{
    extract::{Path as ExtractPath, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use ironcell_core::security_observation::{
    ConfiguredNumericIdentity, InitSecurityObservation, INIT_SECURITY_OBSERVATION_CAPABILITY,
};
use serde::Deserialize;
use std::{
    ffi::CString,
    fs::File,
    io::Read,
    os::fd::{AsRawFd, FromRawFd},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    process::Stdio,
    time::Duration,
};
use tokio::{io::AsyncReadExt, process::Command};

const INSPECT_LIMIT: usize = 8192;
const PROC_LIMIT: usize = 65536;
const DEADLINE: Duration = Duration::from_secs(6);
const FORMAT: &str = r#"{"id":{{json .ID}},"name":{{json .Name}},"pid":{{.State.Pid}},"running":{{json .State.Running}},"status":{{json .State.Status}},"user":{{json .Config.User}}}"#;

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Identity {
    id: String,
    name: String,
    pid: u32,
    running: bool,
    status: String,
    user: String,
}
fn parse_identity(bytes: &[u8], name: &str) -> Result<Identity> {
    ensure!(bytes.len() <= INSPECT_LIMIT, "inspect bound");
    let i: Identity = serde_json::from_slice(bytes)?;
    ensure!(
        i.name == name
            && i.id.len() == 64
            && i.id
                .bytes()
                .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
            && i.pid > 1
            && i.pid <= i32::MAX as u32
            && i.running
            && i.status == "running"
            && i.user.len() <= 128
            && i.user.bytes().all(|b| b.is_ascii_graphic()),
        "identity unavailable"
    );
    Ok(i)
}

async fn read_child(
    child: &mut tokio::process::Child,
    deadline: Duration,
    limit: usize,
) -> Result<Vec<u8>> {
    let result = tokio::time::timeout(deadline, async {
        let mut bytes = Vec::new();
        child
            .stdout
            .take()
            .context("missing output")?
            .take((limit + 1) as u64)
            .read_to_end(&mut bytes)
            .await?;
        ensure!(
            bytes.len() <= limit && child.wait().await?.success(),
            "inspect unavailable"
        );
        Ok(bytes)
    })
    .await;
    if matches!(result, Ok(Ok(_))) {
        return result.context("inspect timed out")?;
    }
    // Only the exact owned Child is signalled; no PID lookup, process group,
    // shell, or detached task. Cancellation still has kill_on_drop below.
    let _ = child.start_kill();
    let _ = tokio::time::timeout(Duration::from_millis(100), child.wait()).await;
    result.context("inspect timed out")?
}
async fn bounded(mut command: Command, deadline: Duration, limit: usize) -> Result<Vec<u8>> {
    let mut child = command
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    read_child(&mut child, deadline, limit).await
}

async fn inspect(name: &str) -> Result<Identity> {
    ironcell_core::validate_container_name(name)?;
    let mut command = Command::new("podman");
    command.args([
        "--remote=false",
        "container",
        "inspect",
        "--format",
        FORMAT,
        name,
    ]);
    parse_identity(
        &bounded(command, Duration::from_secs(2), INSPECT_LIMIT).await?,
        name,
    )
}

// Open only fixed directory roots and kernel-selected components, never
// follow symbolic links or use workload-supplied path strings.
fn directory(path: &Path) -> Result<File> {
    Ok(std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?)
}
fn verify_filesystem(file: &File, expected: libc::c_long) -> Result<()> {
    let mut result = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: live descriptor and writable statfs buffer.
    ensure!(
        unsafe { libc::fstatfs(file.as_raw_fd(), result.as_mut_ptr()) } == 0,
        "kernel filesystem unavailable"
    );
    // SAFETY: successful fstatfs initialized the structure.
    ensure!(
        unsafe { result.assume_init() }.f_type == expected,
        "wrong kernel filesystem"
    );
    Ok(())
}
fn relative(parent: &File, component: &str, flags: i32) -> Result<File> {
    ensure!(
        !component.is_empty() && !matches!(component, "." | "..") && !component.contains('/'),
        "invalid kernel component"
    );
    let component = CString::new(component)?;
    // SAFETY: NUL terminated single component, live parent fd; successful
    // openat returns an owned descriptor.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            component.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}
fn kernel_read(parent: &File, name: &str, limit: usize) -> Result<String> {
    let file = relative(parent, name, libc::O_RDONLY | libc::O_NONBLOCK)?;
    let mut bytes = Vec::new();
    file.take((limit + 1) as u64).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= limit && bytes.last() == Some(&b'\n'),
        "kernel observation bound"
    );
    Ok(String::from_utf8(bytes)?)
}
fn start_ticks(pid: u32, value: &str) -> Result<u64> {
    ensure!(value.starts_with(&format!("{pid} (")), "pid mismatch");
    let mut parts = value[value.rfind(')').context("bad process stat")? + 1..].split_whitespace();
    ensure!(
        matches!(parts.next(), Some("R" | "S" | "D" | "I")),
        "process not live"
    );
    let ticks = parts
        .nth(18)
        .context("missing start ticks")?
        .parse::<u64>()?;
    ensure!(ticks > 0, "invalid ticks");
    Ok(ticks)
}
fn field<'a>(value: &'a str, key: &str) -> Result<&'a str> {
    let mut rows = value.lines().filter_map(|line| line.strip_prefix(key));
    let found = rows.next().context("missing kernel field")?.trim();
    ensure!(rows.next().is_none(), "duplicate kernel field");
    Ok(found)
}
fn decimal(value: &str) -> Result<u32> {
    ensure!(
        !value.is_empty()
            && (value == "0" || !value.starts_with('0'))
            && value.bytes().all(|b| b.is_ascii_digit()),
        "invalid number"
    );
    Ok(value.parse()?)
}
fn ids(value: &str) -> Result<[u32; 4]> {
    value
        .split_whitespace()
        .map(decimal)
        .collect::<Result<Vec<_>>>()?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid credential count"))
}
#[derive(Debug, PartialEq, Eq)]
struct KernelStatus {
    uids: [u32; 4],
    gids: [u32; 4],
    groups: Vec<u32>,
    caps: [u64; 5],
    nnp: bool,
    seccomp: u32,
    filters: u32,
}
fn status(value: &str) -> Result<KernelStatus> {
    let uids = ids(field(value, "Uid:")?)?;
    let gids = ids(field(value, "Gid:")?)?;
    let groups = field(value, "Groups:")?
        .split_whitespace()
        .map(decimal)
        .collect::<Result<Vec<_>>>()?;
    let mut caps = [0; 5];
    for (index, key) in ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"]
        .iter()
        .enumerate()
    {
        let mask = field(value, key)?;
        ensure!(
            mask.len() == 16
                && mask
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "invalid capability mask"
        );
        caps[index] = u64::from_str_radix(mask, 16)?;
    }
    let nnp = match field(value, "NoNewPrivs:")? {
        "0" => false,
        "1" => true,
        _ => anyhow::bail!("invalid privilege flag"),
    };
    let seccomp = decimal(field(value, "Seccomp:")?)?;
    let filters = decimal(field(value, "Seccomp_filters:")?)?;
    ensure!(
        matches!((seccomp, filters), (0 | 1, 0) | (2, 1..=u32::MAX)),
        "invalid seccomp state"
    );
    Ok(KernelStatus {
        uids,
        gids,
        groups,
        caps,
        nnp,
        seccomp,
        filters,
    })
}
fn cgroup_components(value: &str) -> Result<Vec<String>> {
    let path = value
        .strip_suffix('\n')
        .and_then(|v| v.strip_prefix("0::/"))
        .context("not unified cgroup")?;
    ensure!(!path.is_empty() && path.len() <= 1024, "invalid cgroup");
    let parts = path.split('/').map(str::to_owned).collect::<Vec<_>>();
    ensure!(
        parts.len() <= 32
            && parts.iter().all(|p| !p.is_empty()
                && p != "."
                && p != ".."
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))),
        "invalid cgroup"
    );
    Ok(parts)
}
// Podman v6.2.1 ordinary cgroupfs, rootful no pod/explicit parent:
// libpod/container.go:31, runtime_ctr.go:389-415 and
// container_internal_linux.go:372-375. Never match a prefix or descendant.
fn exact_cgroup_owner(components: &[String], id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
        && components.len() == 2
        && components[0] == "libpod_parent"
        && components[1] == format!("libpod-{id}")
}
fn exact_pid_membership(value: &str, pid: u32) -> Result<()> {
    ensure!(
        value.len() <= PROC_LIMIT && value.ends_with('\n'),
        "invalid cgroup membership"
    );
    let mut count = 0;
    for line in value.lines() {
        let member = decimal(line)?;
        ensure!(
            member > 0 && member <= i32::MAX as u32,
            "invalid cgroup member"
        );
        if member == pid {
            count += 1;
        }
    }
    ensure!(count == 1, "selected process is not an exact cgroup member");
    Ok(())
}
fn pids_value(value: &str) -> Result<Option<u64>> {
    let value = value.strip_suffix('\n').context("invalid pids limit")?;
    if value == "max" {
        return Ok(None);
    }
    ensure!(
        !value.is_empty()
            && (value == "0" || !value.starts_with('0'))
            && value.bytes().all(|b| b.is_ascii_digit()),
        "invalid pids limit"
    );
    Ok(Some(value.parse()?))
}
#[derive(Debug, PartialEq, Eq)]
struct Cgroup {
    components: Vec<String>,
    dev: u64,
    inode: u64,
    pids: Option<u64>,
}
fn cgroup(proc: &File, identity: &Identity) -> Result<Cgroup> {
    let components = cgroup_components(&kernel_read(proc, "cgroup", 4096)?)?;
    ensure!(
        exact_cgroup_owner(&components, &identity.id),
        "cgroup owner unverified"
    );
    let mut current = directory(Path::new("/sys/fs/cgroup"))?;
    verify_filesystem(&current, libc::CGROUP2_SUPER_MAGIC)?;
    for component in &components {
        current = relative(&current, component, libc::O_RDONLY | libc::O_DIRECTORY)?;
    }
    verify_filesystem(&current, libc::CGROUP2_SUPER_MAGIC)?;
    let metadata = current.metadata()?;
    let pids = pids_value(&kernel_read(&current, "pids.max", 64)?)?;
    exact_pid_membership(
        &kernel_read(&current, "cgroup.procs", PROC_LIMIT)?,
        identity.pid,
    )?;
    Ok(Cgroup {
        components,
        dev: metadata.dev(),
        inode: metadata.ino(),
        pids,
    })
}
fn numeric_config(user: &str) -> Option<(u32, u32)> {
    let (uid, gid) = user.split_once(':')?;
    let uid = decimal(uid).ok()?;
    let gid = decimal(gid).ok()?;
    if uid == u32::MAX || gid == u32::MAX {
        return None;
    }
    Some((uid, gid))
}
fn receipt(i: &Identity, s: &KernelStatus, c: &Cgroup) -> InitSecurityObservation {
    let configured_numeric_identity = match numeric_config(&i.user) {
        Some((uid, gid)) if s.uids == [uid; 4] && s.gids == [gid; 4] => {
            ConfiguredNumericIdentity::Matches
        }
        Some(_) => ConfiguredNumericIdentity::Differs,
        None => ConfiguredNumericIdentity::NotNumeric,
    };
    InitSecurityObservation {
        version: INIT_SECURITY_OBSERVATION_CAPABILITY,
        configured_numeric_identity,
        guest_uid_nonzero: s.uids.iter().all(|u| *u != 0),
        guest_gid_nonzero: s.gids.iter().all(|g| *g != 0),
        root_supplementary_group: s.groups.contains(&0),
        all_capability_sets_zero: s.caps.iter().all(|m| *m == 0),
        no_new_privileges: s.nnp,
        seccomp_filter: s.seccomp == 2 && s.filters > 0,
        pids_limit_512: c.pids == Some(512),
    }
}
#[derive(Debug, PartialEq, Eq)]
struct Sample {
    // All values stay private. Comparing full typed facts catches credential
    // drift even if the redacted boolean summary would be unchanged.
    ticks: u64,
    status: KernelStatus,
    group: Cgroup,
}
fn sample(proc: &File, identity: &Identity) -> Result<Sample> {
    let pid = identity.pid;
    let ticks = start_ticks(pid, &kernel_read(proc, "stat", PROC_LIMIT)?)?;
    let status = status(&kernel_read(proc, "status", PROC_LIMIT)?)?;
    let group = cgroup(proc, identity)?;
    ensure!(
        ticks == start_ticks(pid, &kernel_read(proc, "stat", PROC_LIMIT)?)?,
        "process changed"
    );
    Ok(Sample {
        ticks,
        status,
        group,
    })
}
fn stable_receipt(
    first: &Identity,
    before: &Sample,
    second: &Identity,
    after: &Sample,
) -> Result<InitSecurityObservation> {
    ensure!(
        first == second
            && before == after
            && exact_cgroup_owner(&before.group.components, &first.id)
            && exact_cgroup_owner(&after.group.components, &second.id),
        "container or process changed"
    );
    Ok(receipt(first, &before.status, &before.group))
}
async fn observe_live(name: &str) -> Result<InitSecurityObservation> {
    let first = inspect(name).await?;
    let proc = directory(Path::new("/proc").join(first.pid.to_string()).as_path())?;
    verify_filesystem(&proc, libc::PROC_SUPER_MAGIC)?;
    let before = sample(&proc, &first)?;
    let second = inspect(name).await?;
    ensure!(first == second, "container changed");
    let after = sample(&proc, &second)?;
    stable_receipt(&first, &before, &second, &after)
}

// Dormant Memos fixture: caller independently checks complete exact full-ID
// inspect before and after this pinned procfd observation; ordinary name-based
// observation remains byte-for-byte unchanged.
#[cfg(feature="kvm-memos-object-binding")]
pub(super) struct MemosFixtureSample {
    identity: Identity,
    proc: File,
    before: Sample,
}

#[cfg(feature="kvm-memos-object-binding")]
pub(super) fn memos_fixture_begin(id:&str,pid:u32)->Result<MemosFixtureSample>{
    ensure!(id.len()==64 && id.bytes().all(|b| b.is_ascii_digit()||(b'a'..=b'f').contains(&b))
        && id.bytes().any(|b|b!=b'0') && pid>1 && pid<=i32::MAX as u32,"fixture identity mismatch");
    let identity=Identity{id:id.to_owned(),name:"memos-binding-fixture".into(),pid,running:true,
        status:"running".into(),user:"10001:10001".into()};
    let proc=directory(Path::new("/proc").join(pid.to_string()).as_path())?;
    verify_filesystem(&proc,libc::PROC_SUPER_MAGIC)?;
    let before=sample(&proc,&identity)?;
    Ok(MemosFixtureSample{identity,proc,before})
}

#[cfg(feature="kvm-memos-object-binding")]
impl MemosFixtureSample {
    pub(super) fn finish(self,id:&str,pid:u32)->Result<()> {
        ensure!(self.identity.id==id && self.identity.pid==pid,"fixture identity changed");
        let after=sample(&self.proc,&self.identity)?;
        let observed=stable_receipt(&self.identity,&self.before,&self.identity,&after)?;
        ensure!(observed.configured_numeric_identity==ConfiguredNumericIdentity::Matches
            && observed.guest_uid_nonzero && observed.guest_gid_nonzero && !observed.root_supplementary_group
            && observed.all_capability_sets_zero && observed.no_new_privileges
            && observed.seccomp_filter && observed.pids_limit_512,"fixture selected init facts mismatch");
        Ok(())
    }
}

fn response(r: Response) -> Response {
    let mut r = r;
    r.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    r
}
pub(super) async fn observe(
    headers: HeaderMap,
    State(state): State<AppState>,
    ExtractPath(name): ExtractPath<String>,
) -> Response {
    if let Err(r) = check_auth(&headers, &state) {
        return response(r);
    }
    if ironcell_core::validate_container_name(&name).is_err() {
        return response(err_resp(
            StatusCode::BAD_REQUEST,
            "invalid security observation target".into(),
        ));
    }
    let Ok(_guard) = state.mutation_lock.try_lock() else {
        return response(err_resp(
            StatusCode::CONFLICT,
            "guest operation busy".into(),
        ));
    };
    match tokio::time::timeout(DEADLINE, observe_live(&name)).await {
        Ok(Ok(value)) => response(Json(value).into_response()),
        _ => response(err_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            "init security observation unavailable".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const SECURE:&str="Uid:\t101\t101\t101\t101\nGid:\t102\t102\t102\t102\nGroups:\t102 103\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n";
    fn identity_value() -> serde_json::Value {
        serde_json::json!({"id":"a".repeat(64),"name":"demo","pid":88,"running":true,"status":"running","user":"101:102"})
    }
    fn identity() -> Identity {
        parse_identity(&serde_json::to_vec(&identity_value()).unwrap(), "demo").unwrap()
    }
    fn group(pids: Option<u64>) -> Cgroup {
        Cgroup {
            components: vec!["libpod_parent".into(), format!("libpod-{}", "a".repeat(64))],
            dev: 1,
            inode: 2,
            pids,
        }
    }
    #[test]
    fn exact_inspect_rejects_malformed_and_wrong_identity() {
        assert_eq!(identity().pid, 88);
        for (key, value) in [
            ("id", serde_json::json!("short")),
            ("name", serde_json::json!("other")),
            ("pid", serde_json::json!(1)),
            ("running", serde_json::json!(false)),
            ("status", serde_json::json!("exited")),
            ("user", serde_json::json!("bad\nvalue")),
            ("env", serde_json::json!(["SECRET=true"])),
        ] {
            let mut input = identity_value();
            input[key] = value;
            assert!(parse_identity(&serde_json::to_vec(&input).unwrap(), "demo").is_err());
        }
        let mut input = identity_value().to_string();
        input.pop();
        input.push_str(",\"pid\":88}");
        assert!(parse_identity(input.as_bytes(), "demo").is_err());
        assert!(parse_identity(&[b'x'; INSPECT_LIMIT + 1], "demo").is_err());
    }
    #[test]
    fn status_facts_preserve_negative_observations_and_reject_malformed() {
        let i = identity();
        let s = status(SECURE).unwrap();
        let r = receipt(&i, &s, &group(Some(512)));
        assert_eq!(
            serde_json::to_value(r).unwrap(),
            serde_json::json!({"version":1,"configured_numeric_identity":"matches",
            "guest_uid_nonzero":true,"guest_gid_nonzero":true,"root_supplementary_group":false,"all_capability_sets_zero":true,
            "no_new_privileges":true,"seccomp_filter":true,"pids_limit_512":true})
        );
        let insecure = SECURE
            .replace("Uid:\t101", "Uid:\t0")
            .replace("Gid:\t102", "Gid:\t0")
            .replace("Groups:\t102 103", "Groups:\t0 102")
            .replace("CapBnd:\t0000000000000000", "CapBnd:\t0000000000000001")
            .replace("NoNewPrivs:\t1", "NoNewPrivs:\t0")
            .replace("Seccomp:\t2", "Seccomp:\t0")
            .replace("Seccomp_filters:\t1", "Seccomp_filters:\t0");
        let s = status(&insecure).unwrap();
        let r = receipt(&i, &s, &group(None));
        assert_eq!(
            serde_json::to_value(r).unwrap(),
            serde_json::json!({"version":1,"configured_numeric_identity":"differs",
            "guest_uid_nonzero":false,"guest_gid_nonzero":false,"root_supplementary_group":true,"all_capability_sets_zero":false,
            "no_new_privileges":false,"seccomp_filter":false,"pids_limit_512":false})
        );
        let mut i = identity();
        i.user = "node".into();
        assert_eq!(
            receipt(&i, &s, &group(Some(10))).configured_numeric_identity,
            ConfiguredNumericIdentity::NotNumeric
        );
        for (old, new) in [
            ("Uid:\t101\t101\t101\t101", "Uid: 101 101"),
            ("Gid:\t102", "Gid:\t-1"),
            ("Groups:\t102 103", "Groups: abc"),
            ("CapEff:\t0000000000000000", "CapEff: 0"),
            ("CapAmb:", "Different:"),
            ("NoNewPrivs:\t1", "NoNewPrivs: 2"),
            ("Seccomp_filters:\t1", "Seccomp_filters: 0"),
        ] {
            assert!(status(&SECURE.replace(old, new)).is_err());
        }
        assert!(status(&format!("{SECURE}CapEff: 0000000000000000\n")).is_err());
    }
    #[test]
    fn exact_cgroup_binding_refuses_stale_pid_and_alternate_layouts() {
        let id = "a".repeat(64);
        let exact = vec!["libpod_parent".into(), format!("libpod-{id}")];
        assert!(exact_cgroup_owner(&exact, &id));
        for wrong in [
            vec!["other_parent".into(), format!("libpod-{id}")],
            vec!["libpod_parent".into(), format!("libpod-{}", "b".repeat(64))],
            vec!["libpod_parent".into(), format!("libpod-{id}.scope")],
            vec![
                "libpod_parent".into(),
                format!("libpod-{id}"),
                "child".into(),
            ],
            vec!["libpod_parent".into(), format!("libpod-{}", "a".repeat(63))],
        ] {
            assert!(!exact_cgroup_owner(&wrong, &id));
        }
        assert!(!exact_cgroup_owner(&exact, &"b".repeat(64)));
        assert!(exact_pid_membership("88\n100\n", 88).is_ok());
        for wrong in [
            "188\n",
            "88\n88\n",
            "088\n",
            "88",
            "88\n0\n",
            "88\nnot-a-pid\n",
            "88\n4294967295\n",
        ] {
            assert!(exact_pid_membership(wrong, 88).is_err());
        }
    }
    #[test]
    fn fixed_kernel_paths_and_pids_values_refuse_ambiguity() {
        assert_eq!(
            cgroup_components("0::/libpod/a.scope\n").unwrap(),
            ["libpod", "a.scope"]
        );
        for v in [
            "0::/\n",
            "0::/a/../b\n",
            "0::/a//b\n",
            "0::/a\\b\n",
            "0::/a\n1:x:/b\n",
            "1:x:/a\n",
            "0::/a",
        ] {
            assert!(cgroup_components(v).is_err());
        }
        assert_eq!(pids_value("512\n").unwrap(), Some(512));
        assert_eq!(pids_value("max\n").unwrap(), None);
        for v in ["512", "0512\n", "-1\n", "512\n1\n", " 512\n"] {
            assert!(pids_value(v).is_err());
        }
        assert!(numeric_config("0:0").is_some());
        for v in ["001:1", "1:2:3", "1", "1:-2", "4294967295:1", "root"] {
            assert!(numeric_config(v).is_none());
        }
    }
    #[test]
    fn stable_identity_refuses_changed_private_facts_even_same_projection() {
        let make = || Sample {
            ticks: 123,
            status: status(SECURE).unwrap(),
            group: group(Some(512)),
        };
        let first = identity();
        let before = make();
        assert!(stable_receipt(&first, &before, &identity(), &make()).is_ok());
        let mut changed = identity();
        changed.id = "b".repeat(64);
        assert!(stable_receipt(&first, &before, &changed, &make()).is_err());
        let mut changed = identity();
        changed.pid = 89;
        assert!(stable_receipt(&first, &before, &changed, &make()).is_err());
        for mutation in 0..5 {
            let mut changed = make();
            match mutation {
                0 => changed.ticks += 1,
                1 => changed.status.uids[0] = 104,
                2 => changed.status.groups.push(104),
                3 => changed.group.inode += 1,
                _ => changed.group.pids = Some(511),
            }
            assert!(stable_receipt(&first, &before, &identity(), &changed).is_err());
        }
    }
    #[test]
    fn process_start_ticks_and_dead_states() {
        let row = format!(
            "88 (private ) name) S {} 12345 later\n",
            (0..18).map(|_| "0").collect::<Vec<_>>().join(" ")
        );
        assert_eq!(start_ticks(88, &row).unwrap(), 12345);
        assert!(start_ticks(89, &row).is_err());
        assert!(start_ticks(88, &row.replace(") S ", ") Z ")).is_err());
        assert!(start_ticks(88, &row.replace("12345", "0")).is_err());
    }
    #[tokio::test]
    async fn subprocess_is_bounded_and_failure_is_not_a_receipt() {
        let command = |script: &str| {
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", script]);
            cmd
        };
        assert_eq!(
            bounded(command("printf ok"), Duration::from_secs(1), 2)
                .await
                .unwrap(),
            b"ok"
        );
        assert!(bounded(
            command("printf secret >&2; exit 1"),
            Duration::from_secs(1),
            8
        )
        .await
        .is_err());
        assert!(bounded(command("printf 12345"), Duration::from_secs(1), 4)
            .await
            .is_err());
        assert!(
            bounded(command("exec sleep 2"), Duration::from_millis(20), 8)
                .await
                .is_err()
        );
    }
    #[tokio::test]
    async fn timeout_reaps_the_exact_owned_child() {
        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        assert!(read_child(&mut child, Duration::from_millis(20), 8)
            .await
            .is_err());
        assert!(
            child.try_wait().unwrap().is_some(),
            "owned timeout child was not reaped"
        );
    }
    #[tokio::test]
    async fn ordinary_router_advertises_observer_and_auth_is_first() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let state = AppState {
            token_hash: std::sync::Arc::new(Some(ironcell_core::auth::hash_token("fixture"))),
            listen_port: 9444,
            pids_controller_ready: false,
            vendor_seccomp_ready: false,
            mutation_lock: Default::default(),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, super::super::guest_router(state))
                .await
                .unwrap()
        });
        async fn get(addr: std::net::SocketAddr, path: &str, auth: bool) -> String {
            let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
            let header = if auth {
                "Authorization: Bearer fixture\r\n"
            } else {
                ""
            };
            socket.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{header}Connection: close\r\n\r\n").as_bytes()).await.unwrap();
            let mut bytes = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), socket.read_to_end(&mut bytes))
                .await
                .unwrap()
                .unwrap();
            String::from_utf8(bytes).unwrap()
        }
        let health = get(addr, "/guest/v1/health", true).await;
        assert!(health.starts_with("HTTP/1.1 200 "));
        let parsed: serde_json::Value =
            serde_json::from_str(health.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(parsed["init_security_observation"], 1);
        assert!(parsed.get("fixed_pids_limit").is_none());
        let reply = get(addr, "/guest/v1/containers/demo/security/observe", false).await;
        assert!(reply.starts_with("HTTP/1.1 401 "));
        assert!(reply.contains("cache-control: no-store"));
        server.abort();
    }
    #[tokio::test]
    async fn auth_invalid_and_busy_refuse_before_podman() {
        let state = AppState {
            token_hash: std::sync::Arc::new(Some(ironcell_core::auth::hash_token("fixture"))),
            listen_port: 9444,
            pids_controller_ready: true,
            vendor_seccomp_ready: true,
            mutation_lock: Default::default(),
        };
        let mut headers = HeaderMap::new();
        let r = observe(
            headers.clone(),
            State(state.clone()),
            ExtractPath("demo".into()),
        )
        .await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(r.headers()[header::CACHE_CONTROL], "no-store");
        headers.insert(header::AUTHORIZATION, "Bearer fixture".parse().unwrap());
        let r = observe(
            headers.clone(),
            State(state.clone()),
            ExtractPath("../demo".into()),
        )
        .await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        let lock = state.mutation_lock.lock().await;
        let r = observe(headers, State(state.clone()), ExtractPath("demo".into())).await;
        assert_eq!(r.status(), StatusCode::CONFLICT);
        assert_eq!(r.headers()[header::CACHE_CONTROL], "no-store");
        drop(lock);
    }
}

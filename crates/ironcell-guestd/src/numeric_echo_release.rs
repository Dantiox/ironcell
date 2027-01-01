// SPDX-License-Identifier: AGPL-3.0-only
//! Closed separate production numeric Echo lifecycle. No generic routes,
//! offline import, app publication, or caller-selected image/flags.
use super::{AppState, check_auth, err_resp};
use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path as ExtractPath, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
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
use tower_http::limit::RequestBodyLimitLayer;
mod journal;
use journal::{Journal, Phase};
#[cfg(not(feature = "guest-remap-numeric-echo-sealed-v1"))]
const VARIANT: &str = "disjoint_numeric_echo_release_v1";
#[cfg(not(feature = "guest-remap-numeric-echo-sealed-v1"))]
const PROFILE: &str = "http_echo_numeric_v1";
#[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
const VARIANT: &str = "disjoint_numeric_echo_sealed_v1";
#[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
const PROFILE: &str = "http_echo_numeric_sealed_v1";
#[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
mod sealed;
#[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
pub(super) use sealed::initialize_session;
const IMAGE: &str = ironcell_core::HTTP_ECHO_REMAP_IMAGE;
const MANIFEST: &str = ironcell_core::HTTP_ECHO_REMAP_MANIFEST_DIGEST;
const CONFIG: &str = ironcell_core::HTTP_ECHO_REMAP_CONFIG_DIGEST;
const MAX_MAP: u64 = 128;
fn hex_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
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
    status: String,
    user: String,
    label: Option<String>,
    mount_count: usize,
    ports: serde_json::Value,
}
fn exact_map(bytes: &[u8], base: &str, count: &str) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let Some(row) = text.strip_suffix('\n') else {
        return false;
    };
    row.bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b' ' | b'\t'))
        && row.split_ascii_whitespace().eq(["0", base, count])
}
fn exact_outer_map(bytes: &[u8]) -> bool {
    exact_map(bytes, "0", "131072")
}
fn read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit && bytes.last() == Some(&b'\n'),
        "invalid bounded kernel observation"
    );
    Ok(bytes)
}
fn read_exact(path: &Path) -> Result<()> {
    ensure!(
        exact_outer_map(&read(path, MAX_MAP)?),
        "guest outer identity map mismatch"
    );
    Ok(())
}
pub(super) fn outer_ready() -> Result<()> {
    let (mut r, mut e, mut s) = (u32::MAX, u32::MAX, u32::MAX);
    // SAFETY: libc writes initialized uid/gid slots.
    ensure!(
        unsafe { libc::getresuid(&mut r, &mut e, &mut s) } == 0 && [r, e, s] == [0; 3],
        "guest outer UID identity mismatch"
    );
    ensure!(
        unsafe { libc::getresgid(&mut r, &mut e, &mut s) } == 0 && [r, e, s] == [0; 3],
        "guest outer GID identity mismatch"
    );
    read_exact(Path::new("/proc/self/uid_map"))?;
    read_exact(Path::new("/proc/self/gid_map"))?;
    Ok(())
}
async fn bounded(mut command: Command, deadline: Duration, limit: usize) -> Result<Vec<u8>> {
    tokio::time::timeout(deadline, async {
        let mut child = command
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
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
            "guest operation failed"
        );
        Ok(bytes)
    })
    .await
    .context("guest operation deadline")?
}
async fn podman(args: &[&str], seconds: u64, limit: usize) -> Result<Vec<u8>> {
    let mut cmd = Command::new("/usr/bin/podman");
    #[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
    cmd.env_clear()
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .env("HOME", "/root")
        .env("STORAGE_DRIVER", "vfs")
        .env("LC_ALL", "C");
    cmd.arg("--remote=false").args(args);
    bounded(cmd, Duration::from_secs(seconds), limit).await
}
fn start_ticks(pid: u32, value: &str) -> Result<u64> {
    ensure!(value.starts_with(&format!("{pid} (")), "pid mismatch");
    let mut fields = value[value.rfind(')').context("bad process stat")? + 1..].split_whitespace();
    ensure!(
        !matches!(fields.next(), None | Some("Z" | "X" | "x")),
        "not running"
    );
    let ticks = fields
        .nth(18)
        .context("missing start ticks")?
        .parse::<u64>()?;
    ensure!(ticks > 0, "invalid ticks");
    Ok(ticks)
}
fn field<'a>(value: &'a str, key: &str) -> Result<&'a str> {
    let mut fields = value.lines().filter_map(|line| line.strip_prefix(key));
    let v = fields.next().context("missing kernel field")?.trim();
    ensure!(fields.next().is_none(), "duplicate kernel field");
    Ok(v)
}
fn directory(path: &Path) -> Result<File> {
    Ok(std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?)
}
fn relative(parent: &File, component: &str, flags: i32) -> Result<File> {
    ensure!(
        !component.is_empty() && !matches!(component, "." | "..") && !component.contains('/'),
        "invalid kernel component"
    );
    let component = CString::new(component)?;
    // SAFETY: NUL terminated fixed component, live parent descriptor;
    // successful openat returns an owned descriptor.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            component.as_ptr(),
            flags | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}
fn kernel_fs(file: &File, expected: libc::c_long) -> Result<()> {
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
fn kernel_read(parent: &File, name: &str, limit: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    relative(
        parent,
        name,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
    )?
    .take(limit + 1)
    .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit && bytes.last() == Some(&b'\n'),
        "invalid bounded kernel observation"
    );
    Ok(bytes)
}
fn kernel_text(parent: &File, name: &str, limit: u64) -> Result<String> {
    Ok(String::from_utf8(kernel_read(parent, name, limit)?)?)
}
// Podman v6.2.1 cgroupfs default parent/leaf: libpod/container.go:31,
// runtime_ctr.go:389-415, container_internal_linux.go:372-375.
fn cgroup_leaf(value: &str, id: &str) -> Result<String> {
    ensure!(hex_id(id), "invalid container identity");
    let leaf = format!("libpod-{id}");
    ensure!(
        value == format!("0::/libpod_parent/{leaf}\n"),
        "cgroup owner unverified"
    );
    Ok(leaf)
}
fn exact_pid_membership(value: &str, pid: u32) -> Result<()> {
    ensure!(
        value.len() <= 65536 && value.ends_with('\n'),
        "invalid cgroup membership"
    );
    let mut count = 0;
    for line in value.lines() {
        ensure!(
            !line.is_empty() && !line.starts_with('0') && line.bytes().all(|b| b.is_ascii_digit()),
            "invalid member"
        );
        let member = line.parse::<u32>()?;
        ensure!(member > 0 && member <= i32::MAX as u32, "invalid member");
        if member == pid {
            count += 1;
        }
    }
    ensure!(count == 1, "selected process is not an exact cgroup member");
    Ok(())
}
#[derive(Debug, PartialEq, Eq)]
struct CgroupBinding {
    dev: u64,
    inode: u64,
}
fn check_pids(proc: &File, identity: &Identity) -> Result<(CgroupBinding, File)> {
    let leaf = cgroup_leaf(&kernel_text(proc, "cgroup", 4096)?, &identity.id)?;
    let base = directory(Path::new("/sys/fs/cgroup"))?;
    kernel_fs(&base, libc::CGROUP2_SUPER_MAGIC)?;
    let parent = relative(
        &base,
        "libpod_parent",
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
    )?;
    let cgroup = relative(
        &parent,
        &leaf,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
    )?;
    kernel_fs(&cgroup, libc::CGROUP2_SUPER_MAGIC)?;
    let metadata = cgroup.metadata()?;
    ensure!(
        kernel_read(&cgroup, "pids.max", 64)? == b"512\n",
        "actual pids limit mismatch"
    );
    exact_pid_membership(&kernel_text(&cgroup, "cgroup.procs", 65536)?, identity.pid)?;
    Ok((
        CgroupBinding {
            dev: metadata.dev(),
            inode: metadata.ino(),
        },
        cgroup,
    ))
}
fn user_namespace(proc: &File) -> Result<File> {
    let ns = relative(
        proc,
        "ns",
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
    )?;
    // This one fixed proc magic link is intentionally followed to pin the
    // kernel namespace inode; verify NSFS rather than trusting its text.
    let user = relative(&ns, "user", libc::O_RDONLY)?;
    kernel_fs(&user, libc::NSFS_MAGIC)?;
    Ok(user)
}
const CHILD_BASE: u32 = 65536;
const CHILD_COUNT: u32 = 65536;
const MAX_STATUS: usize = 65536;

#[derive(Debug, PartialEq, Eq)]
struct MappedIdentity {
    guest_uid: u32,
    guest_gid: u32,
}

fn positive_child_id(id: u32) -> Result<u32> {
    ensure!(
        (1..CHILD_COUNT).contains(&id),
        "positive child identity required"
    );
    // Explicit range makes the sum representable; no wrap or clipping.
    Ok(CHILD_BASE + id)
}

fn canonical_decimal(value: &str) -> Result<u32> {
    ensure!(
        !value.is_empty()
            && value.bytes().all(|b| b.is_ascii_digit())
            && (value == "0" || !value.starts_with('0')),
        "invalid decimal kernel identity"
    );
    Ok(value.parse()?)
}

// Inputs are already selected private kernel observations in the *outer
// guest* viewpoint. This pure check cannot establish their provenance,
// stable PID/object identity, namespace inode or cgroup membership. Future
// runtime integration must compose it with those existing independent gates.
fn verify_numeric_mapping(
    expected_uid: u32,
    expected_gid: u32,
    outer_uid_map: &[u8],
    outer_gid_map: &[u8],
    child_uid_map: &[u8],
    child_gid_map: &[u8],
    status: &str,
) -> Result<MappedIdentity> {
    let identity = MappedIdentity {
        guest_uid: positive_child_id(expected_uid)?,
        guest_gid: positive_child_id(expected_gid)?,
    };
    for bytes in [outer_uid_map, outer_gid_map, child_uid_map, child_gid_map] {
        ensure!(bytes.len() as u64 <= MAX_MAP, "oversized map");
    }
    ensure!(
        exact_outer_map(outer_uid_map) && exact_outer_map(outer_gid_map),
        "outer map mismatch"
    );
    ensure!(
        exact_map(child_uid_map, "65536", "65536") && exact_map(child_gid_map, "65536", "65536"),
        "child map mismatch"
    );
    ensure!(
        status.len() <= MAX_STATUS && status.ends_with('\n') && !status.contains(['\0', '\r']),
        "invalid bounded status"
    );
    for (key, expected) in [("Uid:", identity.guest_uid), ("Gid:", identity.guest_gid)] {
        let expected = expected.to_string();
        ensure!(
            field(status, key)?
                .split_ascii_whitespace()
                .eq([expected.as_str(); 4]),
            "mapped real/effective/saved/filesystem identity mismatch"
        );
    }
    for value in field(status, "Groups:")?.split_ascii_whitespace() {
        let id = canonical_decimal(value)?;
        // Child GID 0 (guest 65536) is excluded even when the primary
        // identity is positive, as are all IDs outside the child mapping.
        ensure!(
            (CHILD_BASE + 1..CHILD_BASE + CHILD_COUNT).contains(&id),
            "root or unmapped supplementary group"
        );
    }
    for key in ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"] {
        ensure!(
            field(status, key)? == "0000000000000000",
            "capability mask not zero"
        );
    }
    ensure!(
        field(status, "NoNewPrivs:")? == "1"
            && field(status, "Seccomp:")? == "2"
            && canonical_decimal(field(status, "Seccomp_filters:")?)? > 0,
        "security contract mismatch"
    );
    Ok(identity)
}

fn exact_identity(i: &Identity, name: &str, running: bool) -> Result<()> {
    ensure!(
        i.name == name
            && hex_id(&i.id)
            && i.id.bytes().any(|b| b != b'0')
            && i.digest == MANIFEST
            && i.image_id.strip_prefix("sha256:").unwrap_or(&i.image_id)
                == CONFIG.strip_prefix("sha256:").unwrap()
            && i.user == "1000:1000"
            && i.label.as_deref() == Some(PROFILE)
            && i.mount_count == 0
            && (i.ports.is_null() || i.ports.as_object().is_some_and(serde_json::Map::is_empty))
            && i.running == running,
        "fixed object identity mismatch"
    );
    ensure!(
        if running {
            i.status == "running" && i.pid > 1 && i.pid <= i32::MAX as u32
        } else {
            matches!(i.status.as_str(), "exited" | "stopped") && i.pid == 0
        },
        "fixed object state mismatch"
    );
    Ok(())
}
async fn inspect(name: &str, running: Option<bool>) -> Result<Identity> {
    const FORMAT: &str = r#"{"id":{{json .ID}},"name":{{json .Name}},"digest":{{json .ImageDigest}},"image_id":{{json .Image}},"pid":{{.State.Pid}},"running":{{json .State.Running}},"status":{{json .State.Status}},"user":{{json .Config.User}},"label":{{json (index .Config.Labels "io.ironcell.runtime-profile")}},"mount_count":{{len .Mounts}},"ports":{{json .HostConfig.PortBindings}}}"#;
    let bytes = podman(&["container", "inspect", "--format", FORMAT, name], 5, 8192).await?;
    let i: Identity = serde_json::from_slice(&bytes)?;
    exact_identity(&i, name, i.running)?;
    ensure!(
        running.is_none_or(|expected| i.running == expected),
        "unexpected state"
    );
    Ok(i)
}
#[derive(Debug, PartialEq, Eq)]
struct Sample {
    ticks: u64,
    own: (u64, u64),
    child: (u64, u64),
    cgroup: CgroupBinding,
    identity: MappedIdentity,
    groups: String,
    filters: String,
}
fn sample(own: &File, proc: &File, i: &Identity) -> Result<(Sample, File, File, File)> {
    outer_ready()?;
    let ticks = start_ticks(i.pid, &kernel_text(proc, "stat", 65536)?)?;
    let own_ns = user_namespace(own)?;
    let child_ns = user_namespace(proc)?;
    let own_meta = own_ns.metadata()?;
    let child_meta = child_ns.metadata()?;
    let status = kernel_text(proc, "status", 65536)?;
    let identity = verify_numeric_mapping(
        1000,
        1000,
        &kernel_read(own, "uid_map", MAX_MAP)?,
        &kernel_read(own, "gid_map", MAX_MAP)?,
        &kernel_read(proc, "uid_map", MAX_MAP)?,
        &kernel_read(proc, "gid_map", MAX_MAP)?,
        &status,
    )?;
    let (group, cgroup_fd) = check_pids(proc, i)?;
    ensure!(
        ticks == start_ticks(i.pid, &kernel_text(proc, "stat", 65536)?)?,
        "selected PID changed"
    );
    let own = (own_meta.dev(), own_meta.ino());
    let child = (child_meta.dev(), child_meta.ino());
    ensure!(own != child, "namespace not distinct");
    let again = user_namespace(proc)?.metadata()?;
    ensure!(
        (again.dev(), again.ino()) == child,
        "selected user namespace changed"
    );
    Ok((
        Sample {
            ticks,
            own,
            child,
            cgroup: group,
            identity,
            groups: field(&status, "Groups:")?.into(),
            filters: field(&status, "Seccomp_filters:")?.into(),
        },
        own_ns,
        child_ns,
        cgroup_fd,
    ))
}
async fn prove(first: &Identity) -> Result<()> {
    let own = directory(&Path::new("/proc").join(std::process::id().to_string()))?;
    kernel_fs(&own, libc::PROC_SUPER_MAGIC)?;
    let proc = directory(&Path::new("/proc").join(first.pid.to_string()))?;
    kernel_fs(&proc, libc::PROC_SUPER_MAGIC)?;
    let (a, _own_a, _child_a, _cgroup_a) = sample(&own, &proc, first)?;
    let after = inspect(&first.name, Some(true)).await?;
    ensure!(first == &after, "object changed");
    let (b, _own_b, _child_b, _cgroup_b) = sample(&own, &proc, &after)?;
    ensure!(a == b, "selected kernel facts changed");
    Ok(())
}

fn unavailable() -> Response {
    err_resp(
        StatusCode::SERVICE_UNAVAILABLE,
        "numeric Echo owner or proof unavailable; no retry or fallback".into(),
    )
}
fn busy() -> Response {
    err_resp(StatusCode::CONFLICT, "numeric Echo operation busy".into())
}
async fn no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}
fn ready(state: &AppState) -> Result<()> {
    outer_ready()?;
    journal::persistence_healthy()?;
    ensure!(
        state.pids_controller_ready
            && state.vendor_seccomp_ready
            && super::security::available()
            && super::pids_controller_ready(),
        "security prerequisite unavailable"
    );
    Ok(())
}
async fn health(headers: HeaderMap, State(state): State<AppState>, body: Bytes) -> Response {
    if let Err(r) = check_auth(&headers, &state) {
        return r;
    }
    if !body.is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "empty input required".into());
    }
    if outer_ready().is_err() || journal::persistence_healthy().is_err() {
        return unavailable();
    }
    let mut health =
        serde_json::json!({"status":"ok","agent":"ironcell-guestd","guest_variant":VARIANT});
    if ready(&state).is_ok() {
        #[cfg(not(feature = "guest-remap-numeric-echo-sealed-v1"))]
        {
            health["numeric_echo_profile"] = serde_json::json!(1);
        }
        #[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
        if sealed::session_ready() {
            health["numeric_echo_sealed_profile"] = serde_json::json!(1);
        }
    }
    Json(health).into_response()
}
fn run_args(name: &str, selected: &str) -> Vec<String> {
    [
        "run",
        "-d",
        "--name",
        name,
        "--log-driver=k8s-file",
        "--network=pasta",
        "--pull=never",
        "--image-volume=ignore",
        "--systemd=false",
        "--cap-drop=ALL",
        "--pids-limit=512",
        "--security-opt=no-new-privileges",
        "--uidmap=0:65536:65536",
        "--gidmap=0:65536:65536",
        "--user=1000:1000",
        "--memory=128m",
        "--cpus=1",
    ]
    .into_iter()
    .map(str::to_owned)
    .chain([
        format!("--label=io.ironcell.runtime-profile={PROFILE}"),
        format!(
            "--security-opt=seccomp={}",
            super::security::VENDOR_SECCOMP_PROFILE
        ),
        selected.into(),
    ])
    .collect()
}
fn hash(i: &Identity) -> String {
    ironcell_core::auth::hash_token(&i.id)
}
fn summary(i: &Identity) -> serde_json::Value {
    serde_json::json!({"name":i.name,"image":IMAGE,"status":if i.running{"running"}else{"stopped"},"container_id_sha256":hash(i)})
}
fn receipt(i: &Identity) -> serde_json::Value {
    serde_json::json!({"name":i.name,"image":IMAGE,"status":"running","profile":PROFILE,"version":1,"container_id_sha256":hash(i),
        "manifest_digest":MANIFEST,"config_digest":CONFIG,"outer_uid_count":131072,"outer_gid_count":131072,
        "child_uid_base":65536,"child_gid_base":65536,"child_uid_count":65536,"child_gid_count":65536,
        "guest_uid":66536,"guest_gid":66536,"distinct_user_namespace":true,"zero_capabilities":true,"no_new_privileges":true,
        "seccomp_filter":true,"pids_limit":512,"no_ports":true})
}
async fn no_volumes() -> Result<()> {
    let raw = podman(&["volume", "ls", "--format", "json"], 5, 8192).await?;
    ensure!(
        serde_json::from_slice::<Vec<serde_json::Value>>(&raw)?.is_empty(),
        "unexpected volume"
    );
    Ok(())
}
async fn inventory_object(expected: Option<&str>) -> Result<()> {
    // Full ID, all including external, no name-only or ambiguous inventory.
    let bytes = podman(
        &[
            "ps",
            "--all",
            "--external",
            "--no-trunc",
            "--format",
            "{{.ID}}",
        ],
        5,
        8192,
    )
    .await?;
    let actual = std::str::from_utf8(&bytes)?;
    ensure!(
        match expected {
            None => actual.is_empty(),
            Some(id) => hex_id(id) && actual == format!("{id}\n"),
        },
        "object inventory mismatch"
    );
    if expected.is_none() {
        let mounted = podman(&["image", "mount", "--format", "json"], 5, 8192).await?;
        ensure!(
            serde_json::from_slice::<Vec<serde_json::Value>>(&mounted)?.is_empty(),
            "unexpected mounted image"
        );
    }
    no_volumes().await
}
#[derive(Clone, Copy)]
enum ImageInventory {
    Fresh,
    Pinned,
    Retired,
}
fn exact_image_inventory(raw: &[u8], expected: ImageInventory) -> bool {
    let Ok(value) = std::str::from_utf8(raw) else {
        return false;
    };
    let exact = value == format!("{CONFIG}\n")
        || value == format!("{}\n", CONFIG.strip_prefix("sha256:").unwrap());
    match expected {
        ImageInventory::Fresh => value.is_empty(),
        ImageInventory::Pinned => exact,
        ImageInventory::Retired => value.is_empty() || exact,
    }
}
async fn image_inventory(expected: ImageInventory) -> Result<()> {
    let raw = podman(
        &[
            "image",
            "list",
            "--all",
            "--no-trunc",
            "--format",
            "{{.ID}}",
        ],
        5,
        8192,
    )
    .await?;
    ensure!(
        exact_image_inventory(&raw, expected),
        "image inventory mismatch"
    );
    Ok(())
}
async fn empty_verified(expected: ImageInventory) -> Result<()> {
    storage_verified().await?;
    inventory_object(None).await?;
    image_inventory(expected).await
}
// Fixed fresh exported guest rootfs has no injected credentials. Refuse
// known default containers/image auth paths and env overrides; the
// dedicated pull command additionally clears ambient environment.
fn known_auth_absent() -> Result<()> {
    ensure!(
        std::env::var("HOME").as_deref() == Ok("/root"),
        "guest home mismatch"
    );
    for key in [
        "REGISTRY_AUTH_FILE",
        "DOCKER_CONFIG",
        "XDG_CONFIG_HOME",
        "XDG_RUNTIME_DIR",
        "CONTAINERS_REGISTRIES_CONF",
        "CONTAINERS_REGISTRIES_CONF_DIR",
        "CONTAINERS_CONF",
        "CONTAINERS_STORAGE_CONF",
    ] {
        ensure!(
            std::env::var_os(key).is_none(),
            "unexpected registry environment"
        );
    }
    for path in [
        "/root/.docker/config.json",
        "/root/.dockercfg",
        "/root/.config/containers/auth.json",
        "/run/containers/0/auth.json",
        "/run/user/0/containers/auth.json",
    ] {
        match std::fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => anyhow::bail!("unexpected known credential path"),
        }
    }
    Ok(())
}
async fn registered(name: &str) -> Result<(Journal, Identity)> {
    ironcell_core::validate_container_name(name)?;
    #[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
    sealed::validate_owner(name)?;
    let j = Journal::load()?.context("owner not registered")?;
    let Phase::Registered {
        owner,
        container_id_sha256,
    } = &j.phase
    else {
        anyhow::bail!("owner state uncertain");
    };
    ensure!(owner == name, "owner mismatch");
    storage_verified().await?;
    image_inventory(ImageInventory::Pinned).await?;
    let i = inspect(name, None).await?;
    ensure!(hash(&i) == *container_id_sha256, "durable object mismatch");
    inventory_object(Some(&i.id)).await?;
    Ok((j, i))
}
async fn storage_verified() -> Result<()> {
    const FORMAT: &str = r#"{"driver":{{json .Store.GraphDriverName}},"graphroot":{{json .Store.GraphRoot}},"runroot":{{json .Store.RunRoot}}}"#;
    let raw = podman(&["info", "--format", FORMAT], 5, 4096).await?;
    ensure!(
        serde_json::from_slice::<serde_json::Value>(&raw)?
            == serde_json::json!({"driver":"vfs","graphroot":"/var/lib/containers/storage","runroot":"/run/containers/storage"}),
        "storage identity mismatch"
    );
    ensure!(
        std::env::var("STORAGE_DRIVER").as_deref() == Ok("vfs"),
        "storage environment mismatch"
    );
    Ok(())
}
#[cfg(not(feature = "guest-remap-numeric-echo-sealed-v1"))]
async fn admit_inner(state: &AppState, name: &str) -> Result<serde_json::Value> {
    ready(state)?;
    ironcell_core::validate_container_name(name)?;
    ensure!(Journal::load()?.is_none(), "guest already owned");
    // Durable posting before acquisition or workload mutation. Earlier
    // read-only inventory queries may initialize graph-store metadata.
    let mut j = Journal::begin(name)?;
    empty_verified(ImageInventory::Fresh).await?;
    known_auth_absent()?;
    let selected = super::image_policy::select_numeric_release().await?;
    selected.verify_exact(IMAGE, CONFIG)?;
    image_inventory(ImageInventory::Pinned).await?;
    let args = run_args(name, selected.reference());
    let refs: Vec<_> = args.iter().map(String::as_str).collect();
    let raw = podman(&refs, 45, 256).await?;
    let id = std::str::from_utf8(&raw)?
        .strip_suffix('\n')
        .context("creation identity missing")?;
    ensure!(hex_id(id), "creation identity invalid");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let i = inspect(name, Some(true)).await?;
    ensure!(i.id == id, "created object mismatch");
    inventory_object(Some(&i.id)).await?;
    prove(&i).await?;
    j.advance(Phase::Registered {
        owner: name.into(),
        container_id_sha256: hash(&i),
    })?;
    Ok(receipt(&i))
}
async fn start_inner(state: &AppState, name: &str) -> Result<serde_json::Value> {
    ready(state)?;
    let (mut j, before) = registered(name).await?;
    if before.running {
        prove(&before).await?;
        return Ok(receipt(&before));
    }
    let id = hash(&before);
    j.advance(Phase::Starting {
        owner: name.into(),
        container_id_sha256: id.clone(),
    })?;
    podman(&["start", &before.id], 30, 256).await?;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let after = inspect(name, Some(true)).await?;
    ensure!(before.id == after.id, "started object changed");
    inventory_object(Some(&after.id)).await?;
    prove(&after).await?;
    j.advance(Phase::Registered {
        owner: name.into(),
        container_id_sha256: id,
    })?;
    Ok(receipt(&after))
}
async fn stop_exact(j: &mut Journal, before: Identity) -> Result<Identity> {
    if !before.running {
        return Ok(before);
    }
    let name = before.name.clone();
    let id = hash(&before);
    j.advance(Phase::Stopping {
        owner: name.clone(),
        container_id_sha256: id.clone(),
    })?;
    podman(&["stop", "-t", "10", &before.id], 20, 256).await?;
    let after = inspect(&name, Some(false)).await?;
    ensure!(before.id == after.id, "stopped object changed");
    inventory_object(Some(&after.id)).await?;
    j.advance(Phase::Registered {
        owner: name,
        container_id_sha256: id,
    })?;
    Ok(after)
}
async fn stop_inner(name: &str) -> Result<serde_json::Value> {
    outer_ready()?;
    let (mut j, before) = registered(name).await?;
    let after = stop_exact(&mut j, before).await?;
    Ok(serde_json::json!({"name":name,"status":"stopped","container_id_sha256":hash(&after)}))
}
async fn delete_inner(name: &str) -> Result<serde_json::Value> {
    outer_ready()?;
    let (mut j, before) = registered(name).await?;
    let stopped = stop_exact(&mut j, before).await?;
    let id = hash(&stopped);
    j.advance(Phase::Retiring {
        owner: name.into(),
        container_id_sha256: id.clone(),
    })?;
    podman(&["rm", &stopped.id], 15, 256).await?;
    empty_verified(ImageInventory::Retired).await?;
    j.advance(Phase::Retired {
        owner: name.into(),
        container_id_sha256: id.clone(),
    })?;
    Ok(serde_json::json!({"name":name,"status":"deleted","container_id_sha256":id}))
}
async fn inventory_inner() -> Result<serde_json::Value> {
    outer_ready()?;
    match Journal::load()? {
        None => {
            empty_verified(ImageInventory::Fresh).await?;
            Ok(serde_json::json!([]))
        }
        Some(j) => match j.phase {
            Phase::Retired { .. } => {
                empty_verified(ImageInventory::Retired).await?;
                Ok(serde_json::json!([]))
            }
            Phase::Registered { owner, .. } => {
                let (_, i) = registered(&owner).await?;
                if i.running {
                    prove(&i).await?;
                }
                Ok(serde_json::json!([summary(&i)]))
            }
            _ => anyhow::bail!("uncertain durable owner"),
        },
    }
}
async fn proof_inner(name: &str) -> Result<serde_json::Value> {
    outer_ready()?;
    let (_, i) = registered(name).await?;
    ensure!(i.running, "not running");
    prove(&i).await?;
    Ok(receipt(&i))
}
async fn quiesce_inner() -> Result<serde_json::Value> {
    outer_ready()?;
    match Journal::load()? {
        None => empty_verified(ImageInventory::Fresh).await?,
        Some(j) => match j.phase {
            Phase::Retired { .. } => empty_verified(ImageInventory::Retired).await?,
            Phase::Registered { owner, .. } => {
                let (mut j, i) = registered(&owner).await?;
                stop_exact(&mut j, i).await?;
            }
            _ => anyhow::bail!("uncertain owner; no blind cleanup"),
        },
    }
    bounded(Command::new("/usr/bin/sync"), Duration::from_secs(15), 1024).await?;
    Ok(serde_json::json!({"synced":true}))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Admit {
    name: String,
}
#[cfg(not(feature = "guest-remap-numeric-echo-sealed-v1"))]
async fn admit(headers: HeaderMap, State(state): State<AppState>, body: Bytes) -> Response {
    if let Err(r) = check_auth(&headers, &state) {
        return r;
    }
    let Ok(req) = serde_json::from_slice::<Admit>(&body) else {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "invalid fixed owner request".into(),
        );
    };
    if ironcell_core::validate_container_name(&req.name).is_err() {
        return err_resp(StatusCode::BAD_REQUEST, "invalid owner".into());
    }
    let Ok(_lock) = state.mutation_lock.try_lock() else {
        return busy();
    };
    match tokio::time::timeout(Duration::from_secs(240), admit_inner(&state, &req.name)).await {
        Ok(Ok(value)) => Json(value).into_response(),
        _ => unavailable(),
    }
}
async fn respond(
    operation: impl std::future::Future<Output = Result<serde_json::Value>>,
) -> Response {
    match tokio::time::timeout(Duration::from_secs(60), operation).await {
        Ok(Ok(value)) => Json(value).into_response(),
        _ => unavailable(),
    }
}
async fn inventory(headers: HeaderMap, State(state): State<AppState>, body: Bytes) -> Response {
    if let Err(r) = check_auth(&headers, &state) {
        return r;
    }
    if !body.is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "empty input required".into());
    }
    let Ok(_lock) = state.mutation_lock.try_lock() else {
        return busy();
    };
    respond(inventory_inner()).await
}
async fn proof(
    headers: HeaderMap,
    State(state): State<AppState>,
    ExtractPath(name): ExtractPath<String>,
    body: Bytes,
) -> Response {
    if let Err(r) = check_auth(&headers, &state) {
        return r;
    }
    #[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
    if sealed::validate_owner(&name).is_err() {
        return err_resp(StatusCode::BAD_REQUEST, "invalid owner".into());
    }
    if !body.is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "empty input required".into());
    }
    let Ok(_lock) = state.mutation_lock.try_lock() else {
        return busy();
    };
    respond(proof_inner(&name)).await
}
async fn start(
    headers: HeaderMap,
    State(state): State<AppState>,
    ExtractPath(name): ExtractPath<String>,
    body: Bytes,
) -> Response {
    if let Err(r) = check_auth(&headers, &state) {
        return r;
    }
    #[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
    if sealed::validate_owner(&name).is_err() {
        return err_resp(StatusCode::BAD_REQUEST, "invalid owner".into());
    }
    if !body.is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "empty input required".into());
    }
    let Ok(_lock) = state.mutation_lock.try_lock() else {
        return busy();
    };
    respond(start_inner(&state, &name)).await
}
async fn stop(
    headers: HeaderMap,
    State(state): State<AppState>,
    ExtractPath(name): ExtractPath<String>,
    body: Bytes,
) -> Response {
    if let Err(r) = check_auth(&headers, &state) {
        return r;
    }
    #[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
    if sealed::validate_owner(&name).is_err() {
        return err_resp(StatusCode::BAD_REQUEST, "invalid owner".into());
    }
    if !body.is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "empty input required".into());
    }
    let Ok(_lock) = state.mutation_lock.try_lock() else {
        return busy();
    };
    respond(stop_inner(&name)).await
}
async fn remove(
    headers: HeaderMap,
    State(state): State<AppState>,
    ExtractPath(name): ExtractPath<String>,
    body: Bytes,
) -> Response {
    if let Err(r) = check_auth(&headers, &state) {
        return r;
    }
    #[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
    if sealed::validate_owner(&name).is_err() {
        return err_resp(StatusCode::BAD_REQUEST, "invalid owner".into());
    }
    if !body.is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "empty input required".into());
    }
    let Ok(_lock) = state.mutation_lock.try_lock() else {
        return busy();
    };
    respond(delete_inner(&name)).await
}
async fn quiesce(headers: HeaderMap, State(state): State<AppState>, body: Bytes) -> Response {
    if let Err(r) = check_auth(&headers, &state) {
        return r;
    }
    if !body.is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "empty input required".into());
    }
    let Ok(_lock) = state.mutation_lock.try_lock() else {
        return busy();
    };
    respond(quiesce_inner()).await
}
pub(super) fn router(state: AppState) -> Router {
    let router = Router::new()
        .route("/guest/v1/health", get(health))
        .route("/guest/v1/numeric-echo", get(inventory));
    #[cfg(not(feature = "guest-remap-numeric-echo-sealed-v1"))]
    let router = router.route("/guest/v1/numeric-echo/admit", post(admit));
    #[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
    let router = router
        .route("/guest/v1/numeric-echo/acquire", post(sealed::acquire))
        .route(
            "/guest/v1/numeric-echo/{name}/cache-proof",
            get(sealed::cache_proof),
        )
        .route("/guest/v1/numeric-echo/{name}/run", post(sealed::run));
    router
        .route("/guest/v1/numeric-echo/{name}/proof", get(proof))
        .route("/guest/v1/numeric-echo/{name}/start", post(start))
        .route("/guest/v1/numeric-echo/{name}/stop", post(stop))
        .route("/guest/v1/numeric-echo/{name}", delete(remove))
        .route("/guest/v1/quiesce", post(quiesce))
        .layer(RequestBodyLimitLayer::new(1024))
        .layer(axum::middleware::map_response(no_store))
        .with_state(state)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn closed_router_auth_input_and_no_store_before_any_mutation() {
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let state = AppState {
            token_hash: Arc::new(Some(ironcell_core::auth::hash_token("fixture"))),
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
        async fn req(
            addr: std::net::SocketAddr,
            method: &str,
            path: &str,
            auth: bool,
            body: &str,
        ) -> String {
            let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
            let header = if auth {
                "Authorization: Bearer fixture\r\n"
            } else {
                ""
            };
            socket.write_all(format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\n{header}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
            let mut raw = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), socket.read_to_end(&mut raw))
                .await
                .unwrap()
                .unwrap();
            let result = String::from_utf8(raw).unwrap();
            assert_eq!(
                result
                    .split("\r\n\r\n")
                    .next()
                    .unwrap()
                    .lines()
                    .filter(|line| line.to_ascii_lowercase().starts_with("cache-control:"))
                    .collect::<Vec<_>>(),
                ["cache-control: no-store"]
            );
            result
        }
        for (method, path) in [
            ("GET", "/guest/v1/health"),
            ("GET", "/guest/v1/numeric-echo"),
            #[cfg(not(feature = "guest-remap-numeric-echo-sealed-v1"))]
            ("POST", "/guest/v1/numeric-echo/admit"),
            #[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
            ("POST", "/guest/v1/numeric-echo/acquire"),
            #[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
            ("GET", "/guest/v1/numeric-echo/demo/cache-proof"),
            #[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
            ("POST", "/guest/v1/numeric-echo/demo/run"),
            ("GET", "/guest/v1/numeric-echo/demo/proof"),
            ("POST", "/guest/v1/numeric-echo/demo/start"),
            ("POST", "/guest/v1/numeric-echo/demo/stop"),
            ("DELETE", "/guest/v1/numeric-echo/demo"),
            ("POST", "/guest/v1/quiesce"),
        ] {
            assert!(
                req(addr, method, path, false, "")
                    .await
                    .starts_with("HTTP/1.1 401 ")
            );
            assert!(
                req(addr, method, path, true, "x")
                    .await
                    .starts_with("HTTP/1.1 400 ")
            );
        }
        #[cfg(not(feature = "guest-remap-numeric-echo-sealed-v1"))]
        assert!(
            req(
                addr,
                "POST",
                "/guest/v1/numeric-echo/admit",
                true,
                r#"{"name":"demo"}"#
            )
            .await
            .starts_with("HTTP/1.1 503 ")
        );
        #[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
        assert!(
            req(
                addr,
                "POST",
                "/guest/v1/numeric-echo/acquire",
                true,
                r#"{"name":"demo"}"#
            )
            .await
            .starts_with("HTTP/1.1 503 ")
        );
        for (method, path) in [
            ("POST", "/guest/v1/containers"),
            ("GET", "/guest/v1/containers"),
            ("POST", "/guest/v1/kvm/numeric-echo-proof"),
            ("POST", "/guest/v1/kvm/app-prefetch"),
        ] {
            assert!(
                req(addr, method, path, true, "")
                    .await
                    .starts_with("HTTP/1.1 404 ")
            );
        }
        #[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
        assert!(
            req(
                addr,
                "POST",
                "/guest/v1/numeric-echo/acquire",
                true,
                r#"{"name":"acquire"}"#
            )
            .await
            .starts_with("HTTP/1.1 400 ")
        );
        #[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
        for (method, path) in [
            ("GET", "/guest/v1/numeric-echo/acquire/cache-proof"),
            ("GET", "/guest/v1/numeric-echo/acquire/proof"),
            ("POST", "/guest/v1/numeric-echo/acquire/start"),
            ("POST", "/guest/v1/numeric-echo/acquire/stop"),
            ("DELETE", "/guest/v1/numeric-echo/BAD"),
        ] {
            assert!(
                req(addr, method, path, true, "")
                    .await
                    .starts_with("HTTP/1.1 400 ")
            );
        }
        // Old admission POST is not registered, but matches the fixed
        // DELETE-only owner path, so HTTP405 is correct rather than 404.
        #[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
        assert!(
            req(addr, "POST", "/guest/v1/numeric-echo/admit", true, "")
                .await
                .starts_with("HTTP/1.1 405 ")
        );
        #[cfg(not(feature = "guest-remap-numeric-echo-sealed-v1"))]
        assert!(
            req(addr, "POST", "/guest/v1/numeric-echo/acquire", true, "")
                .await
                .starts_with("HTTP/1.1 405 ")
        );
        server.abort();
    }
    #[test]
    fn exact_fresh_and_retired_image_inventory_are_distinct() {
        let pinned = format!("{CONFIG}\n");
        let bare = format!("{}\n", CONFIG.strip_prefix("sha256:").unwrap());
        assert!(exact_image_inventory(b"", ImageInventory::Fresh));
        assert!(!exact_image_inventory(
            pinned.as_bytes(),
            ImageInventory::Fresh
        ));
        for value in [pinned, bare] {
            assert!(exact_image_inventory(
                value.as_bytes(),
                ImageInventory::Pinned
            ));
            assert!(exact_image_inventory(
                value.as_bytes(),
                ImageInventory::Retired
            ));
            assert!(!exact_image_inventory(
                format!("{value}{value}").as_bytes(),
                ImageInventory::Retired
            ));
        }
        assert!(exact_image_inventory(b"", ImageInventory::Retired));
        assert!(!exact_image_inventory(b"", ImageInventory::Pinned));
        assert!(!exact_image_inventory(b"other\n", ImageInventory::Retired));
    }
    #[test]
    fn no_overrides_or_ports() {
        assert!(serde_json::from_str::<Admit>(r#"{"name":"demo"}"#).is_ok());
        assert!(serde_json::from_str::<Admit>(r#"{"name":"demo","image":"other"}"#).is_err());
        let args = run_args("demo", CONFIG);
        assert_eq!(args.last().unwrap(), CONFIG);
        assert!(args.contains(&"--user=1000:1000".into()));
        for bad in [
            "-p",
            "--publish",
            "--volume",
            "--env",
            "--entrypoint",
            "--cap-add",
            "--privileged",
            "--replace",
        ] {
            assert!(
                !args
                    .iter()
                    .any(|a| a == bad || a.starts_with(&format!("{bad}=")))
            );
        }
    }
}

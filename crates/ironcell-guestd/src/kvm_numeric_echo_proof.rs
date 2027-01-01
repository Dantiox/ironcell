// SPDX-License-Identifier: AGPL-3.0-only
//! Disposable-only fixed no-port HTTP Echo selected-init proof.
use super::{check_auth, err_resp, AppState};
use anyhow::{ensure, Context, Result};
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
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

const MARKER: &str = "numeric_echo_proof_fixture_v1";
const NAME: &str = "numeric-echo-proof";
const MANIFEST: &str = ironcell_core::HTTP_ECHO_REMAP_MANIFEST_DIGEST;
const CONFIG: &str = ironcell_core::HTTP_ECHO_REMAP_CONFIG_DIGEST;
const LABEL: &str = "io.ironcell.kvm.numeric-echo=numeric_echo_proof_fixture_v1";
const SEED: &str = "dir:/var/lib/ironcell-fixture/http-echo-dir";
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

fn exact_identity(i: &Identity, running: bool) -> Result<()> {
    ensure!(
        i.name == NAME
            && hex_id(&i.id)
            && i.id.bytes().any(|b| b != b'0')
            && i.digest == MANIFEST
            && i.image_id.strip_prefix("sha256:").unwrap_or(&i.image_id)
                == CONFIG.strip_prefix("sha256:").unwrap()
            && i.user == "1000:1000"
            && i.label.as_deref() == Some(MARKER)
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
async fn inspect(running: bool) -> Result<Identity> {
    const FORMAT: &str = r#"{"id":{{json .ID}},"name":{{json .Name}},"digest":{{json .ImageDigest}},"image_id":{{json .Image}},"pid":{{.State.Pid}},"running":{{json .State.Running}},"status":{{json .State.Status}},"user":{{json .Config.User}},"label":{{json (index .Config.Labels "io.ironcell.kvm.numeric-echo")}},"mount_count":{{len .Mounts}},"ports":{{json .HostConfig.PortBindings}}}"#;
    let bytes = podman(&["container", "inspect", "--format", FORMAT, NAME], 5, 8192).await?;
    let i: Identity = serde_json::from_slice(&bytes)?;
    exact_identity(&i, running)?;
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
    let after = inspect(true).await?;
    ensure!(first == &after, "object changed");
    let (b, _own_b, _child_b, _cgroup_b) = sample(&own, &proc, &after)?;
    ensure!(a == b, "selected kernel facts changed");
    Ok(())
}
fn exact_hash(bytes: &[u8], expected: &str) -> bool {
    !bytes.is_empty() && format!("sha256:{:x}", Sha256::digest(bytes)) == expected
}
async fn storage() -> Result<()> {
    const FORMAT: &str = r#"{"driver":{{json .Store.GraphDriverName}},"graphroot":{{json .Store.GraphRoot}},"runroot":{{json .Store.RunRoot}}}"#;
    let raw = podman(&["info", "--format", FORMAT], 5, 4096).await?;
    let v: serde_json::Value = serde_json::from_slice(&raw)?;
    ensure!(
        v == serde_json::json!({"driver":"vfs","graphroot":"/var/lib/containers/storage","runroot":"/run/containers/storage"}),
        "storage mismatch"
    );
    ensure!(
        std::env::var("STORAGE_DRIVER").as_deref() == Ok("vfs"),
        "storage environment mismatch"
    );
    Ok(())
}
async fn empty() -> Result<()> {
    for args in [
        &["ps", "--all", "--external", "--format", "json"][..],
        &["volume", "ls", "--format", "json"][..],
        &["image", "mount", "--format", "json"][..],
    ] {
        ensure!(
            serde_json::from_slice::<Vec<serde_json::Value>>(&podman(args, 5, 8192).await?)?
                .is_empty(),
            "unexpected object"
        );
    }
    Ok(())
}
fn exact_inventory(bytes: &[u8], expected: Option<&str>) -> bool {
    let Ok(s) = std::str::from_utf8(bytes) else {
        return false;
    };
    match expected {
        None => s.is_empty(),
        Some(id) => {
            s == format!("{id}\n") || s == format!("{}\n", id.strip_prefix("sha256:").unwrap_or(id))
        }
    }
}
async fn images(expected: Option<&str>) -> Result<()> {
    ensure!(
        exact_inventory(
            &podman(
                &[
                    "image",
                    "list",
                    "--all",
                    "--no-trunc",
                    "--format",
                    "{{.ID}}"
                ],
                5,
                8192
            )
            .await?,
            expected
        ),
        "image inventory mismatch"
    );
    Ok(())
}
// The host verifies every original dir blob against exact manifest/config
// descriptors before injection. Independently hash raw source and local
// stored bytes; Skopeo --raw --config uses raw config bytes, not JSON
// semantic output. Import itself validates layer digests.
async fn verify_raw(reference: &str) -> Result<()> {
    let mut raw = Command::new("/usr/bin/skopeo");
    raw.args(["inspect", "--raw", reference]);
    ensure!(
        exact_hash(
            &bounded(raw, Duration::from_secs(10), 131072).await?,
            MANIFEST
        ),
        "raw manifest mismatch"
    );
    let mut config = Command::new("/usr/bin/skopeo");
    config.args(["inspect", "--raw", "--config", reference]);
    ensure!(
        exact_hash(
            &bounded(config, Duration::from_secs(10), 131072).await?,
            CONFIG
        ),
        "raw config mismatch"
    );
    Ok(())
}
async fn local_image() -> Result<super::image_policy::SelectedImage> {
    verify_raw(SEED).await?;
    let bytes = podman(
        &["pull", "--quiet", "--policy=always", "--retry=0", SEED],
        90,
        256,
    )
    .await?;
    ensure!(
        exact_inventory(&bytes, Some(CONFIG)),
        "offline import ID mismatch"
    );
    // ParseStoreReference treats @<bare 64hex> as explicit local ID.
    let reference = format!(
        "containers-storage:[vfs@/var/lib/containers/storage+/run/containers/storage]@{}",
        CONFIG.strip_prefix("sha256:").unwrap()
    );
    verify_raw(&reference).await?;
    const FORMAT: &str = r#"{"id":{{json .ID}},"digest":{{json .Digest}},"repo_digests":{{json .RepoDigests}},"volumes":{{json .Config.Volumes}}}"#;
    super::image_policy::offline_numeric_selected(
        &podman(&["image", "inspect", "--format", FORMAT, CONFIG], 5, 32768).await?,
        CONFIG,
        MANIFEST,
    )
}
fn run_args(selected: &str) -> Vec<String> {
    [
        "run",
        "-d",
        "--name",
        NAME,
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
        format!("--label={LABEL}"),
        format!(
            "--security-opt=seccomp={}",
            super::security::VENDOR_SECCOMP_PROFILE
        ),
        selected.into(),
    ])
    .collect()
}
fn receipt() -> serde_json::Value {
    serde_json::json!({"profile":MARKER,"version":1,"manifest_digest":MANIFEST,"config_digest":CONFIG,
        "offline_content_verified":true,"outer_uid_count":131072,"outer_gid_count":131072,"child_uid_base":65536,
        "child_gid_base":65536,"child_uid_count":65536,"child_gid_count":65536,"guest_uid":66536,"guest_gid":66536,
        "distinct_user_namespace":true,"zero_capabilities":true,"no_new_privileges":true,"seccomp_filter":true,
        "pids_limit":512,"no_ports":true,"containers_empty_after":true,"volumes_empty_after":true})
}
async fn execute(state: &AppState) -> Result<()> {
    outer_ready()?;
    ensure!(
        state.pids_controller_ready
            && state.vendor_seccomp_ready
            && super::security::available()
            && super::pids_controller_ready(),
        "security prerequisite missing"
    );
    // One attempt per disposable VM. Uncertain failure leaves the VM for
    // owned host teardown, never a second request or arbitrary cleanup.
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open("/run/ironcell-guest/numeric-echo-proof.attempted")?;
    for key in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
    ] {
        ensure!(
            std::env::var_os(key).is_none(),
            "unexpected proxy environment"
        );
    }
    storage().await?;
    empty().await?;
    images(None).await?;
    let selected = local_image().await?;
    images(Some(CONFIG)).await?;
    let args = run_args(selected.reference());
    let refs: Vec<_> = args.iter().map(String::as_str).collect();
    let output = podman(&refs, 45, 256).await?;
    let id = std::str::from_utf8(&output)?
        .strip_suffix('\n')
        .context("run ID missing")?;
    ensure!(hex_id(id), "run ID mismatch");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let first = inspect(true).await?;
    ensure!(first.id == id, "created ID mismatch");
    prove(&first).await?;
    podman(&["stop", "-t", "10", &first.id], 20, 256).await?;
    let stopped = inspect(false).await?;
    ensure!(stopped.id == first.id, "stop ID mismatch");
    podman(&["rm", &first.id], 15, 256).await?;
    empty().await?;
    images(Some(CONFIG)).await?;
    Ok(())
}
fn unavailable() -> Response {
    err_resp(
        StatusCode::SERVICE_UNAVAILABLE,
        "numeric echo fixture proof unavailable".into(),
    )
}
// Outermost closed fixture router layer also covers auth denials,
// extractor errors, method rejection and missing routes.
pub(super) async fn no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}
fn checked_health(
    headers: &HeaderMap,
    state: &AppState,
    check: impl FnOnce() -> Result<()>,
) -> Response {
    if let Err(r) = check_auth(headers, state) {
        return r;
    }
    if check().is_err() {
        return unavailable();
    }
    Json(serde_json::json!({"status":"ok","agent":"ironcell-guestd","guest_variant":MARKER}))
        .into_response()
}
fn proof_success() -> Response {
    Json(receipt()).into_response()
}
pub(super) async fn health(headers: HeaderMap, State(state): State<AppState>) -> Response {
    checked_health(&headers, &state, outer_ready)
}
pub(super) async fn run(
    headers: HeaderMap,
    State(state): State<AppState>,
    body: Bytes,
) -> Response {
    if let Err(r) = check_auth(&headers, &state) {
        return r;
    }
    if !body.is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "fixed empty input required".into());
    }
    let Ok(_guard) = state.mutation_lock.try_lock() else {
        return err_resp(StatusCode::CONFLICT, "fixture busy".into());
    };
    match tokio::time::timeout(Duration::from_secs(240), execute(&state)).await {
        Ok(Ok(())) => proof_success(),
        _ => unavailable(),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_local_metadata_and_positive_kernel_status() {
        let good =
            serde_json::json!({"id":CONFIG,"digest":MANIFEST,"repo_digests":null,"volumes":null});
        assert!(super::super::image_policy::offline_numeric_selected(
            &serde_json::to_vec(&good).unwrap(),
            CONFIG,
            MANIFEST
        )
        .is_ok());
        for (key, bad) in [
            ("id", serde_json::json!("short")),
            ("digest", serde_json::json!(CONFIG)),
            ("volumes", serde_json::json!({"/data":{}})),
        ] {
            let mut item = good.clone();
            item[key] = bad;
            assert!(super::super::image_policy::offline_numeric_selected(
                &serde_json::to_vec(&item).unwrap(),
                CONFIG,
                MANIFEST
            )
            .is_err());
        }
        let status="Uid:\t66536 66536 66536 66536\nGid:\t66536 66536 66536 66536\nGroups:\t\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n";
        let outer = b"0 0 131072\n";
        let child = b"0 65536 65536\n";
        assert!(verify_numeric_mapping(1000, 1000, outer, outer, child, child, status).is_ok());
        for altered in [
            status.replace("Groups:\t\n", "Groups:\t65536\n"),
            status.replace("66536", "65536"),
            status.replace("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
            status.replace("CapEff:\t0000000000000000", "CapEff:\t0000000000000001"),
        ] {
            assert!(
                verify_numeric_mapping(1000, 1000, outer, outer, child, child, &altered).is_err()
            );
        }
        assert!(verify_numeric_mapping(1000, 1000, outer, outer, outer, child, status).is_err());
    }
    #[tokio::test]
    async fn auth_and_fixed_input_precede_mutation_and_no_ordinary_routes() {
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
            let response = String::from_utf8(raw).unwrap();
            assert_eq!(
                response
                    .split("\r\n\r\n")
                    .next()
                    .unwrap()
                    .lines()
                    .filter(|line| line.to_ascii_lowercase().starts_with("cache-control:"))
                    .collect::<Vec<_>>(),
                ["cache-control: no-store"]
            );
            response
        }
        assert!(
            req(addr, "POST", "/guest/v1/kvm/numeric-echo-proof", false, "")
                .await
                .starts_with("HTTP/1.1 401 ")
        );
        assert!(
            req(addr, "POST", "/guest/v1/kvm/numeric-echo-proof", true, "x")
                .await
                .starts_with("HTTP/1.1 400 ")
        );
        assert!(
            req(addr, "POST", "/guest/v1/kvm/numeric-echo-proof", true, "")
                .await
                .starts_with("HTTP/1.1 503 ")
        );
        assert!(req(addr, "GET", "/guest/v1/health", false, "")
            .await
            .starts_with("HTTP/1.1 401 "));
        assert!(req(addr, "POST", "/guest/v1/health", true, "")
            .await
            .starts_with("HTTP/1.1 405 "));
        assert!(
            req(addr, "POST", "/guest/v1/kvm/numeric-echo-proof", true, "xx")
                .await
                .starts_with("HTTP/1.1 413 ")
        );
        for (method, path) in [
            ("GET", "/guest/v1/containers"),
            ("POST", "/guest/v1/containers"),
            ("POST", "/guest/v1/containers/name/start"),
            ("POST", "/guest/v1/containers/name/stop"),
            ("DELETE", "/guest/v1/containers/name"),
            ("POST", "/guest/v1/quiesce"),
            ("GET", "/guest/v1/containers/name/remap-proof"),
            ("POST", "/guest/v1/kvm/app-prefetch"),
        ] {
            assert!(req(addr, method, path, true, "")
                .await
                .starts_with("HTTP/1.1 404 "));
        }
        server.abort();
    }
    #[tokio::test]
    async fn successful_authenticated_fixture_receipts_use_exact_no_store() {
        use axum::{
            routing::{get, post},
            Router,
        };
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        async fn successful_health(headers: HeaderMap, State(state): State<AppState>) -> Response {
            checked_health(&headers, &state, || Ok(()))
        }
        async fn successful_proof(headers: HeaderMap, State(state): State<AppState>) -> Response {
            if let Err(r) = check_auth(&headers, &state) {
                return r;
            }
            proof_success()
        }
        let state = AppState {
            token_hash: Arc::new(Some(ironcell_core::auth::hash_token("fixture"))),
            listen_port: 9444,
            pids_controller_ready: false,
            vendor_seccomp_ready: false,
            mutation_lock: Default::default(),
        };
        // Only the operation success seam is synthetic, never invoking
        // live Podman or pretending local maps match. Same response
        // construction and actual middleware as production-shaped fixture.
        let router = Router::new()
            .route("/guest/v1/health", get(successful_health))
            .route("/guest/v1/kvm/numeric-echo-proof", post(successful_proof))
            .layer(axum::middleware::map_response(no_store))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        for (method, path, expected) in [
            (
                "GET",
                "/guest/v1/health",
                serde_json::json!({"status":"ok","agent":"ironcell-guestd","guest_variant":MARKER}),
            ),
            ("POST", "/guest/v1/kvm/numeric-echo-proof", receipt()),
        ] {
            let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
            socket.write_all(format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer fixture\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
            let mut raw = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), socket.read_to_end(&mut raw))
                .await
                .unwrap()
                .unwrap();
            let response = String::from_utf8(raw).unwrap();
            let (headers, body) = response.split_once("\r\n\r\n").unwrap();
            assert!(headers.starts_with("HTTP/1.1 200 "));
            assert_eq!(
                headers
                    .lines()
                    .filter(|line| line.to_ascii_lowercase().starts_with("cache-control:"))
                    .collect::<Vec<_>>(),
                ["cache-control: no-store"]
            );
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(body).unwrap(),
                expected
            );
        }
        server.abort();
    }
    #[test]
    fn exact_fixed_argv_and_receipt() {
        let a = run_args(CONFIG);
        assert_eq!(a.last().unwrap(), CONFIG);
        assert!(a.contains(&"--user=1000:1000".into()) && a.contains(&"--pull=never".into()));
        for forbidden in [
            "-p",
            "--publish",
            "--volume",
            "--env",
            "--entrypoint",
            "--cap-add",
            "--privileged",
            "--replace",
        ] {
            assert!(!a
                .iter()
                .any(|v| v == forbidden || v.starts_with(&format!("{forbidden}="))));
        }
        assert_eq!(receipt()["guest_uid"], 66536);
        assert_eq!(receipt()["offline_content_verified"], true);
        assert!(!exact_hash(b"wrong", MANIFEST));
        assert!(exact_inventory(
            format!("{CONFIG}\n").as_bytes(),
            Some(CONFIG)
        ));
        assert!(!exact_inventory(b"other\n", Some(CONFIG)));
    }
}

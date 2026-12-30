// SPDX-License-Identifier: AGPL-3.0-only
//! Offline, same-cell disk snapshots. No caller-supplied filesystem paths.
use super::{json_err, meta_of, AppState};
use anyhow::{anyhow, bail, ensure, Context, Result};
use axum::{
    extract::{Path as ApiPath, Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use chrono::{DateTime, Utc};
use ironcell_core::{validate::validate_cell_name, AuditEvent, AuditOutcome, CellState, Config};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    ffi::{CString, OsStr},
    fs::{File, Metadata},
    io::{self, Read, Seek, SeekFrom, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Component, Path},
    sync::atomic::Ordering,
};
use uuid::Uuid;

const DISK: &str = "rootfs.ext4";
const MANIFEST: &str = "manifest.json";
const PENDING: &str = "pending.ext4";
const MAX_MANIFEST: u64 = 256 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct WorkloadIdentity {
    name: String,
    created_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
struct CellIdentity {
    name: String,
    created_at: DateTime<Utc>,
    workloads: Vec<WorkloadIdentity>,
    config_sha256: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SnapshotMetadata {
    schema_version: u32,
    cell_name: String,
    snapshot_id: String,
    cell_created_at: DateTime<Utc>,
    created_at: DateTime<Utc>,
    disk_bytes: u64,
    sha256: String,
    workloads: Vec<WorkloadIdentity>,
    cell_config_sha256: String,
}

#[derive(Debug, Serialize)]
struct RestoreResponse {
    cell_name: String,
    snapshot_id: String,
    restored_sha256: String,
    recovery_id: String,
}

fn name_c(name: &OsStr) -> Result<CString> {
    ensure!(
        !name.is_empty()
            && name.as_bytes() != b"."
            && name.as_bytes() != b".."
            && !name.as_bytes().contains(&b'/'),
        "unsafe path component"
    );
    CString::new(name.as_bytes()).context("unsafe path component")
}

fn uid() -> u32 {
    // SAFETY: geteuid has no pointer arguments.
    unsafe { libc::geteuid() }
}

struct Directory(File);
impl Directory {
    /// Traverse an absolute configured path without following a symlink in
    /// any component. Trusted ancestors (e.g. /tmp during tests) need not
    /// have the same owner; the final state directory and managed children do.
    fn open_absolute(path: &Path) -> Result<Self> {
        ensure!(
            path.is_absolute(),
            "configured state directory is not absolute"
        );
        let mut dir = Self(File::open("/")?);
        for component in path.components() {
            match component {
                Component::RootDir => (),
                Component::Normal(name) => {
                    dir = Self(dir.open_os(name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?)
                }
                _ => bail!("unsafe configured state directory component"),
            }
        }
        dir.check(false)?;
        Ok(dir)
    }

    fn check(&self, private: bool) -> Result<()> {
        let m = self.0.metadata()?;
        ensure!(
            m.is_dir() && m.uid() == uid() && m.mode() & 0o022 == 0,
            "managed directory must be owned by daemon and not writable by others"
        );
        ensure!(
            !private || m.mode() & 0o077 == 0,
            "snapshot directory must be private"
        );
        Ok(())
    }

    fn open_os(&self, name: &OsStr, flags: i32, mode: libc::mode_t) -> Result<File> {
        let name = name_c(name)?;
        // SAFETY: dirfd is owned, CString remains valid for the call, and a
        // new nonnegative descriptor transfers ownership to File.
        let fd = unsafe {
            libc::openat(
                self.0.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                mode,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    fn child(&self, name: &str, private: bool) -> Result<Self> {
        let child = Self(self.open_os(OsStr::new(name), libc::O_RDONLY | libc::O_DIRECTORY, 0)?);
        child.check(private)?;
        Ok(child)
    }

    fn mkdir(&self, name: &str, exclusive: bool) -> Result<Self> {
        let c = name_c(OsStr::new(name))?;
        let rc = unsafe { libc::mkdirat(self.0.as_raw_fd(), c.as_ptr(), 0o700) };
        if rc != 0 {
            let error = io::Error::last_os_error();
            if exclusive || error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error.into());
            }
        }
        let child = self.child(name, true)?;
        self.sync()?;
        Ok(child)
    }

    fn regular(&self, name: &str, private: bool) -> Result<File> {
        // NONBLOCK avoids getting stuck on an unexpected FIFO before fstat.
        let file = self.open_os(OsStr::new(name), libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
        let m = file.metadata()?;
        ensure!(
            m.is_file() && m.nlink() == 1 && m.uid() == uid() && m.mode() & 0o022 == 0,
            "managed file must be a regular, singly linked, daemon-owned file"
        );
        ensure!(
            !private || m.mode() & 0o077 == 0,
            "snapshot file must be private"
        );
        Ok(file)
    }

    fn new_file(&self, name: &str) -> Result<File> {
        self.open_os(
            OsStr::new(name),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            0o600,
        )
    }

    fn sync(&self) -> Result<()> {
        self.0.sync_all().context("sync managed directory")
    }

    fn unlink_best_effort(&self, name: &str, directory: bool) {
        if let Ok(c) = name_c(OsStr::new(name)) {
            unsafe {
                libc::unlinkat(
                    self.0.as_raw_fd(),
                    c.as_ptr(),
                    if directory { libc::AT_REMOVEDIR } else { 0 },
                )
            };
        }
    }

    fn rename(&self, from: &str, target: &Directory, to: &str, flags: libc::c_uint) -> Result<()> {
        let (from, to) = (name_c(OsStr::new(from))?, name_c(OsStr::new(to))?);
        // No fallback to overwrite or non-atomic restore on unsupported
        // filesystems. In particular RENAME_EXCHANGE must be atomic.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                self.0.as_raw_fd(),
                from.as_ptr(),
                target.0.as_raw_fd(),
                to.as_ptr(),
                flags,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(())
    }

    fn entries(&self) -> Result<Vec<String>> {
        let mut names = Vec::new();
        // procfd resolves to the already-open directory, not a mutable
        // pathname. Child entries are opened via nofollow openat later.
        for entry in std::fs::read_dir(format!("/proc/self/fd/{}", self.0.as_raw_fd()))? {
            let name = entry?
                .file_name()
                .into_string()
                .map_err(|_| anyhow!("invalid snapshot filename"))?;
            if !name.starts_with('.') {
                names.push(name);
            }
        }
        names.sort();
        Ok(names)
    }
}

/// Cleanup incomplete writes only before a successful atomic publication.
/// After an exchange the staging file is the old disk and must NEVER be
/// removed, including when a subsequent fsync reports an error.
struct Staging<'a> {
    parent: &'a Directory,
    id: String,
    dir: Directory,
    cleanup: bool,
}
impl<'a> Staging<'a> {
    fn new(parent: &'a Directory, id: String) -> Result<Self> {
        let dir = parent.mkdir(&id, true)?;
        Ok(Self {
            parent,
            id,
            dir,
            cleanup: true,
        })
    }
    fn keep(&mut self) {
        self.cleanup = false;
    }
}
impl Drop for Staging<'_> {
    fn drop(&mut self) {
        if self.cleanup {
            for name in [DISK, MANIFEST, PENDING] {
                self.dir.unlink_best_effort(name, false);
            }
            self.parent.unlink_best_effort(&self.id, true);
            let _ = self.parent.sync();
        }
    }
}

fn metadata_unchanged(before: &Metadata, after: &Metadata) -> bool {
    before.dev() == after.dev()
        && before.ino() == after.ino()
        && before.len() == after.len()
        && before.mtime() == after.mtime()
        && before.mtime_nsec() == after.mtime_nsec()
        && before.ctime() == after.ctime()
        && before.ctime_nsec() == after.ctime_nsec()
}

/// Hash logical bytes, preserving all-zero chunks as holes to avoid expanding
/// a sparse raw ext4 disk. A short read, source change or sync failure aborts.
fn copy_disk(mut source: &File, mut target: File, before: &Metadata) -> Result<String> {
    let len = before.len();
    ensure!(len > 0, "empty cell disk");
    let mut hash = Sha256::new();
    let mut buffer = vec![0u8; 1024 * 1024];
    let zero = vec![0u8; buffer.len()];
    let mut copied = 0u64;
    while copied < len {
        let n = (len - copied).min(buffer.len() as u64) as usize;
        source
            .read_exact(&mut buffer[..n])
            .context("read complete disk")?;
        hash.update(&buffer[..n]);
        if buffer[..n] == zero[..n] {
            target.seek(SeekFrom::Current(n as i64))?;
        } else {
            target.write_all(&buffer[..n])?;
        }
        copied += n as u64;
    }
    ensure!(
        source.read(&mut buffer[..1])? == 0 && metadata_unchanged(before, &source.metadata()?),
        "cell disk changed during copy; refusing publication"
    );
    target.set_len(len)?;
    target.sync_all()?;
    Ok(hex::encode(hash.finalize()))
}

fn vm_directory(cfg: &Config, name: &str) -> Result<Directory> {
    validate_cell_name(name)?;
    Directory::open_absolute(&cfg.state_dir)?
        .child("vms", false)?
        .child(name, false)
}

fn snapshot_directory(cfg: &Config, name: &str, create: bool) -> Result<Directory> {
    validate_cell_name(name)?;
    let root = Directory::open_absolute(&cfg.state_dir)?;
    if create {
        root.mkdir("snapshots", false)?.mkdir(name, false)
    } else {
        root.child("snapshots", true)?.child(name, true)
    }
}

/// Refuse to start, snapshot or restore while an interrupted disk exchange
/// may have left either the staged snapshot or original disk in pending.ext4.
pub(super) fn ensure_no_interrupted_restore(cfg: &Config, name: &str) -> Result<()> {
    let vm = match vm_directory(cfg, name) {
        Ok(vm) => vm,
        Err(e)
            if e.downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
        {
            return Ok(())
        }
        Err(e) => return Err(e),
    };
    for entry in vm
        .entries()?
        .into_iter()
        .filter(|name| name.starts_with("recovery-"))
    {
        let dir = vm.child(&entry, true)?;
        match dir.open_os(OsStr::new(PENDING), libc::O_PATH, 0) {
            Ok(_) => bail!(
                "interrupted disk restore in {entry}; reconcile before starting or snapshotting"
            ),
            Err(e)
                if e.downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// A manually orphaned Cloud Hypervisor with an open descriptor can exist
/// despite missing daemon state and runtime names. Check likely live VMMs'
/// file descriptors by inode, not their displayed string path.
fn ensure_no_vmm_disk_handles(cfg: &Config, disk: &Metadata) -> Result<()> {
    let configured = cfg
        .runtime
        .cloud_hypervisor_bin
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or("cloud-hypervisor");
    let prefix: String = configured.chars().take(15).collect();
    for proc in std::fs::read_dir("/proc")? {
        let proc = proc?;
        if !proc.file_name().as_bytes().iter().all(u8::is_ascii_digit) {
            continue;
        }
        let path = proc.path();
        let comm = match std::fs::read_to_string(path.join("comm")) {
            Ok(comm) => comm,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            // Ignore unrelated inaccessible processes; an accessible
            // Cloud Hypervisor comm is checked conservatively below.
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => continue,
            Err(e) => return Err(e).context("inspect process identity"),
        };
        if comm.trim() != prefix && comm.trim() != "cloud-hyperviso" {
            continue;
        }
        let handles = match std::fs::read_dir(path.join("fd")) {
            Ok(handles) => handles,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e).context("cannot verify running VMM disk handles"),
        };
        for handle in handles {
            let handle = handle?;
            let metadata = match std::fs::metadata(handle.path()) {
                Ok(metadata) => metadata,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e).context("cannot inspect running VMM disk handle"),
            };
            ensure!(
                metadata.ino() != disk.ino() || metadata.dev() != disk.dev(),
                "a Cloud Hypervisor process still has the cell disk open"
            );
        }
    }
    Ok(())
}

fn no_path(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(_) => bail!("runtime socket or TAP still exists"),
        Err(e) => Err(e).context("cannot verify runtime resource absence"),
    }
}

async fn stopped_identity(
    state: &AppState,
    name: &str,
) -> std::result::Result<CellIdentity, (StatusCode, String)> {
    let store = state.store.read().await;
    let cell = store
        .cells
        .get(name)
        .ok_or((StatusCode::NOT_FOUND, "cell not found".into()))?;
    if cell.state != CellState::Stopped
        || cell.pid.is_some()
        || cell.process_identity.is_some()
        || store.desired_cells.contains(name)
        || store
            .port_forwards
            .iter()
            .any(|r| r.cell_name == name && r.active)
        || store
            .containers
            .values()
            .any(|c| c.cell_name == name && c.state != "stopped")
    {
        return Err((
            StatusCode::CONFLICT,
            "stop and quiesce the cell completely before snapshot/restore".into(),
        ));
    }
    let socket = crate::vmm::cell_socket_path(&state.cfg, name);
    if Path::new(&cell.socket_path) != socket {
        return Err((
            StatusCode::CONFLICT,
            "cell socket ownership is uncertain".into(),
        ));
    }
    let tap = Path::new("/sys/class/net").join(crate::network::tap_name_for_cell(name));
    no_path(&socket)
        .and_then(|_| no_path(&tap))
        .map_err(|e| (StatusCode::CONFLICT, e.to_string()))?;
    let workloads = store
        .containers
        .values()
        .filter(|c| c.cell_name == name)
        .map(|c| WorkloadIdentity {
            name: c.name.clone(),
            created_at: c.created_at,
        })
        .collect();
    // Only public, immutable cell allocation fields; never hash or copy
    // credentials, guest tokens or environment/spec values into this record.
    let config_bytes = serde_json::to_vec(&(
        cell.kind,
        cell.vcpus,
        cell.memory_mib,
        cell.disk_gib,
        &cell.ip_address,
        cell.reserved_memory_mib,
        cell.container_count,
    ))
    .map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "cannot fingerprint cell configuration".into(),
        )
    })?;
    Ok(CellIdentity {
        name: name.into(),
        created_at: cell.created_at,
        workloads,
        config_sha256: hex::encode(Sha256::digest(config_bytes)),
    })
}

fn read_manifest(dir: &Directory, name: &str, snapshot: &str) -> Result<SnapshotMetadata> {
    let file = dir.regular(MANIFEST, true)?;
    ensure!(
        file.metadata()?.len() <= MAX_MANIFEST,
        "snapshot manifest too large"
    );
    let mut bytes = Vec::new();
    file.take(MAX_MANIFEST + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_MANIFEST,
        "snapshot manifest too large"
    );
    let metadata: SnapshotMetadata =
        serde_json::from_slice(&bytes).context("invalid snapshot manifest")?;
    ensure!(
        metadata.schema_version == 1
            && metadata.cell_name == name
            && metadata.snapshot_id == snapshot
            && metadata.disk_bytes > 0
            && metadata.sha256.len() == 64
            && metadata
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "snapshot manifest identity, version or checksum invalid"
    );
    ensure!(
        metadata.cell_config_sha256.len() == 64
            && metadata
                .cell_config_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && metadata
                .workloads
                .iter()
                .all(|entry| validate_cell_name(&entry.name).is_ok())
            && metadata
                .workloads
                .windows(2)
                .all(|pair| pair[0].name < pair[1].name),
        "snapshot manifest workload or allocation identity invalid"
    );
    Ok(metadata)
}

fn create_snapshot(cfg: &Config, cell: &CellIdentity, snapshot: &str) -> Result<SnapshotMetadata> {
    validate_cell_name(snapshot)?;
    ensure_no_interrupted_restore(cfg, &cell.name)?;
    let vm = vm_directory(cfg, &cell.name)?;
    let source = vm.regular(DISK, false)?;
    let before = source.metadata()?;
    ensure_no_vmm_disk_handles(cfg, &before)?;
    let snapshots = snapshot_directory(cfg, &cell.name, true)?;
    // Refuse existing names before expensive copy, including broken symlinks.
    match snapshots.open_os(OsStr::new(snapshot), libc::O_PATH, 0) {
        Ok(_) => bail!("snapshot already exists; refusing overwrite"),
        Err(e)
            if e.downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) => {}
        Err(e) => return Err(e),
    }
    let mut stage = Staging::new(&snapshots, format!(".stage-{}", Uuid::new_v4()))?;
    let sha256 = copy_disk(&source, stage.dir.new_file(DISK)?, &before)?;
    ensure!(
        metadata_unchanged(&before, &vm.regular(DISK, false)?.metadata()?),
        "live disk identity changed during copy"
    );
    ensure_no_vmm_disk_handles(cfg, &before)?;
    let manifest = SnapshotMetadata {
        schema_version: 1,
        cell_name: cell.name.clone(),
        snapshot_id: snapshot.into(),
        cell_created_at: cell.created_at,
        created_at: Utc::now(),
        disk_bytes: before.len(),
        sha256,
        workloads: cell.workloads.clone(),
        cell_config_sha256: cell.config_sha256.clone(),
    };
    let bytes = serde_json::to_vec_pretty(&manifest)?;
    ensure!(
        bytes.len() as u64 <= MAX_MANIFEST,
        "snapshot manifest too large"
    );
    let mut file = stage.dir.new_file(MANIFEST)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    stage.dir.sync()?;
    snapshots
        .rename(&stage.id, &snapshots, snapshot, libc::RENAME_NOREPLACE)
        .context("publish snapshot (existing snapshot is never replaced)")?;
    stage.keep();
    snapshots.sync()?;
    Ok(manifest)
}

fn list_snapshots(cfg: &Config, name: &str) -> Result<Vec<SnapshotMetadata>> {
    let snapshots = match snapshot_directory(cfg, name, false) {
        Ok(dir) => dir,
        Err(e)
            if e.downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
        {
            return Ok(Vec::new())
        }
        Err(e) => return Err(e),
    };
    snapshots
        .entries()?
        .into_iter()
        .map(|id| {
            validate_cell_name(&id)?;
            read_manifest(&snapshots.child(&id, true)?, name, &id)
        })
        .collect()
}

/// If this returns error after publication, uncertain is set and mutations
/// must be disabled until an operator verifies live and retained disk state.
fn restore_snapshot(
    cfg: &Config,
    cell: &CellIdentity,
    snapshot: &str,
    uncertain: &mut bool,
) -> Result<RestoreResponse> {
    validate_cell_name(snapshot)?;
    ensure_no_interrupted_restore(cfg, &cell.name)?;
    let vm = vm_directory(cfg, &cell.name)?;
    let current = vm.regular(DISK, false)?;
    let before = current.metadata()?;
    ensure_no_vmm_disk_handles(cfg, &before)?;
    let snapshots = snapshot_directory(cfg, &cell.name, false)?;
    let snapshot_dir = snapshots.child(snapshot, true)?;
    let metadata = read_manifest(&snapshot_dir, &cell.name, snapshot)?;
    ensure!(
        metadata.cell_created_at == cell.created_at
            && metadata.workloads == cell.workloads
            && metadata.cell_config_sha256 == cell.config_sha256,
        "snapshot belongs to a different cell incarnation, allocation or workload inventory"
    );
    let source = snapshot_dir.regular(DISK, true)?;
    let source_meta = source.metadata()?;
    ensure!(
        source_meta.len() == metadata.disk_bytes && before.len() == metadata.disk_bytes,
        "snapshot and current disk lengths do not match manifest"
    );

    let id = format!("recovery-{}", Uuid::new_v4());
    let mut stage = Staging::new(&vm, id.clone())?;
    let sha256 = copy_disk(&source, stage.dir.new_file(PENDING)?, &source_meta)?;
    ensure!(
        sha256 == metadata.sha256,
        "snapshot checksum mismatch; current disk unchanged"
    );
    ensure!(
        metadata_unchanged(&before, &vm.regular(DISK, false)?.metadata()?),
        "current disk changed during verification; refusing restore"
    );
    ensure_no_vmm_disk_handles(cfg, &before)?;
    stage.dir.sync()?;
    vm.sync()?;
    vm.rename(DISK, &stage.dir, PENDING, libc::RENAME_EXCHANGE)
        .context("atomic restore exchange unsupported or failed; current disk unchanged")?;
    // The verified snapshot is now the cell's disk; the original is now
    // pending.ext4. Never clean up that original on errors.
    stage.keep();
    *uncertain = true;
    (|| -> Result<()> {
        vm.sync()?;
        stage.dir.sync()?;
        stage.dir.rename(PENDING, &stage.dir, DISK, libc::RENAME_NOREPLACE)?;
        stage.dir.sync()?;
        Ok(())
    })().with_context(|| format!("disk exchange occurred; prior disk retained in {id}/pending.ext4 or {id}/rootfs.ext4; reconcile before starting"))?;
    *uncertain = false;
    Ok(RestoreResponse {
        cell_name: cell.name.clone(),
        snapshot_id: snapshot.into(),
        restored_sha256: sha256,
        recovery_id: id,
    })
}

pub(super) async fn list(
    State(state): State<AppState>,
    ApiPath(name): ApiPath<String>,
    req: Request,
) -> Response {
    let meta = meta_of(req.extensions());
    if let Err(e) = validate_cell_name(&name) {
        return json_err(StatusCode::BAD_REQUEST, &e.to_string(), &meta.request_id);
    }
    if !state.store.read().await.cells.contains_key(&name) {
        return json_err(StatusCode::NOT_FOUND, "cell not found", &meta.request_id);
    }
    match list_snapshots(&state.cfg, &name) {
        Ok(items) => Json(items).into_response(),
        Err(e) => json_err(StatusCode::CONFLICT, &e.to_string(), &meta.request_id),
    }
}

pub(super) async fn create(
    State(state): State<AppState>,
    ApiPath((name, snapshot)): ApiPath<(String, String)>,
    req: Request,
) -> Response {
    let meta = meta_of(req.extensions());
    for id in [&name, &snapshot] {
        if let Err(e) = validate_cell_name(id) {
            return json_err(StatusCode::BAD_REQUEST, &e.to_string(), &meta.request_id);
        }
    }
    let cell = match stopped_identity(&state, &name).await {
        Ok(cell) => cell,
        Err((code, message)) => return json_err(code, &message, &meta.request_id),
    };
    // This cannot be detached on request cancellation: middleware holds the
    // mutation lock until this synchronous work completes. block_in_place
    // allows other runtime workers to serve read-only requests.
    let result = tokio::task::block_in_place(|| create_snapshot(&state.cfg, &cell, &snapshot));
    state
        .audit
        .record(&AuditEvent::new(
            &meta.request_id,
            &meta.actor,
            &meta.source,
            "cell.snapshot.create",
            format!("{name}/{snapshot}"),
            if result.is_ok() {
                AuditOutcome::Success
            } else {
                AuditOutcome::Failure
            },
            None,
        ))
        .await;
    match result {
        Ok(metadata) => (StatusCode::CREATED, Json(metadata)).into_response(),
        Err(e) => json_err(StatusCode::CONFLICT, &format!("{e:#}"), &meta.request_id),
    }
}

pub(super) async fn restore(
    State(state): State<AppState>,
    ApiPath((name, snapshot)): ApiPath<(String, String)>,
    req: Request,
) -> Response {
    let meta = meta_of(req.extensions());
    for id in [&name, &snapshot] {
        if let Err(e) = validate_cell_name(id) {
            return json_err(StatusCode::BAD_REQUEST, &e.to_string(), &meta.request_id);
        }
    }
    let cell = match stopped_identity(&state, &name).await {
        Ok(cell) => cell,
        Err((code, message)) => return json_err(code, &message, &meta.request_id),
    };
    let mut uncertain = false;
    let result = tokio::task::block_in_place(|| {
        restore_snapshot(&state.cfg, &cell, &snapshot, &mut uncertain)
    });
    if uncertain {
        state.persistence_failed.store(true, Ordering::Release);
    }
    state
        .audit
        .record(&AuditEvent::new(
            &meta.request_id,
            &meta.actor,
            &meta.source,
            "cell.snapshot.restore",
            format!("{name}/{snapshot}"),
            if result.is_ok() {
                AuditOutcome::Success
            } else {
                AuditOutcome::Failure
            },
            None,
        ))
        .await;
    match result {
        Ok(metadata) => Json(metadata).into_response(),
        Err(e) => json_err(
            if uncertain {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::CONFLICT
            },
            &format!("{e:#}"),
            &meta.request_id,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{symlink, PermissionsExt},
        path::PathBuf,
    };

    struct Fixture {
        root: PathBuf,
        cfg: Config,
        cell: CellIdentity,
    }
    impl Fixture {
        fn new() -> Self {
            let root =
                std::env::temp_dir().join(format!("ironcell-snapshot-test-{}", Uuid::new_v4()));
            fs::create_dir(&root).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            let mut cfg = Config {
                state_dir: root.join("state"),
                audit_log_path: root.join("audit.jsonl"),
                ..Config::default()
            };
            cfg.runtime.run_dir = root.join("run");
            fs::create_dir_all(cfg.state_dir.join("vms").join("alpha")).unwrap();
            fs::create_dir(&cfg.runtime.run_dir).unwrap();
            let cell = CellIdentity {
                name: "alpha".into(),
                created_at: Utc::now(),
                workloads: vec![WorkloadIdentity {
                    name: "service".into(),
                    created_at: Utc::now(),
                }],
                config_sha256: "a".repeat(64),
            };
            Self { root, cfg, cell }
        }
        fn disk(&self) -> PathBuf {
            crate::vmm::cell_disk_path(&self.cfg, "alpha")
        }
        fn snapshot(&self, id: &str) -> PathBuf {
            self.cfg.state_dir.join("snapshots/alpha").join(id)
        }
        fn initial_bytes() -> Vec<u8> {
            let mut bytes = vec![0; 3 * 1024 * 1024];
            bytes[..4].copy_from_slice(b"old!");
            bytes[2 * 1024 * 1024..2 * 1024 * 1024 + 5].copy_from_slice(b"data!");
            bytes
        }
        fn write_initial(&self) -> Vec<u8> {
            let bytes = Self::initial_bytes();
            fs::write(self.disk(), &bytes).unwrap();
            bytes
        }
        fn recovery_entries(&self) -> Vec<String> {
            fs::read_dir(self.disk().parent().unwrap())
                .unwrap()
                .filter_map(|entry| {
                    let name = entry.unwrap().file_name().to_string_lossy().into_owned();
                    name.starts_with("recovery-").then_some(name)
                })
                .collect()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn offline_snapshot_and_restore_preserve_exact_bytes_and_prior_disk() {
        let f = Fixture::new();
        let initial = f.write_initial();
        assert!(list_snapshots(&f.cfg, "alpha").unwrap().is_empty());
        let meta = create_snapshot(&f.cfg, &f.cell, "first").unwrap();
        assert_eq!(meta.sha256, hex::encode(Sha256::digest(&initial)));
        let snapshot = f.snapshot("first");
        assert_eq!(fs::read(snapshot.join(DISK)).unwrap(), initial);
        assert_eq!(
            fs::metadata(snapshot.join(DISK))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(snapshot.join(MANIFEST))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&snapshot).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(list_snapshots(&f.cfg, "alpha").unwrap().len(), 1);
        let mut changed = initial.clone();
        changed[..4].copy_from_slice(b"new!");
        fs::write(f.disk(), &changed).unwrap();
        assert!(create_snapshot(&f.cfg, &f.cell, "first").is_err());
        assert_eq!(fs::read(snapshot.join(DISK)).unwrap(), initial);
        let mut uncertain = false;
        let restored = restore_snapshot(&f.cfg, &f.cell, "first", &mut uncertain).unwrap();
        assert!(!uncertain);
        assert_eq!(restored.restored_sha256, meta.sha256);
        assert_eq!(fs::read(f.disk()).unwrap(), initial);
        let prior = f
            .disk()
            .parent()
            .unwrap()
            .join(restored.recovery_id)
            .join(DISK);
        assert_eq!(fs::read(prior).unwrap(), changed);
        assert!(ensure_no_interrupted_restore(&f.cfg, "alpha").is_ok());
    }

    #[test]
    fn tampered_snapshot_wrong_identity_and_symlinks_do_not_mutate_disk() {
        let f = Fixture::new();
        let initial = f.write_initial();
        create_snapshot(&f.cfg, &f.cell, "original").unwrap();
        let modified = vec![42; initial.len()];
        fs::write(f.disk(), &modified).unwrap();
        let mut uncertain = false;
        let mut changed_cell = f.cell.clone();
        changed_cell.workloads.clear();
        assert!(restore_snapshot(&f.cfg, &changed_cell, "original", &mut uncertain).is_err());
        changed_cell = f.cell.clone();
        changed_cell.config_sha256 = "b".repeat(64);
        assert!(restore_snapshot(&f.cfg, &changed_cell, "original", &mut uncertain).is_err());
        changed_cell = f.cell.clone();
        changed_cell.created_at += chrono::Duration::seconds(1);
        assert!(restore_snapshot(&f.cfg, &changed_cell, "original", &mut uncertain).is_err());
        assert_eq!(fs::read(f.disk()).unwrap(), modified);
        let disk = f.snapshot("original").join(DISK);
        let corrupt = vec![99; initial.len()];
        fs::write(&disk, corrupt).unwrap();
        assert!(
            restore_snapshot(&f.cfg, &f.cell, "original", &mut uncertain)
                .unwrap_err()
                .to_string()
                .contains("checksum")
        );
        assert!(!uncertain);
        assert_eq!(fs::read(f.disk()).unwrap(), modified);
        assert!(f.recovery_entries().is_empty());
        fs::remove_file(&disk).unwrap();
        let outside = f.root.join("outside.ext4");
        fs::write(&outside, &initial).unwrap();
        symlink(&outside, &disk).unwrap();
        assert!(restore_snapshot(&f.cfg, &f.cell, "original", &mut uncertain).is_err());
        assert_eq!(fs::read(f.disk()).unwrap(), modified);
        assert_eq!(fs::read(&outside).unwrap(), initial);
        fs::remove_file(f.disk()).unwrap();
        symlink(&outside, f.disk()).unwrap();
        assert!(create_snapshot(&f.cfg, &f.cell, "second").is_err());
        assert_eq!(fs::read(&outside).unwrap(), initial);
        assert!(create_snapshot(&f.cfg, &f.cell, "../outside").is_err());
        assert!(!f.snapshot("second").exists());
    }

    #[test]
    fn truncated_source_aborts_without_leaving_published_or_staged_data() {
        let f = Fixture::new();
        f.write_initial();
        let vm = vm_directory(&f.cfg, "alpha").unwrap();
        let source = vm.regular(DISK, false).unwrap();
        let before = source.metadata().unwrap();
        let snapshots = snapshot_directory(&f.cfg, "alpha", true).unwrap();
        {
            let stage = Staging::new(&snapshots, ".fault-stage".into()).unwrap();
            fs::OpenOptions::new()
                .write(true)
                .open(f.disk())
                .unwrap()
                .set_len(10)
                .unwrap();
            assert!(copy_disk(&source, stage.dir.new_file(DISK).unwrap(), &before).is_err());
        }
        assert!(fs::read_dir(f.cfg.state_dir.join("snapshots/alpha"))
            .unwrap()
            .next()
            .is_none());
        assert_eq!(fs::metadata(f.disk()).unwrap().len(), 10);
    }

    #[test]
    fn live_vmm_disk_handle_is_refused_even_without_socket_or_state() {
        use std::{
            io::{BufRead, BufReader},
            process::{Command, Stdio},
        };
        let f = Fixture::new();
        f.write_initial();
        // Disposable child holds a real descriptor and identifies itself as
        // a VMM. It never invokes a hypervisor or alters host configuration.
        let mut child = Command::new("python3")
            .args(["-c", "import ctypes,sys,time; h=open(sys.argv[1],'rb'); assert ctypes.CDLL(None).prctl(15,b'cloud-hyperviso',0,0,0)==0; print('ready',flush=True); time.sleep(20)"])
            .arg(f.disk()).stdout(Stdio::piped()).spawn().unwrap();
        let mut ready = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        let result = create_snapshot(&f.cfg, &f.cell, "blocked");
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(ready.trim(), "ready");
        assert!(result.unwrap_err().to_string().contains("disk open"));
        assert!(!f.snapshot("blocked").exists());
    }

    #[test]
    fn interrupted_restore_and_snapshot_ancestor_symlink_fail_closed() {
        let f = Fixture::new();
        let initial = f.write_initial();
        let prior = f.disk().parent().unwrap().join("recovery-interrupted");
        fs::create_dir(&prior).unwrap();
        fs::set_permissions(&prior, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(prior.join(PENDING), &initial).unwrap();
        assert!(ensure_no_interrupted_restore(&f.cfg, "alpha").is_err());
        assert!(create_snapshot(&f.cfg, &f.cell, "blocked").is_err());
        fs::rename(prior.join(PENDING), prior.join(DISK)).unwrap();
        assert!(ensure_no_interrupted_restore(&f.cfg, "alpha").is_ok());
        let outside = f.root.join("outside");
        fs::create_dir(&outside).unwrap();
        symlink(&outside, f.cfg.state_dir.join("snapshots")).unwrap();
        assert!(create_snapshot(&f.cfg, &f.cell, "blocked").is_err());
        assert!(fs::read_dir(outside).unwrap().next().is_none());
        assert_eq!(fs::read(f.disk()).unwrap(), initial);
    }

    fn app_state(f: &Fixture) -> AppState {
        use crate::api::{CredentialStore, PersistedState};
        use ironcell_core::{auth::hash_token, CellInfo, CellKind};
        use std::{
            collections::HashMap,
            sync::{atomic::AtomicBool, Arc},
            time::Instant,
        };
        use tokio::sync::{Mutex, RwLock};
        let mut store = PersistedState::default();
        store.cells.insert(
            "alpha".into(),
            CellInfo {
                name: "alpha".into(),
                kind: CellKind::Isolated,
                state: CellState::Stopped,
                vcpus: 2,
                memory_mib: 1024,
                reserved_memory_mib: 0,
                disk_gib: 8,
                ip_address: Some("10.77.0.10".into()),
                socket_path: crate::vmm::cell_socket_path(&f.cfg, "alpha")
                    .display()
                    .to_string(),
                pid: None,
                process_identity: None,
                container_count: 0,
                created_at: f.cell.created_at,
                last_error: None,
            },
        );
        store
            .guest_tokens
            .insert("alpha".into(), "fixture-guest-token-must-not-leak".into());
        AppState {
            audit: Arc::new(crate::audit::AuditLog::new(f.cfg.audit_log_path.clone())),
            cfg: Arc::new(f.cfg.clone()),
            started_at: Instant::now(),
            tls_fingerprint: Arc::new(None),
            token_hash: Arc::new(RwLock::new(hash_token("admin-test"))),
            credentials: Arc::new(RwLock::new(CredentialStore::default())),
            maintenance: Default::default(),
            store: Arc::new(RwLock::new(store)),
            rate_limiter: Arc::new(RwLock::new(HashMap::new())),
            mutation_lock: Arc::new(Mutex::new(())),
            persistence_failed: Arc::new(AtomicBool::new(false)),
        }
    }

    async fn call(
        app: axum::Router,
        method: &str,
        path: &str,
        token: &str,
        body: &str,
    ) -> Response {
        use tower::ServiceExt;
        app.oneshot(
            axum::http::Request::builder()
                .method(method)
                .uri(path)
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
    }
    async fn response_json(resp: Response) -> serde_json::Value {
        serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn actual_router_snapshot_admin_only_and_runtime_preconditions() {
        let f = Fixture::new();
        let initial = f.write_initial();
        let state = app_state(&f);
        let app = crate::api::build_router(state.clone(), true);
        let snapshot_path = "/v1/cells/alpha/snapshots/first";
        let restore_path = "/v1/cells/alpha/snapshots/first/restore";
        for role in ["viewer", "operator"] {
            let body = serde_json::json!({"label": role, "role": role, "ttl_seconds": 3600});
            let token = response_json(
                call(
                    app.clone(),
                    "POST",
                    "/v1/auth/credentials",
                    "admin-test",
                    &body.to_string(),
                )
                .await,
            )
            .await["token"]
                .as_str()
                .unwrap()
                .to_string();
            for (method, path) in [
                ("POST", snapshot_path),
                ("POST", restore_path),
                ("GET", "/v1/cells/alpha/snapshots"),
            ] {
                assert_eq!(
                    call(app.clone(), method, path, &token, "").await.status(),
                    StatusCode::FORBIDDEN
                );
            }
        }
        assert_eq!(
            call(app.clone(), "POST", snapshot_path, "invalid", "")
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let socket = crate::vmm::cell_socket_path(&f.cfg, "alpha");
        symlink(f.root.join("nonexistent"), &socket).unwrap();
        assert_eq!(
            call(app.clone(), "POST", snapshot_path, "admin-test", "")
                .await
                .status(),
            StatusCode::CONFLICT
        );
        fs::remove_file(socket).unwrap();
        state
            .store
            .write()
            .await
            .cells
            .get_mut("alpha")
            .unwrap()
            .pid = Some(123);
        assert_eq!(
            call(app.clone(), "POST", snapshot_path, "admin-test", "")
                .await
                .status(),
            StatusCode::CONFLICT
        );
        state
            .store
            .write()
            .await
            .cells
            .get_mut("alpha")
            .unwrap()
            .pid = None;
        let created = call(app.clone(), "POST", snapshot_path, "admin-test", "").await;
        assert_eq!(created.status(), StatusCode::CREATED);
        let manifest = response_json(created).await;
        assert_eq!(manifest["snapshot_id"], "first");
        assert!(!manifest.to_string().contains("fixture-guest-token"));
        let listed = call(
            app.clone(),
            "GET",
            "/v1/cells/alpha/snapshots",
            "admin-test",
            "",
        )
        .await;
        assert_eq!(listed.status(), StatusCode::OK);
        assert_eq!(response_json(listed).await.as_array().unwrap().len(), 1);
        let changed = vec![42; initial.len()];
        fs::write(f.disk(), &changed).unwrap();
        let restored = call(app.clone(), "POST", restore_path, "admin-test", "").await;
        assert_eq!(restored.status(), StatusCode::OK);
        let restored = response_json(restored).await;
        assert_eq!(fs::read(f.disk()).unwrap(), initial);
        assert_eq!(
            fs::read(
                f.disk()
                    .parent()
                    .unwrap()
                    .join(restored["recovery_id"].as_str().unwrap())
                    .join(DISK)
            )
            .unwrap(),
            changed
        );
        assert!(fs::read_to_string(&f.cfg.audit_log_path)
            .unwrap()
            .contains("cell.snapshot.restore"));
    }
}

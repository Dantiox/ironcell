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

pub(super) mod inventory;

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

    fn unlink(&self, name: &str, directory: bool) -> Result<()> {
        let c = name_c(OsStr::new(name))?;
        let rc = unsafe {
            libc::unlinkat(
                self.0.as_raw_fd(),
                c.as_ptr(),
                if directory { libc::AT_REMOVEDIR } else { 0 },
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(())
    }

    fn unlink_best_effort(&self, name: &str, directory: bool) {
        let _ = self.unlink(name, directory);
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

    fn all_entries(&self) -> Result<Vec<String>> {
        let mut names = Vec::new();
        // procfd resolves to the already-open directory, not a mutable
        // pathname. Child entries are opened via nofollow openat later.
        for entry in std::fs::read_dir(format!("/proc/self/fd/{}", self.0.as_raw_fd()))? {
            let name = entry?
                .file_name()
                .into_string()
                .map_err(|_| anyhow!("invalid snapshot filename"))?;
            names.push(name);
        }
        names.sort();
        Ok(names)
    }

    fn entries(&self) -> Result<Vec<String>> {
        Ok(self
            .all_entries()?
            .into_iter()
            .filter(|name| !name.starts_with('.'))
            .collect())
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
        || store.pending_deployments.values().any(|pending| pending.cell_name == name)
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
    if !cell.guest_variant.is_standard() {
        return Err((StatusCode::CONFLICT,"remap cell snapshots and restore are unsupported".into()));
    }
    if let Some(owner) = &cell.volume_owner {
        super::workload_admission::check_volume_owner(cell, owner)?;
    }
    if store.containers.values().filter(|item| item.cell_name == name).any(|item|
        cell.volume_owner.as_ref().is_some_and(|owner| owner != &item.name)
            || (!item.volumes.is_empty() && cell.volume_owner.as_ref() != Some(&item.name))) {
        return Err((StatusCode::CONFLICT, "snapshot named-volume ownership is uncertain".into()));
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
    let legacy_allocation = (
        cell.kind,
        cell.vcpus,
        cell.memory_mib,
        cell.disk_gib,
        &cell.ip_address,
        cell.reserved_memory_mib,
        cell.container_count,
    );
    // Preserve the exact old digest for unpinned legacy cells. Once a cell
    // has retained volume ownership, snapshots from before that pin (or
    // another owner) must never be restored into its data-bearing disk.
    // Keep existing NGINX and ordinary snapshot identities byte-for-byte.
    // The new profile's snapshots explicitly bind its closed descriptor,
    // so even equal cell/workload incarnations cannot cross profile domains.
    let bound_profile=store.containers.values().find_map(|item|{
        if item.cell_name!=name{return None;}
        item.runtime_profile.filter(|profile|matches!(profile,ironcell_core::RuntimeProfile::WhoamiReadonlyV1|ironcell_core::RuntimeProfile::CyberchefReadonlyV1)).map(|profile|(item,profile))
    });
    if bound_profile.is_some() {
        super::validate_runtime_profiles(&store).map_err(|_|(StatusCode::CONFLICT,"runtime profile snapshot identity uncertain".into()))?;
    }
    super::validate_guest_only(&store).map_err(|_|(StatusCode::CONFLICT,"guest-only snapshot ownership uncertain".into()))?;
    let config_bytes = match (&cell.volume_owner,bound_profile,store.guest_only_owners.get(name)) {
        (owner,None,Some(private_owner))=>serde_json::to_vec(&(legacy_allocation,"guest-only-owner-v1",private_owner,owner)),
        (_,Some(_),Some(_))=>return Err((StatusCode::CONFLICT,"guest-only runtime profile snapshot unsupported".into())),
        (Some(owner),None,None) => serde_json::to_vec(&(legacy_allocation, "named-volume-owner-v1", owner)),
        (None,Some((item,profile)),None) => {
            let spec=profile.spec();
            serde_json::to_vec(&(legacy_allocation,"runtime-profile-snapshot-v1",&item.name,spec.name,spec.image,spec.config_digest))
        },
        (None,None,None) => serde_json::to_vec(&legacy_allocation),
        (Some(_),Some(_),None) => return Err((StatusCode::CONFLICT,"runtime profile snapshot ownership uncertain".into())),
    }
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
    read_manifest_file(&file, name, snapshot)
}

fn read_manifest_file(file: &File, name: &str, snapshot: &str) -> Result<SnapshotMetadata> {
    Ok(read_manifest_bytes(file, name, snapshot)?.0)
}
fn read_manifest_bytes(
    file: &File,
    name: &str,
    snapshot: &str,
) -> Result<(SnapshotMetadata, Vec<u8>)> {
    let before = file.metadata()?;
    ensure!(before.len() <= MAX_MANIFEST, "snapshot manifest too large");
    let mut bytes = Vec::new();
    file.take(MAX_MANIFEST + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_MANIFEST,
        "snapshot manifest too large"
    );
    ensure!(
        metadata_unchanged(&before, &file.metadata()?),
        "snapshot manifest changed during inspection"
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
    Ok((metadata, bytes))
}

/// Only the two files created by the snapshot publisher are valid. Never
/// recursively delete an unknown child, even if it is in a private directory.
struct SnapshotFiles {
    metadata: SnapshotMetadata,
    manifest_stat: Metadata,
    disk_stat: Metadata,
}

fn inspect_snapshot_files(dir: &Directory, name: &str, snapshot: &str) -> Result<SnapshotFiles> {
    let entries = dir.all_entries()?;
    ensure!(
        entries.len() == 2 && entries[0] == MANIFEST && entries[1] == DISK,
        "snapshot directory contains missing or unexpected entries"
    );
    let manifest = dir.regular(MANIFEST, true)?;
    let disk = dir.regular(DISK, true)?;
    let manifest_stat = manifest.metadata()?;
    let disk_stat = disk.metadata()?;
    let metadata = read_manifest_file(&manifest, name, snapshot)?;
    ensure!(
        metadata_unchanged(&manifest_stat, &manifest.metadata()?),
        "snapshot manifest changed during inspection"
    );
    Ok(SnapshotFiles {
        metadata,
        manifest_stat,
        disk_stat,
    })
}

fn check_retention(cfg: &Config, dir: &Directory, cell: &str, new_disk_bytes: u64) -> Result<()> {
    let limits = &cfg.snapshots;
    ensure!(
        limits.max_snapshots_per_cell > 0 && limits.max_logical_bytes_per_cell > 0,
        "new snapshot creation is disabled by a zero retention limit"
    );
    let mut existing_count = 0u64;
    let mut existing_bytes = 0u64;
    for id in dir.all_entries()? {
        // Hidden staging directories are not published snapshots, but may
        // consume disk. Refuse to allocate more until recovered explicitly.
        ensure!(
            !id.starts_with('.'),
            "unfinished or unexpected snapshot entry {id}; reconcile before creating new snapshots"
        );
        validate_cell_name(&id).context("invalid existing snapshot identifier")?;
        let files = inspect_snapshot_files(&dir.child(&id, true)?, cell, &id)
            .with_context(|| format!("inspect existing snapshot {id}"))?;
        ensure!(
            files.disk_stat.len() == files.metadata.disk_bytes,
            "existing snapshot {id} disk length does not match manifest"
        );
        existing_count = existing_count
            .checked_add(1)
            .context("snapshot count overflow")?;
        existing_bytes = existing_bytes
            .checked_add(files.disk_stat.len())
            .context("snapshot logical byte count overflow")?;
    }
    let projected_count = existing_count
        .checked_add(1)
        .context("snapshot count overflow")?;
    let projected_bytes = existing_bytes
        .checked_add(new_disk_bytes)
        .context("snapshot logical byte budget overflow")?;
    ensure!(projected_count <= limits.max_snapshots_per_cell,
        "snapshot count limit exceeded ({projected_count} > {}); explicitly delete a named snapshot to free capacity",
        limits.max_snapshots_per_cell);
    ensure!(projected_bytes <= limits.max_logical_bytes_per_cell,
        "snapshot logical byte limit exceeded ({projected_bytes} > {}); explicitly delete a named snapshot to free capacity",
        limits.max_logical_bytes_per_cell);
    Ok(())
}

#[derive(Debug)]
struct SnapshotNotFound;
impl std::fmt::Display for SnapshotNotFound {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("snapshot not found")
    }
}
impl std::error::Error for SnapshotNotFound {}

fn snapshot_not_found(error: anyhow::Error) -> anyhow::Error {
    if error
        .downcast_ref::<io::Error>()
        .is_some_and(|e| e.kind() == io::ErrorKind::NotFound)
    {
        return SnapshotNotFound.into();
    }
    error
}

/// Atomically remove a directory from the published namespace before
/// unlinking only its two validated files. The cell's live disk and retained
/// pre-restore recovery directories are never addressed by this operation.
fn delete_snapshot(cfg: &Config, name: &str, snapshot: &str) -> Result<()> {
    validate_cell_name(name)?;
    validate_cell_name(snapshot)?;
    let snapshots = snapshot_directory(cfg, name, false).map_err(snapshot_not_found)?;
    let dir = snapshots
        .child(snapshot, true)
        .map_err(snapshot_not_found)?;
    let before = dir.0.metadata()?;
    let files = inspect_snapshot_files(&dir, name, snapshot)?;
    // A corrupt data checksum or mismatched length can be discarded if the
    // manifest identity and fixed file ownership are still valid. No file
    // contents are followed or restored during deletion.
    let tombstone = format!(".delete-{}", Uuid::new_v4());
    snapshots
        .rename(snapshot, &snapshots, &tombstone, libc::RENAME_NOREPLACE)
        .context("atomically unpublish snapshot")?;
    (|| -> Result<()> {
        snapshots.sync()?;
        let tomb = snapshots.child(&tombstone, true)?;
        let after = tomb.0.metadata()?;
        ensure!(before.dev() == after.dev() && before.ino() == after.ino(),
            "snapshot directory identity changed during unpublish");
        let verified = inspect_snapshot_files(&tomb, name, snapshot)?;
        ensure!(metadata_unchanged(&files.manifest_stat, &verified.manifest_stat) &&
            metadata_unchanged(&files.disk_stat, &verified.disk_stat),
            "snapshot contents changed during unpublish");
        // Remove the disk first, leaving its manifest available if the
        // process or host fails mid-cleanup. Unlink does not follow symlinks.
        tomb.unlink(DISK, false)?;
        tomb.unlink(MANIFEST, false)?;
        tomb.sync()?;
        snapshots.unlink(&tombstone, true)?;
        snapshots.sync()?;
        Ok(())
    })().with_context(|| format!("snapshot was unpublished; deletion finalization uncertain, inspect {tombstone} before creating new snapshots"))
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
    check_retention(cfg, &snapshots, &cell.name, before.len())?;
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

const MAX_IMPORT_DISK: u64 = 1 << 40;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportDigests {
    expected_sha256: String,
    expected_manifest_sha256: String,
}
impl ImportDigests {
    fn valid(&self) -> bool {
        [&self.expected_sha256, &self.expected_manifest_sha256]
            .into_iter()
            .all(|value| {
                value.len() == 64
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
    }
}
fn local_file(file: &File) -> Result<()> {
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(file.as_raw_fd(), &mut stat) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    ensure!(
        matches!(
            stat.f_type as u32,
            0xef53 | 0x9123_683e | 0x5846_5342 | 0xf2f5_2010 | 0x0102_1994 | 0x794c_7630
        ),
        "unsupported local import filesystem"
    );
    Ok(())
}
fn incoming_directory(cfg: &Config, name: &str, snapshot: &str) -> Result<Directory> {
    validate_cell_name(name)?;
    validate_cell_name(snapshot)?;
    let dir = Directory::open_absolute(&cfg.state_dir)?
        .child("snapshot-incoming", true)?
        .child(name, true)?
        .child(snapshot, true)?;
    local_file(&dir.0)?;
    ensure!(
        dir.all_entries()? == [MANIFEST, DISK],
        "invalid staged bundle entries"
    );
    Ok(dir)
}
fn import_snapshot(
    cfg: &Config,
    cell: &CellIdentity,
    snapshot: &str,
    expected: &ImportDigests,
    uncertain: &mut bool,
) -> Result<SnapshotMetadata> {
    ensure!(expected.valid(), "invalid independent digests");
    ensure_no_interrupted_restore(cfg, &cell.name)?;
    let vm = vm_directory(cfg, &cell.name)?;
    let live = vm.regular(DISK, false)?;
    let live_stat = live.metadata()?;
    ensure_no_vmm_disk_handles(cfg, &live_stat)?;
    let incoming = incoming_directory(cfg, &cell.name, snapshot)?;
    let incoming_stat = incoming.0.metadata()?;
    let manifest = incoming.regular(MANIFEST, true)?;
    let disk = incoming.regular(DISK, true)?;
    local_file(&manifest)?;
    local_file(&disk)?;
    let manifest_stat = manifest.metadata()?;
    let disk_stat = disk.metadata()?;
    let (metadata, bytes) = read_manifest_bytes(&manifest, &cell.name, snapshot)?;
    ensure!(
        hex::encode(Sha256::digest(&bytes)) == expected.expected_manifest_sha256
            && metadata.sha256 == expected.expected_sha256,
        "independent digest mismatch"
    );
    ensure!(
        metadata.cell_created_at == cell.created_at
            && metadata.workloads == cell.workloads
            && metadata.cell_config_sha256 == cell.config_sha256,
        "snapshot incarnation mismatch"
    );
    ensure!(
        metadata.disk_bytes <= MAX_IMPORT_DISK
            && disk_stat.len() == metadata.disk_bytes
            && live_stat.len() == metadata.disk_bytes,
        "snapshot disk length mismatch"
    );
    let snapshots = snapshot_directory(cfg, &cell.name, true)?;
    local_file(&snapshots.0)?;
    match snapshots.open_os(OsStr::new(snapshot), libc::O_PATH, 0) {
        Ok(_) => bail!("snapshot already exists"),
        Err(e)
            if e.downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
        {}
        Err(e) => return Err(e),
    }
    check_retention(cfg, &snapshots, &cell.name, metadata.disk_bytes)?;
    let mut stage = Staging::new(&snapshots, format!(".stage-{}", Uuid::new_v4()))?;
    ensure!(
        copy_disk(&disk, stage.dir.new_file(DISK)?, &disk_stat)? == expected.expected_sha256,
        "snapshot disk checksum mismatch"
    );
    let mut target = stage.dir.new_file(MANIFEST)?;
    target.write_all(&bytes)?;
    target.sync_all()?;
    stage.dir.sync()?;
    // Verify staged bytes and exact manifest before publish, independently of copy.
    let staged_file = stage.dir.regular(DISK, true)?;
    let staged_stat = staged_file.metadata()?;
    let mut hash = Sha256::new();
    let mut reader = &staged_file;
    let mut buffer = vec![0u8; 1024 * 1024];
    let mut read = 0u64;
    while read < metadata.disk_bytes {
        let n = (metadata.disk_bytes - read).min(buffer.len() as u64) as usize;
        reader.read_exact(&mut buffer[..n])?;
        hash.update(&buffer[..n]);
        read += n as u64;
    }
    ensure!(
        reader.read(&mut buffer[..1])? == 0
            && metadata_unchanged(&staged_stat, &staged_file.metadata()?)
            && hex::encode(hash.finalize()) == expected.expected_sha256,
        "staged disk checksum mismatch"
    );
    let (_, staged_manifest) =
        read_manifest_bytes(&stage.dir.regular(MANIFEST, true)?, &cell.name, snapshot)?;
    ensure!(staged_manifest == bytes, "staged manifest mismatch");
    let current_source = incoming_directory(cfg, &cell.name, snapshot)?;
    let current_stat = current_source.0.metadata()?;
    ensure!(
        incoming_stat.dev() == current_stat.dev()
            && incoming_stat.ino() == current_stat.ino()
            && metadata_unchanged(
                &manifest_stat,
                &current_source.regular(MANIFEST, true)?.metadata()?
            )
            && metadata_unchanged(&disk_stat, &current_source.regular(DISK, true)?.metadata()?),
        "incoming snapshot changed"
    );
    ensure!(
        metadata_unchanged(&live_stat, &vm.regular(DISK, false)?.metadata()?),
        "cell disk changed"
    );
    ensure_no_vmm_disk_handles(cfg, &live_stat)?;
    snapshots.rename(&stage.id, &snapshots, snapshot, libc::RENAME_NOREPLACE)?;
    stage.keep();
    *uncertain = true;
    snapshots.sync()?;
    *uncertain = false;
    Ok(metadata)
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
    let cell_exists = state.store.read().await.cells.contains_key(&name);
    match list_snapshots(&state.cfg, &name) {
        Ok(items) if !cell_exists && items.is_empty() => json_err(
            StatusCode::NOT_FOUND,
            "cell and published snapshots not found",
            &meta.request_id,
        ),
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

pub(super) async fn import(
    State(state): State<AppState>,
    ApiPath((name, snapshot)): ApiPath<(String, String)>,
    req: Request,
) -> Response {
    let meta = meta_of(req.extensions());
    if validate_cell_name(&name).is_err() || validate_cell_name(&snapshot).is_err() {
        return json_err(
            StatusCode::BAD_REQUEST,
            "invalid snapshot identity",
            &meta.request_id,
        );
    }
    if req
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        != Some("application/json")
    {
        return json_err(
            StatusCode::BAD_REQUEST,
            "expected application/json",
            &meta.request_id,
        );
    }
    let Ok(Ok(bytes)) = tokio::time::timeout(std::time::Duration::from_secs(5),axum::body::to_bytes(req.into_body(),1024)).await else {
        return json_err(
            StatusCode::BAD_REQUEST,
            "invalid import request",
            &meta.request_id,
        );
    };
    let Ok(expected) = serde_json::from_slice::<ImportDigests>(&bytes) else {
        return json_err(
            StatusCode::BAD_REQUEST,
            "both independent digests required",
            &meta.request_id,
        );
    };
    if !expected.valid() {
        return json_err(
            StatusCode::BAD_REQUEST,
            "invalid independent digests",
            &meta.request_id,
        );
    }
    let cell = match stopped_identity(&state, &name).await {
        Ok(cell) => cell,
        Err((code, _)) => {
            return json_err(
                code,
                "same stopped cell identity required",
                &meta.request_id,
            );
        }
    };
    let mut uncertain = false;
    let result = tokio::task::block_in_place(|| {
        import_snapshot(&state.cfg, &cell, &snapshot, &expected, &mut uncertain)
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
            "cell.snapshot.import",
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
        Err(_) => json_err(
            if uncertain {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::CONFLICT
            },
            "snapshot import unavailable; verify the staged backup, identity, limits and existing names before manual reconciliation",
            &meta.request_id,
        ),
    }
}

pub(super) async fn delete(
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
    if state.store.read().await.cells.get(&name).is_some_and(|cell|cell.state==CellState::RecoveryRequired) {
        return json_err(StatusCode::CONFLICT,"interrupted VM launch; operator reconciliation required",&meta.request_id);
    }
    // Safe even for running or deleted cells: deletion only touches a
    // validated published snapshot's private namespace, never the VM tree.
    // The mutation middleware serializes this against creates and restores.
    let result = tokio::task::block_in_place(|| delete_snapshot(&state.cfg, &name, &snapshot));
    state
        .audit
        .record(&AuditEvent::new(
            &meta.request_id,
            &meta.actor,
            &meta.source,
            "cell.snapshot.delete",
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
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) if e.downcast_ref::<SnapshotNotFound>().is_some() => {
            json_err(StatusCode::NOT_FOUND, &e.to_string(), &meta.request_id)
        }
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
    fn import_rejects_symlink_and_retention_without_touching_live_disk() {
        let mut f=Fixture::new();
        let initial=f.write_initial();
        create_snapshot(&f.cfg,&f.cell,"first").unwrap();
        let manifest=fs::read(f.snapshot("first").join(MANIFEST)).unwrap();
        let expected=ImportDigests{expected_sha256:hex::encode(Sha256::digest(&initial)),
            expected_manifest_sha256:hex::encode(Sha256::digest(&manifest))};
        let root=Directory::open_absolute(&f.cfg.state_dir).unwrap();
        let incoming=root.mkdir("snapshot-incoming",true).unwrap().mkdir("alpha",true).unwrap().mkdir("first",true).unwrap();
        incoming.new_file(MANIFEST).unwrap().write_all(&manifest).unwrap();
        let incoming_path=f.cfg.state_dir.join("snapshot-incoming/alpha/first");
        symlink(f.snapshot("first").join(DISK),incoming_path.join(DISK)).unwrap();
        let mut uncertain=false;
        assert!(import_snapshot(&f.cfg,&f.cell,"first",&expected,&mut uncertain).is_err());
        fs::remove_file(incoming_path.join(DISK)).unwrap();
        incoming.new_file(DISK).unwrap().write_all(&initial).unwrap();
        delete_snapshot(&f.cfg,"alpha","first").unwrap();
        f.cfg.snapshots.max_snapshots_per_cell=0;
        assert!(import_snapshot(&f.cfg,&f.cell,"first",&expected,&mut uncertain).is_err());
        assert!(!f.snapshot("first").exists() && !uncertain);
        assert_eq!(fs::read(f.disk()).unwrap(),initial);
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
    fn retention_exact_boundaries_lowered_caps_and_explicit_delete() {
        let mut f = Fixture::new();
        let initial = f.write_initial();
        let bytes = initial.len() as u64;
        f.cfg.snapshots.max_snapshots_per_cell = 2;
        f.cfg.snapshots.max_logical_bytes_per_cell = bytes * 2;
        create_snapshot(&f.cfg, &f.cell, "first").unwrap();
        let snapshot_tree = snapshot_directory(&f.cfg, "alpha", false).unwrap();
        assert!(check_retention(&f.cfg, &snapshot_tree, "alpha", u64::MAX)
            .unwrap_err()
            .to_string()
            .contains("overflow"));
        create_snapshot(&f.cfg, &f.cell, "second").unwrap();
        assert_eq!(list_snapshots(&f.cfg, "alpha").unwrap().len(), 2);
        let rejected = create_snapshot(&f.cfg, &f.cell, "third").unwrap_err();
        assert!(rejected.to_string().contains("count limit exceeded"));
        assert!(!f.snapshot("third").exists());

        // Lowering a cap does not evict snapshots or prevent a restore.
        f.cfg.snapshots.max_snapshots_per_cell = 1;
        f.cfg.snapshots.max_logical_bytes_per_cell = bytes - 1;
        assert_eq!(list_snapshots(&f.cfg, "alpha").unwrap().len(), 2);
        let changed = vec![42; initial.len()];
        fs::write(f.disk(), &changed).unwrap();
        let mut uncertain = false;
        let restored = restore_snapshot(&f.cfg, &f.cell, "first", &mut uncertain).unwrap();
        assert!(!uncertain);
        delete_snapshot(&f.cfg, "alpha", "first").unwrap();
        assert_eq!(fs::read(f.disk()).unwrap(), initial);
        assert_eq!(
            fs::read(
                f.disk()
                    .parent()
                    .unwrap()
                    .join(restored.recovery_id)
                    .join(DISK)
            )
            .unwrap(),
            changed
        );
        assert_eq!(list_snapshots(&f.cfg, "alpha").unwrap().len(), 1);
        assert!(create_snapshot(&f.cfg, &f.cell, "third").is_err());
        delete_snapshot(&f.cfg, "alpha", "second").unwrap();
        assert!(list_snapshots(&f.cfg, "alpha").unwrap().is_empty());
        f.cfg.snapshots.max_snapshots_per_cell = 4;
        f.cfg.snapshots.max_logical_bytes_per_cell = bytes;
        create_snapshot(&f.cfg, &f.cell, "third").unwrap();
        let rejected = create_snapshot(&f.cfg, &f.cell, "fourth").unwrap_err();
        assert!(rejected.to_string().contains("logical byte limit exceeded"));
        delete_snapshot(&f.cfg, "alpha", "third").unwrap();
        f.cfg.snapshots.max_logical_bytes_per_cell = 0;
        assert!(create_snapshot(&f.cfg, &f.cell, "disabled")
            .unwrap_err()
            .to_string()
            .contains("disabled"));
        f.cfg.snapshots.max_logical_bytes_per_cell = bytes * 2;
        f.cfg.snapshots.max_snapshots_per_cell = 0;
        assert!(create_snapshot(&f.cfg, &f.cell, "disabled")
            .unwrap_err()
            .to_string()
            .contains("disabled"));
        assert!(list_snapshots(&f.cfg, "alpha").unwrap().is_empty());
    }

    #[test]
    fn invalid_entries_and_interrupted_tombstones_block_new_admission() {
        let f = Fixture::new();
        f.write_initial();
        create_snapshot(&f.cfg, &f.cell, "first").unwrap();
        create_snapshot(&f.cfg, &f.cell, "second").unwrap();
        let disk = f.snapshot("first").join(DISK);
        fs::OpenOptions::new()
            .write(true)
            .open(&disk)
            .unwrap()
            .set_len(10)
            .unwrap();
        assert!(create_snapshot(&f.cfg, &f.cell, "third")
            .unwrap_err()
            .to_string()
            .contains("disk length"));
        // The valid manifest and regular files are safe to explicitly
        // discard even though this snapshot's data was corrupted.
        delete_snapshot(&f.cfg, "alpha", "first").unwrap();
        create_snapshot(&f.cfg, &f.cell, "third").unwrap();

        // Simulate process interruption just after atomic unpublish.
        let snapshots = f.cfg.state_dir.join("snapshots/alpha");
        fs::rename(f.snapshot("second"), snapshots.join(".delete-interrupted")).unwrap();
        assert_eq!(list_snapshots(&f.cfg, "alpha").unwrap().len(), 1);
        assert!(create_snapshot(&f.cfg, &f.cell, "fourth")
            .unwrap_err()
            .to_string()
            .contains("unfinished"));
        // Other published snapshots may still be restored or deleted.
        let mut uncertain = false;
        restore_snapshot(&f.cfg, &f.cell, "third", &mut uncertain).unwrap();
        assert!(!uncertain);
        delete_snapshot(&f.cfg, "alpha", "third").unwrap();
        assert!(snapshots.join(".delete-interrupted").join(DISK).is_file());
        assert!(create_snapshot(&f.cfg, &f.cell, "fourth").is_err());
        assert!(delete_snapshot(&f.cfg, "alpha", ".delete-interrupted").is_err());
    }

    #[test]
    fn deletion_refuses_unknown_files_bad_manifest_symlink_hardlink_and_traversal() {
        let f = Fixture::new();
        let initial = f.write_initial();
        create_snapshot(&f.cfg, &f.cell, "first").unwrap();
        let dir = f.snapshot("first");
        let extra = dir.join("unknown");
        fs::write(&extra, b"do not touch").unwrap();
        assert!(delete_snapshot(&f.cfg, "alpha", "first").is_err());
        assert_eq!(fs::read(&extra).unwrap(), b"do not touch");
        assert!(create_snapshot(&f.cfg, &f.cell, "blocked").is_err());
        fs::remove_file(extra).unwrap();
        let manifest = dir.join(MANIFEST);
        let manifest_original = fs::read(&manifest).unwrap();
        fs::write(&manifest, b"not-json").unwrap();
        assert!(delete_snapshot(&f.cfg, "alpha", "first").is_err());
        assert!(create_snapshot(&f.cfg, &f.cell, "blocked").is_err());
        fs::write(&manifest, manifest_original).unwrap();
        let disk = dir.join(DISK);
        fs::remove_file(&disk).unwrap();
        symlink(f.disk(), &disk).unwrap();
        assert!(delete_snapshot(&f.cfg, "alpha", "first").is_err());
        assert_eq!(fs::read(f.disk()).unwrap(), initial);
        fs::remove_file(&disk).unwrap();
        fs::hard_link(f.disk(), &disk).unwrap();
        assert!(delete_snapshot(&f.cfg, "alpha", "first").is_err());
        assert_eq!(fs::read(f.disk()).unwrap(), initial);
        fs::remove_file(&disk).unwrap();
        fs::write(&disk, &initial).unwrap();
        fs::set_permissions(&disk, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(delete_snapshot(&f.cfg, "alpha", "../first").is_err());
        assert!(delete_snapshot(&f.cfg, "../alpha", "first").is_err());
        assert!(dir.is_dir());
        delete_snapshot(&f.cfg, "alpha", "first").unwrap();
        assert!(!dir.exists());
        assert_eq!(fs::read(f.disk()).unwrap(), initial);
        assert!(delete_snapshot(&f.cfg, "alpha", "first")
            .unwrap_err()
            .downcast_ref::<SnapshotNotFound>()
            .is_some());
        assert!(fs::read_dir(f.cfg.state_dir.join("snapshots/alpha"))
            .unwrap()
            .next()
            .is_none());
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
        let mut f = Fixture::new();
        f.write_initial();
        let other = Fixture::new();
        other.write_initial();
        // Match this fixture's configured VMM basename using a unique Linux
        // comm (at most 15 bytes). Naming the child "cloud-hyperviso" makes
        // every parallel fixture inspect it, and /proc/<pid>/fd may briefly
        // become inaccessible during child exit. Keep the actual scanner's
        // conservative error behavior and isolate only the test identity.
        let fake_name = format!("icvmm-{}", &Uuid::new_v4().simple().to_string()[..8]);
        f.cfg.runtime.cloud_hypervisor_bin = f.root.join(&fake_name);
        let mut child = Command::new("python3")
            .args(["-c", "import ctypes,sys,time; h=open(sys.argv[1],'rb'); assert ctypes.CDLL(None).prctl(15,sys.argv[2].encode('ascii'),0,0,0)==0; print('ready',flush=True); time.sleep(20)"])
            .arg(f.disk())
            .arg(&fake_name)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut ready = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        let result = create_snapshot(&f.cfg, &f.cell, "blocked");
        // An unrelated default-config fixture should remain usable while
        // the synthetic VMM is alive with the first disk open.
        let unrelated = create_snapshot(&other.cfg, &other.cell, "unrelated");
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(ready.trim(), "ready");
        assert!(result.unwrap_err().to_string().contains("disk open"));
        assert!(!f.snapshot("blocked").exists());
        assert!(unrelated.is_ok(), "{unrelated:?}");
        assert!(other.snapshot("unrelated").exists());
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

    #[tokio::test]
    async fn whoami_snapshot_identity_binds_closed_profile_without_changing_nginx_legacy(){
        use ironcell_core::{ContainerInfo,DeployContainerRequest,RuntimeProfile};
        let f=Fixture::new();f.write_initial();
        let state=app_state(&f);
        let req:DeployContainerRequest=serde_json::from_value(serde_json::json!({
            "name":"whoami-test","image":ironcell_core::WHOAMI_READONLY_IMAGE,
            "runtime_profile":"whoami_readonly_v1","identity_policy":"non_root_numeric","user":"65534:65534",
            "command":["--port=8080"],"placement":"isolated","vcpus":1,"memory_mib":128
        })).unwrap();
        {
            let mut store=state.store.write().await;
            store.schema_version=6;
            let cell=store.cells.get_mut("alpha").unwrap();
            cell.container_count=1;cell.reserved_memory_mib=128;
            let mut decision=ironcell_core::decide_placement(&req,&[],&state.cfg.placement);
            decision.cell_name="alpha".into();
            store.containers.insert(req.name.clone(),ContainerInfo{ publication_scope:None,
                colocation_verified:false,runtime_profile:req.runtime_profile,name:req.name.clone(),image:req.image.clone(),
                cell_name:"alpha".into(),state:"stopped".into(),ports:vec![],volumes:vec![],stack:None,
                memory_mib:128,vcpus:Some(1),placement:decision,created_at:Utc::now(),last_error:None
            });
        }
        let whoami=stopped_identity(&state,"alpha").await.unwrap();
        create_snapshot(&f.cfg,&whoami,"whoami").unwrap();
        state.store.write().await.schema_version=8;
        let retained_whoami=stopped_identity(&state,"alpha").await.unwrap();
        assert_eq!(whoami.config_sha256,retained_whoami.config_sha256);
        {
            let mut store=state.store.write().await;
            let item=store.containers.get_mut("whoami-test").unwrap();
            item.runtime_profile=Some(RuntimeProfile::CyberchefReadonlyV1);
            item.image=ironcell_core::CYBERCHEF_READONLY_IMAGE.into();
        }
        let cyberchef=stopped_identity(&state,"alpha").await.unwrap();
        assert_ne!(cyberchef.config_sha256,whoami.config_sha256);
        create_snapshot(&f.cfg,&cyberchef,"cyberchef").unwrap();
        let mut uncertain=false;
        assert!(restore_snapshot(&f.cfg,&cyberchef,"whoami",&mut uncertain).is_err());
        assert!(!uncertain);
        state.store.write().await.schema_version=7;
        assert!(stopped_identity(&state,"alpha").await.is_err());
        state.store.write().await.schema_version=8;
        {
            let mut store=state.store.write().await;
            let item=store.containers.get_mut("whoami-test").unwrap();
            item.runtime_profile=Some(RuntimeProfile::NginxReadonlyV1);item.image=ironcell_core::NGINX_READONLY_IMAGE.into();
        }
        let nginx=stopped_identity(&state,"alpha").await.unwrap();
        assert_ne!(nginx.config_sha256,whoami.config_sha256);
        let mut uncertain=false;
        assert!(restore_snapshot(&f.cfg,&nginx,"whoami",&mut uncertain).is_err());
        assert!(!uncertain);
        state.store.write().await.containers.get_mut("whoami-test").unwrap().runtime_profile=None;
        let ordinary=stopped_identity(&state,"alpha").await.unwrap();
        assert_eq!(ordinary.config_sha256,nginx.config_sha256);
    }

    #[tokio::test]
    async fn guest_only_snapshot_cannot_cross_scope_or_owner_boundary(){
        let f=Fixture::new();f.write_initial();let state=app_state(&f);
        let owner="private---owner";
        let canonical=ironcell_core::placement::isolated_cell_name(owner);
        let other_owner="private-owner";
        assert_eq!(canonical,ironcell_core::placement::isolated_cell_name(other_owner));
        fs::rename(f.cfg.state_dir.join("vms/alpha"),f.cfg.state_dir.join("vms").join(&canonical)).unwrap();
        {
            let mut store=state.store.write().await;
            let mut cell=store.cells.remove("alpha").unwrap();
            cell.name=canonical.clone();
            cell.socket_path=crate::vmm::cell_socket_path(&f.cfg,&canonical).display().to_string();
            store.cells.insert(canonical.clone(),cell);
            let token=store.guest_tokens.remove("alpha").unwrap();
            store.guest_tokens.insert(canonical.clone(),token);
        }
        let before=stopped_identity(&state,&canonical).await.unwrap();
        create_snapshot(&f.cfg,&before,"before-private").unwrap();
        {
            let mut store=state.store.write().await;
            store.schema_version=super::super::GUEST_ONLY_STATE_SCHEMA_VERSION;
            store.guest_only_owners.insert(canonical.clone(),owner.into());
        }
        let pinned=stopped_identity(&state,&canonical).await.unwrap();
        assert_ne!(before.config_sha256,pinned.config_sha256);
        let mut uncertain=false;
        assert!(restore_snapshot(&f.cfg,&pinned,"before-private",&mut uncertain).is_err());
        assert!(!uncertain);
        create_snapshot(&f.cfg,&pinned,"private").unwrap();
        assert!(restore_snapshot(&f.cfg,&pinned,"private",&mut uncertain).is_ok());
        assert!(!uncertain);
        state.store.write().await.guest_only_owners.insert(canonical.clone(),other_owner.into());
        let other=stopped_identity(&state,&canonical).await.unwrap();
        assert_ne!(other.config_sha256,pinned.config_sha256);
        assert!(restore_snapshot(&f.cfg,&other,"private",&mut uncertain).is_err());
        assert!(!uncertain);
    }

    #[tokio::test]
    async fn snapshot_identity_cannot_cross_retained_volume_owner_boundary() {
        let f = Fixture::new();
        f.write_initial();
        let state = app_state(&f);
        let unpinned = stopped_identity(&state, "alpha").await.unwrap();
        create_snapshot(&f.cfg, &unpinned, "before-pin").unwrap();
        state.store.write().await.cells.get_mut("alpha").unwrap().volume_owner = Some("owner-a".into());
        let pinned = stopped_identity(&state, "alpha").await.unwrap();
        assert_ne!(pinned.config_sha256, unpinned.config_sha256);
        let mut uncertain = false;
        assert!(restore_snapshot(&f.cfg, &pinned, "before-pin", &mut uncertain).is_err());
        assert!(!uncertain);
        create_snapshot(&f.cfg, &pinned, "owner-a").unwrap();
        state.store.write().await.cells.get_mut("alpha").unwrap().volume_owner = Some("owner-b".into());
        let other = stopped_identity(&state, "alpha").await.unwrap();
        assert_ne!(other.config_sha256, pinned.config_sha256);
        assert!(restore_snapshot(&f.cfg, &other, "owner-a", &mut uncertain).is_err());
        assert!(!uncertain);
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
                guest_variant: Default::default(), guest_bundle_pin: None, remap_owner: None,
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
                pending_deployments: Vec::new(),
                volume_owner: None,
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
            request_metrics: Default::default(),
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
    async fn node_snapshot_inventory_is_admin_only_bounded_and_incarnation_aware() {
        let f = Fixture::new();
        let initial = f.write_initial();
        let state = app_state(&f);
        let app = crate::api::build_router(state.clone(), true);
        let path = "/v1/snapshots/inventory";
        let get = || call(app.clone(), "GET", path, "admin-test", "");
        let check_headers = |r: &Response| {
            assert_eq!(r.headers()[axum::http::header::CACHE_CONTROL], "no-store");
        };
        let empty = get().await;
        check_headers(&empty);
        assert_eq!(empty.status(), StatusCode::OK);
        let empty = response_json(empty).await;
        assert_eq!(empty["snapshot_count"], 0);
        assert_eq!(empty["cells"][0]["cell_name"], "alpha");
        assert!(empty["cells"][0]["newest_at"].is_null());
        assert!(empty["cells"][0].get("cell_created_at").is_none());
        let v2_path = "/v1/snapshots/inventory?schema=2";
        let get_v2 = || call(app.clone(), "GET", v2_path, "admin-test", "");
        let v2 = get_v2().await;
        check_headers(&v2);
        let v2 = response_json(v2).await;
        assert_eq!(v2["schema_version"], 2);
        assert_eq!(v2["cells"][0]["cell_created_at"], serde_json::json!(f.cell.created_at));
        assert_eq!(v2["cells"][0]["snapshot_count"], 0);
        let invalid_version = call(app.clone(), "GET", "/v1/snapshots/inventory?schema=2&schema=2", "admin-test", "").await;
        assert_eq!(invalid_version.status(), StatusCode::BAD_REQUEST);
        check_headers(&invalid_version);

        for role in ["viewer", "operator"] {
            let body = serde_json::json!({"label": role, "role": role, "ttl_seconds": 3600});
            let token = response_json(call(app.clone(), "POST", "/v1/auth/credentials", "admin-test", &body.to_string()).await)
                .await["token"].as_str().unwrap().to_string();
            let denied = call(app.clone(), "GET", path, &token, "").await;
            assert_eq!(denied.status(), StatusCode::FORBIDDEN);
            check_headers(&denied);
            let denied_v2 = call(app.clone(), "GET", v2_path, &token, "").await;
            assert_eq!(denied_v2.status(), StatusCode::FORBIDDEN);
            check_headers(&denied_v2);
        }
        let denied = call(app.clone(), "GET", path, "invalid", "").await;
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        check_headers(&denied);
        let first = create_snapshot(&f.cfg, &f.cell, "first").unwrap();
        let second = create_snapshot(&f.cfg, &f.cell, "second").unwrap();
        let r = get().await;
        assert_eq!(r.status(), StatusCode::OK);
        let inventory = response_json(r).await;
        assert_eq!(inventory["schema_version"], 1);
        assert_eq!(inventory["snapshot_count"], 2);
        assert_eq!(inventory["logical_bytes"], (initial.len() * 2) as u64);
        assert_eq!(inventory["recovery_copies"], "excluded_unknown");
        assert_eq!(inventory["staged_imports"], "excluded_unknown");
        let group = &inventory["cells"][0];
        assert_eq!(group["snapshot_count"], 2);
        assert_eq!(group["newest_at"], serde_json::json!(first.created_at.max(second.created_at)));
        assert_eq!(group["snapshots"][0]["snapshot_id"], "first");
        assert_eq!(group["snapshots"][0]["incarnation"], "current");
        assert!(!inventory.to_string().contains("fixture-guest-token"));
        assert!(!inventory.to_string().contains("cell_config_sha256"));
        assert!(!inventory.to_string().contains("rootfs.ext4"));

        // Same-length corruption is not claimed to be detected. No disk
        // content is read by this metadata-only inventory.
        let mut changed = initial.clone();
        changed[..4].copy_from_slice(b"bad!");
        fs::write(f.snapshot("first").join(DISK), changed).unwrap();
        assert_eq!(get().await.status(), StatusCode::OK);
        state.store.write().await.cells.get_mut("alpha").unwrap().created_at =
            f.cell.created_at + chrono::Duration::seconds(1);
        assert_eq!(response_json(get().await).await["cells"][0]["snapshots"][0]["incarnation"], "previous");
        let changed = response_json(get_v2().await).await;
        assert_eq!(changed["cells"][0]["cell_created_at"], serde_json::json!(f.cell.created_at + chrono::Duration::seconds(1)));
        assert_eq!(changed["cells"][0]["snapshots"][0]["incarnation"], "previous");

        state.store.write().await.cells.get_mut("alpha").unwrap().created_at =
            f.cell.created_at - chrono::Duration::seconds(1);
        assert_eq!(response_json(get().await).await["cells"][0]["snapshots"][0]["incarnation"], "unknown");
        state.store.write().await.cells.remove("alpha");
        let orphan = response_json(get().await).await;
        assert_eq!(orphan["cells"][0]["registered"], false);
        assert_eq!(orphan["cells"][0]["snapshots"][0]["incarnation"], "unknown");
        let orphan_v2 = response_json(get_v2().await).await;
        assert!(orphan_v2["cells"][0].as_object().unwrap().contains_key("cell_created_at"));
        assert!(orphan_v2["cells"][0]["cell_created_at"].is_null());


        // A concurrent mutation or unhealthy persistence never yields a
        // positive or partial receipt.
        let lock = state.mutation_lock.lock().await;
        let busy = get().await;
        assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);
        check_headers(&busy);
        drop(lock);
        state.persistence_failed.store(true, Ordering::Release);
        assert_eq!(get().await.status(), StatusCode::SERVICE_UNAVAILABLE);
        state.persistence_failed.store(false, Ordering::Release);

        let snapshot = f.snapshot("second");
        let manifest = fs::read(snapshot.join(MANIFEST)).unwrap();
        fs::write(snapshot.join(MANIFEST), b"{bad").unwrap();
        let invalid = get().await;
        assert_eq!(invalid.status(), StatusCode::CONFLICT);
        check_headers(&invalid);
        assert!(!response_json(invalid).await.to_string().contains("second"));
        fs::write(snapshot.join(MANIFEST), manifest).unwrap();
        let disk = snapshot.join(DISK);
        fs::remove_file(&disk).unwrap();
        symlink(f.disk(), &disk).unwrap();
        assert_eq!(get().await.status(), StatusCode::CONFLICT);
        fs::remove_file(&disk).unwrap();
        fs::hard_link(f.disk(), &disk).unwrap();
        assert_eq!(get().await.status(), StatusCode::CONFLICT);
        fs::remove_file(&disk).unwrap();
        snapshot_directory(&f.cfg, "alpha", false).unwrap().child("second", true).unwrap().new_file(DISK).unwrap();
        assert_eq!(get().await.status(), StatusCode::CONFLICT);
        delete_snapshot(&f.cfg, "alpha", "second").unwrap();
        let root = Directory::open_absolute(&f.cfg.state_dir).unwrap().child("snapshots", true).unwrap();
        root.mkdir("alpha", false).unwrap().mkdir(".interrupted", true).unwrap();
        assert_eq!(get().await.status(), StatusCode::CONFLICT);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn node_snapshot_inventory_rejects_excess_groups_without_partial_totals() {
        let f = Fixture::new();
        let state = app_state(&f);
        let app = crate::api::build_router(state.clone(), true);
        let root = Directory::open_absolute(&f.cfg.state_dir).unwrap().mkdir("snapshots", true).unwrap();
        for index in 0..256 {
            root.mkdir(&format!("orphan-{index:03}"), true).unwrap();
        }
        let response = call(app, "GET", "/v1/snapshots/inventory", "admin-test", "").await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(response.headers()[axum::http::header::CACHE_CONTROL], "no-store");
        assert!(response_json(response).await.get("logical_bytes").is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn node_snapshot_inventory_rejects_excess_snapshot_entries_before_reading_any() {
        let f = Fixture::new();
        let state = app_state(&f);
        let app = crate::api::build_router(state, true);
        let root = Directory::open_absolute(&f.cfg.state_dir).unwrap().mkdir("snapshots", true).unwrap();
        let group = root.mkdir("alpha", true).unwrap();
        for index in 0..1025 {
            // These deliberately have no manifests; over-limit enumeration
            // must stop before inspecting any snapshot.
            fs::create_dir(f.cfg.state_dir.join("snapshots/alpha").join(format!("snap-{index:04}"))).unwrap();
        }
        let response = call(app.clone(), "GET", "/v1/snapshots/inventory", "admin-test", "").await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert!(response_json(response).await.get("snapshot_count").is_none());
        let head = call(app, "HEAD", "/v1/snapshots/inventory", "admin-test", "").await;
        assert_eq!(head.status(), StatusCode::CONFLICT);
        assert_eq!(head.headers()[axum::http::header::CACHE_CONTROL], "no-store");
        assert!(axum::body::to_bytes(head.into_body(), 1024).await.unwrap().is_empty());
        drop(group);
    }

    #[tokio::test(flavor="multi_thread")]
    async fn imported_same_incarnation_restores_bytes_only_after_explicit_restore() {
        let mut f=Fixture::new();
        f.cfg.snapshots.max_snapshots_per_cell=1;
        let initial=f.write_initial();
        let state=app_state(&f);
        // Same surviving registered stateful workload and dedicated owner pin.
        {
            let req:ironcell_core::DeployContainerRequest=serde_json::from_value(serde_json::json!({
                "name":"database","image":"docker.io/library/postgres:17","placement":"isolated",
                "vcpus":1,"memory_mib":128,"volumes":["data:/var/lib/postgresql/data"]
            })).unwrap();
            let mut store=state.store.write().await;
            store.schema_version=2;
            let cell=store.cells.get_mut("alpha").unwrap();
            cell.volume_owner=Some(req.name.clone());
            cell.container_count=1;cell.reserved_memory_mib=128;
            let mut placement=ironcell_core::decide_placement(&req,&[],&state.cfg.placement);
            placement.cell_name="alpha".into();
            store.containers.insert(req.name.clone(),ironcell_core::ContainerInfo{
                publication_scope:None,colocation_verified:false,runtime_profile:None,
                name:req.name.clone(),image:req.image.clone(),cell_name:"alpha".into(),
                state:"stopped".into(),ports:vec![],volumes:req.volumes.clone(),stack:None,
                memory_mib:128,vcpus:Some(1),placement,created_at:Utc::now(),last_error:None
            });
        }
        let app=crate::api::build_router(state.clone(),true);
        let path="/v1/cells/alpha/snapshots/first";
        let import_path="/v1/cells/alpha/snapshots/first/import";
        let created=call(app.clone(),"POST",path,"admin-test","").await;
        assert_eq!(created.status(),StatusCode::CREATED);
        let snapshot=f.snapshot("first");
        let manifest=fs::read(snapshot.join(MANIFEST)).unwrap();
        let disk=fs::read(snapshot.join(DISK)).unwrap();
        assert_eq!(disk,initial);
        let expected=serde_json::json!({"expected_sha256":hex::encode(Sha256::digest(&disk)),
            "expected_manifest_sha256":hex::encode(Sha256::digest(&manifest))});
        let body=expected.to_string();
        // Simulate an independently retained exact two-file exported bundle
        // staged by the local CLI (its actual copy tested in ironcell-ctl).
        let root=Directory::open_absolute(&f.cfg.state_dir).unwrap();
        let incoming=root.mkdir("snapshot-incoming",true).unwrap().mkdir("alpha",true).unwrap().mkdir("first",true).unwrap();
        for (name,data) in [(DISK,&disk),(MANIFEST,&manifest)] {
            let mut file=incoming.new_file(name).unwrap();file.write_all(data).unwrap();file.sync_all().unwrap();
        }
        incoming.sync().unwrap();
        // Existing local published snapshot is never replaced.
        assert_eq!(call(app.clone(),"POST",import_path,"admin-test",&body).await.status(),StatusCode::CONFLICT);
        assert_eq!(call(app.clone(),"DELETE",path,"admin-test","").await.status(),StatusCode::NO_CONTENT);
        let mut changed=initial.clone();changed[..4].copy_from_slice(b"new!");
        fs::write(f.disk(),&changed).unwrap();
        for role in ["viewer","operator"] {
            let reply=call(app.clone(),"POST","/v1/auth/credentials","admin-test",
                &serde_json::json!({"label":role,"role":role,"ttl_seconds":3600}).to_string()).await;
            let response=response_json(reply).await;
            let token=response["token"].as_str().unwrap();
            assert_eq!(call(app.clone(),"POST",import_path,token,&body).await.status(),StatusCode::FORBIDDEN);
        }
        assert_eq!(call(app.clone(),"POST",import_path,"bad-token",&body).await.status(),StatusCode::UNAUTHORIZED);
        let wrong=serde_json::json!({"expected_sha256":expected["expected_sha256"],"expected_manifest_sha256":"0".repeat(64)});
        assert_eq!(call(app.clone(),"POST",import_path,"admin-test",&wrong.to_string()).await.status(),StatusCode::CONFLICT);
        state.store.write().await.cells.get_mut("alpha").unwrap().state=CellState::Running;
        assert_eq!(call(app.clone(),"POST",import_path,"admin-test",&body).await.status(),StatusCode::CONFLICT);
        state.store.write().await.cells.get_mut("alpha").unwrap().state=CellState::RecoveryRequired;
        assert_eq!(call(app.clone(),"POST",import_path,"admin-test",&body).await.status(),StatusCode::CONFLICT);
        state.store.write().await.cells.get_mut("alpha").unwrap().state=CellState::Stopped;
        // Tampered contents with unchanged manifest are denied before publishing.
        let staged=f.cfg.state_dir.join("snapshot-incoming/alpha/first/rootfs.ext4");
        fs::write(&staged,&changed).unwrap();
        assert_eq!(call(app.clone(),"POST",import_path,"admin-test",&body).await.status(),StatusCode::CONFLICT);
        fs::write(&staged,&disk).unwrap();
        let original_created=state.store.read().await.cells["alpha"].created_at;
        state.store.write().await.cells.get_mut("alpha").unwrap().created_at=Utc::now()+chrono::Duration::days(1);
        assert_eq!(call(app.clone(),"POST",import_path,"admin-test",&body).await.status(),StatusCode::CONFLICT);
        state.store.write().await.cells.get_mut("alpha").unwrap().created_at=original_created;
        let workload_created=state.store.read().await.containers["database"].created_at;
        state.store.write().await.containers.get_mut("database").unwrap().created_at=Utc::now()+chrono::Duration::days(1);
        assert_eq!(call(app.clone(),"POST",import_path,"admin-test",&body).await.status(),StatusCode::CONFLICT);
        state.store.write().await.containers.get_mut("database").unwrap().created_at=workload_created;
        state.store.write().await.cells.get_mut("alpha").unwrap().volume_owner=Some("other".into());
        assert_eq!(call(app.clone(),"POST",import_path,"admin-test",&body).await.status(),StatusCode::CONFLICT);
        state.store.write().await.cells.get_mut("alpha").unwrap().volume_owner=Some("database".into());
        assert!(!snapshot.exists());
        let receipt=call(app.clone(),"POST",import_path,"admin-test",&body).await;
        assert_eq!(receipt.status(),StatusCode::CREATED);
        assert_eq!(fs::read(snapshot.join(MANIFEST)).unwrap(),manifest);
        assert_eq!(fs::read(snapshot.join(DISK)).unwrap(),disk);
        assert_eq!(fs::read(f.disk()).unwrap(),changed);
        assert!(f.recovery_entries().is_empty());
        assert_eq!(fs::read(&staged).unwrap(),disk); // no implicit staged deletion
        let restored=call(app.clone(),"POST","/v1/cells/alpha/snapshots/first/restore","admin-test","").await;
        assert_eq!(restored.status(),StatusCode::OK);
        let recovery=response_json(restored).await["recovery_id"].as_str().unwrap().to_owned();
        assert_eq!(fs::read(f.disk()).unwrap(),initial);
        assert_eq!(fs::read(f.disk().parent().unwrap().join(recovery).join(DISK)).unwrap(),changed);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn actual_router_snapshot_admin_only_and_runtime_preconditions() {
        let mut f = Fixture::new();
        f.cfg.snapshots.max_snapshots_per_cell = 1;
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
                ("DELETE", snapshot_path),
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
        let overflow = call(
            app.clone(),
            "POST",
            "/v1/cells/alpha/snapshots/second",
            "admin-test",
            "",
        )
        .await;
        assert_eq!(overflow.status(), StatusCode::CONFLICT);
        assert!(response_json(overflow).await["error"]
            .as_str()
            .unwrap()
            .contains("count limit exceeded"));
        assert!(!f.snapshot("second").exists());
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
        let prior = f
            .disk()
            .parent()
            .unwrap()
            .join(restored["recovery_id"].as_str().unwrap())
            .join(DISK);
        // Deletion addresses only the named snapshot, not the current disk or
        // recovery copy. It is allowed while a cell is running and frozen.
        state
            .store
            .write()
            .await
            .cells
            .get_mut("alpha")
            .unwrap()
            .state = CellState::Running;
        assert_eq!(
            call(
                app.clone(),
                "POST",
                "/v1/maintenance",
                "admin-test",
                r#"{"enabled":true}"#
            )
            .await
            .status(),
            StatusCode::OK
        );
        let denied = call(app.clone(), "DELETE", snapshot_path, "invalid", "").await;
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        let deleted = call(app.clone(), "DELETE", snapshot_path, "admin-test", "").await;
        assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
        assert!(axum::body::to_bytes(deleted.into_body(), 1024)
            .await
            .unwrap()
            .is_empty());
        assert_eq!(fs::read(f.disk()).unwrap(), initial);
        assert_eq!(fs::read(prior).unwrap(), changed);
        assert!(!f.snapshot("first").exists());
        assert_eq!(
            call(app.clone(), "DELETE", snapshot_path, "admin-test", "")
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
        let audit = fs::read_to_string(&f.cfg.audit_log_path).unwrap();
        assert!(audit.contains("cell.snapshot.restore") && audit.contains("cell.snapshot.delete"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn orphan_snapshots_can_be_listed_and_deleted_but_not_restored() {
        let f = Fixture::new();
        f.write_initial();
        let state = app_state(&f);
        let app = crate::api::build_router(state.clone(), true);
        let snapshot = "/v1/cells/alpha/snapshots/first";
        let list = "/v1/cells/alpha/snapshots";
        assert_eq!(
            call(app.clone(), "POST", snapshot, "admin-test", "")
                .await
                .status(),
            StatusCode::CREATED
        );
        // Simulate an already-deleted cell. No live disk path is consulted
        // for listing or deleting its remaining named snapshots.
        state.store.write().await.cells.remove("alpha");
        fs::remove_file(f.disk()).unwrap();
        let response = call(app.clone(), "GET", list, "admin-test", "").await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response_json(response).await.as_array().unwrap().len(), 1);
        assert_eq!(
            call(
                app.clone(),
                "POST",
                "/v1/cells/alpha/snapshots/first/restore",
                "admin-test",
                ""
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            call(app.clone(), "DELETE", snapshot, "admin-test", "")
                .await
                .status(),
            StatusCode::NO_CONTENT
        );
        assert!(!f.snapshot("first").exists());
        assert_eq!(
            call(app, "GET", list, "admin-test", "").await.status(),
            StatusCode::NOT_FOUND
        );
    }
}

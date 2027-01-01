// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit local snapshot export/verification. No API, token, guest, VM,
//! recovery-directory, network or live-disk access.

use anyhow::{anyhow, bail, ensure, Context, Result};
use chrono::{DateTime, Utc};
use ironcell_core::validate_cell_name;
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
    path::{Component, Path, PathBuf},
};
use uuid::Uuid;

mod encrypt;
mod envelope;
mod plan_import;
pub(super) use encrypt::encrypt;
pub(super) use envelope::{verify_encrypted, DEFAULT_MAX_CIPHERTEXT_BYTES};
pub(super) use plan_import::{plan_import, PlanTarget};

pub(super) const DEFAULT_MAX_BYTES: u64 = 32 * (1 << 30);
const HARD_MAX_BYTES: u64 = 1 << 40;
const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
const DISK: &str = "rootfs.ext4";
const MANIFEST: &str = "manifest.json";

/// The daemon's on-disk snapshot format is versioned independently of the
/// export operation. This strict reader deliberately rejects unknown schema
/// versions and fields rather than copying ambiguous metadata.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Manifest {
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

#[derive(Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct WorkloadIdentity {
    name: String,
    created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub(super) struct BackupReport {
    pub verified: bool,
    pub cell_name: String,
    pub snapshot_id: String,
    pub cell_created_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub disk_bytes: u64,
    pub sha256: String,
    pub manifest_sha256: String,
    pub bundle: PathBuf,
    pub exported: bool,
}

impl Manifest {
    fn report(self, bundle: &Path, exported: bool, raw_manifest: &[u8]) -> BackupReport {
        BackupReport {
            verified: true,
            cell_name: self.cell_name,
            snapshot_id: self.snapshot_id,
            cell_created_at: self.cell_created_at,
            created_at: self.created_at,
            disk_bytes: self.disk_bytes,
            sha256: self.sha256,
            manifest_sha256: hex::encode(Sha256::digest(raw_manifest)),
            bundle: bundle.to_path_buf(),
            exported,
        }
    }
}

fn effective_uid() -> u32 {
    // SAFETY: geteuid takes no arguments.
    unsafe { libc::geteuid() }
}

fn check_max(max_bytes: u64) -> Result<()> {
    ensure!(
        (1..=HARD_MAX_BYTES).contains(&max_bytes),
        "max-bytes must be between 1 and {HARD_MAX_BYTES} (1 TiB)"
    );
    Ok(())
}

fn lowercase_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn name_c(name: &OsStr) -> Result<CString> {
    let bytes = name.as_bytes();
    ensure!(
        !bytes.is_empty() && bytes != b"." && bytes != b".." && !bytes.contains(&b'/'),
        "unsafe path component"
    );
    CString::new(bytes).context("unsafe path component")
}

fn same_inode(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

fn stable(a: &Metadata, b: &Metadata) -> bool {
    same_inode(a, b)
        && a.len() == b.len()
        && a.uid() == b.uid()
        && a.mode() == b.mode()
        && a.nlink() == b.nlink()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
}

/// Every path component is opened relative to the already-open parent,
/// never following a symlink. The admin supplies an absolute local path.
struct Directory(File);
impl Directory {
    fn open_absolute(path: &Path, private: bool, forbidden: Option<&Metadata>) -> Result<Self> {
        ensure!(path.is_absolute(), "local path must be absolute");
        let mut dir = Self(File::open("/")?);
        for component in path.components() {
            match component {
                Component::RootDir => {}
                Component::Normal(name) => {
                    dir = Self(dir.open_os(name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?);
                    if let Some(root) = forbidden {
                        ensure!(
                            !same_inode(root, &dir.0.metadata()?),
                            "destination must be outside the daemon state tree"
                        );
                    }
                }
                _ => bail!("unsafe local path component"),
            }
        }
        dir.check(private)?;
        Ok(dir)
    }

    fn check(&self, private: bool) -> Result<()> {
        let stat = self.0.metadata()?;
        ensure!(
            stat.is_dir() && stat.uid() == effective_uid() && stat.mode() & 0o022 == 0,
            "directory must be owned by this local operator and not writable by others"
        );
        ensure!(
            !private || stat.mode() & 0o077 == 0,
            "backup directory must be private (mode 0700 or narrower)"
        );
        Ok(())
    }

    /// Avoid implicit plaintext transfer through common network/FUSE
    /// mounts. These are Linux local filesystem formats; the admin still
    /// controls/trusts the underlying storage (e.g. block-device topology).
    fn require_local_filesystem(&self) -> Result<()> {
        Self::require_local_file(&self.0)
    }

    fn require_local_file(file: &File) -> Result<()> {
        // SAFETY: zero-initialized statfs struct is filled by fstatfs
        // using our owned descriptor.
        let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatfs(file.as_raw_fd(), &mut stat) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        ensure!(
            matches!(
                stat.f_type as u32,
                0xef53       // ext2/3/4
            | 0x9123_683e // Btrfs
            | 0x5846_5342 // XFS
            | 0xf2f5_2010 // F2FS
            | 0x0102_1994 // tmpfs
            | 0x794c_7630 // overlayfs
            ),
            "unsupported or potentially remote filesystem; use trusted local staging storage"
        );
        Ok(())
    }

    fn open_os(&self, name: &OsStr, flags: i32, mode: libc::mode_t) -> Result<File> {
        let name = name_c(name)?;
        // SAFETY: parent fd is owned, C string is retained for the call;
        // success returns a new descriptor owned by File.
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

    fn child(&self, name: &str) -> Result<Self> {
        let dir = Self(self.open_os(OsStr::new(name), libc::O_RDONLY | libc::O_DIRECTORY, 0)?);
        dir.check(true)?;
        Ok(dir)
    }

    fn regular(&self, name: &str) -> Result<File> {
        // NONBLOCK avoids blocking on unexpected FIFOs before fstat.
        let file = self.open_os(OsStr::new(name), libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
        let stat = file.metadata()?;
        ensure!(
            stat.is_file()
                && stat.nlink() == 1
                && stat.uid() == effective_uid()
                && stat.mode() & 0o077 == 0,
            "backup file must be a private, singly-linked, operator-owned regular file"
        );
        Ok(file)
    }

    fn entries(&self) -> Result<Vec<String>> {
        let mut names = Vec::new();
        // procfd addresses the actual open directory, not its mutable name.
        for entry in std::fs::read_dir(format!("/proc/self/fd/{}", self.0.as_raw_fd()))? {
            names.push(
                entry?
                    .file_name()
                    .into_string()
                    .map_err(|_| anyhow!("invalid bundle filename"))?,
            );
        }
        names.sort();
        Ok(names)
    }

    fn require_absent(&self, name: &str) -> Result<()> {
        match self.open_os(OsStr::new(name), libc::O_PATH, 0) {
            Ok(_) => bail!("export destination already exists; refusing overwrite"),
            Err(e)
                if e.downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
            {
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    fn mkdir(&self, name: &str) -> Result<Self> {
        let c = name_c(OsStr::new(name))?;
        let rc = unsafe { libc::mkdirat(self.0.as_raw_fd(), c.as_ptr(), 0o700) };
        if rc != 0 {
            return Err(io::Error::last_os_error().into());
        }
        let dir = self.child(name)?;
        self.sync()?;
        Ok(dir)
    }

    fn mkdir_existing(&self, name: &str) -> Result<Self> {
        match self.mkdir(name) {
            Ok(dir) => Ok(dir),
            Err(error)
                if error
                    .downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::AlreadyExists) =>
            {
                self.child(name)
            }
            Err(error) => Err(error),
        }
    }

    fn new_file(&self, name: &str) -> Result<File> {
        self.open_os(
            OsStr::new(name),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            0o600,
        )
    }

    fn sync(&self) -> Result<()> {
        self.0.sync_all().context("sync backup directory")
    }

    fn unlink_known(&self, name: &str, directory: bool) {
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

    fn publish(&self, stage: &str, name: &str) -> Result<()> {
        let from = name_c(OsStr::new(stage))?;
        let to = name_c(OsStr::new(name))?;
        // Never fall back to an overwriting or non-atomic publication if
        // renameat2 is unsupported by the destination filesystem.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                self.0.as_raw_fd(),
                from.as_ptr(),
                self.0.as_raw_fd(),
                to.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(())
    }
}

struct Staging<'a> {
    parent: &'a Directory,
    name: String,
    dir: Directory,
    published: bool,
}
impl<'a> Staging<'a> {
    fn new(parent: &'a Directory) -> Result<Self> {
        let name = format!(".ironcell-export-{}", Uuid::new_v4());
        let dir = parent.mkdir(&name)?;
        Ok(Self {
            parent,
            name,
            dir,
            published: false,
        })
    }
}
impl Drop for Staging<'_> {
    fn drop(&mut self) {
        if !self.published {
            self.dir.unlink_known(DISK, false);
            self.dir.unlink_known(MANIFEST, false);
            self.parent.unlink_known(&self.name, true);
            let _ = self.parent.sync();
        }
    }
}

struct SnapshotFiles {
    manifest: Manifest,
    manifest_bytes: Vec<u8>,
    manifest_stat: Metadata,
    disk: File,
    disk_stat: Metadata,
}

fn inspect(
    dir: &Directory,
    expected_identity: Option<(&str, &str)>,
    max_bytes: u64,
) -> Result<SnapshotFiles> {
    let entries = dir.entries()?;
    ensure!(
        entries.len() == 2 && entries[0] == MANIFEST && entries[1] == DISK,
        "bundle must contain exactly manifest.json and rootfs.ext4"
    );
    let file = dir.regular(MANIFEST)?;
    Directory::require_local_file(&file)?;
    let manifest_stat = file.metadata()?;
    ensure!(
        manifest_stat.len() <= MAX_MANIFEST_BYTES,
        "snapshot manifest too large"
    );
    let mut manifest_bytes = Vec::new();
    (&file)
        .take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut manifest_bytes)?;
    ensure!(
        manifest_bytes.len() as u64 <= MAX_MANIFEST_BYTES
            && stable(&manifest_stat, &file.metadata()?),
        "snapshot manifest too large or changed during read"
    );
    let manifest: Manifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|_| anyhow!("invalid snapshot manifest; values omitted"))?;
    ensure!(manifest.schema_version == 1, "unsupported snapshot schema");
    validate_cell_name(&manifest.cell_name)
        .map_err(|_| anyhow!("invalid cell identity in manifest"))?;
    validate_cell_name(&manifest.snapshot_id)
        .map_err(|_| anyhow!("invalid snapshot identity in manifest"))?;
    if let Some((cell, id)) = expected_identity {
        ensure!(
            manifest.cell_name == cell && manifest.snapshot_id == id,
            "snapshot manifest identity does not match source"
        );
    }
    ensure!(
        lowercase_sha256(&manifest.sha256) && lowercase_sha256(&manifest.cell_config_sha256),
        "invalid snapshot checksum or allocation identity"
    );
    ensure!(
        manifest
            .workloads
            .iter()
            .all(|w| validate_cell_name(&w.name).is_ok())
            && manifest
                .workloads
                .windows(2)
                .all(|pair| pair[0].name < pair[1].name),
        "invalid snapshot workload identities"
    );
    ensure!(
        manifest.disk_bytes > 0 && manifest.disk_bytes <= max_bytes,
        "snapshot disk exceeds the selected logical byte bound or is empty"
    );
    let disk = dir.regular(DISK)?;
    Directory::require_local_file(&disk)?;
    let disk_stat = disk.metadata()?;
    ensure!(
        disk_stat.len() == manifest.disk_bytes,
        "disk length does not match snapshot manifest"
    );
    Ok(SnapshotFiles {
        manifest,
        manifest_bytes,
        manifest_stat,
        disk,
        disk_stat,
    })
}

/// Stream exactly the logical bytes declared and observed before the read,
/// hashing holes as zero bytes. Optional sparse output is synced to storage.
fn hash_disk(files: &SnapshotFiles, mut target: Option<File>) -> Result<String> {
    let mut source = &files.disk;
    let len = files.disk_stat.len();
    let mut hash = Sha256::new();
    let mut buffer = vec![0u8; 1024 * 1024];
    let zeros = vec![0u8; buffer.len()];
    let mut copied = 0u64;
    while copied < len {
        let n = (len - copied).min(buffer.len() as u64) as usize;
        source
            .read_exact(&mut buffer[..n])
            .context("read complete snapshot disk")?;
        hash.update(&buffer[..n]);
        if let Some(ref mut output) = target {
            if buffer[..n] == zeros[..n] {
                output.seek(SeekFrom::Current(n as i64))?;
            } else {
                output.write_all(&buffer[..n])?;
            }
        }
        copied += n as u64;
    }
    ensure!(
        source.read(&mut buffer[..1])? == 0 && stable(&files.disk_stat, &files.disk.metadata()?),
        "snapshot disk changed during read"
    );
    let sha256 = hex::encode(hash.finalize());
    ensure!(sha256 == files.manifest.sha256, "snapshot SHA-256 mismatch");
    if let Some(output) = target {
        output.set_len(len)?;
        output.sync_all()?;
    }
    Ok(sha256)
}

fn recheck_source(dir: &Directory, files: &SnapshotFiles) -> Result<()> {
    ensure!(
        stable(&files.manifest_stat, &dir.regular(MANIFEST)?.metadata()?)
            && stable(&files.disk_stat, &dir.regular(DISK)?.metadata()?),
        "snapshot identity changed during export or verification"
    );
    Ok(())
}

fn open_snapshot(state_dir: &Path, cell: &str, id: &str) -> Result<(Directory, Directory)> {
    validate_cell_name(cell)?;
    validate_cell_name(id)?;
    let state = Directory::open_absolute(state_dir, false, None)?;
    let snapshot = state.child("snapshots")?.child(cell)?.child(id)?;
    snapshot.require_local_filesystem()?;
    Ok((state, snapshot))
}

/// The CLI checks euid before reading any state, so a remote/scoped bearer
/// or ordinary unprivileged user cannot export a daemon's private disks.
/// The helper is separated to exercise exactly the same filesystem safety
/// path using operator-owned disposable test fixtures.
pub(super) fn export(
    cell: &str,
    id: &str,
    state_dir: &Path,
    destination: &Path,
    max_bytes: u64,
) -> Result<BackupReport> {
    ensure!(
        effective_uid() == 0,
        "snapshot export requires the local root administrator (sudo); no remote token is accepted"
    );
    export_local(cell, id, state_dir, destination, max_bytes)
}

fn export_local(
    cell: &str,
    id: &str,
    state_dir: &Path,
    destination: &Path,
    max_bytes: u64,
) -> Result<BackupReport> {
    check_max(max_bytes)?;
    ensure!(
        destination.to_str().is_some(),
        "destination path must be UTF-8 for the export receipt"
    );
    ensure!(
        !destination.starts_with(state_dir),
        "destination must be outside the daemon state tree"
    );
    let (state, source_dir) = open_snapshot(state_dir, cell, id)?;
    let state_stat = state.0.metadata()?;
    let source_dir_stat = source_dir.0.metadata()?;
    let source = inspect(&source_dir, Some((cell, id)), max_bytes)?;
    let target_dir = Directory::open_absolute(destination, true, Some(&state_stat))?;
    target_dir.require_local_filesystem()?;
    let target_stat = target_dir.0.metadata()?;
    // Underscores cannot appear in either validated slug, making the final
    // bundle name unambiguous. No overwrite of any existing name is allowed.
    let name = format!("{cell}__{id}");
    target_dir.require_absent(&name)?;
    let mut stage = Staging::new(&target_dir)?;
    hash_disk(&source, Some(stage.dir.new_file(DISK)?))?;
    let mut manifest = stage.dir.new_file(MANIFEST)?;
    manifest.write_all(&source.manifest_bytes)?;
    manifest.sync_all()?;
    stage.dir.sync()?;

    // Check the actual exported bytes, not just the input stream. This
    // doubles the logical read but detects a bad staged copy before publish.
    let exported = inspect(&stage.dir, Some((cell, id)), max_bytes)?;
    ensure!(
        exported.manifest_bytes == source.manifest_bytes,
        "exported manifest changed"
    );
    hash_disk(&exported, None)?;
    recheck_source(&stage.dir, &exported)?;

    // A concurrent daemon DELETE can rename/unlink the immutable source.
    // Open descriptors keep bytes safe; re-open and compare before publishing
    // so an already-unpublished or replaced snapshot fails closed.
    let (current_state, current_source) = open_snapshot(state_dir, cell, id)?;
    ensure!(
        same_inode(&state_stat, &current_state.0.metadata()?)
            && same_inode(&source_dir_stat, &current_source.0.metadata()?),
        "snapshot source directory changed during export"
    );
    recheck_source(&current_source, &source)?;
    ensure!(
        same_inode(
            &target_stat,
            &Directory::open_absolute(destination, true, Some(&state_stat))?
                .0
                .metadata()?
        ),
        "destination directory changed during export"
    );

    target_dir
        .publish(&stage.name, &name)
        .context("atomic backup publication failed; existing data is not replaced")?;
    stage.published = true;
    // Once published, never clean up the complete bundle on a final fsync
    // error; the operator can verify whether it is present and durable.
    target_dir.sync().context(
        "backup published but final directory sync failed; inspect and verify before transfer",
    )?;
    Ok(exported.manifest.report(&destination.join(name), true, &exported.manifest_bytes))
}

fn verified_files(
    bundle: &Path,
    max_bytes: u64,
    expected_sha256: Option<&str>,
) -> Result<SnapshotFiles> {
    check_max(max_bytes)?;
    ensure!(
        bundle.to_str().is_some(),
        "bundle path must be UTF-8 for the verification receipt"
    );
    let expected = expected_sha256.map(str::to_ascii_lowercase);
    if let Some(ref digest) = expected {
        ensure!(
            lowercase_sha256(digest),
            "expected-sha256 must contain exactly 64 hexadecimal characters"
        );
    }
    let dir = Directory::open_absolute(bundle, true, None)?;
    dir.require_local_filesystem()?;
    let stat = dir.0.metadata()?;
    let files = inspect(&dir, None, max_bytes)?;
    let sha256 = hash_disk(&files, None)?;
    if let Some(expected) = expected {
        ensure!(
            sha256 == expected,
            "snapshot SHA-256 does not match independently supplied digest"
        );
    }
    let current = Directory::open_absolute(bundle, true, None)?;
    ensure!(
        same_inode(&stat, &current.0.metadata()?),
        "bundle directory changed during verification"
    );
    recheck_source(&current, &files)?;
    ensure!(current.entries()? == [MANIFEST, DISK], "bundle entries changed during verification");
    Ok(files)
}

pub(super) fn verify(
    bundle: &Path,
    max_bytes: u64,
    expected_sha256: Option<&str>,
) -> Result<BackupReport> {
    let verified = verified_files(bundle, max_bytes, expected_sha256)?;
    Ok(verified.manifest.report(bundle, false, &verified.manifest_bytes))
}

pub(super) fn validate_import_request(cell:&str,id:&str,disk:&str,manifest:&str,confirm:bool) -> Result<()> {
    ensure!(confirm,"import publishes a local snapshot only; pass --confirm");
    ensure!(validate_cell_name(cell).is_ok() && validate_cell_name(id).is_ok(),"invalid snapshot identity; no import sent");
    ensure!(lowercase_sha256(disk) && lowercase_sha256(manifest),"both digests must be 64 lowercase hexadecimal characters");
    Ok(())
}

pub(super) async fn import_snapshot(
    client:&ironcell_client::ApiClient,cell:&str,id:&str,disk:&str,manifest:&str,
) -> Result<Manifest> {
    validate_import_request(cell,id,disk,manifest,true)?;
    // The local snapshot format caps manifest bytes at 256 KiB. Bound the
    // canonical JSON receipt plus HTTP framing independently at 512 KiB.
    const MAX_RECEIPT:usize=512*1024;
    let receipt:Manifest=client.post_strict_json_201(
        &format!("/v1/cells/{cell}/snapshots/{id}/import"),
        &serde_json::json!({"expected_sha256":disk,"expected_manifest_sha256":manifest}),MAX_RECEIPT
    ).await.map_err(|_| anyhow!("snapshot import result not confirmed; inspect the named snapshot before any manual retry"))?;
    ensure!(receipt.schema_version==1 && receipt.cell_name==cell && receipt.snapshot_id==id
        && receipt.sha256==disk && (1..=HARD_MAX_BYTES).contains(&receipt.disk_bytes)
        && lowercase_sha256(&receipt.cell_config_sha256)
        && receipt.workloads.iter().all(|w|validate_cell_name(&w.name).is_ok())
        && receipt.workloads.windows(2).all(|p|p[0].name<p[1].name),
        "snapshot import receipt does not match; inspect the named snapshot before any manual retry");
    Ok(receipt)
}

#[derive(Debug, Serialize)]
pub(super) struct StagedImport {
    pub cell_name: String,
    pub snapshot_id: String,
    pub disk_bytes: u64,
    pub sha256: String,
    pub manifest_sha256: String,
    pub staged: bool,
    pub restore_authorized: bool,
}
pub(super) fn stage_import(
    bundle: &Path,
    state_dir: &Path,
    max_bytes: u64,
    expected_disk: &str,
    expected_manifest: &str,
) -> Result<StagedImport> {
    ensure!(
        effective_uid() == 0,
        "snapshot staging requires the local root administrator (sudo); no remote token is accepted"
    );
    stage_import_local(
        bundle,
        state_dir,
        max_bytes,
        expected_disk,
        expected_manifest,
    )
}
fn stage_import_local(
    bundle: &Path,
    state_dir: &Path,
    max_bytes: u64,
    expected_disk: &str,
    expected_manifest: &str,
) -> Result<StagedImport> {
    check_max(max_bytes)?;
    ensure!(
        lowercase_sha256(expected_disk) && lowercase_sha256(expected_manifest),
        "both independently supplied digests must be 64 lowercase hexadecimal characters"
    );
    let state = Directory::open_absolute(state_dir, false, None)?;
    state.require_local_filesystem()?;
    let state_stat = state.0.metadata()?;
    let source_dir = Directory::open_absolute(bundle, true, Some(&state_stat))?;
    source_dir.require_local_filesystem()?;
    let source_stat = source_dir.0.metadata()?;
    let source = inspect(&source_dir, None, max_bytes)?;
    let manifest_sha256 = hex::encode(Sha256::digest(&source.manifest_bytes));
    ensure!(
        source.manifest.sha256 == expected_disk && manifest_sha256 == expected_manifest,
        "backup manifest or declared disk digest differs from independently supplied digest"
    );
    let cell = &source.manifest.cell_name;
    let id = &source.manifest.snapshot_id;
    let incoming = state.mkdir_existing("snapshot-incoming")?;
    incoming.require_local_filesystem()?;
    let cell_dir = incoming.mkdir_existing(cell)?;
    cell_dir.require_local_filesystem()?;
    let target_stat = cell_dir.0.metadata()?;
    cell_dir.require_absent(id)?;
    // No overwrite, direct publication to the daemon snapshot tree, or live
    // disk/state access. Copy exactly the original two verified files.
    let mut stage = Staging::new(&cell_dir)?;
    ensure!(
        hash_disk(&source, Some(stage.dir.new_file(DISK)?))? == expected_disk,
        "backup disk digest mismatch"
    );
    let mut manifest = stage.dir.new_file(MANIFEST)?;
    manifest.write_all(&source.manifest_bytes)?;
    manifest.sync_all()?;
    stage.dir.sync()?;
    let staged = inspect(&stage.dir, Some((cell, id)), max_bytes)?;
    ensure!(
        staged.manifest_bytes == source.manifest_bytes
            && hash_disk(&staged, None)? == expected_disk,
        "staged backup differs"
    );
    recheck_source(&stage.dir, &staged)?;
    let current_source = Directory::open_absolute(bundle, true, Some(&state_stat))?;
    ensure!(
        same_inode(&source_stat, &current_source.0.metadata()?)
            && current_source.entries()? == [MANIFEST, DISK],
        "backup source changed"
    );
    recheck_source(&current_source, &source)?;
    let current_state = Directory::open_absolute(state_dir, false, None)?;
    ensure!(
        same_inode(&state_stat, &current_state.0.metadata()?)
            && same_inode(
                &target_stat,
                &current_state
                    .child("snapshot-incoming")?
                    .child(cell)?
                    .0
                    .metadata()?
            ),
        "staging destination changed"
    );
    cell_dir.publish(&stage.name, id)?;
    stage.published = true;
    cell_dir
        .sync()
        .context("staged backup published but directory sync failed; inspect before import")?;
    Ok(StagedImport {
        cell_name: cell.clone(),
        snapshot_id: id.clone(),
        disk_bytes: source.manifest.disk_bytes,
        sha256: expected_disk.into(),
        manifest_sha256,
        staged: true,
        restore_authorized: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{symlink, PermissionsExt},
    };

    struct Fixture {
        root: PathBuf,
        state: PathBuf,
        source: PathBuf,
        target: PathBuf,
        data: Vec<u8>,
        manifest: Vec<u8>,
        digest: String,
    }
    fn private_dir(path: &Path) {
        fs::create_dir(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fn private_write(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    impl Fixture {
        fn new() -> Self {
            let root =
                std::env::temp_dir().join(format!("ironcell-export-test-{}", Uuid::new_v4()));
            private_dir(&root);
            let state = root.join("state");
            private_dir(&state);
            private_dir(&state.join("snapshots"));
            private_dir(&state.join("snapshots/alpha"));
            let source = state.join("snapshots/alpha/first");
            private_dir(&source);
            let target = root.join("backup-media");
            private_dir(&target);
            let mut data = vec![0; 3 * 1024 * 1024];
            data[..5].copy_from_slice(b"test!");
            data[2 * 1024 * 1024..2 * 1024 * 1024 + 8].copy_from_slice(b"payload!");
            let digest = hex::encode(Sha256::digest(&data));
            let manifest = serde_json::to_vec_pretty(&serde_json::json!({
                "schema_version": 1, "cell_name": "alpha", "snapshot_id": "first",
                "cell_created_at": "2026-01-01T00:00:00Z", "created_at": "2026-01-02T00:00:00Z",
                "disk_bytes": data.len(), "sha256": digest, "workloads": [
                    {"name":"db","created_at":"2026-01-01T00:00:00Z"}
                ], "cell_config_sha256": "a".repeat(64)
            }))
            .unwrap();
            private_write(&source.join(DISK), &data);
            private_write(&source.join(MANIFEST), &manifest);
            Self {
                root,
                state,
                source,
                target,
                data,
                manifest,
                digest,
            }
        }
        fn bundle(&self) -> PathBuf {
            self.target.join("alpha__first")
        }
        fn export(&self) -> Result<BackupReport> {
            export_local(
                "alpha",
                "first",
                &self.state,
                &self.target,
                DEFAULT_MAX_BYTES,
            )
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn export_then_deleted_snapshot_can_be_staged_with_both_independent_digests() {
        let f=Fixture::new();
        f.export().unwrap();
        fs::remove_dir_all(&f.source).unwrap(); // disposable snapshot only
        let manifest_hash=hex::encode(Sha256::digest(&f.manifest));
        for (disk,manifest) in [("0".repeat(64),manifest_hash.clone()),(f.digest.clone(),"0".repeat(64))] {
            assert!(stage_import_local(&f.bundle(),&f.state,DEFAULT_MAX_BYTES,&disk,&manifest).is_err());
        }
        let target=f.state.join("snapshot-incoming/alpha/first");
        assert!(!target.exists());
        let report=stage_import_local(&f.bundle(),&f.state,DEFAULT_MAX_BYTES,&f.digest,&manifest_hash).unwrap();
        assert!(report.staged && !report.restore_authorized);
        assert_eq!(report.manifest_sha256,manifest_hash);
        assert_eq!(fs::read(target.join(DISK)).unwrap(),f.data);
        assert_eq!(fs::read(target.join(MANIFEST)).unwrap(),f.manifest);
        assert!(!f.source.exists());
        assert!(stage_import_local(&f.bundle(),&f.state,DEFAULT_MAX_BYTES,&f.digest,&manifest_hash).is_err());
        assert_eq!(fs::read(target.join(DISK)).unwrap(),f.data);
    }

    #[test]
    fn staging_rejects_tampering_symlink_and_in_state_source() {
        let f=Fixture::new();
        f.export().unwrap();
        let manifest_hash=hex::encode(Sha256::digest(&f.manifest));
        assert!(stage_import_local(&f.source,&f.state,DEFAULT_MAX_BYTES,&f.digest,&manifest_hash).is_err());
        let disk=f.bundle().join(DISK);
        fs::write(&disk,vec![1u8;f.data.len()]).unwrap();
        assert!(stage_import_local(&f.bundle(),&f.state,DEFAULT_MAX_BYTES,&f.digest,&manifest_hash).is_err());
        fs::remove_file(&disk).unwrap();
        symlink(f.source.join(DISK),&disk).unwrap();
        assert!(stage_import_local(&f.bundle(),&f.state,DEFAULT_MAX_BYTES,&f.digest,&manifest_hash).is_err());
        assert!(!f.state.join("snapshot-incoming/alpha/first").exists());
    }

    #[test]
    fn exact_verified_export_is_private_sparse_and_not_overwritten() {
        let f = Fixture::new();
        let exported = f.export().unwrap();
        assert!(exported.verified && exported.exported);
        assert_eq!(exported.bundle, f.bundle());
        assert_eq!(exported.sha256, f.digest);
        assert_eq!(exported.manifest_sha256, hex::encode(Sha256::digest(&f.manifest)));
        assert_eq!(fs::read(f.bundle().join(DISK)).unwrap(), f.data);
        assert_eq!(fs::read(f.bundle().join(MANIFEST)).unwrap(), f.manifest);
        assert_eq!(fs::read(f.source.join(DISK)).unwrap(), f.data);
        assert_eq!(
            fs::metadata(f.bundle()).unwrap().permissions().mode() & 0o777,
            0o700
        );
        for name in [DISK, MANIFEST] {
            assert_eq!(
                fs::metadata(f.bundle().join(name))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        let checked = verify(
            &f.bundle(),
            f.data.len() as u64,
            Some(&f.digest.to_uppercase()),
        )
        .unwrap();
        assert!(checked.verified && !checked.exported);
        assert_eq!(checked.sha256, f.digest);
        assert_eq!(checked.manifest_sha256, exported.manifest_sha256);
        // Same typed metadata, different raw bytes; independently retained
        // evidence must detect whitespace/re-encoding changes.
        let mut reformatted=f.manifest.clone();reformatted.push(b'\n');
        private_write(&f.bundle().join(MANIFEST),&reformatted);
        let reformatted_report=verify(&f.bundle(),f.data.len() as u64,Some(&f.digest)).unwrap();
        assert_eq!(reformatted_report.manifest_sha256,hex::encode(Sha256::digest(&reformatted)));
        assert_ne!(reformatted_report.manifest_sha256,checked.manifest_sha256);
        private_write(&f.bundle().join(MANIFEST),&f.manifest);
        assert!(f
            .export()
            .unwrap_err()
            .to_string()
            .contains("already exists"));
        assert_eq!(fs::read(f.bundle().join(DISK)).unwrap(), f.data);
        assert_eq!(fs::read_dir(&f.target).unwrap().count(), 1);
    }

    #[test]
    fn corrupt_source_manifest_and_limits_never_publish() {
        let f = Fixture::new();
        assert!(export_local(
            "alpha",
            "first",
            &f.state,
            &f.target,
            f.data.len() as u64 - 1
        )
        .is_err());
        assert!(export_local("alpha", "first", &f.state, &f.target, HARD_MAX_BYTES + 1).is_err());
        let mut bad = f.data.clone();
        bad[0] ^= 1;
        private_write(&f.source.join(DISK), &bad);
        assert!(f
            .export()
            .unwrap_err()
            .to_string()
            .contains("SHA-256 mismatch"));
        assert_eq!(fs::read_dir(&f.target).unwrap().count(), 0);
        private_write(&f.source.join(DISK), &f.data);
        let mut invalid: serde_json::Value = serde_json::from_slice(&f.manifest).unwrap();
        invalid["snapshot_id"] = "elsewhere".into();
        private_write(
            &f.source.join(MANIFEST),
            &serde_json::to_vec(&invalid).unwrap(),
        );
        assert!(f.export().unwrap_err().to_string().contains("identity"));
        invalid["snapshot_id"] = "first".into();
        invalid["unrecognized"] = "secret-must-not-leak".into();
        private_write(
            &f.source.join(MANIFEST),
            &serde_json::to_vec(&invalid).unwrap(),
        );
        let error = f.export().unwrap_err().to_string();
        assert!(
            error.contains("invalid snapshot manifest") && !error.contains("secret-must-not-leak")
        );
        assert_eq!(fs::read_dir(&f.target).unwrap().count(), 0);
    }

    #[test]
    fn symlink_hardlink_traversal_and_unsafe_destination_refused() {
        let f = Fixture::new();
        let disk = f.source.join(DISK);
        fs::remove_file(&disk).unwrap();
        let outside = f.root.join("outside.ext4");
        private_write(&outside, &f.data);
        symlink(&outside, &disk).unwrap();
        assert!(f.export().is_err());
        fs::remove_file(&disk).unwrap();
        fs::hard_link(&outside, &disk).unwrap();
        assert!(f.export().is_err());
        fs::remove_file(&disk).unwrap();
        private_write(&disk, &f.data);
        let target_alias = f.root.join("target-link");
        symlink(&f.target, &target_alias).unwrap();
        assert!(
            export_local("alpha", "first", &f.state, &target_alias, DEFAULT_MAX_BYTES).is_err()
        );
        let state_alias = f.root.join("state-link");
        symlink(&f.state, &state_alias).unwrap();
        assert!(
            export_local("alpha", "first", &state_alias, &f.target, DEFAULT_MAX_BYTES).is_err()
        );
        let nested = f.state.join("output");
        private_dir(&nested);
        assert!(export_local("alpha", "first", &f.state, &nested, DEFAULT_MAX_BYTES).is_err());
        assert!(export_local("../alpha", "first", &f.state, &f.target, DEFAULT_MAX_BYTES).is_err());
        fs::set_permissions(&f.target, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(f.export().is_err());
        assert!(fs::read_dir(&f.target).unwrap().next().is_none());
        assert_eq!(fs::read(outside).unwrap(), f.data);
    }

    #[test]
    fn verification_fails_on_data_tampering_wrong_expected_digest_and_extra_file() {
        let f = Fixture::new();
        f.export().unwrap();
        assert!(
            verify(&f.bundle(), DEFAULT_MAX_BYTES, Some(&"b".repeat(64)))
                .unwrap_err()
                .to_string()
                .contains("independently")
        );
        assert!(verify(&f.bundle(), DEFAULT_MAX_BYTES, Some("bad")).is_err());
        let extra = f.bundle().join("unexpected");
        private_write(&extra, b"unrelated");
        assert!(verify(&f.bundle(), DEFAULT_MAX_BYTES, None).is_err());
        fs::remove_file(extra).unwrap();
        let disk = f.bundle().join(DISK);
        let mut corrupt = f.data.clone();
        corrupt[0] ^= 1;
        private_write(&disk, &corrupt);
        assert!(verify(&f.bundle(), DEFAULT_MAX_BYTES, None)
            .unwrap_err()
            .to_string()
            .contains("SHA-256 mismatch"));
    }

    #[test]
    fn opened_source_is_stable_but_unpublished_name_cannot_be_reopened() {
        let f = Fixture::new();
        let (_, source_dir) = open_snapshot(&f.state, "alpha", "first").unwrap();
        let files = inspect(&source_dir, Some(("alpha", "first")), DEFAULT_MAX_BYTES).unwrap();
        // Simulate the daemon's atomic unpublish during a local export:
        // descriptors still point to the immutable original bytes, but the
        // final source-name check must refuse publication.
        fs::rename(
            &f.source,
            f.source.parent().unwrap().join(".delete-interrupted"),
        )
        .unwrap();
        assert_eq!(hash_disk(&files, None).unwrap(), f.digest);
        assert!(open_snapshot(&f.state, "alpha", "first").is_err());
        fs::remove_file(
            f.source
                .parent()
                .unwrap()
                .join(".delete-interrupted")
                .join(DISK),
        )
        .unwrap();
        assert!(!stable(&files.disk_stat, &files.disk.metadata().unwrap()));
        assert!(fs::read_dir(&f.target).unwrap().next().is_none());
    }
}

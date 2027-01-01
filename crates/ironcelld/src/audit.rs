// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded, durable local JSONL audit log. Local root can still modify it:
//! this is not a tamper-proof or independently verified audit trail.

use ironcell_core::{
    AuditEvent, AuditPage,
    config::{DEFAULT_AUDIT_MAX_FILE_BYTES, DEFAULT_AUDIT_ROTATED_FILES},
};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    ffi::{CString, OsStr, OsString},
    fs::File,
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{FileExt, MetadataExt},
        },
    },
    path::{Component, Path, PathBuf},
    sync::Arc,
};
use tokio::sync::Mutex;

const MAX_ROTATED_FILES: usize = 16;
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_LINE_BYTES: usize = 16 * 1024;
const MAX_TAIL_EVENTS: usize = 500;
pub const MAX_PAGE_EVENTS: usize = 200;
const MAX_PAGE_SCAN_BYTES: usize = 8 * 1024 * 1024;
const REVERSE_BLOCK: usize = 8192;

/// No raw storage errors or cursor components belong in API responses.
#[derive(Debug)]
pub enum AuditPageError {
    InvalidLimit,
    InvalidCursor,
    ExpiredCursor,
    ScanLimit,
    Read(io::Error),
}

impl From<io::Error> for AuditPageError {
    fn from(error: io::Error) -> Self {
        Self::Read(error)
    }
}

pub struct AuditLog {
    path: PathBuf,
    max_file_bytes: u64,
    rotated_files: usize,
    lock: Arc<Mutex<()>>,
}

impl AuditLog {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            max_file_bytes: DEFAULT_AUDIT_MAX_FILE_BYTES,
            rotated_files: DEFAULT_AUDIT_ROTATED_FILES,
            lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn with_limits(
        path: PathBuf,
        max_file_bytes: u64,
        rotated_files: usize,
    ) -> io::Result<Self> {
        if !(256..=MAX_FILE_BYTES).contains(&max_file_bytes)
            || !(1..=MAX_ROTATED_FILES).contains(&rotated_files)
            || path.file_name().is_none()
            || path.components().any(|c| matches!(c, Component::ParentDir))
        {
            return Err(invalid("invalid audit path or retention limits"));
        }
        let mut log = Self::new(path);
        log.max_file_bytes = max_file_bytes;
        log.rotated_files = rotated_files;
        Ok(log)
    }

    /// Check the configured location and apply retention before accepting API work.
    pub async fn prepare(&self) -> io::Result<()> {
        self.run_blocking(|log| {
            let directory = log.directory(true)?;
            log.prepare_files(&directory)?;
            let file = match open_regular(&directory, log.name(), libc::O_RDWR | libc::O_APPEND)? {
                Some(file) => file,
                None => create_regular(&directory, log.name())?,
            };
            file.sync_all()?;
            directory.sync_all()
        })
        .await
    }

    pub async fn record(&self, event: &AuditEvent) {
        if let Err(error) = self.record_checked(event).await {
            // Do not log event contents, arbitrary subprocess error text, or credentials.
            tracing::error!(kind = ?error.kind(), os_error = ?error.raw_os_error(),
                "audit record not persisted; operator attention required");
        }
    }

    async fn record_checked(&self, event: &AuditEvent) -> io::Result<()> {
        let minimized = minimize(event.clone());
        let mut line = serde_json::to_vec(&minimized).map_err(io::Error::other)?;
        line.push(b'\n');
        if line.len() > MAX_LINE_BYTES || line.len() as u64 > self.max_file_bytes {
            return Err(invalid("audit event exceeds configured file size"));
        }
        self.run_blocking(move |log| log.append(&line)).await
    }

    pub async fn tail(&self, limit: usize) -> Vec<AuditEvent> {
        let limit = limit.clamp(1, MAX_TAIL_EVENTS);
        match self.run_blocking(move |log| log.read_tail(limit)).await {
            Ok(events) => events,
            Err(error) => {
                tracing::error!(kind = ?error.kind(), os_error = ?error.raw_os_error(),
                    "audit read failed; operator attention required");
                Vec::new()
            }
        }
    }

    pub async fn page(
        &self,
        limit: usize,
        before: Option<&str>,
    ) -> Result<AuditPage, AuditPageError> {
        if !(1..=MAX_PAGE_EVENTS).contains(&limit) {
            return Err(AuditPageError::InvalidLimit);
        }
        let cursor = before.map(AuditCursor::parse).transpose()?;
        // Keep the cancellation-safe audit lock across the bounded storage
        // read, so an in-process rotation cannot invalidate a live page.
        self.run_blocking(move |log| Ok(log.read_page(limit, cursor, MAX_PAGE_SCAN_BYTES)))
            .await?
    }

    fn read_page(
        &self,
        limit: usize,
        cursor: Option<AuditCursor>,
        mut budget: usize,
    ) -> Result<AuditPage, AuditPageError> {
        let directory = match self.directory(false) {
            Ok(directory) => directory,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return if cursor.is_some() {
                    Err(AuditPageError::ExpiredCursor)
                } else {
                    Ok(AuditPage {
                        events: Vec::new(),
                        next_cursor: None,
                    })
                };
            }
            Err(error) => return Err(error.into()),
        };
        // Open only the configured retained filenames using the same private
        // no-follow descriptor-relative checks as the legacy audit reader.
        let mut files = Vec::new();
        for index in 0..=self.rotated_files {
            let name = if index == 0 {
                self.name().to_owned()
            } else {
                self.archive(index)
            };
            if let Some(file) = open_regular(&directory, &name, libc::O_RDONLY)? {
                files.push(PageFile::new(file, self.max_file_bytes)?);
            }
        }
        let start = if let Some(cursor) = &cursor {
            let index = files
                .iter()
                .position(|file| file.key == cursor.file_key)
                .ok_or(AuditPageError::ExpiredCursor)?;
            files[index].validate_anchor(cursor)?;
            index
        } else {
            0
        };

        let mut events = Vec::with_capacity(limit);
        let mut last_cursor = None;
        for (index, file) in files.into_iter().enumerate().skip(start) {
            let end = if index == start {
                cursor.as_ref().map_or(file.len, |cursor| cursor.offset)
            } else {
                file.len
            };
            let key = file.key.clone();
            let mut reader = ReverseLines::new(file, end);
            while let Some((offset, line)) = reader.previous(&mut budget)? {
                let Ok(event) = serde_json::from_slice::<AuditEvent>(&line) else {
                    continue;
                };
                let event = minimize(event);
                // One additional valid record proves there is a continuation.
                // Its record is not consumed by the outgoing cursor.
                if events.len() == limit {
                    return Ok(AuditPage {
                        events,
                        next_cursor: last_cursor,
                    });
                }
                last_cursor = Some(AuditCursor::for_event(key.clone(), offset, &event)?.encode());
                events.push(event);
            }
        }
        Ok(AuditPage {
            events,
            next_cursor: None,
        })
    }

    /// Move the owned lock into blocking I/O. Cancelling an HTTP request
    /// cannot release the lock while its file operation is still running.
    async fn run_blocking<T: Send + 'static>(
        &self,
        operation: impl FnOnce(Self) -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        let guard = self.lock.clone().lock_owned().await;
        let log = Self {
            path: self.path.clone(),
            max_file_bytes: self.max_file_bytes,
            rotated_files: self.rotated_files,
            lock: self.lock.clone(),
        };
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            operation(log)
        })
        .await
        .map_err(io::Error::other)?
    }

    fn name(&self) -> &OsStr {
        self.path.file_name().expect("audit file name")
    }

    fn sibling(&self, suffix: &str) -> OsString {
        let mut name = self.name().to_owned();
        name.push(suffix);
        name
    }

    fn archive(&self, index: usize) -> OsString {
        self.sibling(&format!(".{index}"))
    }

    fn directory(&self, create: bool) -> io::Result<File> {
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        open_directory(parent, create)
    }

    fn prepare_files(&self, directory: &File) -> io::Result<()> {
        // Reserved staging name, used only while compacting a previously larger file.
        let staging = self.sibling(".compact");
        if open_regular(directory, &staging, libc::O_RDONLY)?.is_some() {
            unlink(directory, &staging)?;
            directory.sync_all()?;
        }
        // Validate every retained slot before rotation or unlinking any of them.
        for index in 1..=MAX_ROTATED_FILES {
            let _ = open_regular(directory, &self.archive(index), libc::O_RDONLY)?;
        }
        let _ = open_regular(directory, self.name(), libc::O_RDONLY)?;
        // A lower configured retention count takes effect after a restart.
        for index in self.rotated_files + 1..=MAX_ROTATED_FILES {
            if open_regular(directory, &self.archive(index), libc::O_RDONLY)?.is_some() {
                unlink(directory, &self.archive(index))?;
                directory.sync_all()?;
            }
        }
        self.compact(directory, self.name())?;
        for index in 1..=self.rotated_files {
            self.compact(directory, &self.archive(index))?;
        }
        Ok(())
    }

    /// When migrating an old oversized log or reducing the configured size,
    /// atomically keep its newest complete-line window. Never grow the window
    /// to accommodate malformed or arbitrarily long records.
    fn compact(&self, directory: &File, name: &OsStr) -> io::Result<()> {
        let Some(file) = open_regular(directory, name, libc::O_RDONLY)? else {
            return Ok(());
        };
        if file.metadata()?.len() <= self.max_file_bytes {
            return Ok(());
        }
        let staging = self.sibling(".compact");
        let mut output = create_regular(directory, &staging)?;
        let result = (|| {
            let mut reader = tail_reader(file, self.max_file_bytes)?;
            io::copy(&mut reader, &mut output)?;
            output.sync_all()?;
            rename(directory, &staging, name)?;
            directory.sync_all()
        })();
        if result.is_err() {
            let _ = unlink(directory, &staging);
        }
        result
    }

    fn append(&self, line: &[u8]) -> io::Result<()> {
        let directory = self.directory(true)?;
        self.prepare_files(&directory)?;
        let mut file = match open_regular(&directory, self.name(), libc::O_RDWR | libc::O_APPEND)? {
            Some(file) => file,
            None => {
                let file = create_regular(&directory, self.name())?;
                directory.sync_all()?;
                file
            }
        };
        let len = file.metadata()?.len();
        let trailing_partial = if len == 0 {
            false
        } else {
            file.seek(SeekFrom::End(-1))?;
            let mut byte = [0];
            file.read_exact(&mut byte)?;
            byte[0] != b'\n'
        };
        if len
            .saturating_add(u64::from(trailing_partial))
            .saturating_add(line.len() as u64)
            > self.max_file_bytes
        {
            // Atomic renames, oldest slot first. A crash can leave gaps, but
            // cannot reverse the relative order of surviving files.
            file.sync_all()?;
            drop(file);
            for index in (2..=self.rotated_files).rev() {
                let previous = self.archive(index - 1);
                if open_regular(&directory, &previous, libc::O_RDONLY)?.is_some() {
                    rename(&directory, &previous, &self.archive(index))?;
                    directory.sync_all()?;
                }
            }
            rename(&directory, self.name(), &self.archive(1))?;
            directory.sync_all()?;
            file = create_regular(&directory, self.name())?;
            directory.sync_all()?;
        } else if trailing_partial {
            // A torn final record must not absorb the following valid event.
            file.write_all(b"\n")?;
        }
        file.write_all(line)?;
        file.sync_all()
    }

    fn read_tail(&self, limit: usize) -> io::Result<Vec<AuditEvent>> {
        let directory = match self.directory(false) {
            Ok(directory) => directory,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        let mut events = VecDeque::with_capacity(limit);
        for index in (0..=self.rotated_files).rev() {
            let name = if index == 0 {
                self.name().to_owned()
            } else {
                self.archive(index)
            };
            let Some(file) = open_regular(&directory, &name, libc::O_RDONLY)? else {
                continue;
            };
            let mut reader = tail_reader(file, self.max_file_bytes)?;
            while let Some(line) = bounded_line(&mut reader)? {
                if let Ok(event) = serde_json::from_slice::<AuditEvent>(&line) {
                    if events.len() == limit {
                        events.pop_front();
                    }
                    events.push_back(minimize(event));
                }
            }
        }
        Ok(events.into_iter().rev().collect())
    }
}

/// An opaque pagination anchor, not an authorization credential. A cursor
/// carries no raw request data or file path, and only matches retained files.
struct AuditCursor {
    file_key: String,
    offset: u64,
    event_key: String,
}

fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl AuditCursor {
    fn parse(value: &str) -> Result<Self, AuditPageError> {
        // Fixed canonical form limits parsing work and prevents query/path
        // strings from becoming inputs to filesystem operations.
        if value.len() != 149 {
            return Err(AuditPageError::InvalidCursor);
        }
        let mut parts = value.split('.');
        let (Some("v1"), Some(file_key), Some(offset), Some(event_key), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(AuditPageError::InvalidCursor);
        };
        if !lower_hex(file_key, 64) || !lower_hex(offset, 16) || !lower_hex(event_key, 64) {
            return Err(AuditPageError::InvalidCursor);
        }
        let offset = u64::from_str_radix(offset, 16).map_err(|_| AuditPageError::InvalidCursor)?;
        Ok(Self {
            file_key: file_key.into(),
            offset,
            event_key: event_key.into(),
        })
    }

    fn for_event(file_key: String, offset: u64, event: &AuditEvent) -> io::Result<Self> {
        let bytes = serde_json::to_vec(event).map_err(io::Error::other)?;
        Ok(Self {
            file_key,
            offset,
            event_key: hex::encode(Sha256::digest(bytes)),
        })
    }

    fn encode(&self) -> String {
        format!(
            "v1.{}.{:016x}.{}",
            self.file_key, self.offset, self.event_key
        )
    }
}

struct PageFile {
    file: File,
    key: String,
    len: u64,
    floor: u64,
}

impl PageFile {
    fn new(file: File, max_bytes: u64) -> io::Result<Self> {
        let metadata = file.metadata()?;
        let mut hash = Sha256::new();
        hash.update(b"ironcell-audit-file-v1");
        hash.update(metadata.dev().to_le_bytes());
        hash.update(metadata.ino().to_le_bytes());
        let len = metadata.len();
        Ok(Self {
            file,
            key: hex::encode(hash.finalize()),
            len,
            floor: len.saturating_sub(max_bytes),
        })
    }

    fn validate_anchor(&self, cursor: &AuditCursor) -> Result<(), AuditPageError> {
        let offset = cursor.offset;
        if offset < self.floor || offset >= self.len {
            return Err(AuditPageError::ExpiredCursor);
        }
        if offset > 0 {
            let mut previous = [0];
            self.file.read_exact_at(&mut previous, offset - 1)?;
            if previous[0] != b'\n' {
                return Err(AuditPageError::ExpiredCursor);
            }
        }
        let length = (self.len - offset).min(MAX_LINE_BYTES as u64) as usize;
        let mut line = vec![0; length];
        self.file.read_exact_at(&mut line, offset)?;
        let end = line
            .iter()
            .position(|b| *b == b'\n')
            .ok_or(AuditPageError::ExpiredCursor)?;
        let event: AuditEvent =
            serde_json::from_slice(&line[..end]).map_err(|_| AuditPageError::ExpiredCursor)?;
        let expected = AuditCursor::for_event(self.key.clone(), offset, &minimize(event))?;
        if expected.event_key != cursor.event_key {
            return Err(AuditPageError::ExpiredCursor);
        }
        Ok(())
    }
}

/// Reverse JSONL reader with bounded per-page scanned bytes and a fixed-size
/// pread cache. Stop at retention's scan floor and skip malformed/oversized
/// records without allocating their entire lines.
struct ReverseLines {
    file: PageFile,
    end: u64,
    cache_start: u64,
    cache_len: usize,
    cache: [u8; REVERSE_BLOCK],
}

impl ReverseLines {
    fn new(file: PageFile, end: u64) -> Self {
        Self {
            file,
            end,
            cache_start: 0,
            cache_len: 0,
            cache: [0; REVERSE_BLOCK],
        }
    }

    fn byte(&mut self, offset: u64, budget: &mut usize) -> Result<u8, AuditPageError> {
        if *budget == 0 {
            return Err(AuditPageError::ScanLimit);
        }
        *budget -= 1;
        if !(self.cache_start..self.cache_start + self.cache_len as u64).contains(&offset) {
            let start = offset / REVERSE_BLOCK as u64 * REVERSE_BLOCK as u64;
            let len = (self.file.len - start).min(REVERSE_BLOCK as u64) as usize;
            self.file
                .file
                .read_exact_at(&mut self.cache[..len], start)?;
            self.cache_start = start;
            self.cache_len = len;
        }
        Ok(self.cache[(offset - self.cache_start) as usize])
    }

    fn previous(&mut self, budget: &mut usize) -> Result<Option<(u64, Vec<u8>)>, AuditPageError> {
        loop {
            // The final unterminated record may have been torn by a crash.
            while self.end > self.file.floor && self.byte(self.end - 1, budget)? != b'\n' {
                self.end -= 1;
            }
            if self.end <= self.file.floor {
                return Ok(None);
            }
            let mut offset = self.end - 1;
            let mut line = Vec::new();
            let mut oversized = false;
            while offset > self.file.floor {
                offset -= 1;
                let byte = self.byte(offset, budget)?;
                if byte == b'\n' {
                    offset += 1;
                    break;
                }
                if line.len() < MAX_LINE_BYTES - 1 {
                    line.push(byte);
                } else {
                    oversized = true;
                }
            }
            self.end = offset;
            // An oversized legacy file's scan floor may bisect any record.
            if offset == self.file.floor && offset > 0 && self.byte(offset - 1, budget)? != b'\n' {
                continue;
            }
            if oversized {
                continue;
            }
            line.reverse();
            return Ok(Some((offset, line)));
        }
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn c_name(name: &OsStr) -> io::Result<CString> {
    CString::new(name.as_bytes()).map_err(|_| invalid("invalid audit path component"))
}

/// Traverse directory descriptors, never a symlink path. The final directory
/// must be owned by this daemon and not writable by other users.
fn open_directory(path: &Path, create: bool) -> io::Result<File> {
    let mut directory = File::open(if path.is_absolute() { "/" } else { "." })?;
    for component in path.components() {
        let name = match component {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(name) => c_name(name)?,
            _ => return Err(invalid("invalid audit directory component")),
        };
        let open = || unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        let mut fd = open();
        if fd < 0 && create && io::Error::last_os_error().kind() == io::ErrorKind::NotFound {
            let result = unsafe { libc::mkdirat(directory.as_raw_fd(), name.as_ptr(), 0o700) };
            if result < 0 && io::Error::last_os_error().kind() != io::ErrorKind::AlreadyExists {
                return Err(io::Error::last_os_error());
            }
            directory.sync_all()?;
            fd = open();
        }
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        directory = unsafe { File::from_raw_fd(fd) };
    }
    let metadata = directory.metadata()?;
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o022 != 0 {
        return Err(invalid(
            "audit directory must be owned by daemon and not writable by others",
        ));
    }
    Ok(directory)
}

fn check_regular(file: &File) -> io::Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(invalid(
            "unsafe audit file ownership, permissions, type or link count",
        ));
    }
    Ok(())
}

fn open_regular(directory: &File, name: &OsStr, flags: i32) -> io::Result<Option<File>> {
    let name = c_name(name)?;
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let error = io::Error::last_os_error();
        return if error.kind() == io::ErrorKind::NotFound {
            Ok(None)
        } else {
            Err(error)
        };
    }
    let file = unsafe { File::from_raw_fd(fd) };
    check_regular(&file)?;
    Ok(Some(file))
}

fn create_regular(directory: &File, name: &OsStr) -> io::Result<File> {
    let name = c_name(name)?;
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDWR
                | libc::O_APPEND
                | libc::O_CREAT
                | libc::O_EXCL
                | libc::O_NOFOLLOW
                | libc::O_NONBLOCK
                | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    check_regular(&file)?;
    Ok(file)
}

fn rename(directory: &File, source: &OsStr, target: &OsStr) -> io::Result<()> {
    let source = c_name(source)?;
    let target = c_name(target)?;
    if unsafe {
        libc::renameat(
            directory.as_raw_fd(),
            source.as_ptr(),
            directory.as_raw_fd(),
            target.as_ptr(),
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn unlink(directory: &File, name: &OsStr) -> io::Result<()> {
    let name = c_name(name)?;
    if unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn tail_reader(mut file: File, max_bytes: u64) -> io::Result<BufReader<io::Take<File>>> {
    let offset = file.metadata()?.len().saturating_sub(max_bytes);
    let mut partial = false;
    if offset > 0 {
        file.seek(SeekFrom::Start(offset - 1))?;
        let mut byte = [0];
        file.read_exact(&mut byte)?;
        partial = byte[0] != b'\n';
    }
    file.seek(SeekFrom::Start(offset))?;
    let mut reader = BufReader::new(file.take(max_bytes));
    if partial {
        discard_line(&mut reader)?;
    }
    Ok(reader)
}

fn discard_line(reader: &mut impl BufRead) -> io::Result<()> {
    loop {
        let bytes = reader.fill_buf()?;
        if bytes.is_empty() {
            return Ok(());
        }
        let end = bytes.iter().position(|b| *b == b'\n');
        let count = end.map_or(bytes.len(), |i| i + 1);
        reader.consume(count);
        if end.is_some() {
            return Ok(());
        }
    }
}

/// Skip oversized and incomplete records without allocating their entire line.
fn bounded_line(reader: &mut impl BufRead) -> io::Result<Option<Vec<u8>>> {
    loop {
        let mut line = Vec::new();
        let mut oversized = false;
        loop {
            let bytes = reader.fill_buf()?;
            if bytes.is_empty() {
                return Ok(None);
            }
            let end = bytes.iter().position(|b| *b == b'\n');
            let count = end.map_or(bytes.len(), |i| i + 1);
            if !oversized && line.len().saturating_add(count) <= MAX_LINE_BYTES {
                line.extend_from_slice(&bytes[..count]);
            } else {
                oversized = true;
            }
            reader.consume(count);
            if end.is_some() {
                break;
            }
        }
        if !oversized {
            return Ok(Some(line));
        }
    }
}

/// Keep structured operation/identity information; do not retain raw URLs or
/// free-form error details from request bodies and subprocess output. Also
/// apply to old events on read, without rewriting the existing audit files.
fn minimize(mut event: AuditEvent) -> AuditEvent {
    if uuid::Uuid::parse_str(&event.request_id).is_err() {
        event.request_id = "unknown".into();
    }
    if !matches!(
        event.actor.as_str(),
        "system" | "anonymous" | "local-unix" | "bearer-admin" | "unknown"
    ) && !event
        .actor
        .strip_prefix("credential:")
        .is_some_and(|id| uuid::Uuid::parse_str(id).is_ok())
    {
        event.actor = "unknown".into();
    }
    if !matches!(event.source.as_str(), "local" | "unix" | "tcp" | "unknown")
        && event.source.parse::<std::net::IpAddr>().is_err()
    {
        event.source = "unknown".into();
    }
    if let Some((method, path)) = event.action.split_once(' ') {
        let method = match method {
            "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" => method,
            _ => "OTHER",
        };
        let route = route_template(path);
        event.action = format!("{method} {route}");
        event.target = route.into();
    } else {
        // Non-HTTP operation names originate in daemon call sites. Preserve
        // new structured verbs without allowing arbitrary path or message text.
        let known_action = event.action.len() <= 64
            && event.action.contains('.')
            && event
                .action
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'.' || b == b'_');
        if !known_action {
            event.action = "unknown".into();
            event.target = "unknown".into();
        }
        if ironcell_core::validate::validate_cell_name(&event.target).is_err() {
            event.target = "unknown".into();
        }
    }
    if event.detail.as_deref().is_some_and(|detail| {
        !matches!(
            detail,
            "rate limit exceeded"
                | "insufficient role"
                | "missing or invalid bearer token"
                | "previous token invalidated"
                | "maintenance admission freeze"
                | "details omitted"
        )
    }) {
        event.detail = Some("details omitted".into());
    }
    event
}

fn route_template(path: &str) -> &'static str {
    let mut parts = path.split('/');
    match (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) {
        (Some(""), Some("v1"), Some("status"), None, None, None) => "/v1/status",
        (Some(""), Some("v1"), Some("metrics"), None, None, None) => "/v1/metrics",
        (Some(""), Some("v1"), Some("metrics"), Some("prometheus"), None, None) => {
            "/v1/metrics/prometheus"
        }
        (Some(""), Some("v1"), Some("diagnostics"), None, None, None) => "/v1/diagnostics",
        (Some(""), Some("v1"), Some("maintenance"), None, None, None) => "/v1/maintenance",
        (Some(""), Some("v1"), Some("health"), None, None, None) => "/v1/health",
        (Some(""), Some("v1"), Some("audit"), None, None, None) => "/v1/audit",
        (Some(""), Some("v1"), Some("audit"), Some("page"), None, None) => "/v1/audit/page",
        (Some(""), Some("v1"), Some("snapshots"), Some("inventory"), None, None) => "/v1/snapshots/inventory",
        (Some(""), Some("v1"), Some("catalog"), Some("vikunja"), Some("plan"), None) => "/v1/catalog/vikunja/plan",
        (Some(""), Some("v1"), Some("catalog"), Some("vikunja"), Some("apply"), None) => "/v1/catalog/vikunja/apply",
        (Some(""), Some("v1"), Some("ports"), None, None, None) => "/v1/ports",
        (Some(""), Some("v1"), Some("cells"), None, None, None) => "/v1/cells",
        (Some(""), Some("v1"), Some("cells"), Some(_), None, None) => "/v1/cells/{name}",
        (Some(""), Some("v1"), Some("cells"), Some(_), Some("start"), None) => {
            "/v1/cells/{name}/start"
        }
        (Some(""), Some("v1"), Some("cells"), Some(_), Some("stop"), None) => {
            "/v1/cells/{name}/stop"
        }
        (Some(""), Some("v1"), Some("cells"), Some(_), Some("snapshots"), None) => {
            "/v1/cells/{name}/snapshots"
        }
        (Some(""), Some("v1"), Some("cells"), Some(_), Some("snapshots"), Some(_)) => {
            match (parts.next(), parts.next()) {
                (None, None) => "/v1/cells/{name}/snapshots/{snapshot}",
                (Some("restore"), None) => "/v1/cells/{name}/snapshots/{snapshot}/restore",
                (Some("import"), None) => "/v1/cells/{name}/snapshots/{snapshot}/import",
                _ => "/unknown",
            }
        }
        (Some(""), Some("v1"), Some("containers"), None, None, None) => "/v1/containers",
        (Some(""), Some("v1"), Some("containers"), Some("batch"), None, None) => {
            "/v1/containers/batch"
        }
        (Some(""), Some("v1"), Some("containers"), Some(_), None, None) => "/v1/containers/{name}",
        (Some(""), Some("v1"), Some("containers"), Some(_), Some("stop"), None) => {
            "/v1/containers/{name}/stop"
        }
        (Some(""), Some("v1"), Some("containers"), Some(_), Some("start"), None) => {
            "/v1/containers/{name}/start"
        }
        (Some(""), Some("v1"), Some("containers"), Some(_), Some("logs"), None) => {
            "/v1/containers/{name}/logs"
        }
        (Some(""), Some("v1"), Some("auth"), Some("rotate"), None, None) => "/v1/auth/rotate",
        (Some(""), Some("v1"), Some("auth"), Some("credentials"), None, None) => {
            "/v1/auth/credentials"
        }
        (Some(""), Some("v1"), Some("auth"), Some("credentials"), Some(_), None) => {
            "/v1/auth/credentials/{id}"
        }
        _ => "/unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ironcell_core::AuditOutcome;
    use std::{
        fs,
        os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink},
    };

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("ironcell-audit-{}", uuid::Uuid::new_v4()));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
        fn path(&self) -> PathBuf {
            self.0.join("audit.jsonl")
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn event(index: usize) -> AuditEvent {
        AuditEvent::new(
            AuditEvent::fresh_request_id(),
            "system",
            "unix",
            "cell.start",
            format!("cell-{index:03}"),
            AuditOutcome::Success,
            None,
        )
    }

    fn line(event: &AuditEvent) -> Vec<u8> {
        let mut line = serde_json::to_vec(event).unwrap();
        line.push(b'\n');
        line
    }

    fn write_private(path: &Path, contents: &[u8]) {
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        file.write_all(contents).unwrap();
    }

    #[tokio::test]
    async fn rotation_retains_newest_first_and_survives_restart() {
        let dir = Fixture::new();
        let log = AuditLog::with_limits(dir.path(), 512, 2).unwrap();
        log.prepare().await.unwrap();
        for index in 0..15 {
            log.record_checked(&event(index)).await.unwrap();
        }
        let retained = log.tail(500).await;
        assert!(retained.len() > 2 && retained.len() < 15);
        assert_eq!(retained[0].target, "cell-014");
        assert!(
            retained
                .windows(2)
                .all(|pair| pair[0].target > pair[1].target)
        );
        assert_eq!(log.tail(2).await.len(), 2);
        let files = fs::read_dir(&dir.0)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(files.len(), 3);
        for file in files {
            let metadata = file.metadata().unwrap();
            assert!(metadata.len() <= 512);
            assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        }
        drop(log);
        let restarted = AuditLog::with_limits(dir.path(), 512, 2).unwrap();
        restarted.prepare().await.unwrap();
        assert_eq!(
            restarted
                .tail(500)
                .await
                .iter()
                .map(|event| &event.target)
                .collect::<Vec<_>>(),
            retained
                .iter()
                .map(|event| &event.target)
                .collect::<Vec<_>>()
        );
        restarted.record_checked(&event(15)).await.unwrap();
        assert_eq!(restarted.tail(1).await[0].target, "cell-015");
    }

    #[tokio::test]
    async fn oversized_legacy_and_lower_retention_are_compacted() {
        let dir = Fixture::new();
        let mut contents = Vec::new();
        for index in 0..12 {
            contents.extend(line(&event(index)));
        }
        write_private(&dir.path(), &contents);
        write_private(&dir.0.join("audit.jsonl.4"), &contents);
        let log = AuditLog::with_limits(dir.path(), 512, 1).unwrap();
        log.prepare().await.unwrap();
        assert!(!dir.0.join("audit.jsonl.4").exists());
        assert!(dir.path().metadata().unwrap().len() <= 512);
        assert_eq!(log.tail(1).await[0].target, "cell-011");
        log.record_checked(&event(12)).await.unwrap();
        assert_eq!(log.tail(1).await[0].target, "cell-012");
    }

    #[tokio::test]
    async fn malformed_binary_oversized_and_torn_records_do_not_hide_next_event() {
        let dir = Fixture::new();
        let mut contents = line(&event(1));
        contents.extend(b"\xff\xfe\nno JSON\n");
        contents.extend(vec![b'x'; MAX_LINE_BYTES * 2]);
        contents.push(b'\n');
        contents.extend(line(&event(2)));
        contents.extend(b"{\"partial\":");
        write_private(&dir.path(), &contents);
        let log = AuditLog::with_limits(dir.path(), 64 * 1024, 2).unwrap();
        assert_eq!(
            log.tail(500)
                .await
                .iter()
                .map(|event| event.target.as_str())
                .collect::<Vec<_>>(),
            ["cell-002", "cell-001"]
        );
        log.record_checked(&event(3)).await.unwrap();
        assert_eq!(
            log.tail(500)
                .await
                .iter()
                .map(|event| event.target.as_str())
                .collect::<Vec<_>>(),
            ["cell-003", "cell-002", "cell-001"]
        );
    }

    #[tokio::test]
    async fn symlink_hardlink_and_insecure_modes_are_not_followed() {
        let dir = Fixture::new();
        let victim = dir.0.join("victim");
        write_private(&victim, b"private");
        symlink(&victim, dir.path()).unwrap();
        let log = AuditLog::new(dir.path());
        assert!(log.prepare().await.is_err());
        assert!(log.record_checked(&event(1)).await.is_err());
        assert!(log.tail(500).await.is_empty());
        fs::remove_file(dir.path()).unwrap();
        fs::hard_link(&victim, dir.path()).unwrap();
        assert!(log.prepare().await.is_err());
        fs::remove_file(dir.path()).unwrap();
        write_private(&dir.path(), &line(&event(1)));
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(log.prepare().await.is_err());
        assert!(log.tail(500).await.is_empty());
        assert_eq!(fs::read(&victim).unwrap(), b"private");
        // Even a symlink pointing to a private, owned directory is rejected.
        let alias = dir.0.join("alias");
        symlink(&dir.0, &alias).unwrap();
        let aliased = AuditLog::new(alias.join("aliased.jsonl"));
        assert!(aliased.record_checked(&event(3)).await.is_err());
        assert!(!dir.0.join("aliased.jsonl").exists());
    }

    #[tokio::test]
    async fn bad_archive_cannot_be_overwritten_to_rotate() {
        let dir = Fixture::new();
        let victim = dir.0.join("victim");
        write_private(&victim, b"private");
        symlink(&victim, dir.0.join("audit.jsonl.1")).unwrap();
        let log = AuditLog::with_limits(dir.path(), 512, 1).unwrap();
        assert!(log.record_checked(&event(1)).await.is_err());
        assert_eq!(fs::read(&victim).unwrap(), b"private");
        assert!(!dir.path().exists());
    }

    #[tokio::test]
    async fn concurrent_records_are_complete_and_unique() {
        let dir = Fixture::new();
        let log = Arc::new(AuditLog::with_limits(dir.path(), 8192, 2).unwrap());
        let mut tasks = Vec::new();
        for index in 0..32 {
            let log = log.clone();
            tasks.push(tokio::spawn(async move {
                log.record_checked(&event(index)).await.unwrap()
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        let mut targets = log
            .tail(500)
            .await
            .into_iter()
            .map(|event| event.target)
            .collect::<Vec<_>>();
        targets.sort();
        assert_eq!(
            targets,
            (0..32)
                .map(|index| format!("cell-{index:03}"))
                .collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn raw_details_and_request_path_segments_are_not_expanded_or_retained() {
        let dir = Fixture::new();
        let log = AuditLog::new(dir.path());
        let secret = "secret-CREDENTIAL-123";
        let denied = AuditEvent::new(
            AuditEvent::fresh_request_id(),
            "anonymous",
            "127.0.0.1",
            format!("GET /v1/containers/{secret}/logs"),
            secret,
            AuditOutcome::Denied,
            Some(format!("child returned {secret}")),
        );
        // Old audit records may contain arbitrary details: minimize them in the read view.
        write_private(&dir.path(), &line(&denied));
        let old = &log.tail(1).await[0];
        assert_eq!(old.action, "GET /v1/containers/{name}/logs");
        assert_eq!(old.target, "/v1/containers/{name}/logs");
        assert_eq!(old.detail.as_deref(), Some("details omitted"));
        let previous_len = dir.path().metadata().unwrap().len() as usize;
        log.record_checked(&denied).await.unwrap();
        let bytes = fs::read(dir.path()).unwrap();
        assert!(!String::from_utf8_lossy(&bytes[previous_len..]).contains(secret));
    }

    #[tokio::test]
    async fn invalid_configuration_and_write_failures_are_reported() {
        let dir = Fixture::new();
        assert!(AuditLog::with_limits(dir.path(), 255, 1).is_err());
        assert!(AuditLog::with_limits(dir.path(), 512, 17).is_err());
        assert!(AuditLog::with_limits(dir.0.join("../outside"), 512, 1).is_err());
        let log = AuditLog::with_limits(dir.path(), 256, 1).unwrap();
        let oversized = AuditEvent::new(
            AuditEvent::fresh_request_id(),
            "system",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            format!("cell.{}", "a".repeat(58)),
            "a".repeat(48),
            AuditOutcome::Failure,
            Some("arbitrary details".into()),
        );
        assert!(log.record_checked(&oversized).await.is_err());
        assert!(!dir.path().exists());
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(log.prepare().await.is_err());
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o700)).unwrap();
    }
    #[tokio::test]
    async fn page_cursor_survives_new_records_rotation_and_restart_without_duplicates() {
        let dir = Fixture::new();
        let log = AuditLog::with_limits(dir.path(), 512, 16).unwrap();
        for index in 0..14 {
            log.record_checked(&event(index)).await.unwrap();
        }
        let expected = log
            .tail(500)
            .await
            .into_iter()
            .map(|event| event.target)
            .collect::<Vec<_>>();
        let first = log.page(3, None).await.unwrap();
        assert_eq!(
            first
                .events
                .iter()
                .map(|event| event.target.as_str())
                .collect::<Vec<_>>(),
            expected[..3].iter().map(String::as_str).collect::<Vec<_>>()
        );
        let anchor = first.next_cursor.clone().unwrap();
        assert_eq!(anchor.len(), 149);
        // More than one file worth of appends rotates the anchored file and
        // changes its numbered path, but never changes its inode or offset.
        for index in 14..18 {
            log.record_checked(&event(index)).await.unwrap();
        }
        drop(log);
        let reopened = AuditLog::with_limits(dir.path(), 512, 16).unwrap();
        reopened.prepare().await.unwrap();
        let replay = reopened.page(3, Some(&anchor)).await.unwrap();
        let replay_again = reopened.page(3, Some(&anchor)).await.unwrap();
        assert_eq!(
            replay
                .events
                .iter()
                .map(|event| &event.target)
                .collect::<Vec<_>>(),
            replay_again
                .events
                .iter()
                .map(|event| &event.target)
                .collect::<Vec<_>>()
        );
        assert_eq!(replay.next_cursor, replay_again.next_cursor);

        let mut observed = first
            .events
            .into_iter()
            .map(|event| event.target)
            .collect::<Vec<_>>();
        let mut next = Some(anchor);
        while let Some(cursor) = next {
            let page = reopened.page(3, Some(&cursor)).await.unwrap();
            observed.extend(page.events.into_iter().map(|event| event.target));
            next = page.next_cursor;
        }
        assert_eq!(observed, expected);
    }

    #[tokio::test]
    async fn malformed_forged_and_expired_cursor_are_distinguished() {
        let dir = Fixture::new();
        let log = AuditLog::with_limits(dir.path(), 512, 1).unwrap();
        for index in 0..4 {
            log.record_checked(&event(index)).await.unwrap();
        }
        assert!(matches!(
            log.page(0, None).await,
            Err(AuditPageError::InvalidLimit)
        ));
        assert!(matches!(
            log.page(201, None).await,
            Err(AuditPageError::InvalidLimit)
        ));
        assert!(matches!(
            log.page(1, Some("../../secret")).await,
            Err(AuditPageError::InvalidCursor)
        ));
        let anchor = log.page(1, None).await.unwrap().next_cursor.unwrap();
        let mut forged = anchor.clone();
        let last = forged.pop().unwrap();
        forged.push(if last == 'a' { 'b' } else { 'a' });
        assert!(matches!(
            log.page(1, Some(&forged)).await,
            Err(AuditPageError::ExpiredCursor)
        ));
        let mut offset = AuditCursor::parse(&anchor).unwrap();
        offset.offset += 1;
        assert!(matches!(
            log.page(1, Some(&offset.encode())).await,
            Err(AuditPageError::ExpiredCursor)
        ));
        for index in 4..20 {
            log.record_checked(&event(index)).await.unwrap();
        }
        assert!(matches!(
            log.page(1, Some(&anchor)).await,
            Err(AuditPageError::ExpiredCursor)
        ));
    }

    #[tokio::test]
    async fn reverse_page_skips_malformed_oversized_torn_and_minimizes_old_events() {
        let dir = Fixture::new();
        let secret = "PRIVATE_LEGACY_SECRET";
        let mut legacy = event(2);
        legacy.detail = Some(secret.into());
        let mut contents = line(&event(1));
        contents.extend(b"invalid JSON\n\xff\xfe\n");
        contents.extend(vec![b'x'; MAX_LINE_BYTES * 3]);
        contents.push(b'\n');
        contents.extend(line(&legacy));
        contents.extend(b"{\"torn\":");
        write_private(&dir.path(), &contents);
        let log = AuditLog::with_limits(dir.path(), 64 * 1024, 2).unwrap();
        let first = log.page(1, None).await.unwrap();
        assert_eq!(first.events[0].target, "cell-002");
        assert_eq!(first.events[0].detail.as_deref(), Some("details omitted"));
        let serialized = serde_json::to_string(&first).unwrap();
        assert!(!serialized.contains(secret));
        let next = log.page(1, first.next_cursor.as_deref()).await.unwrap();
        assert_eq!(next.events[0].target, "cell-001");
        assert!(next.next_cursor.is_none());
        assert!(matches!(
            log.read_page(1, None, 8),
            Err(AuditPageError::ScanLimit)
        ));
    }

    #[tokio::test]
    async fn page_respects_legacy_scan_floor_and_compaction_invalidates_anchors() {
        let dir = Fixture::new();
        let mut contents = Vec::new();
        for index in 0..12 {
            contents.extend(line(&event(index)));
        }
        write_private(&dir.path(), &contents);
        let log = AuditLog::with_limits(dir.path(), 512, 1).unwrap();
        let newest = log.page(1, None).await.unwrap();
        assert_eq!(newest.events[0].target, "cell-011");
        let anchor = newest.next_cursor.unwrap();
        log.prepare().await.unwrap();
        assert!(matches!(
            log.page(1, Some(&anchor)).await,
            Err(AuditPageError::ExpiredCursor)
        ));
        let compacted = log.page(200, None).await.unwrap();
        assert_eq!(compacted.events[0].target, "cell-011");
        assert!(compacted.events.len() < 12);
    }

    #[tokio::test]
    async fn page_reports_unsafe_storage_instead_of_silent_empty() {
        let dir = Fixture::new();
        let victim = dir.0.join("victim");
        write_private(&victim, b"private");
        let log = AuditLog::new(dir.path());
        assert!(log.page(200, None).await.unwrap().events.is_empty());
        write_private(&dir.path(), &line(&event(1)));
        symlink(&victim, dir.0.join("audit.jsonl.1")).unwrap();
        assert!(matches!(
            log.page(200, None).await,
            Err(AuditPageError::Read(_))
        ));
        assert_eq!(fs::read(victim).unwrap(), b"private");
    }
}

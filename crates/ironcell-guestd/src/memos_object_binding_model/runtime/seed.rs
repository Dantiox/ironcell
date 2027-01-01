// SPDX-License-Identifier: AGPL-3.0-only
//! Dormant fixed guest seed byte validation. Host separately verifies
//! original OCI descriptors and expanded diff IDs, and signed Skopeo RPM.
use super::{Operation, CONFIG, MANIFEST};
use anyhow::{ensure, Result};
use sha2::{Digest, Sha256};
use std::{
    ffi::{CStr, CString},
    fs::{File, Metadata},
    io::Read,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    },
};

const CONFIG_SIZE: u64 = 2672;
const MANIFEST_SIZE: u64 = 1240;
const VERSION: &[u8] = b"Directory Transport Version: 1.1\n";
const LAYERS: [(&str, u64); 5] = [
    (
        "871d48e9bf6b789a439a4a19c1e152009924d818e60f7c51e498573223cd7cda",
        3625402,
    ),
    (
        "b0a26e82fc9c645c0b843f9cd28f8a6612144bca2ff2e40ccb29fa04d858056d",
        414832,
    ),
    (
        "346346137a261dc1892c5d5f6aaa3e81ed434fbd0b27f7406ec36584f38334bc",
        26585075,
    ),
    (
        "a219a520b0c1978af8b4991d05bef401851606b5af2f1a8b037bda0dc826b95d",
        964,
    ),
    (
        "4f4fb700ef54461cfa02571ae0db9a0dc1e0cdb5577484a6d75e68dc38e8acc1",
        32,
    ),
];
const SKOPEO_SIZE: u64 = 28201048;
const SKOPEO_SHA: &str = "0e6ca9bfd1fb368914e1a02f39f9c2a698c5c0d8b2dc37a7953113d27ef633f0";

fn relative(parent: &File, name: &CStr, flags: i32) -> Result<File> {
    // SAFETY: live descriptor, fixed or validated single component.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}
fn directory(root: &File, parts: &[&CStr]) -> Result<File> {
    let mut current = root.try_clone()?;
    for part in parts {
        current = relative(&current, part, libc::O_RDONLY | libc::O_DIRECTORY)?;
    }
    Ok(current)
}
fn stable(before: &Metadata, after: &Metadata) -> bool {
    before.dev() == after.dev()
        && before.ino() == after.ino()
        && before.mode() == after.mode()
        && before.uid() == after.uid()
        && before.nlink() == after.nlink()
        && before.len() == after.len()
        && before.mtime() == after.mtime()
        && before.mtime_nsec() == after.mtime_nsec()
        && before.ctime() == after.ctime()
        && before.ctime_nsec() == after.ctime_nsec()
}
fn regular(file: &File, size: u64) -> Result<Metadata> {
    let stat = file.metadata()?;
    // SAFETY: no pointer arguments.
    let uid = unsafe { libc::geteuid() };
    ensure!(
        stat.is_file()
            && stat.nlink() == 1
            && stat.uid() == uid
            && stat.mode() & 0o022 == 0
            && stat.len() == size,
        "fixture seed file mismatch"
    );
    Ok(stat)
}
fn verify_file(
    operation: &mut Operation,
    parent: &File,
    name: &CStr,
    size: u64,
    digest: &str,
) -> Result<()> {
    operation.ready()?;
    // O_PATH validates type before reopening the exact inode; no FIFO/device
    // activation, symlink following or arbitrary source path.
    let pinned = relative(parent, name, libc::O_PATH)?;
    let before = regular(&pinned, size)?;
    let mut file = File::open(format!("/proc/self/fd/{}", pinned.as_raw_fd()))?;
    ensure!(
        stable(&before, &regular(&file, size)?),
        "fixture seed inode mismatch"
    );
    let mut hash = Sha256::new();
    let mut buffer = [0; 65536];
    let mut remaining = size;
    while remaining > 0 {
        operation.ready()?;
        let amount = remaining.min(buffer.len() as u64) as usize;
        file.read_exact(&mut buffer[..amount])?;
        hash.update(&buffer[..amount]);
        remaining -= amount as u64;
    }
    ensure!(
        file.read(&mut buffer[..1])? == 0 && format!("{:x}", hash.finalize()) == digest,
        "fixture seed bytes mismatch"
    );
    let named = relative(parent, name, libc::O_PATH)?;
    ensure!(
        stable(&before, &regular(&pinned, size)?) && stable(&before, &regular(&named, size)?),
        "fixture seed changed"
    );
    operation.ready()
}

fn expected_names() -> Vec<String> {
    let mut names = vec![
        "manifest.json".into(),
        "version".into(),
        CONFIG.strip_prefix("sha256:").unwrap().into(),
    ];
    names.extend(LAYERS.iter().map(|(sha, _)| (*sha).to_owned()));
    names.sort();
    names
}

fn verify_directory(operation: &mut Operation, dir: &File) -> Result<()> {
    let before = dir.metadata()?;
    ensure!(
        before.is_dir()
            && before.mode() & 0o7777 == 0o700
            && before.uid() == unsafe { libc::geteuid() },
        "private seed directory required"
    );
    let expected = expected_names();
    let mut actual = Vec::new();
    for entry in std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))? {
        operation.ready()?;
        ensure!(actual.len() < expected.len(), "unexpected seed entry");
        actual.push(
            entry?
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("invalid seed entry"))?,
        );
    }
    actual.sort();
    ensure!(actual == expected, "seed directory closure mismatch");
    verify_file(
        operation,
        dir,
        c"manifest.json",
        MANIFEST_SIZE,
        MANIFEST.strip_prefix("sha256:").unwrap(),
    )?;
    verify_file(
        operation,
        dir,
        &CString::new(CONFIG.strip_prefix("sha256:").unwrap())?,
        CONFIG_SIZE,
        CONFIG.strip_prefix("sha256:").unwrap(),
    )?;
    verify_file(
        operation,
        dir,
        c"version",
        VERSION.len() as u64,
        &format!("{:x}", Sha256::digest(VERSION)),
    )?;
    for (sha, size) in LAYERS {
        verify_file(operation, dir, &CString::new(sha)?, size, sha)?;
    }
    ensure!(stable(&before, &dir.metadata()?), "seed directory changed");
    operation.ready()
}

pub(super) fn verify(operation: &mut Operation) -> Result<()> {
    let root = File::open("/")?;
    let dir = directory(&root, &[c"var", c"lib", c"ironcell-fixture", c"memos-dir"])?;
    verify_directory(operation, &dir)?;
    let again = directory(&root, &[c"var", c"lib", c"ironcell-fixture", c"memos-dir"])?;
    ensure!(
        stable(&dir.metadata()?, &again.metadata()?),
        "seed directory replaced"
    );
    // Previously accepted exact signed Fedora45 Skopeo binary. The host
    // must independently verify its signed RPM provenance; local hashing
    // does not establish signature trust by itself.
    let bin = directory(&root, &[c"usr", c"bin"])?;
    verify_file(operation, &bin, c"skopeo", SKOPEO_SIZE, SKOPEO_SHA)?;
    let executable = relative(&bin, c"skopeo", libc::O_PATH)?;
    ensure!(
        regular(&executable, SKOPEO_SIZE)?.mode() & 0o111 != 0,
        "fixture Skopeo not executable"
    );
    operation.ready()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::{symlink, DirBuilderExt},
        sync::atomic::{AtomicU64, Ordering},
        time::Duration,
    };
    // Only this disposable test directory, never a guest seed or system path.
    struct Temp(std::path::PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }
    #[test]
    fn exact_seed_pins_and_private_file_verification() {
        assert_eq!(LAYERS.iter().map(|(_, n)| n).sum::<u64>(), 30626305);
        assert_eq!(expected_names().len(), 8);
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "ironcell-memos-seed-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        let temp = Temp(path);
        let dir = File::open(&temp.0).unwrap();
        let file = temp.0.join("blob");
        std::fs::write(&file, b"tiny").unwrap();
        let (_send, cancel) = tokio::sync::oneshot::channel();
        let mut operation = Operation::new(cancel, Duration::from_secs(2));
        let hash = format!("{:x}", Sha256::digest(b"tiny"));
        assert!(verify_file(&mut operation, &dir, c"blob", 4, &hash).is_ok());
        assert!(verify_file(&mut operation, &dir, c"blob", 3, &hash).is_err());
        assert!(verify_file(&mut operation, &dir, c"blob", 4, &"0".repeat(64)).is_err());
        std::fs::hard_link(&file, temp.0.join("alias")).unwrap();
        assert!(verify_file(&mut operation, &dir, c"blob", 4, &hash).is_err());
        std::fs::remove_file(&file).unwrap();
        symlink(temp.0.join("alias"), &file).unwrap();
        assert!(verify_file(&mut operation, &dir, c"blob", 4, &hash).is_err());
    }
}

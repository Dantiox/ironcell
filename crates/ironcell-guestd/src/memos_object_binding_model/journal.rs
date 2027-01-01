// SPDX-License-Identifier: AGPL-3.0-only
//! Test-only one-shot durable intent; no recovery permission or mutation route.
use super::{CONFIG, MANIFEST, NAME};
use anyhow::{ensure, Result};
use std::{
    ffi::CStr,
    fs::{File, Metadata},
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    },
};

const DIR: &CStr = c"memos-binding-fixture-v1";
const RECORD: &CStr = c"posting";

fn expected_record() -> Result<Vec<u8>> {
    let descriptor = ironcell_core::catalog::MemosCatalogRequest {
        name: NAME.into(),
        trusted_host_access_acknowledged: true,
    }
    .workload()?;
    let digest = ironcell_core::auth::hash_token(&serde_json::to_string(&descriptor)?);
    Ok(format!("ironcell-memos-binding-v1\nowner={NAME}\nmanifest={MANIFEST}\nconfig={CONFIG}\ndescriptor_sha256={digest}\nphase=posting\n").into_bytes())
}

fn uid() -> u32 {
    // SAFETY: no pointer arguments.
    unsafe { libc::geteuid() }
}

fn private_directory(file: &File) -> Result<Metadata> {
    let m = file.metadata()?;
    ensure!(
        m.is_dir() && m.uid() == uid() && m.mode() & 0o7777 == 0o700,
        "private fixture directory required"
    );
    Ok(m)
}

fn private_record(file: &File) -> Result<Metadata> {
    let m = file.metadata()?;
    ensure!(
        m.is_file() && m.uid() == uid() && m.nlink() == 1 && m.mode() & 0o7777 == 0o600,
        "private single-link journal required"
    );
    Ok(m)
}

fn same_inode(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

fn relative(parent: &File, name: &CStr, flags: i32, mode: libc::mode_t) -> Result<File> {
    // SAFETY: fixed NUL-terminated component, live directory descriptor.
    // Success transfers the owned descriptor into File.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn directory(parent: &File) -> Result<File> {
    let file = relative(parent, DIR, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
    private_directory(&file)?;
    Ok(file)
}

fn verify_posting(dir: &File, expected: &[u8]) -> Result<Metadata> {
    // Pin and verify type before opening bytes; O_PATH never activates a
    // special file. /proc/self/fd reopens that exact pinned inode.
    let pinned = relative(dir, RECORD, libc::O_PATH, 0)?;
    let before = private_record(&pinned)?;
    ensure!(
        before.len() == expected.len() as u64,
        "journal length mismatch"
    );
    let file = File::open(format!("/proc/self/fd/{}", pinned.as_raw_fd()))?;
    ensure!(
        same_inode(&before, &private_record(&file)?),
        "journal identity mismatch"
    );
    let mut bytes = Vec::new();
    file.take((expected.len() + 1) as u64)
        .read_to_end(&mut bytes)?;
    ensure!(bytes == expected, "journal contents mismatch");
    let after = private_record(&pinned)?;
    ensure!(
        same_inode(&before, &after)
            && before.len() == after.len()
            && before.mtime() == after.mtime()
            && before.mtime_nsec() == after.mtime_nsec()
            && before.ctime() == after.ctime()
            && before.ctime_nsec() == after.ctime_nsec(),
        "journal changed"
    );
    let named = relative(dir, RECORD, libc::O_PATH, 0)?;
    ensure!(
        same_inode(&before, &private_record(&named)?),
        "journal replaced"
    );
    Ok(after)
}

// A fresh permit may exist only in the owning disposable fixture launch;
// it is neither serialized nor recreated by reopening a guest disk. The
// caller must independently verify a new disk/generation, not infer this
// from missing files. Burn it before any attempted filesystem operation.
// Non-cloneable capability, created only after the actual durable claim.
// The feature runtime cannot create a FreshFixturePermit; host guard and
// consumed generation integration are still required.
pub(super) struct PostedIntent(());

struct FreshFixturePermit {
    unused: bool,
    generation: Option<String>,
}
impl FreshFixturePermit {
    fn claim(&mut self, parent: &File) -> Result<PostedIntent> {
        self.claim_with_sync(parent, |file| Ok(file.sync_all()?))
    }

    fn claim_with_sync(
        &mut self,
        parent: &File,
        mut sync: impl FnMut(&File) -> Result<()>,
    ) -> Result<PostedIntent> {
        ensure!(
            std::mem::replace(&mut self.unused, false),
            "fixture attempt consumed"
        );
        private_directory(parent)?;
        let mut expected = expected_record()?;
        if let Some(generation) = &self.generation {
            expected.extend_from_slice(format!("generation_sha256={generation}\n").as_bytes());
        }
        // Never replace, repair or remove an existing directory, even if
        // empty because a prior process crashed before the file write.
        ensure!(
            unsafe { libc::mkdirat(parent.as_raw_fd(), DIR.as_ptr(), 0o700) } == 0,
            "fixture attempt unavailable"
        );
        sync(parent)?;
        let dir = directory(parent)?;
        let dir_stat = private_directory(&dir)?;
        let mut file = relative(
            &dir,
            RECORD,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            0o600,
        )?;
        let file_stat = private_record(&file)?;
        file.write_all(&expected)?;
        sync(&file)?;
        sync(&dir)?;
        ensure!(
            same_inode(&file_stat, &verify_posting(&dir, &expected)?),
            "journal identity mismatch"
        );
        ensure!(
            same_inode(&dir_stat, &private_directory(&directory(parent)?)?),
            "journal directory replaced"
        );
        Ok(PostedIntent(()))
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Reopened {
    Posting,
    Unknown,
}

// Observation only; neither outcome grants another attempt. Missing entire
// directory/file, malformed or interrupted records all mean Unknown.
fn reopen(parent: &File) -> Reopened {
    let valid = (|| -> Result<()> {
        private_directory(parent)?;
        let dir = directory(parent)?;
        let before = private_directory(&dir)?;
        verify_posting(&dir, &expected_record()?)?;
        ensure!(
            same_inode(&before, &private_directory(&directory(parent)?)?),
            "journal directory replaced"
        );
        Ok(())
    })();
    if valid.is_ok() {
        Reopened::Posting
    } else {
        Reopened::Unknown
    }
}

#[cfg(test)]
struct Fixture {
    path: std::path::PathBuf,
    parent: File,
}
#[cfg(test)]
impl Fixture {
    fn new() -> Self {
        use std::{
            os::unix::fs::{DirBuilderExt, OpenOptionsExt},
            sync::atomic::{AtomicU64, Ordering},
        };
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "ironcell-memos-journal-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        let parent = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(&path)
            .unwrap();
        Self { path, parent }
    }
    fn journal(&self) -> std::path::PathBuf {
        self.path.join(DIR.to_str().unwrap())
    }
    fn record(&self) -> std::path::PathBuf {
        self.journal().join(RECORD.to_str().unwrap())
    }
}
#[cfg(test)]
impl Drop for Fixture {
    fn drop(&mut self) {
        // Only this uniquely created, disposable fixture tree.
        std::fs::remove_dir_all(&self.path).unwrap();
    }
}

#[test]
fn actual_one_shot_journal_is_exclusive_and_reopening_never_grants_creation() {
    let f = Fixture::new();
    assert_eq!(reopen(&f.parent), Reopened::Unknown);
    let mut permit = FreshFixturePermit {
        unused: true,
        generation: None,
    };
    permit.claim(&f.parent).unwrap();
    assert_eq!(reopen(&f.parent), Reopened::Posting);
    let bytes = std::fs::read(f.record()).unwrap();
    assert_eq!(bytes, expected_record().unwrap());
    assert!(permit.claim(&f.parent).is_err());
    let mut another = FreshFixturePermit {
        unused: true,
        generation: None,
    };
    assert!(another.claim(&f.parent).is_err());
    assert_eq!(std::fs::read(f.record()).unwrap(), bytes);
    std::fs::remove_file(f.record()).unwrap();
    assert_eq!(reopen(&f.parent), Reopened::Unknown);
    assert!(another.claim(&f.parent).is_err());
    std::fs::remove_dir(f.journal()).unwrap();
    assert_eq!(reopen(&f.parent), Reopened::Unknown);
    assert!(permit.claim(&f.parent).is_err());
}

#[test]
fn actual_one_shot_journal_interrupted_corrupt_and_wrong_type_are_unknown() {
    use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};
    let f = Fixture::new();
    // Simulate process loss after exclusive mkdir, before a complete write.
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(f.journal())
        .unwrap();
    assert_eq!(reopen(&f.parent), Reopened::Unknown);
    let mut permit = FreshFixturePermit {
        unused: true,
        generation: None,
    };
    assert!(permit.claim(&f.parent).is_err());
    std::fs::write(f.record(), b"incomplete").unwrap();
    std::fs::set_permissions(f.record(), std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(reopen(&f.parent), Reopened::Unknown);
    std::fs::write(f.record(), expected_record().unwrap()).unwrap();
    assert_eq!(reopen(&f.parent), Reopened::Posting);
    std::fs::set_permissions(f.record(), std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(reopen(&f.parent), Reopened::Unknown);
    std::fs::set_permissions(f.record(), std::fs::Permissions::from_mode(0o600)).unwrap();
    let alias = f.path.join("same-inode");
    std::fs::hard_link(f.record(), &alias).unwrap();
    assert_eq!(reopen(&f.parent), Reopened::Unknown);
    std::fs::remove_file(f.record()).unwrap();
    symlink(&alias, f.record()).unwrap();
    assert_eq!(reopen(&f.parent), Reopened::Unknown);
    std::fs::remove_file(f.record()).unwrap();
    std::fs::remove_dir(f.journal()).unwrap();
    symlink(&f.path, f.journal()).unwrap();
    assert_eq!(reopen(&f.parent), Reopened::Unknown);
    assert!(permit.claim(&f.parent).is_err());
}

#[test]
fn actual_one_shot_journal_invalid_parent_burns_permit_before_effect() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new();
    let mut permit = FreshFixturePermit {
        unused: true,
        generation: None,
    };
    std::fs::set_permissions(&f.path, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(permit.claim(&f.parent).is_err());
    assert!(!f.journal().exists());
    std::fs::set_permissions(&f.path, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(permit.claim(&f.parent).is_err());
    assert_eq!(reopen(&f.parent), Reopened::Unknown);
    assert!(!f.journal().exists());
}

#[test]
fn actual_one_shot_journal_race_allows_only_one_exclusive_claim() {
    let fixture = Fixture::new();
    let barrier = std::sync::Barrier::new(2);
    let results = std::thread::scope(|scope| {
        let run = || {
            let mut permit = FreshFixturePermit {
                unused: true,
                generation: None,
            };
            barrier.wait();
            permit.claim(&fixture.parent).is_ok()
        };
        let a = scope.spawn(run);
        let b = scope.spawn(run);
        [a.join().unwrap(), b.join().unwrap()]
    });
    assert_eq!(results.into_iter().filter(|v| *v).count(), 1);
    assert_eq!(reopen(&fixture.parent), Reopened::Posting);
}

#[test]
fn actual_one_shot_journal_injected_sync_failure_never_grants_retry() {
    for fail_at in 1..=3 {
        let fixture = Fixture::new();
        let mut permit = FreshFixturePermit {
            unused: true,
            generation: None,
        };
        let mut calls = 0;
        assert!(permit
            .claim_with_sync(&fixture.parent, |file| {
                calls += 1;
                ensure!(calls != fail_at, "injected sync failure");
                Ok(file.sync_all()?)
            })
            .is_err());
        assert_eq!(calls, fail_at);
        assert!(permit.claim(&fixture.parent).is_err());
        let mut duplicate = FreshFixturePermit {
            unused: true,
            generation: None,
        };
        assert!(duplicate.claim(&fixture.parent).is_err());
        // A visible Posting record after a failed sync is not an
        // acknowledgement of durability and never grants another permit.
        assert_eq!(
            reopen(&fixture.parent),
            if fail_at == 1 {
                Reopened::Unknown
            } else {
                Reopened::Posting
            }
        );
    }
}

#[cfg(feature = "kvm-memos-object-binding")]
#[allow(dead_code)]
pub(super) mod generation;

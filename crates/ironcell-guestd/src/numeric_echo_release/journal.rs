// SPDX-License-Identifier: AGPL-3.0-only
//! One-shot durable local owner/object fence. Missing from previously
//! initialized directory, stale temporary file or corruption stays fenced.
//! Guest disk rollback/wipe is outside this proof; host independently
//! persists the exact cell/bundle/owner/retirement ledger.
use super::{directory, hex_id, relative};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    ffi::CString,
    fs::File,
    io::{Read, Write},
    os::fd::{AsRawFd, FromRawFd},
    os::unix::fs::MetadataExt,
    path::Path,
};

#[cfg(not(feature = "guest-remap-numeric-echo-sealed-v1"))]
const DIR: &str = "ironcell-numeric-echo-v1";
#[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
const DIR: &str = "ironcell-numeric-echo-sealed-v1";
#[cfg(not(feature = "guest-remap-numeric-echo-sealed-v1"))]
const VERSION: u64 = 1;
#[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
const VERSION: u64 = 2;
const RECORD: &str = "owner.json";
const TEMP: &str = "owner.next";
use std::sync::atomic::{AtomicBool, Ordering};
struct PersistenceFence(AtomicBool);
impl PersistenceFence {
    const fn new() -> Self {
        Self(AtomicBool::new(false))
    }
    fn check(&self) -> Result<()> {
        ensure!(
            !self.0.load(Ordering::Acquire),
            "journal persistence uncertain"
        );
        Ok(())
    }
    fn attempt<T>(&self, op: impl FnOnce() -> Result<T>) -> Result<T> {
        self.check()?;
        let result = op();
        if result.is_err() {
            self.0.store(true, Ordering::Release);
        }
        result
    }
}
static PERSISTENCE_FENCE: PersistenceFence = PersistenceFence::new();
pub(super) fn persistence_healthy() -> Result<()> {
    PERSISTENCE_FENCE.check()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Phase {
    #[cfg(not(feature = "guest-remap-numeric-echo-sealed-v1"))]
    Posting { owner: String },
    #[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
    Acquiring {
        owner: String,
        session_sha256: String,
    },
    #[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
    Acquired {
        owner: String,
        session_sha256: String,
        cache_receipt_sha256: String,
    },
    #[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
    RunPosted {
        owner: String,
        session_sha256: String,
        cache_receipt_sha256: String,
    },
    Registered {
        owner: String,
        container_id_sha256: String,
    },
    Starting {
        owner: String,
        container_id_sha256: String,
    },
    Stopping {
        owner: String,
        container_id_sha256: String,
    },
    Retiring {
        owner: String,
        container_id_sha256: String,
    },
    Retired {
        owner: String,
        container_id_sha256: String,
    },
}
impl Phase {
    pub(super) fn owner(&self) -> &str {
        match self {
            #[cfg(not(feature = "guest-remap-numeric-echo-sealed-v1"))]
            Self::Posting { owner } => owner,
            #[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
            Self::Acquiring { owner, .. }
            | Self::Acquired { owner, .. }
            | Self::RunPosted { owner, .. } => owner,
            Self::Registered { owner, .. }
            | Self::Starting { owner, .. }
            | Self::Stopping { owner, .. }
            | Self::Retiring { owner, .. }
            | Self::Retired { owner, .. } => owner,
        }
    }
    fn valid(&self) -> Result<()> {
        ironcell_core::validate_container_name(self.owner())?;
        #[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
        super::sealed::validate_owner(self.owner())?;
        #[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
        match self {
            Self::Acquiring { session_sha256, .. } => {
                ensure!(valid_hash(session_sha256), "invalid session")
            }
            Self::Acquired {
                session_sha256,
                cache_receipt_sha256,
                ..
            }
            | Self::RunPosted {
                session_sha256,
                cache_receipt_sha256,
                ..
            } => ensure!(
                valid_hash(session_sha256) && valid_hash(cache_receipt_sha256),
                "invalid cache receipt"
            ),
            _ => {}
        }
        if let Self::Registered {
            container_id_sha256,
            ..
        }
        | Self::Starting {
            container_id_sha256,
            ..
        }
        | Self::Stopping {
            container_id_sha256,
            ..
        }
        | Self::Retiring {
            container_id_sha256,
            ..
        }
        | Self::Retired {
            container_id_sha256,
            ..
        } = self
        {
            ensure!(
                hex_id(container_id_sha256) && container_id_sha256.bytes().any(|b| b != b'0'),
                "invalid object identity"
            );
        }
        Ok(())
    }
    fn transition(&self, next: &Self) -> bool {
        if self.owner() != next.owner() {
            return false;
        }
        match (self, next) {
            #[cfg(not(feature = "guest-remap-numeric-echo-sealed-v1"))]
            (Self::Posting { .. }, Self::Registered { .. }) => true,
            #[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
            (
                Self::Acquiring {
                    session_sha256: a, ..
                },
                Self::Acquired {
                    session_sha256: b, ..
                },
            ) => a == b,
            #[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
            (
                Self::Acquired {
                    session_sha256: a,
                    cache_receipt_sha256: c,
                    ..
                },
                Self::RunPosted {
                    session_sha256: b,
                    cache_receipt_sha256: d,
                    ..
                },
            ) => a == b && c == d,
            #[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
            (Self::RunPosted { .. }, Self::Registered { .. }) => true,
            (
                Self::Registered {
                    container_id_sha256: a,
                    ..
                },
                Self::Starting {
                    container_id_sha256: b,
                    ..
                }
                | Self::Stopping {
                    container_id_sha256: b,
                    ..
                }
                | Self::Retiring {
                    container_id_sha256: b,
                    ..
                },
            )
            | (
                Self::Starting {
                    container_id_sha256: a,
                    ..
                }
                | Self::Stopping {
                    container_id_sha256: a,
                    ..
                },
                Self::Registered {
                    container_id_sha256: b,
                    ..
                },
            )
            | (
                Self::Retiring {
                    container_id_sha256: a,
                    ..
                },
                Self::Retired {
                    container_id_sha256: b,
                    ..
                },
            ) => a == b,
            _ => false,
        }
    }
}
#[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
pub(super) fn valid_hash(value: &str) -> bool {
    hex_id(value) && value.bytes().any(|b| b != b'0')
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u64,
    phase: Phase,
}
pub(super) struct Journal {
    dir: File,
    pub(super) phase: Phase,
}
fn owned_dir(dir: &File, uid: u32, private: bool) -> Result<()> {
    let m = dir.metadata()?;
    ensure!(
        m.is_dir()
            && m.uid() == uid
            && m.mode() & 0o022 == 0
            && (!private || m.mode() & 0o7777 == 0o700),
        "journal directory invalid"
    );
    Ok(())
}
fn absent(dir: &File, name: &str) -> Result<bool> {
    let name = CString::new(name)?;
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    let rc = unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc == 0 {
        return Ok(false);
    }
    let err = std::io::Error::last_os_error();
    if err.kind() == std::io::ErrorKind::NotFound {
        Ok(true)
    } else {
        Err(err.into())
    }
}
fn read(dir: &File, uid: u32) -> Result<Phase> {
    ensure!(absent(dir, TEMP)?, "uncertain journal write");
    let file = relative(
        dir,
        RECORD,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
    )?;
    let m = file.metadata()?;
    ensure!(
        m.is_file()
            && m.uid() == uid
            && m.nlink() == 1
            && m.mode() & 0o7777 == 0o600
            && m.len() > 0
            && m.len() <= 4096,
        "invalid journal"
    );
    let mut raw = Vec::new();
    file.take(4097).read_to_end(&mut raw)?;
    ensure!(raw.len() as u64 == m.len(), "journal changed");
    let rec: Record = serde_json::from_slice(&raw)?;
    ensure!(rec.version == VERSION, "unsupported journal version");
    rec.phase.valid()?;
    Ok(rec.phase)
}
fn write(dir: &File, phase: &Phase, uid: u32) -> Result<()> {
    phase.valid()?;
    owned_dir(dir, uid, true)?;
    let raw = serde_json::to_vec(&Record {
        version: VERSION,
        phase: phase.clone(),
    })?;
    ensure!(raw.len() <= 4096, "journal too large");
    let temp = CString::new(TEMP)?;
    let record = CString::new(RECORD)?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            temp.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.write_all(&raw)?;
    file.sync_all()?;
    // Private directory and serialized mutation; retain temp on error,
    // never silently retry or clear an interrupted transition.
    ensure!(
        unsafe {
            libc::renameat(
                dir.as_raw_fd(),
                temp.as_ptr(),
                dir.as_raw_fd(),
                record.as_ptr(),
            )
        } == 0,
        "journal publish failed"
    );
    dir.sync_all()?;
    Ok(())
}
impl Journal {
    pub(super) fn load() -> Result<Option<Self>> {
        persistence_healthy()?;
        Self::load_at(&directory(Path::new("/var/lib"))?, 0)
    }
    fn load_at(parent: &File, uid: u32) -> Result<Option<Self>> {
        owned_dir(parent, uid, false)?;
        #[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
        ensure!(
            absent(parent, "ironcell-numeric-echo-v1")?,
            "legacy journal forbidden"
        );
        if absent(parent, DIR)? {
            return Ok(None);
        }
        let dir = relative(
            parent,
            DIR,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )?;
        owned_dir(&dir, uid, true)?;
        let phase = read(&dir, uid)?;
        Ok(Some(Self { dir, phase }))
    }
    #[cfg(not(feature = "guest-remap-numeric-echo-sealed-v1"))]
    pub(super) fn begin(owner: &str) -> Result<Self> {
        persistence_healthy()?;
        Self::begin_at(
            &directory(Path::new("/var/lib"))?,
            0,
            owner,
            &PERSISTENCE_FENCE,
        )
    }
    #[cfg(not(feature = "guest-remap-numeric-echo-sealed-v1"))]
    fn begin_at(parent: &File, uid: u32, owner: &str, fence: &PersistenceFence) -> Result<Self> {
        Self::begin_phase_at(
            parent,
            uid,
            Phase::Posting {
                owner: owner.into(),
            },
            fence,
        )
    }
    #[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
    pub(super) fn begin_acquire(owner: &str, session_sha256: &str) -> Result<Self> {
        Self::begin_phase_at(
            &directory(Path::new("/var/lib"))?,
            0,
            Phase::Acquiring {
                owner: owner.into(),
                session_sha256: session_sha256.into(),
            },
            &PERSISTENCE_FENCE,
        )
    }
    fn begin_phase_at(
        parent: &File,
        uid: u32,
        phase: Phase,
        fence: &PersistenceFence,
    ) -> Result<Self> {
        fence.check()?;
        owned_dir(parent, uid, false)?;
        phase.valid()?;
        #[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
        ensure!(
            absent(parent, "ironcell-numeric-echo-v1")?,
            "legacy journal forbidden"
        );
        let name = CString::new(DIR)?;
        // Existing directory (even empty) means unknown/consumed; do not
        // repair it. Persist directory before posting record.
        ensure!(absent(parent, DIR)?, "owner journal already exists");
        fence.attempt(|| {
            ensure!(
                unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } == 0,
                "owner journal unavailable"
            );
            parent.sync_all()?;
            let dir = relative(
                parent,
                DIR,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            )?;
            write(&dir, &phase, uid)?;
            Ok(Self { dir, phase })
        })
    }
    pub(super) fn advance(&mut self, next: Phase) -> Result<()> {
        self.advance_at(next, 0, &PERSISTENCE_FENCE)
    }
    fn advance_at(&mut self, next: Phase, uid: u32, fence: &PersistenceFence) -> Result<()> {
        fence.check()?;
        ensure!(
            self.phase.transition(&next) && read(&self.dir, uid)? == self.phase,
            "invalid or changed journal transition"
        );
        fence.attempt(|| write(&self.dir, &next, uid))?;
        self.phase = next;
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};
    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    #[test]
    fn sticky_fence_blocks_visible_rename_after_failed_sync() {
        let fence = PersistenceFence::new();
        let path = std::env::temp_dir().join(format!(
            "ironcell-numeric-release-fsync-{}",
            std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let _scratch = Scratch(path.clone());
        let record = path.join("record");
        let staged = path.join("next");
        fs::write(&staged, b"new visible phase").unwrap();
        assert!(
            fence
                .attempt::<()>(|| {
                    fs::rename(&staged, &record)?;
                    anyhow::bail!("injected directory fsync failure")
                })
                .is_err()
        );
        assert_eq!(fs::read(&record).unwrap(), b"new visible phase");
        assert!(fence.check().is_err());
        assert!(
            fence
                .attempt::<()>(|| panic!("persistence failure must block subsequent writes"))
                .is_err()
        );
    }
    #[cfg(feature = "guest-remap-numeric-echo-sealed-v1")]
    #[test]
    fn sealed_durable_acquire_run_retire_never_reusable() {
        let path = std::env::temp_dir().join(format!(
            "ironcell-numeric-sealed-journal-{}",
            std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let _scratch = Scratch(path.clone());
        let parent = directory(&path).unwrap();
        let uid = parent.metadata().unwrap().uid();
        let fence = PersistenceFence::new();
        let session = "a".repeat(64);
        let receipt = "b".repeat(64);
        let object = "c".repeat(64);
        let acquiring = Phase::Acquiring {
            owner: "echo".into(),
            session_sha256: session.clone(),
        };
        let acquired = Phase::Acquired {
            owner: "echo".into(),
            session_sha256: session.clone(),
            cache_receipt_sha256: receipt.clone(),
        };
        let posted = Phase::RunPosted {
            owner: "echo".into(),
            session_sha256: session.clone(),
            cache_receipt_sha256: receipt.clone(),
        };
        let registered = Phase::Registered {
            owner: "echo".into(),
            container_id_sha256: object.clone(),
        };
        let retiring = Phase::Retiring {
            owner: "echo".into(),
            container_id_sha256: object.clone(),
        };
        let retired = Phase::Retired {
            owner: "echo".into(),
            container_id_sha256: object.clone(),
        };
        assert!(Journal::load_at(&parent, uid).unwrap().is_none());
        let mut j = Journal::begin_phase_at(&parent, uid, acquiring.clone(), &fence).unwrap();
        for wrong in [
            registered.clone(),
            posted.clone(),
            acquiring.clone(),
            Phase::Acquired {
                owner: "other".into(),
                session_sha256: session.clone(),
                cache_receipt_sha256: receipt.clone(),
            },
        ] {
            assert!(j.advance_at(wrong, uid, &fence).is_err());
        }
        assert!(Journal::begin_phase_at(&parent, uid, acquiring.clone(), &fence).is_err());
        j.advance_at(acquired.clone(), uid, &fence).unwrap();
        assert_eq!(
            Journal::load_at(&parent, uid).unwrap().unwrap().phase,
            acquired
        );
        for wrong in [
            registered.clone(),
            acquiring.clone(),
            Phase::RunPosted {
                owner: "echo".into(),
                session_sha256: "d".repeat(64),
                cache_receipt_sha256: receipt.clone(),
            },
            Phase::RunPosted {
                owner: "echo".into(),
                session_sha256: session.clone(),
                cache_receipt_sha256: "d".repeat(64),
            },
        ] {
            assert!(j.advance_at(wrong, uid, &fence).is_err());
        }
        j.advance_at(posted.clone(), uid, &fence).unwrap();
        assert_eq!(
            Journal::load_at(&parent, uid).unwrap().unwrap().phase,
            posted
        );
        assert!(j.advance_at(acquired.clone(), uid, &fence).is_err());
        for phase in [registered, retiring, retired.clone()] {
            j.advance_at(phase.clone(), uid, &fence).unwrap();
            assert_eq!(
                Journal::load_at(&parent, uid).unwrap().unwrap().phase,
                phase
            );
        }
        assert!(j.advance_at(acquiring.clone(), uid, &fence).is_err());
        assert!(Journal::begin_phase_at(&parent, uid, acquiring, &fence).is_err());
        fs::write(path.join(DIR).join(TEMP), b"uncertain").unwrap();
        assert!(Journal::load_at(&parent, uid).is_err());
        fs::remove_file(path.join(DIR).join(TEMP)).unwrap();
        fs::write(
            path.join(DIR).join(RECORD),
            br#"{"version":1,"phase":{"phase":"posting","owner":"echo"}}"#,
        )
        .unwrap();
        assert!(Journal::load_at(&parent, uid).is_err());
        fs::remove_file(path.join(DIR).join(RECORD)).unwrap();
        assert!(Journal::load_at(&parent, uid).is_err());
    }
    #[cfg(not(feature = "guest-remap-numeric-echo-sealed-v1"))]
    #[test]
    fn durable_posting_registration_retirement_never_reusable() {
        let path = std::env::temp_dir().join(format!(
            "ironcell-numeric-release-journal-{}",
            std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let _scratch = Scratch(path.clone());
        let parent = directory(&path).unwrap();
        let uid = parent.metadata().unwrap().uid();
        let fence = PersistenceFence::new();
        assert!(Journal::load_at(&parent, uid).unwrap().is_none());
        let mut j = Journal::begin_at(&parent, uid, "demo", &fence).unwrap();
        assert_eq!(
            Journal::load_at(&parent, uid).unwrap().unwrap().phase,
            j.phase
        );
        assert!(Journal::begin_at(&parent, uid, "demo", &fence).is_err());
        let hash = "a".repeat(64);
        assert!(
            j.advance_at(
                Phase::Registered {
                    owner: "other".into(),
                    container_id_sha256: hash.clone()
                },
                uid,
                &fence
            )
            .is_err()
        );
        j.advance_at(
            Phase::Registered {
                owner: "demo".into(),
                container_id_sha256: hash.clone(),
            },
            uid,
            &fence,
        )
        .unwrap();
        j.advance_at(
            Phase::Starting {
                owner: "demo".into(),
                container_id_sha256: hash.clone(),
            },
            uid,
            &fence,
        )
        .unwrap();
        assert_eq!(
            Journal::load_at(&parent, uid).unwrap().unwrap().phase,
            j.phase
        );
        assert!(Journal::begin_at(&parent, uid, "demo", &fence).is_err());
        assert!(
            j.advance_at(
                Phase::Registered {
                    owner: "demo".into(),
                    container_id_sha256: "b".repeat(64)
                },
                uid,
                &fence
            )
            .is_err()
        );
        j.advance_at(
            Phase::Registered {
                owner: "demo".into(),
                container_id_sha256: hash.clone(),
            },
            uid,
            &fence,
        )
        .unwrap();
        j.advance_at(
            Phase::Stopping {
                owner: "demo".into(),
                container_id_sha256: hash.clone(),
            },
            uid,
            &fence,
        )
        .unwrap();
        assert_eq!(
            Journal::load_at(&parent, uid).unwrap().unwrap().phase,
            j.phase
        );
        j.advance_at(
            Phase::Registered {
                owner: "demo".into(),
                container_id_sha256: hash.clone(),
            },
            uid,
            &fence,
        )
        .unwrap();
        j.advance_at(
            Phase::Retiring {
                owner: "demo".into(),
                container_id_sha256: hash.clone(),
            },
            uid,
            &fence,
        )
        .unwrap();
        j.advance_at(
            Phase::Retired {
                owner: "demo".into(),
                container_id_sha256: hash,
            },
            uid,
            &fence,
        )
        .unwrap();
        assert_eq!(
            Journal::load_at(&parent, uid).unwrap().unwrap().phase,
            j.phase
        );
        assert!(Journal::begin_at(&parent, uid, "demo", &fence).is_err());
        assert!(
            j.advance_at(
                Phase::Posting {
                    owner: "demo".into()
                },
                uid,
                &fence
            )
            .is_err()
        );
        fs::write(path.join(DIR).join(TEMP), b"uncertain").unwrap();
        assert!(Journal::load_at(&parent, uid).is_err());
        fs::remove_file(path.join(DIR).join(TEMP)).unwrap();
        fs::remove_file(path.join(DIR).join(RECORD)).unwrap();
        assert!(Journal::load_at(&parent, uid).is_err());
        assert!(Journal::begin_at(&parent, uid, "demo", &fence).is_err());
        std::os::unix::fs::symlink(path.join("missing"), path.join(DIR).join(RECORD)).unwrap();
        assert!(Journal::load_at(&parent, uid).is_err());
        fs::remove_file(path.join(DIR).join(RECORD)).unwrap();
        fs::remove_dir(path.join(DIR)).unwrap();
        std::os::unix::fs::symlink(path.join("missing"), path.join(DIR)).unwrap();
        assert!(Journal::load_at(&parent, uid).is_err());
        assert!(Journal::begin_at(&parent, uid, "demo", &fence).is_err());
    }
}

// SPDX-License-Identifier: AGPL-3.0-only
//! One-shot durable local owner/object fence. Missing from previously
//! initialized directory, stale temporary file or corruption stays fenced.
//! Guest disk rollback/wipe is outside this proof; host independently
//! persists the exact cell/bundle/owner/retirement ledger.
use super::{directory, hex_id, relative};
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::{
    ffi::CString,
    fs::File,
    io::{Read, Write},
    os::fd::{AsRawFd, FromRawFd},
    os::unix::fs::MetadataExt,
    path::Path,
};

const DIR: &str = "ironcell-numeric-echo-v1";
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
    Posting {
        owner: String,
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
            Self::Posting { owner }
            | Self::Registered { owner, .. }
            | Self::Starting { owner, .. }
            | Self::Stopping { owner, .. }
            | Self::Retiring { owner, .. }
            | Self::Retired { owner, .. } => owner,
        }
    }
    fn valid(&self) -> Result<()> {
        ironcell_core::validate_container_name(self.owner())?;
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
            (Self::Posting { .. }, Self::Registered { .. }) => true,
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
    ensure!(rec.version == 1, "unsupported journal version");
    rec.phase.valid()?;
    Ok(rec.phase)
}
fn write(dir: &File, phase: &Phase, uid: u32) -> Result<()> {
    phase.valid()?;
    owned_dir(dir, uid, true)?;
    let raw = serde_json::to_vec(&Record {
        version: 1,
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
    pub(super) fn begin(owner: &str) -> Result<Self> {
        persistence_healthy()?;
        Self::begin_at(
            &directory(Path::new("/var/lib"))?,
            0,
            owner,
            &PERSISTENCE_FENCE,
        )
    }
    fn begin_at(parent: &File, uid: u32, owner: &str, fence: &PersistenceFence) -> Result<Self> {
        fence.check()?;
        owned_dir(parent, uid, false)?;
        ironcell_core::validate_container_name(owner)?;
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
            let phase = Phase::Posting {
                owner: owner.into(),
            };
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
        assert!(fence
            .attempt::<()>(|| {
                fs::rename(&staged, &record)?;
                anyhow::bail!("injected directory fsync failure")
            })
            .is_err());
        assert_eq!(fs::read(&record).unwrap(), b"new visible phase");
        assert!(fence.check().is_err());
        assert!(fence
            .attempt::<()>(|| panic!("persistence failure must block subsequent writes"))
            .is_err());
    }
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
        assert!(j
            .advance_at(
                Phase::Registered {
                    owner: "other".into(),
                    container_id_sha256: hash.clone()
                },
                uid,
                &fence
            )
            .is_err());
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
        assert!(j
            .advance_at(
                Phase::Registered {
                    owner: "demo".into(),
                    container_id_sha256: "b".repeat(64)
                },
                uid,
                &fence
            )
            .is_err());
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
        assert!(j
            .advance_at(
                Phase::Posting {
                    owner: "demo".into()
                },
                uid,
                &fence
            )
            .is_err());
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

// SPDX-License-Identifier: AGPL-3.0-only
//! Shared, compile-time disposable-only exact crun character device proof.
use anyhow::Result;
use std::{os::unix::fs::{FileTypeExt,MetadataExt},path::Path};

// crun 1.32's needed_devs table binds these exact character devices in
// a user namespace (src/libcrun/linux.c:2637-2643, 4249-4260). The guest
// already exposes them through its private /dev. A writable device bind
// is not writable image data, but only if both endpoint identities and
// the kernel mount flags are verified. No arbitrary device is accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct StandardDevice {
    pub(super) path: &'static str,
    pub(super) major: u32,
    pub(super) minor: u32,
}

pub(super) fn standard_device(target:&str)->Option<StandardDevice> {
    let (path,major,minor)=match target {
        "/dev/null"=>("/dev/null",1,3),
        "/dev/zero"=>("/dev/zero",1,5),
        "/dev/full"=>("/dev/full",1,7),
        "/dev/tty"=>("/dev/tty",5,0),
        "/dev/random"=>("/dev/random",1,8),
        "/dev/urandom"=>("/dev/urandom",1,9),
        _=>return None,
    };
    Some(StandardDevice{path,major,minor})
}

#[derive(Clone, Copy)]
pub(super) struct DeviceIdentity {
    pub(super) character:bool,
    pub(super) rdev:u64,
    pub(super) dev:u64,
    pub(super) inode:u64,
}

impl From<std::fs::Metadata> for DeviceIdentity {
    fn from(m:std::fs::Metadata)->Self {
        Self{character:m.file_type().is_char_device(),rdev:m.rdev(),dev:m.dev(),inode:m.ino()}
    }
}

pub(super) fn exact_bound_device(device:StandardDevice,guest:DeviceIdentity,workload:DeviceIdentity)->bool {
    guest.character && workload.character
        && guest.rdev==libc::makedev(device.major,device.minor)
        && workload.rdev==guest.rdev && guest.dev==workload.dev
        && guest.inode!=0 && guest.inode==workload.inode
}

pub(super) fn flags_valid(kind: &str, opts: &[&str]) -> bool {
    matches!(kind,"devtmpfs"|"tmpfs")
        && ["nosuid","noexec"].iter().all(|flag|opts.contains(flag))
        && !["suid","exec"].iter().any(|flag|opts.contains(flag))
}

// Result intentionally contains no path, device values, or kernel text.
pub(super) fn verify_bound_device(root:&Path,device:StandardDevice)->Result<()> {
    let guest=std::fs::symlink_metadata(device.path).map_err(|_| DeviceContract)?.into();
    let workload=std::fs::symlink_metadata(root.join(device.path.trim_start_matches('/'))).map_err(|_| DeviceContract)?.into();
    if !exact_bound_device(device,guest,workload) {
        return Err(DeviceContract.into());
    }
    Ok(())
}

#[derive(Debug)]
pub(super) struct DeviceContract;
impl std::fmt::Display for DeviceContract {
    fn fmt(&self, f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {
        f.write_str("standard character device contract not verified")
    }
}
impl std::error::Error for DeviceContract {}

// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded read-only host preflight. Never execute commands, create guests,
//! inspect arbitrary files for content or return host paths/raw OS errors.

use super::AppState;
use crate::guest_assets::{self, Readiness as GuestReadiness};
use axum::{extract::State, http::header, response::IntoResponse, Json};
use ironcell_core::{
    capacity::AllocationUsage,
    diagnostics::{DiagnosticCheck, DiagnosticStatus, NodeDiagnostics},
    CapacityConfig, Config,
};
use std::{
    ffi::{CString, OsString},
    fs::{self, File, OpenOptions},
    io::{self, Read},
    mem::MaybeUninit,
    os::{
        fd::AsRawFd,
        unix::{ffi::OsStrExt, fs::FileTypeExt},
    },
    path::{Path, PathBuf},
    sync::atomic::Ordering,
    time::Duration,
};
use tokio::sync::Semaphore;

use DiagnosticStatus::{Fail, Pass, Unknown, Warn};

const GIB: u64 = 1 << 30;
const MAX_PATH_ENTRIES: usize = 64;
const MAX_SCAN_CELLS: usize = 4096;
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
static HOST_PROBES: Semaphore = Semaphore::const_new(2);

const QEMU_NAMES: &[&str] = &[
    "qemu-system-x86_64",
    "qemu-system-aarch64",
    "qemu-kvm",
    "qemu-img",
];

// Required checks gate ready_for_workloads; advisory checks inform operators
// without claiming firmware/update/signature support.
struct Report {
    ready: bool,
    checks: Vec<DiagnosticCheck>,
}

impl Report {
    fn new() -> Self {
        Self {
            ready: true,
            checks: Vec::new(),
        }
    }

    fn add(
        &mut self,
        id: &str,
        required: bool,
        status: DiagnosticStatus,
        summary: impl Into<String>,
    ) {
        if required && status != Pass {
            self.ready = false;
        }
        self.checks.push(DiagnosticCheck {
            id: id.into(),
            status,
            summary: summary.into(),
        });
    }

    fn finish(self) -> NodeDiagnostics {
        NodeDiagnostics {
            ready_for_workloads: self.ready,
            checks: self.checks,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Probe<T> {
    Present(T),
    Missing,
    Invalid,
    Unknown,
}

fn path_error<T>(error: io::Error) -> Probe<T> {
    if error.kind() == io::ErrorKind::NotFound {
        Probe::Missing
    } else {
        Probe::Unknown
    }
}

fn file_probe(path: &Path, executable: bool) -> Probe<u64> {
    let meta = match fs::metadata(path) {
        Ok(meta) => meta,
        Err(error) => return path_error(error),
    };
    if !meta.is_file() || meta.len() == 0 {
        return Probe::Invalid;
    }
    let Ok(path) = CString::new(path.as_os_str().as_bytes()) else {
        return Probe::Unknown;
    };
    let mode = if executable { libc::X_OK } else { libc::R_OK };
    // SAFETY: NUL-terminated path lives for the call; no file is modified.
    if unsafe { libc::faccessat(libc::AT_FDCWD, path.as_ptr(), mode, libc::AT_EACCESS) } != 0 {
        return match io::Error::last_os_error().kind() {
            io::ErrorKind::PermissionDenied => Probe::Invalid,
            io::ErrorKind::NotFound => Probe::Missing,
            _ => Probe::Unknown,
        };
    }
    Probe::Present(meta.len())
}

fn kvm_probe(path: &Path) -> Probe<()> {
    let meta = match fs::metadata(path) {
        Ok(meta) => meta,
        Err(error) => return path_error(error),
    };
    if !meta.file_type().is_char_device() {
        return Probe::Invalid;
    }
    let fd = match OpenOptions::new().read(true).write(true).open(path) {
        Ok(fd) => fd,
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => return Probe::Invalid,
        Err(error) => return path_error(error),
    };
    // KVM_GET_API_VERSION = _IO(KVMIO, 0x00): a read-only query on the
    // device, no KVM_CREATE_VM, no VCPU or guest allocation.
    // SAFETY: the live fd is owned by this scope; ioctl takes no data pointer.
    let version = unsafe { libc::ioctl(fd.as_raw_fd(), 0xAE00) };
    if version == 12 {
        Probe::Present(())
    } else if version >= 0
        || matches!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ENOTTY | libc::EINVAL | libc::EACCES | libc::EPERM)
        )
    {
        Probe::Invalid
    } else {
        Probe::Unknown
    }
}

#[derive(Debug)]
struct PathScan {
    dirs: Vec<PathBuf>,
    complete: bool,
}

impl PathScan {
    fn new(path: Option<OsString>) -> Self {
        let Some(path) = path else {
            return Self {
                dirs: vec![],
                complete: false,
            };
        };
        let mut scan = Self {
            dirs: vec![],
            complete: true,
        };
        for (index, dir) in std::env::split_paths(&path).enumerate() {
            if index >= MAX_PATH_ENTRIES {
                scan.complete = false;
                break;
            }
            // Relative PATH entries depend on working directory and are not
            // reliable or appropriate for a hardened appliance preflight.
            if !dir.is_absolute() || dir.as_os_str().as_bytes().len() > 4096 {
                scan.complete = false;
                continue;
            }
            scan.dirs.push(dir);
        }
        if scan.dirs.is_empty() {
            scan.complete = false;
        }
        scan
    }

    fn executable(&self, name: &str) -> Probe<()> {
        let mut uncertain = !self.complete;
        let mut invalid = false;
        for dir in &self.dirs {
            match file_probe(&dir.join(name), true) {
                Probe::Present(_) => return Probe::Present(()),
                Probe::Missing => {}
                Probe::Invalid => invalid = true,
                Probe::Unknown => uncertain = true,
            }
        }
        if uncertain {
            Probe::Unknown
        } else if invalid {
            Probe::Invalid
        } else {
            Probe::Missing
        }
    }

    fn qemu_presence(&self) -> Probe<()> {
        let mut uncertain = !self.complete;
        for dir in &self.dirs {
            for name in QEMU_NAMES {
                // A dangling symlink or non-executable entry still means
                // the named QEMU artifact is present in the search path.
                match fs::symlink_metadata(dir.join(name)) {
                    Ok(_) => return Probe::Present(()),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(_) => uncertain = true,
                }
            }
        }
        if uncertain {
            Probe::Unknown
        } else {
            Probe::Missing
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FsSpace {
    available_bytes: u64,
    read_only: bool,
}

fn filesystem_probe(path: &Path) -> Probe<FsSpace> {
    let meta = match fs::metadata(path) {
        Ok(meta) => meta,
        Err(error) => return path_error(error),
    };
    if !meta.is_dir() {
        return Probe::Invalid;
    }
    let Ok(path) = CString::new(path.as_os_str().as_bytes()) else {
        return Probe::Unknown;
    };
    let mut stat = MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: stat points to writable storage and is read only after success;
    // statvfs queries availability without changing the filesystem.
    if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return Probe::Unknown;
    }
    let stat = unsafe { stat.assume_init() };
    let available = u128::from(stat.f_bavail) * u128::from(stat.f_frsize);
    let Ok(available_bytes) = u64::try_from(available) else {
        return Probe::Unknown;
    };
    if stat.f_frsize == 0 || stat.f_bavail > stat.f_blocks {
        return Probe::Unknown;
    }
    Probe::Present(FsSpace {
        available_bytes,
        read_only: stat.f_flag & libc::ST_RDONLY != 0,
    })
}

fn selinux_probe(path: &Path) -> Probe<bool> {
    let Ok(file) = File::open(path) else {
        return Probe::Unknown;
    };
    let mut bytes = Vec::new();
    if file.take(17).read_to_end(&mut bytes).is_err() || bytes.len() > 16 {
        return Probe::Unknown;
    }
    match std::str::from_utf8(&bytes).map(str::trim) {
        Ok("1") => Probe::Present(true),
        Ok("0") => Probe::Present(false),
        _ => Probe::Unknown,
    }
}

struct Facts {
    kvm: Probe<()>,
    vmm: Probe<u64>,
    kernel: Probe<u64>,
    rootfs: Probe<u64>,
    guest_policy: GuestReadiness,
    firmware: Probe<u64>,
    nft: Probe<()>,
    qemu: Probe<()>,
    filesystem: Probe<FsSpace>,
    selinux: Probe<bool>,
    bootc: Probe<()>,
}

impl Facts {
    fn unknown() -> Self {
        Self {
            kvm: Probe::Unknown,
            vmm: Probe::Unknown,
            kernel: Probe::Unknown,
            rootfs: Probe::Unknown,
            guest_policy: GuestReadiness::Pending,
            firmware: Probe::Unknown,
            nft: Probe::Unknown,
            qemu: Probe::Unknown,
            filesystem: Probe::Unknown,
            selinux: Probe::Unknown,
            bootc: Probe::Unknown,
        }
    }

    fn probe(cfg: &Config) -> Self {
        let path = PathScan::new(std::env::var_os("PATH"));
        Self {
            kvm: kvm_probe(Path::new("/dev/kvm")),
            vmm: file_probe(&cfg.runtime.cloud_hypervisor_bin, true),
            kernel: file_probe(&cfg.runtime.guest_kernel, false),
            rootfs: file_probe(&cfg.runtime.guest_rootfs, false),
            guest_policy: guest_assets::readiness(&cfg.runtime),
            firmware: file_probe(&cfg.runtime.firmware_path, false),
            nft: path.executable("nft"),
            qemu: path.qemu_presence(),
            filesystem: filesystem_probe(&cfg.state_dir),
            selinux: selinux_probe(Path::new("/sys/fs/selinux/enforce")),
            bootc: path.executable("bootc"),
        }
    }
}

fn file_check<T>(
    report: &mut Report,
    id: &str,
    required: bool,
    probe: Probe<T>,
    label: &str,
    pass: &str,
) {
    match probe {
        Probe::Present(_) => report.add(id, required, Pass, pass),
        Probe::Missing => report.add(
            id,
            required,
            if required { Fail } else { Warn },
            format!("{label} not found"),
        ),
        Probe::Invalid => report.add(
            id,
            required,
            if required { Fail } else { Warn },
            format!("{label} is not usable by the daemon"),
        ),
        Probe::Unknown => report.add(
            id,
            required,
            Unknown,
            format!("{label} could not be verified"),
        ),
    }
}

fn host_checks(report: &mut Report, facts: Facts, default_disk_gib: u64) {
    match facts.kvm {
        Probe::Present(()) => report.add(
            "kvm",
            true,
            Pass,
            "KVM device opened and API version 12 confirmed; no VM was created",
        ),
        Probe::Missing => report.add("kvm", true, Fail, "KVM device not found"),
        Probe::Invalid => report.add(
            "kvm",
            true,
            Fail,
            "KVM device is unusable, inaccessible or has an unsupported API version",
        ),
        Probe::Unknown => report.add(
            "kvm",
            true,
            Unknown,
            "KVM availability could not be established",
        ),
    }
    file_check(
        report,
        "cloud_hypervisor",
        true,
        facts.vmm,
        "Cloud Hypervisor executable",
        "Cloud Hypervisor executable is present; not executed",
    );
    file_check(
        report,
        "guest_kernel",
        true,
        facts.kernel,
        "Guest kernel",
        "Guest kernel is a nonempty readable file",
    );
    file_check(
        report,
        "guest_rootfs",
        true,
        facts.rootfs,
        "Guest root filesystem",
        "Guest root filesystem is a nonempty readable file",
    );
    let (status, summary) = match facts.guest_policy {
        GuestReadiness::Verified => (Pass, "Current packaged guest bundle passed the VM spawn integrity and supported-build policy; not a signature check"),
        GuestReadiness::Invalid => (Fail, "Packaged guest bundle is missing, invalid, or rejected by the integrity policy; restore and verify the supported guest bundle"),
        GuestReadiness::Pending => (Unknown, "Guest evidence has not yet been fully verified for the current bundle; spawn performs bounded verification before boot"),
    };
    report.add("guest_asset_policy", true, status, summary);
    file_check(
        report,
        "firmware",
        false,
        facts.firmware,
        "Optional firmware",
        "Firmware file is readable; direct kernel boot does not require it",
    );
    file_check(
        report,
        "nftables",
        true,
        facts.nft,
        "nft executable",
        "nft executable is available; live firewall policy was not tested",
    );
    match facts.qemu {
        Probe::Present(()) => report.add("qemu_absence", true, Fail, "A prohibited named QEMU artifact was found in the daemon PATH"),
        Probe::Missing => report.add("qemu_absence", true, Pass, "No named QEMU artifacts found in the inspected absolute PATH entries; not a full package audit"),
        _ => report.add("qemu_absence", true, Unknown, "QEMU absence could not be established from the bounded PATH scan"),
    }

    // The logical default is not a physical reservation. A conservative
    // preflight floor allows one default-sized disk plus 1 GiB emergency
    // headroom; sparse/reflink allocation and other writers can change it.
    let default_bytes = default_disk_gib
        .checked_mul(GIB)
        .filter(|bytes| *bytes >= 2 * GIB);
    match (default_bytes, facts.rootfs) {
        (None, _) => report.add("default_disk", true, Fail, "Default logical guest disk allocation is invalid"),
        (Some(size), Probe::Present(base)) if size < base => report.add("default_disk", true, Fail, "Default logical guest disk is smaller than the base filesystem image"),
        (Some(_), Probe::Present(_)) => report.add("default_disk", true, Pass, "Default logical guest disk can contain the base image; physical allocation is checked separately"),
        _ => report.add("default_disk", true, Unknown, "Default disk compatibility with the base image is not established"),
    }
    let floor = default_bytes.and_then(|size| size.checked_add(GIB));
    match (facts.filesystem, floor) {
        (Probe::Present(space), _) if space.read_only => report.add("state_filesystem", true, Fail, "State filesystem is read-only"),
        (Probe::Present(space), Some(floor)) => report.add("state_filesystem", true,
            if space.available_bytes >= floor { Pass } else { Fail },
            format!("{} bytes available; conservative floor {} bytes (one default logical disk plus 1 GiB). Not a reservation or write test.", space.available_bytes, floor)),
        (Probe::Invalid, _) => report.add("state_filesystem", true, Fail, "State filesystem location is not a directory"),
        (_, None) => report.add("state_filesystem", true, Unknown, "Default disk plus headroom threshold cannot be established"),
        _ => report.add("state_filesystem", true, Unknown, "Available state filesystem bytes could not be measured"),
    }

    match facts.selinux {
        Probe::Present(true) => report.add(
            "selinux",
            true,
            Pass,
            "SELinux reports enforcing; individual policy rules were not audited",
        ),
        Probe::Present(false) => report.add(
            "selinux",
            true,
            Fail,
            "SELinux reports permissive, not enforcing",
        ),
        _ => report.add(
            "selinux",
            true,
            Unknown,
            "SELinux enforcement could not be confirmed",
        ),
    }
    file_check(
        report,
        "bootc",
        false,
        facts.bootc,
        "bootc executable",
        "bootc executable found; upgrade readiness was not tested",
    );
    report.add(
        "artifact_signature",
        false,
        Unknown,
        "Image signatures, boot trust and guest asset integrity are not verified by this preflight",
    );
}

enum LogicalProbe {
    Known(AllocationUsage),
    Invalid,
    Unknown,
}
fn logical_check(report: &mut Report, usage: LogicalProbe, limits: &CapacityConfig) {
    match usage {
        LogicalProbe::Known(usage) => {
            let exceeds = usage.check(limits).is_err();
            let at_limit = usage.cells == limits.max_cells
                || usage.vcpus == limits.max_vcpus
                || usage.memory_mib == limits.max_memory_mib
                || usage.disk_gib == limits.max_disk_gib;
            let (status, conclusion) = if exceeds {
                (Fail, "Logical capacity exceeds configured limits")
            } else if at_limit {
                (
                    Warn,
                    "At a logical allocation limit; new-cell admission may be denied",
                )
            } else {
                (Pass, "Logical reservations are below configured limits")
            };
            report.add("logical_capacity", true, status, format!(
                "{conclusion}; {} of {} GiB reserved. Includes stopped cells; not physical usage or a placement guarantee.",
                usage.disk_gib, limits.max_disk_gib));
        }
        LogicalProbe::Invalid => report.add(
            "logical_capacity",
            true,
            Fail,
            "Persisted logical reservations are invalid or cannot be represented",
        ),
        LogicalProbe::Unknown => report.add(
            "logical_capacity",
            true,
            Unknown,
            "Logical reservations could not be checked within the preflight bound",
        ),
    }
}

async fn collect_host(cfg: std::sync::Arc<Config>) -> Facts {
    // Limit both concurrent blocking probes and their caller-visible wait.
    // The permit stays in the closure even if the HTTP timeout expires.
    let Ok(permit) = HOST_PROBES.try_acquire() else {
        return Facts::unknown();
    };
    let task = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        Facts::probe(&cfg)
    });
    match tokio::time::timeout(PROBE_TIMEOUT, task).await {
        Ok(Ok(facts)) => facts,
        _ => Facts::unknown(),
    }
}

pub(super) async fn get(State(state): State<AppState>) -> impl IntoResponse {
    let mut report = Report::new();
    let mut facts = collect_host(state.cfg.clone()).await;
    if facts.guest_policy == GuestReadiness::Pending {
        facts.guest_policy = guest_assets::verify_for_diagnostics(&state.cfg.runtime).await;
    }
    host_checks(&mut report, facts, state.cfg.placement.default_disk_gib);
    // Never queue a preflight behind a slow state write or maintenance change.
    let usage = match state.store.try_read() {
        Ok(store) if store.cells.len() <= MAX_SCAN_CELLS => {
            match AllocationUsage::from_cells(store.cells.values()) {
                Ok(usage) => LogicalProbe::Known(usage),
                Err(_) => LogicalProbe::Invalid,
            }
        }
        _ => LogicalProbe::Unknown,
    };
    logical_check(&mut report, usage, &state.cfg.capacity);
    if state.persistence_failed.load(Ordering::Acquire) {
        report.add(
            "persistence",
            true,
            Fail,
            "Durable-state failure latched; mutations disabled until operator recovery",
        );
    } else {
        report.add(
            "persistence",
            true,
            Pass,
            "No durable-state failure latched; no test write performed",
        );
    }
    match state.maintenance.try_read() {
        Ok(mode) if mode.enabled() => report.add(
            "maintenance",
            true,
            Fail,
            "Maintenance admission freeze enabled",
        ),
        Ok(_) => report.add(
            "maintenance",
            true,
            Pass,
            "Maintenance admission freeze disabled",
        ),
        Err(_) => report.add(
            "maintenance",
            true,
            Unknown,
            "Maintenance status temporarily unavailable",
        ),
    }
    ([(header::CACHE_CONTROL, "no-store")], Json(report.finish()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{api::build_router, audit::AuditLog};
    use axum::{
        body::Body,
        http::{Request, StatusCode},
        Router,
    };
    use ironcell_core::{auth::hash_token, RuntimeConfig};
    use std::{
        os::unix::fs::{symlink, PermissionsExt},
        sync::Arc,
        time::Instant,
    };
    use tokio::sync::RwLock;
    use tower::ServiceExt;

    struct TestDir(PathBuf);
    impl TestDir {
        fn new() -> Self {
            let path = std::env::temp_dir()
                .join(format!("ironcell-diagnostic-test-{}", uuid::Uuid::new_v4()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn healthy_facts() -> Facts {
        Facts {
            kvm: Probe::Present(()),
            vmm: Probe::Present(1),
            kernel: Probe::Present(GIB),
            rootfs: Probe::Present(2 * GIB),
            guest_policy: GuestReadiness::Verified,
            firmware: Probe::Missing,
            nft: Probe::Present(()),
            qemu: Probe::Missing,
            filesystem: Probe::Present(FsSpace {
                available_bytes: 9 * GIB,
                read_only: false,
            }),
            selinux: Probe::Present(true),
            bootc: Probe::Missing,
        }
    }
    fn check<'a>(diagnostics: &'a NodeDiagnostics, id: &str) -> &'a DiagnosticCheck {
        diagnostics
            .checks
            .iter()
            .find(|check| check.id == id)
            .unwrap()
    }
    fn host_report(facts: Facts, disk: u64) -> NodeDiagnostics {
        let mut report = Report::new();
        host_checks(&mut report, facts, disk);
        report.finish()
    }

    #[test]
    fn exact_headroom_and_advisory_missing_checks_are_not_false_failures() {
        let report = host_report(healthy_facts(), 8);
        assert!(report.ready_for_workloads);
        assert_eq!(check(&report, "state_filesystem").status, Pass);
        assert_eq!(check(&report, "firmware").status, Warn);
        assert_eq!(check(&report, "bootc").status, Warn);
        assert_eq!(check(&report, "artifact_signature").status, Unknown);
        let wire = serde_json::to_value(report).unwrap();
        assert_eq!(wire["ready_for_workloads"], true);
        assert!(wire["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["status"] == "unknown"));
    }

    #[test]
    fn required_unavailable_and_inconclusive_checks_gate_readiness() {
        let mut facts = healthy_facts();
        facts.kvm = Probe::Missing;
        facts.nft = Probe::Unknown;
        facts.qemu = Probe::Present(());
        facts.rootfs = Probe::Present(9 * GIB);
        facts.selinux = Probe::Present(false);
        facts.filesystem = Probe::Present(FsSpace {
            available_bytes: 9 * GIB - 1,
            read_only: false,
        });
        let report = host_report(facts, 8);
        assert!(!report.ready_for_workloads);
        for id in [
            "kvm",
            "qemu_absence",
            "default_disk",
            "selinux",
            "state_filesystem",
        ] {
            assert_eq!(check(&report, id).status, Fail, "{id}");
        }
        assert_eq!(check(&report, "nftables").status, Unknown);
        let report = host_report(Facts::unknown(), 8);
        assert!(!report.ready_for_workloads);
        assert_eq!(check(&report, "qemu_absence").status, Unknown);
        assert_eq!(check(&report, "state_filesystem").status, Unknown);
        assert_eq!(check(&report, "selinux").status, Unknown);
        let mut facts = healthy_facts();
        facts.filesystem = Probe::Present(FsSpace {
            available_bytes: u64::MAX,
            read_only: true,
        });
        let report = host_report(facts, 8);
        assert_eq!(check(&report, "state_filesystem").status, Fail);
        let report = host_report(healthy_facts(), u64::MAX);
        assert_eq!(check(&report, "default_disk").status, Fail);
        assert_eq!(check(&report, "state_filesystem").status, Unknown);
    }

    #[test]
    fn guest_integrity_is_a_required_readiness_check() {
        for (policy, expected) in [(GuestReadiness::Pending, Unknown), (GuestReadiness::Invalid, Fail)] {
            let mut facts = healthy_facts();
            facts.guest_policy = policy;
            let report = host_report(facts, 8);
            assert!(!report.ready_for_workloads);
            assert_eq!(check(&report, "guest_asset_policy").status, expected);
        }
    }

    #[test]
    fn path_file_filesystem_and_selinux_fixtures_do_not_require_host_tools() {
        let dir = TestDir::new();
        let nft = dir.0.join("nft");
        fs::write(&nft, b"not executed").unwrap();
        fs::set_permissions(&nft, fs::Permissions::from_mode(0o600)).unwrap();
        let path = PathScan::new(Some(dir.0.clone().into_os_string()));
        assert_eq!(path.executable("nft"), Probe::Invalid);
        fs::set_permissions(&nft, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(path.executable("nft"), Probe::Present(()));
        assert_eq!(path.qemu_presence(), Probe::Missing);
        symlink(dir.0.join("unavailable-target"), dir.0.join("qemu-img")).unwrap();
        assert_eq!(path.qemu_presence(), Probe::Present(()));
        assert_eq!(PathScan::new(None).qemu_presence(), Probe::Unknown);
        assert_eq!(
            PathScan::new(Some("relative-dir".into())).qemu_presence(),
            Probe::Unknown
        );
        let paths = std::env::join_paths(
            (0..MAX_PATH_ENTRIES + 1).map(|i| dir.0.join(format!("nonexistent-{i}"))),
        )
        .unwrap();
        let bounded = PathScan::new(Some(paths));
        assert_eq!(bounded.dirs.len(), MAX_PATH_ENTRIES);
        assert!(!bounded.complete);
        assert_eq!(bounded.qemu_presence(), Probe::Unknown);

        let empty = dir.0.join("empty");
        fs::write(&empty, b"").unwrap();
        assert_eq!(file_probe(&empty, false), Probe::Invalid);
        assert_eq!(file_probe(&dir.0, false), Probe::Invalid);
        assert_eq!(file_probe(&dir.0.join("missing"), false), Probe::Missing);
        assert_eq!(kvm_probe(&nft), Probe::Invalid); // no ioctl on a regular file
        assert!(matches!(filesystem_probe(&dir.0), Probe::Present(_)));
        assert_eq!(filesystem_probe(&empty), Probe::Invalid);
        let enforce = dir.0.join("enforce");
        for (contents, expected) in [
            (b"1".as_slice(), Probe::Present(true)),
            (b"0\n".as_slice(), Probe::Present(false)),
            (b"invalid".as_slice(), Probe::Unknown),
            (b"1                 ".as_slice(), Probe::Unknown),
        ] {
            fs::write(&enforce, contents).unwrap();
            assert_eq!(selinux_probe(&enforce), expected);
        }
        assert_eq!(selinux_probe(&dir.0.join("missing")), Probe::Unknown);
    }

    #[test]
    fn logical_capacity_is_not_physical_and_overflow_is_fail_closed() {
        let limits = CapacityConfig::default();
        for (usage, desired) in [
            (LogicalProbe::Known(AllocationUsage::default()), Pass),
            (
                LogicalProbe::Known(AllocationUsage {
                    disk_gib: limits.max_disk_gib,
                    ..Default::default()
                }),
                Warn,
            ),
            (
                LogicalProbe::Known(AllocationUsage {
                    disk_gib: limits.max_disk_gib + 1,
                    ..Default::default()
                }),
                Fail,
            ),
            (LogicalProbe::Invalid, Fail),
            (LogicalProbe::Unknown, Unknown),
        ] {
            let mut report = Report::new();
            logical_check(&mut report, usage, &limits);
            let result = report.finish();
            let check = check(&result, "logical_capacity");
            assert_eq!(check.status, desired);
            assert_eq!(result.ready_for_workloads, desired == Pass);
            if matches!(desired, Pass | Warn) {
                assert!(check.summary.contains("not physical"));
            }
        }
    }

    fn fixture(dir: &TestDir) -> AppState {
        let cfg = Config {
            state_dir: dir.0.join("private-state-location"),
            audit_log_path: dir.0.join("audit.jsonl"),
            runtime: RuntimeConfig {
                cloud_hypervisor_bin: dir.0.join("private-vmm-location"),
                guest_kernel: dir.0.join("private-kernel-location"),
                guest_rootfs: dir.0.join("private-rootfs-location"),
                firmware_path: dir.0.join("private-firmware-location"),
                ..Default::default()
            },
            ..Default::default()
        };
        AppState {
            audit: Arc::new(AuditLog::new(cfg.audit_log_path.clone())),
            cfg: Arc::new(cfg),
            started_at: Instant::now(),
            tls_fingerprint: Default::default(),
            token_hash: Arc::new(RwLock::new(hash_token("private-admin-credential"))),
            credentials: Default::default(),
            maintenance: Default::default(),
            store: Default::default(),
            rate_limiter: Default::default(),
            request_metrics: Default::default(),
            mutation_lock: Default::default(),
            persistence_failed: Default::default(),
        }
    }
    async fn call(
        app: Router,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: &str,
    ) -> axum::response::Response {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        app.oneshot(builder.body(Body::from(body.to_owned())).unwrap())
            .await
            .unwrap()
    }
    async fn data(response: axum::response::Response) -> Vec<u8> {
        axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap()
            .to_vec()
    }

    #[tokio::test]
    async fn actual_router_fails_missing_or_corrupt_manifest_with_present_guest_files() {
        let dir = TestDir::new();
        let mut state = fixture(&dir);
        let guest = dir.0.join("guest-assets-private-location");
        fs::create_dir(&guest).unwrap();
        fs::write(guest.join("vmlinux"), b"kernel").unwrap();
        fs::write(guest.join("rootfs.ext4"), b"rootfs").unwrap();
        fs::write(guest.join("GUEST-BUILD.txt"), b"unsupported").unwrap();
        fs::write(guest.join("GUEST-RPMS.txt"), b"podman").unwrap();
        let mut config = (*state.cfg).clone();
        config.runtime.guest_kernel = guest.join("vmlinux");
        config.runtime.guest_rootfs = guest.join("rootfs.ext4");
        state.cfg = Arc::new(config);
        let app = build_router(state, true);
        for malformed in [false, true] {
            if malformed {
                fs::write(guest.join("SHA256SUMS.txt"), b"corrupt-manifest-private-content").unwrap();
            }
            let response = call(app.clone(), "GET", "/v1/diagnostics", Some("private-admin-credential"), "").await;
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = data(response).await;
            let text = std::str::from_utf8(&bytes).unwrap();
            assert!(!text.contains("guest-assets-private-location"));
            assert!(!text.contains("corrupt-manifest-private-content"));
            let report: NodeDiagnostics = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(check(&report, "guest_kernel").status, Pass);
            assert_eq!(check(&report, "guest_rootfs").status, Pass);
            assert_eq!(check(&report, "guest_asset_policy").status, Fail);
            assert!(!report.ready_for_workloads);
        }
    }

    #[tokio::test]
    async fn actual_router_viewer_access_is_read_only_redacted_and_handles_frozen_state() {
        let dir = TestDir::new();
        let state = fixture(&dir);
        let app = build_router(state.clone(), true);
        assert_eq!(
            call(
                app.clone(),
                "GET",
                "/v1/diagnostics?token=private-query-secret",
                None,
                ""
            )
            .await
            .status(),
            StatusCode::UNAUTHORIZED
        );
        let audit = fs::read_to_string(&state.cfg.audit_log_path).unwrap();
        assert!(audit.contains("/v1/diagnostics"));
        assert!(!audit.contains("private-query-secret"));
        let issued = call(
            app.clone(),
            "POST",
            "/v1/auth/credentials",
            Some("private-admin-credential"),
            r#"{"label":"diagnostics-reader","role":"viewer","ttl_seconds":3600}"#,
        )
        .await;
        assert_eq!(issued.status(), StatusCode::CREATED);
        let value: serde_json::Value = serde_json::from_slice(&data(issued).await).unwrap();
        let viewer = value["token"].as_str().unwrap();
        let response = call(app.clone(), "GET", "/v1/diagnostics", Some(viewer), "").await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let bytes = data(response).await;
        let text = std::str::from_utf8(&bytes).unwrap();
        for secret in [
            viewer,
            "private-admin-credential",
            "private-state-location",
            "private-vmm-location",
            "private-kernel-location",
            "private-rootfs-location",
            "private-firmware-location",
        ] {
            assert!(!text.contains(secret), "diagnostics leaked fixture secret");
        }
        let report: NodeDiagnostics = serde_json::from_slice(&bytes).unwrap();
        assert!(!report.ready_for_workloads); // configured VMM and assets are missing
        assert_eq!(check(&report, "cloud_hypervisor").status, Fail);
        assert_eq!(check(&report, "guest_asset_policy").status, Fail);
        assert_eq!(check(&report, "persistence").status, Pass);
        assert_eq!(check(&report, "maintenance").status, Pass);
        assert!(state.store.read().await.cells.is_empty());
        assert!(
            !call(app.clone(), "POST", "/v1/diagnostics", Some(viewer), "{}")
                .await
                .status()
                .is_success()
        );
        assert_eq!(
            call(
                app.clone(),
                "POST",
                "/v1/maintenance",
                Some("private-admin-credential"),
                r#"{"enabled":true}"#
            )
            .await
            .status(),
            StatusCode::OK
        );
        state.persistence_failed.store(true, Ordering::Release);
        let report: NodeDiagnostics = serde_json::from_slice(
            &data(call(app, "GET", "/v1/diagnostics", Some(viewer), "").await).await,
        )
        .unwrap();
        assert!(!report.ready_for_workloads);
        assert_eq!(check(&report, "persistence").status, Fail);
        assert_eq!(check(&report, "maintenance").status, Fail);
        assert!(
            !state.cfg.state_dir.join("state.json").exists(),
            "diagnostics must not write workload state"
        );
    }
}

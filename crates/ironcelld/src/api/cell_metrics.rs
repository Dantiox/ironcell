// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded on-demand host accounting for registered VMM processes.
//! Not guest memory or application utilization. No process identity leaves
//! this module's response except the already viewer-visible logical name.
use super::{AppState, json_err, meta_of};
use axum::{
    Json,
    extract::{Request, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use ironcell_core::{
    CellState, ProcessIdentity,
    metrics::{CellVmmMetrics, VmmProcessMetrics},
};
use std::{
    fs::{File, OpenOptions},
    io::Read,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::OpenOptionsExt,
    },
    path::Path,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, SyncSender},
    },
    time::Duration,
};
use tokio::sync::oneshot;

const MAX_CELLS: usize = 256;
const STAT_MAX: usize = 4096;
const TIMEOUT: Duration = Duration::from_millis(250);
static BUSY: AtomicBool = AtomicBool::new(false);
static SAMPLER: OnceLock<Option<SyncSender<SampleRequest>>> = OnceLock::new();

#[derive(Clone, Debug)]
struct Candidate {
    name: String,
    state: CellState,
    created_at: chrono::DateTime<chrono::Utc>,
    pid: Option<u32>,
    identity: Option<ProcessIdentity>,
}
impl Candidate {
    fn matches(&self, cell: &ironcell_core::CellInfo) -> bool {
        self.name == cell.name
            && self.state == cell.state
            && self.created_at == cell.created_at
            && self.pid == cell.pid
            && self.identity == cell.process_identity
    }
    fn eligible(&self) -> Option<(u32, &ProcessIdentity)> {
        let pid = self.pid?;
        let identity = self.identity.as_ref()?;
        (self.state == CellState::Running
            && pid > 1
            && pid <= i32::MAX as u32
            && identity.start_ticks > 0)
            .then_some((pid, identity))
    }
}
struct Slot;
impl Drop for Slot {
    fn drop(&mut self) {
        BUSY.store(false, Ordering::Release);
    }
}
struct SampleRequest {
    candidates: Vec<Candidate>,
    reply: oneshot::Sender<Vec<Option<VmmProcessMetrics>>>,
    slot: Slot,
}
fn sampler() -> Option<&'static SyncSender<SampleRequest>> {
    SAMPLER
        .get_or_init(|| {
            let (sender, receiver) = mpsc::sync_channel::<SampleRequest>(1);
            std::thread::Builder::new()
                .name("ironcell-cell-metrics".into())
                .spawn(move || {
                    while let Ok(request) = receiver.recv() {
                        let SampleRequest {
                            candidates,
                            reply,
                            slot,
                        } = request;
                        let values = sample_from(Path::new("/proc"), &candidates);
                        drop(slot);
                        let _ = reply.send(values);
                    }
                })
                .ok()?;
            Some(sender)
        })
        .as_ref()
}
async fn sample(candidates: &[Candidate]) -> Option<Vec<Option<VmmProcessMetrics>>> {
    if candidates
        .iter()
        .all(|candidate| candidate.eligible().is_none())
    {
        return Some(vec![None; candidates.len()]);
    }
    if BUSY
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return None;
    }
    let slot = Slot;
    let sender = sampler()?;
    let (reply, result) = oneshot::channel();
    sender
        .try_send(SampleRequest {
            candidates: candidates.to_vec(),
            reply,
            slot,
        })
        .ok()?;
    // The slot belongs to the actual worker, not this caller. A timed-out
    // request cannot cause another blocking thread or an unbounded queue.
    tokio::time::timeout(TIMEOUT, result).await.ok()?.ok()
}

fn read_file(file: File, max: usize) -> Option<Vec<u8>> {
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(u64::try_from(max).ok()?.checked_add(1)?)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() <= max && !bytes.is_empty()).then_some(bytes)
}
fn boot_id(root: &Path) -> Option<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root.join("sys/kernel/random/boot_id"))
        .ok()?;
    let bytes = read_file(file, 64)?;
    let id = std::str::from_utf8(&bytes).ok()?.strip_suffix('\n')?;
    let uuid = uuid::Uuid::parse_str(id).ok()?;
    (uuid.hyphenated().to_string() == id).then(|| id.to_owned())
}
fn open_proc_dir(root: &Path, pid: u32) -> Option<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root.join(pid.to_string()))
        .ok()
}
fn read_stat(dir: &File) -> Option<Vec<u8>> {
    // SAFETY: dir is an owned open directory and the fixed relative path
    // is NUL terminated. A successful descriptor is owned by this File.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c"stat".as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return None;
    }
    read_file(unsafe { File::from_raw_fd(fd) }, STAT_MAX)
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stat {
    start_ticks: u64,
    cpu_ticks: u64,
    rss_pages: u64,
}
fn number(raw: &[u8]) -> Option<u64> {
    if raw.is_empty() || !raw.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(raw).ok()?.parse().ok()
}
fn parse_stat(raw: &[u8], pid: u32) -> Option<Stat> {
    // comm may contain arbitrary non-UTF8 bytes, whitespace and ')'. Its
    // final closing parenthesis delimits field 3. Neither comm nor any
    // other fields are ever retained, logged or returned.
    let prefix = format!("{pid} (");
    if !raw.starts_with(prefix.as_bytes()) || raw.len() > STAT_MAX {
        return None;
    }
    let end = raw.iter().rposition(|b| *b == b')')?;
    if end < prefix.len() || raw.get(end + 1) != Some(&b' ') {
        return None;
    }
    let fields: Vec<&[u8]> = raw[end + 2..]
        .split(|b| b.is_ascii_whitespace())
        .filter(|field| !field.is_empty())
        .take(22)
        .collect();
    if fields.len() != 22 || !matches!(fields[0], b"R" | b"S" | b"D" | b"T" | b"t" | b"I" | b"P") {
        return None;
    }
    // utime=14, stime=15 (not cumulative child time), starttime=22,
    // rss=24 (resident host pages, may legitimately be zero).
    let cpu_ticks = number(fields[11])?.checked_add(number(fields[12])?)?;
    let start_ticks = number(fields[19])?;
    let rss_pages = number(fields[21])?;
    (start_ticks > 0).then_some(Stat {
        start_ticks,
        cpu_ticks,
        rss_pages,
    })
}
fn measure(
    root: &Path,
    candidate: &Candidate,
    current_boot: &str,
    page_size: u64,
    ticks_per_second: u64,
) -> Option<VmmProcessMetrics> {
    let (pid, identity) = candidate.eligible()?;
    if current_boot != identity.boot_id || page_size == 0 || ticks_per_second == 0 {
        return None;
    }
    // The proc directory is pinned across both observations. Verify both
    // stat identities, rejecting an exit/reuse or malformed sample.
    let dir = open_proc_dir(root, pid)?;
    let first = parse_stat(&read_stat(&dir)?, pid)?;
    let second = parse_stat(&read_stat(&dir)?, pid)?;
    verified_values(
        &first,
        &second,
        identity.start_ticks,
        page_size,
        ticks_per_second,
    )
}
fn verified_values(
    first: &Stat,
    second: &Stat,
    start_ticks: u64,
    page_size: u64,
    ticks_per_second: u64,
) -> Option<VmmProcessMetrics> {
    if page_size == 0
        || ticks_per_second == 0
        || start_ticks == 0
        || first.start_ticks != start_ticks
        || second.start_ticks != start_ticks
        || second.cpu_ticks < first.cpu_ticks
    {
        return None;
    }
    Some(VmmProcessMetrics {
        rss_bytes: second.rss_pages.checked_mul(page_size)?,
        cpu_time_ms: u64::try_from(
            u128::from(second.cpu_ticks) * 1000 / u128::from(ticks_per_second),
        )
        .ok()?,
    })
}
fn sample_from(root: &Path, candidates: &[Candidate]) -> Vec<Option<VmmProcessMetrics>> {
    fn units(key: libc::c_int) -> Option<u64> {
        // SAFETY: fixed sysconf selector, no pointers or state changes.
        u64::try_from(unsafe { libc::sysconf(key) })
            .ok()
            .filter(|v| *v > 0)
    }
    let unknown = || vec![None; candidates.len()];
    let (Some(boot), Some(page_size), Some(ticks)) = (
        boot_id(root),
        units(libc::_SC_PAGESIZE),
        units(libc::_SC_CLK_TCK),
    ) else {
        return unknown();
    };
    let values = candidates
        .iter()
        .map(|candidate| measure(root, candidate, &boot, page_size, ticks))
        .collect();
    if boot_id(root).as_deref() != Some(boot.as_str()) {
        return unknown();
    }
    values
}

pub(super) async fn get(State(state): State<AppState>, req: Request) -> Response {
    let candidates = {
        let guard = state.store.read().await;
        if guard.cells.len() > MAX_CELLS
            || guard.cells.iter().any(|(name, cell)| {
                name != &cell.name || ironcell_core::validate_cell_name(name).is_err()
            })
        {
            return json_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "cell metrics unavailable; inventory exceeds the observation bound or is invalid",
                &meta_of(req.extensions()).request_id,
            );
        }
        guard
            .cells
            .values()
            .map(|cell| Candidate {
                name: cell.name.clone(),
                state: cell.state,
                created_at: cell.created_at,
                pid: cell.pid,
                identity: cell.process_identity.clone(),
            })
            .collect::<Vec<_>>()
    };
    let observed = sample(&candidates)
        .await
        .filter(|values| values.len() == candidates.len())
        .unwrap_or_else(|| vec![None; candidates.len()]);
    let rows = {
        // Do not attach stale measurements to a replaced/stopped/restarted
        // cell. Inventory and proc reads are never held in one lock.
        let guard = state.store.read().await;
        candidates
            .into_iter()
            .zip(observed)
            .map(|(candidate, vmm)| CellVmmMetrics {
                vmm: vmm.filter(|_| {
                    guard
                        .cells
                        .get(&candidate.name)
                        .is_some_and(|cell| candidate.matches(cell))
                }),
                name: candidate.name,
            })
            .collect::<Vec<_>>()
    };
    ([(header::CACHE_CONTROL, "no-store")], Json(rows)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf};
    const BOOT: &str = "11111111-2222-4333-8444-555555555555";
    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            let path = std::env::temp_dir()
                .join(format!("ironcell-vmm-metric-test-{}", uuid::Uuid::new_v4()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn stat(pid: u32, state: &str, utime: &str, stime: &str, start: &str, rss: &str) -> Vec<u8> {
        let mut fields = vec!["0"; 22];
        fields[0] = state;
        fields[11] = utime;
        fields[12] = stime;
        fields[19] = start;
        fields[21] = rss;
        let mut bytes = format!("{pid} (a name ) with \n").into_bytes();
        bytes.extend_from_slice(b"\xff)");
        bytes.extend_from_slice(format!(" {} 999\n", fields.join(" ")).as_bytes());
        bytes
    }
    fn candidate(state: CellState) -> Candidate {
        Candidate {
            name: "fixture-cell".into(),
            state,
            created_at: chrono::Utc::now(),
            pid: Some(1234),
            identity: Some(ProcessIdentity {
                boot_id: BOOT.into(),
                start_ticks: 99,
            }),
        }
    }
    #[test]
    fn exact_proc_stat_fields_ignore_untrusted_comm_and_children() {
        let raw = stat(1234, "S", "50", "25", "99", "17");
        assert_eq!(
            parse_stat(&raw, 1234),
            Some(Stat {
                start_ticks: 99,
                cpu_ticks: 75,
                rss_pages: 17
            })
        );
        for raw in [
            stat(1234, "Z", "0", "0", "99", "2"),
            stat(1234, "X", "0", "0", "99", "2"),
            stat(1234, "R", "18446744073709551615", "1", "99", "2"),
            stat(1234, "S", "0", "0", "99", "-1"),
            stat(1234, "S", "0", "0", "0", "2"),
            stat(1235, "S", "0", "0", "99", "2"),
            b"1234 bad".to_vec(),
        ] {
            assert!(parse_stat(&raw, 1234).is_none());
        }
        let zero = stat(1234, "R", "0", "0", "99", "0");
        assert_eq!(
            parse_stat(&zero, 1234),
            Some(Stat {
                start_ticks: 99,
                cpu_ticks: 0,
                rss_pages: 0
            })
        );
    }
    #[test]
    fn identity_change_cpu_regression_and_overflow_never_return_values() {
        let first = Stat {
            start_ticks: 99,
            cpu_ticks: 50,
            rss_pages: 1,
        };
        let second = Stat {
            start_ticks: 99,
            cpu_ticks: 75,
            rss_pages: 17,
        };
        assert_eq!(
            verified_values(&first, &second, 99, 4096, 100),
            Some(VmmProcessMetrics {
                rss_bytes: 17 * 4096,
                cpu_time_ms: 750
            })
        );
        assert!(verified_values(&first, &second, 100, 4096, 100).is_none());
        assert!(verified_values(&second, &first, 99, 4096, 100).is_none());
        assert!(
            verified_values(
                &first,
                &Stat {
                    start_ticks: 100,
                    ..second
                },
                99,
                4096,
                100
            )
            .is_none()
        );
        assert!(
            verified_values(
                &first,
                &Stat {
                    rss_pages: u64::MAX,
                    ..second
                },
                99,
                4096,
                100
            )
            .is_none()
        );
        assert!(
            verified_values(
                &first,
                &Stat {
                    cpu_ticks: u64::MAX,
                    ..second
                },
                99,
                4096,
                1
            )
            .is_none()
        );
        assert!(verified_values(&first, &second, 99, 4096, 0).is_none());
    }
    #[test]
    fn bounded_synthetic_proc_no_live_host_probe_or_symlink_following() {
        let dir = Scratch::new();
        let root = &dir.0;
        fs::create_dir_all(root.join("sys/kernel/random")).unwrap();
        fs::write(root.join("sys/kernel/random/boot_id"), format!("{BOOT}\n")).unwrap();
        fs::create_dir(root.join("1234")).unwrap();
        let file = root.join("1234/stat");
        fs::write(&file, stat(1234, "S", "50", "25", "99", "17")).unwrap();
        let running = candidate(CellState::Running);
        assert_eq!(
            measure(root, &running, BOOT, 4096, 100),
            Some(VmmProcessMetrics {
                rss_bytes: 17 * 4096,
                cpu_time_ms: 750
            })
        );
        for state in [CellState::Stopped, CellState::Starting, CellState::Degraded, CellState::RecoveryRequired] {
            assert!(measure(root, &candidate(state), BOOT, 4096, 100).is_none());
        }
        assert!(measure(root, &running, "other", 4096, 100).is_none());
        fs::write(&file, stat(1234, "S", "50", "25", "98", "17")).unwrap();
        assert!(measure(root, &running, BOOT, 4096, 100).is_none());
        fs::write(&file, vec![b'a'; STAT_MAX + 1]).unwrap();
        assert!(measure(root, &running, BOOT, 4096, 100).is_none());
        fs::remove_file(&file).unwrap();
        fs::write(root.join("other"), stat(1234, "S", "50", "25", "99", "17")).unwrap();
        std::os::unix::fs::symlink(root.join("other"), &file).unwrap();
        assert!(measure(root, &running, BOOT, 4096, 100).is_none());
        assert_eq!(sample_from(root, &[running]), vec![None]);
        assert_eq!(boot_id(root).as_deref(), Some(BOOT));
        fs::write(root.join("sys/kernel/random/boot_id"), "not-a-uuid\n").unwrap();
        assert!(boot_id(root).is_none());
    }
}

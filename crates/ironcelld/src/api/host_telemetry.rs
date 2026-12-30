// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded, numeric-only Linux host telemetry. No subprocesses, host path
//! strings, per-process information or per-cell usage claims in the response.
use ironcell_core::metrics::HostTelemetry;
use std::{
    fs::OpenOptions,
    io::Read,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, SyncSender},
        OnceLock,
    },
    time::Duration,
};
use tokio::sync::oneshot;

const LOADAVG_MAX_BYTES: usize = 256;
const MEMINFO_MAX_BYTES: usize = 16 * 1024;
const PROBE_TIMEOUT: Duration = Duration::from_millis(250);

// One sampler and at most one in-flight request per daemon. A slow or
// unreachable state filesystem must not tie up API workers, queue unlimited
// probes, or block Tokio runtime shutdown. The dedicated OS thread is detached.
static BUSY: AtomicBool = AtomicBool::new(false);
static SAMPLER: OnceLock<Option<SyncSender<SampleRequest>>> = OnceLock::new();

struct Slot;
impl Drop for Slot {
    fn drop(&mut self) {
        BUSY.store(false, Ordering::Release);
    }
}
struct SampleRequest {
    state_dir: PathBuf,
    reply: oneshot::Sender<HostTelemetry>,
    slot: Slot,
}

fn sampler() -> Option<&'static SyncSender<SampleRequest>> {
    SAMPLER
        .get_or_init(|| {
            let (sender, receiver) = mpsc::sync_channel::<SampleRequest>(1);
            std::thread::Builder::new()
                .name("ironcell-host-telemetry".into())
                .spawn(move || {
                    while let Ok(request) = receiver.recv() {
                        let SampleRequest {
                            state_dir,
                            reply,
                            slot,
                        } = request;
                        let result = probe_from(
                            Path::new("/proc/loadavg"),
                            Path::new("/proc/meminfo"),
                            &state_dir,
                        );
                        drop(slot);
                        let _ = reply.send(result);
                    }
                })
                .ok()?;
            Some(sender)
        })
        .as_ref()
}

pub(super) async fn sample(state_dir: &Path) -> HostTelemetry {
    if BUSY
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return HostTelemetry::default();
    }
    let slot = Slot;
    let Some(sender) = sampler() else {
        return HostTelemetry::default();
    };
    let (reply, result) = oneshot::channel();
    if sender
        .try_send(SampleRequest {
            state_dir: state_dir.to_path_buf(),
            reply,
            slot,
        })
        .is_err()
    {
        // Dropping the failed request releases the slot.
        return HostTelemetry::default();
    }
    match tokio::time::timeout(PROBE_TIMEOUT, result).await {
        Ok(Ok(sample)) => sample,
        _ => HostTelemetry::default(),
    }
}

/// Read fixed procfs files through a bounded buffer. Reject symlinks,
/// unexpected file kinds, oversized/truncated input, bad UTF-8 and IO errors.
fn read_bounded(path: &Path, max_bytes: usize) -> Option<String> {
    if max_bytes == 0 || max_bytes > MEMINFO_MAX_BYTES {
        return None;
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut buffer = [0u8; MEMINFO_MAX_BYTES + 1];
    let mut len = 0usize;
    loop {
        // One extra byte detects an oversized file instead of accepting a
        // valid-looking prefix of truncated input.
        let n = file.read(&mut buffer[len..=max_bytes]).ok()?;
        if n == 0 {
            break;
        }
        len += n;
        if len > max_bytes {
            return None;
        }
    }
    std::str::from_utf8(&buffer[..len]).ok().map(str::to_owned)
}

fn parse_loadavg(text: &str) -> [Option<f64>; 3] {
    let parse = |value: &str| {
        // /proc/loadavg uses ordinary unsigned decimal notation. Reject
        // non-finite, negative, exponent and arbitrary nonnumeric inputs.
        if !value.bytes().any(|b| b.is_ascii_digit())
            || !value.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            || value.bytes().filter(|b| *b == b'.').count() > 1
        {
            return None;
        }
        let number = value.parse::<f64>().ok()?;
        (number.is_finite() && !number.is_sign_negative()).then_some(number)
    };
    let mut values = text.split_ascii_whitespace();
    // Only the first three averages are used. Process counts and last PID
    // are intentionally ignored and never enter the response.
    [
        values.next().and_then(parse),
        values.next().and_then(parse),
        values.next().and_then(parse),
    ]
}

fn parse_kib(rest: &str) -> Option<u64> {
    let mut parts = rest.split_ascii_whitespace();
    let raw = parts.next()?;
    if raw.is_empty()
        || !raw.bytes().all(|b| b.is_ascii_digit())
        || parts.next()? != "kB"
        || parts.next().is_some()
    {
        return None;
    }
    // Linux meminfo's kB unit is 1024 bytes.
    raw.parse::<u64>().ok()?.checked_mul(1024)
}

fn parse_meminfo(text: &str) -> Option<(u64, u64)> {
    let mut total = None;
    let mut available = None;
    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let field = match key {
            "MemTotal" => &mut total,
            "MemAvailable" => &mut available,
            _ => continue,
        };
        // Relevant keys must occur once, and only valid paired measurements
        // are published. Never substitute MemFree for missing MemAvailable.
        if field.is_some() {
            return None;
        }
        *field = Some(parse_kib(rest)?);
    }
    let (total, available) = (total?, available?);
    (total > 0 && available <= total).then_some((total, available))
}

fn filesystem_bytes(
    fragment_size: u128,
    blocks: u128,
    available_blocks: u128,
) -> Option<(u64, u64)> {
    if fragment_size == 0 || available_blocks > blocks {
        return None;
    }
    let total = u64::try_from(fragment_size.checked_mul(blocks)?).ok()?;
    let available = u64::try_from(fragment_size.checked_mul(available_blocks)?).ok()?;
    Some((total, available))
}

/// statvfs counts fragment-sized blocks. f_bavail excludes blocks reserved
/// from ordinary allocation (unlike f_bfree), and may be zero on a full disk.
fn probe_filesystem(path: &Path) -> Option<(u64, u64)> {
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    if !directory.metadata().ok()?.is_dir() {
        return None;
    }
    let mut raw = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: fd is an open directory; fstatvfs writes the pointed-to
    // statvfs on success. Never read uninitialized values after failure.
    if unsafe { libc::fstatvfs(directory.as_raw_fd(), raw.as_mut_ptr()) } != 0 {
        return None;
    }
    let raw = unsafe { raw.assume_init() };
    filesystem_bytes(
        raw.f_frsize as u128,
        raw.f_blocks as u128,
        raw.f_bavail as u128,
    )
}

fn probe_from(loadavg: &Path, meminfo: &Path, state_dir: &Path) -> HostTelemetry {
    let load = read_bounded(loadavg, LOADAVG_MAX_BYTES)
        .as_deref()
        .map(parse_loadavg)
        .unwrap_or_default();
    let memory = read_bounded(meminfo, MEMINFO_MAX_BYTES)
        .as_deref()
        .and_then(parse_meminfo);
    let fs = probe_filesystem(state_dir);
    HostTelemetry {
        load_1m: load[0],
        load_5m: load[1],
        load_15m: load[2],
        memory_total_bytes: memory.map(|(total, _)| total),
        memory_available_bytes: memory.map(|(_, available)| available),
        state_filesystem_total_bytes: fs.map(|(total, _)| total),
        state_filesystem_available_bytes: fs.map(|(_, available)| available),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::{ffi::OsStrExt, fs::symlink},
    };

    struct TestDir(PathBuf);
    impl TestDir {
        fn new() -> Self {
            let path = std::env::temp_dir()
                .join(format!("ironcell-host-telemetry-{}", uuid::Uuid::new_v4()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn load_averages_parse_numeric_fields_only_and_preserve_measured_zero() {
        assert_eq!(
            parse_loadavg("0.00 1.25 14.37 5/1234 99999\n"),
            [Some(0.0), Some(1.25), Some(14.37)]
        );
        assert_eq!(
            parse_loadavg("NaN -1 1e5 arbitrary-private-data"),
            [None, None, None]
        );
        assert_eq!(parse_loadavg("1.2.3 +4 Inf"), [None, None, None]);
        assert_eq!(parse_loadavg("0.25"), [Some(0.25), None, None]);
        assert_eq!(parse_loadavg(""), [None, None, None]);
    }

    #[test]
    fn meminfo_requires_consistent_paired_kernel_values_and_checked_units() {
        assert_eq!(
            parse_meminfo("MemTotal: 1048576 kB\nMemFree: 1 kB\nMemAvailable: 524288 kB\n"),
            Some((1073741824, 536870912))
        );
        assert_eq!(
            parse_meminfo("MemTotal: 1024 kB\nMemAvailable: 0 kB\n"),
            Some((1048576, 0))
        );
        for invalid in [
            "MemTotal: 1024 kB\nMemFree: 512 kB\n",
            "MemAvailable: 512 kB\n",
            "MemTotal: 1 kB\nMemAvailable: 2 kB\n",
            "MemTotal: 0 kB\nMemAvailable: 0 kB\n",
            "MemTotal: 1024 MB\nMemAvailable: 512 kB\n",
            "MemTotal: 1024 kB\nMemTotal: 2048 kB\nMemAvailable: 512 kB\n",
            "MemTotal: 1024 kB\nMemAvailable: 512 kB\nMemAvailable: 512 kB\n",
            "MemTotal: 18446744073709551615 kB\nMemAvailable: 512 kB\n",
            "MemTotal: 1024 kB\nMemAvailable: -1 kB\n",
            "MemTotal: 1024 kB extra\nMemAvailable: 512 kB\n",
        ] {
            assert_eq!(parse_meminfo(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn filesystem_fragment_size_and_available_blocks_are_checked() {
        assert_eq!(filesystem_bytes(4096, 1024, 256), Some((4194304, 1048576)));
        assert_eq!(filesystem_bytes(4096, 1024, 0), Some((4194304, 0)));
        assert_eq!(filesystem_bytes(0, 1024, 256), None);
        assert_eq!(filesystem_bytes(4096, 1, 2), None);
        assert_eq!(filesystem_bytes(4096, u128::MAX, 1), None);
        assert_eq!(filesystem_bytes(4096, u128::from(u64::MAX), 1), None);
    }

    #[test]
    fn fixed_reads_reject_oversized_missing_symlink_fifo_and_non_utf8() {
        let dir = TestDir::new();
        let file = dir.0.join("file");
        fs::write(&file, b"abcd").unwrap();
        assert_eq!(read_bounded(&file, 4).as_deref(), Some("abcd"));
        assert_eq!(read_bounded(&file, 3), None);
        assert_eq!(read_bounded(&dir.0, 4), None);
        assert_eq!(read_bounded(&dir.0.join("missing"), 4), None);
        let link = dir.0.join("link");
        symlink(&file, &link).unwrap();
        assert_eq!(read_bounded(&link, 4), None);
        let fifo = dir.0.join("fifo");
        let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert_eq!(read_bounded(&fifo, 4), None);
        fs::write(&file, [0xff]).unwrap();
        assert_eq!(read_bounded(&file, 4), None);
    }

    #[test]
    fn fixture_probes_publish_only_valid_numeric_pairs_and_real_filesystem() {
        let dir = TestDir::new();
        let load = dir.0.join("loadavg");
        let memory = dir.0.join("meminfo");
        fs::write(&load, "0.12 0.34 0.56 1/100 987654321123456789\n").unwrap();
        fs::write(
            &memory,
            "MemTotal: 4096 kB\nMemAvailable: 1024 kB\nOther: 0123 private-data\n",
        )
        .unwrap();
        let measured = probe_from(&load, &memory, &dir.0);
        assert_eq!(
            (measured.load_1m, measured.load_5m, measured.load_15m),
            (Some(0.12), Some(0.34), Some(0.56))
        );
        assert_eq!(
            (measured.memory_total_bytes, measured.memory_available_bytes),
            (Some(4194304), Some(1048576))
        );
        let total = measured.state_filesystem_total_bytes.unwrap();
        let available = measured.state_filesystem_available_bytes.unwrap();
        assert!(available <= total && total > 0);
        let json = serde_json::to_string(&measured).unwrap();
        assert!(!json.contains("private-data"));
        assert!(!json.contains(dir.0.to_str().unwrap()));
        assert!(!json.contains("987654321123456789"));

        // A missing procfs source or inconsistent memory/file system probe
        // does not prevent returning the other measurements.
        fs::remove_file(load.clone()).unwrap();
        fs::write(&memory, "MemTotal: 100 kB\nMemAvailable: 200 kB\n").unwrap();
        let absent = probe_from(&load, &memory, &dir.0.join("missing"));
        assert_eq!(absent, HostTelemetry::default());
        let link = dir.0.join("state-symlink");
        symlink(&dir.0, &link).unwrap();
        assert_eq!(probe_filesystem(&link), None);
    }
}

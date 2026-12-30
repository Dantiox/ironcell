// SPDX-License-Identifier: AGPL-3.0-only
//! Stream a verified offline bundle through reviewed GNU tar and GnuPG
//! public-recipient AEAD, without ever staging an additional plaintext archive.

use super::*;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const RECIPIENT_LIMIT: u64 = 256 * 1024;
const CIPHERTEXT: &str = "bundle.tar.gpg";
const GPG: &str = "/usr/bin/gpg";
const TAR: &str = "/usr/bin/tar";
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const CHILD_POLL: Duration = Duration::from_millis(100);
const PROCESS_FAILED: &str = "archive/encryption process failed; requires GnuPG supporting forced AES-256 OCB AEAD and a usable public encryption recipient";

#[derive(Debug, Serialize)]
pub(in super::super) struct EncryptionReport {
    pub encrypted: bool,
    pub source_verified: bool,
    pub cell_name: String,
    pub snapshot_id: String,
    pub source_sha256: String,
    pub recipient_file_sha256: String,
    pub ciphertext_sha256: String,
    pub ciphertext_bytes: u64,
    pub encryption: &'static str,
    pub archive: PathBuf,
}

fn procfd(file: &File) -> String {
    format!("/proc/{}/fd/{}", std::process::id(), file.as_raw_fd())
}

/// Return packet tag and first body length. Old/new OpenPGP headers are
/// bounded; only streaming ciphertext may use partial lengths. This is
/// packet framing validation, not a cryptographic implementation.
fn packet_header(input: &mut impl Read, partial: bool) -> Result<(u8, u64)> {
    let mut byte = [0u8; 1];
    input
        .read_exact(&mut byte)
        .context("incomplete OpenPGP packet header")?;
    let header = byte[0];
    ensure!(header & 0x80 != 0, "invalid OpenPGP packet header");
    if header & 0x40 != 0 {
        input.read_exact(&mut byte)?;
        let first = byte[0];
        let length = match first {
            0..=191 => u64::from(first),
            192..=223 => {
                input.read_exact(&mut byte)?;
                ((u64::from(first) - 192) << 8) + u64::from(byte[0]) + 192
            }
            255 => {
                let mut bytes = [0u8; 4];
                input.read_exact(&mut bytes)?;
                u64::from(u32::from_be_bytes(bytes))
            }
            _ if partial => 1u64 << (first & 0x1f),
            _ => bail!("partial OpenPGP public-key packet length is not supported"),
        };
        Ok((header & 0x3f, length))
    } else {
        let length = match header & 3 {
            0 => {
                input.read_exact(&mut byte)?;
                u64::from(byte[0])
            }
            1 => {
                let mut bytes = [0; 2];
                input.read_exact(&mut bytes)?;
                u64::from(u16::from_be_bytes(bytes))
            }
            2 => {
                let mut bytes = [0; 4];
                input.read_exact(&mut bytes)?;
                u64::from(u32::from_be_bytes(bytes))
            }
            _ => bail!("indeterminate OpenPGP packet length is not supported"),
        };
        Ok(((header >> 2) & 0x0f, length))
    }
}

/// Accept binary transferable public-key packet classes only, exactly one
/// primary public key. Secret key/subkey packets and arbitrary messages are
/// refused before GnuPG sees any input. GnuPG validates the usable key.
fn validate_public_recipient(bytes: &[u8]) -> Result<()> {
    ensure!(
        !bytes.is_empty() && bytes.len() as u64 <= RECIPIENT_LIMIT,
        "public recipient key exceeds bound or is empty"
    );
    let mut remaining = bytes;
    let mut count = 0usize;
    while !remaining.is_empty() {
        let (tag, size) = packet_header(&mut remaining, false)
            .context("recipient must be a binary OpenPGP public key, not ASCII armor")?;
        ensure!(
            matches!(tag, 6 | 14 | 13 | 17 | 2),
            "recipient contains a non-public-key packet (secret keys are forbidden)"
        );
        if tag == 6 {
            count += 1;
        }
        ensure!(
            count == 1,
            "recipient file must contain exactly one primary public key"
        );
        ensure!(
            size > 0 && size <= remaining.len() as u64,
            "invalid public recipient packet length"
        );
        remaining = &remaining[size as usize..];
    }
    ensure!(
        count == 1,
        "recipient file must contain exactly one primary public key"
    );
    Ok(())
}

fn read_recipient(path: &Path) -> Result<Vec<u8>> {
    ensure!(path.is_absolute(), "recipient file path must be absolute");
    let parent = path.parent().context("recipient file has no parent")?;
    let name = path.file_name().context("recipient file has no name")?;
    let dir = Directory::open_absolute(parent, false, None)?;
    let file = dir.open_os(name, libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
    Directory::require_local_file(&file)?;
    let before = file.metadata()?;
    ensure!(
        before.is_file() && before.nlink() == 1 && before.uid() == effective_uid() &&
        before.mode() & 0o022 == 0 && (1..=RECIPIENT_LIMIT).contains(&before.len()),
        "recipient must be a bounded, singly-linked, operator-owned public key file not writable by others"
    );
    let mut bytes = Vec::new();
    (&file).take(RECIPIENT_LIMIT + 1).read_to_end(&mut bytes)?;
    ensure!(
        stable(&before, &file.metadata()?) && bytes.len() as u64 == before.len(),
        "recipient file changed while being read"
    );
    validate_public_recipient(&bytes)?;
    Ok(bytes)
}

/// Immutable in-memory handles for the already validated manifest and public
/// recipient. No named plaintext archive or keyfile copy is written.
fn sealed_memory(bytes: &[u8]) -> Result<File> {
    use std::os::unix::fs::PermissionsExt;
    // SAFETY: literal C name and kernel-owned descriptor on success.
    let fd = unsafe {
        libc::memfd_create(
            c"ironcell-backup".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    file.write_all(bytes)?;
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(file)
}

struct EncryptStage<'a> {
    parent: &'a Directory,
    name: String,
    dir: Directory,
    home: Directory,
}
impl<'a> EncryptStage<'a> {
    fn new(parent: &'a Directory) -> Result<Self> {
        let name = format!(".ironcell-encrypt-{}", Uuid::new_v4());
        let dir = parent.mkdir(&name)?;
        let home = dir.mkdir("gnupg")?;
        Ok(Self {
            parent,
            name,
            dir,
            home,
        })
    }

    fn remove_home(&self) -> Result<()> {
        // With isolated GnuPG options the only allowed auxiliary file is a
        // random seed, not a keyring or private key. Never recursively delete
        // unknown contents or publish the homedir as part of the backup.
        let entries = self.home.entries()?;
        ensure!(
            entries.is_empty() || entries == ["random_seed"],
            "GnuPG created unexpected files in its isolated home"
        );
        if !entries.is_empty() {
            self.home.regular("random_seed")?;
            self.home.unlink_known("random_seed", false);
        }
        self.home.sync()?;
        self.dir.unlink_known("gnupg", true);
        ensure!(
            self.dir.entries()? == [CIPHERTEXT],
            "GnuPG temporary home cleanup incomplete"
        );
        self.dir.sync()
    }

    fn publish(&self, name: &str) -> Result<()> {
        let from = name_c(OsStr::new(CIPHERTEXT))?;
        let to = name_c(OsStr::new(name))?;
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                self.dir.0.as_raw_fd(),
                from.as_ptr(),
                self.parent.0.as_raw_fd(),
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
impl Drop for EncryptStage<'_> {
    fn drop(&mut self) {
        self.home.unlink_known("random_seed", false);
        self.dir.unlink_known("gnupg", true);
        self.dir.unlink_known(CIPHERTEXT, false);
        self.parent.unlink_known(&self.name, true);
        let _ = self.parent.sync();
    }
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Check both owned children without blocking. A failed consumer must not
/// leave a producer blocked on the archive pipe (and vice versa).
fn children_done(tar: &mut ChildGuard, gpg: &mut ChildGuard) -> Result<bool> {
    let gpg_status = gpg.0.try_wait()?;
    let tar_status = tar.0.try_wait()?;
    ensure!(
        gpg_status.is_none_or(|status| status.success())
            && tar_status.is_none_or(|status| status.success()),
        "{PROCESS_FAILED}"
    );
    Ok(gpg_status.is_some() && tar_status.is_some())
}

fn drain_ciphertext(
    mut encrypted: std::process::ChildStdout,
    tar: &mut ChildGuard,
    gpg: &mut ChildGuard,
    output: &mut impl Write,
    max_ciphertext: u64,
    idle_timeout: Duration,
) -> Result<(u64, String)> {
    let mut bytes = 0u64;
    let mut digest = Sha256::new();
    let mut buffer = vec![0u8; 1024 * 1024];
    let mut progress = Instant::now();
    loop {
        children_done(tar, gpg)?;
        let remaining = idle_timeout
            .checked_sub(progress.elapsed())
            .context("archive/encryption process idle timeout (no ciphertext progress)")?;
        let mut descriptor = libc::pollfd {
            fd: encrypted.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // One reader owns the pipe. POLLIN or HUP means read returns
        // bytes or EOF without waiting. Interrupted poll is retried
        // against the same deadline, not a new one.
        let millis = remaining.min(CHILD_POLL).as_millis().max(1) as libc::c_int;
        let ready = unsafe { libc::poll(&mut descriptor, 1, millis) };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error.into());
        }
        if ready == 0 {
            continue;
        }
        ensure!(
            descriptor.revents & (libc::POLLERR | libc::POLLNVAL) == 0,
            "encrypted output pipe failed"
        );
        let n = encrypted.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        bytes = bytes
            .checked_add(n as u64)
            .context("encrypted size overflow")?;
        ensure!(
            bytes <= max_ciphertext,
            "encrypted archive exceeds bounded output size"
        );
        digest.update(&buffer[..n]);
        output.write_all(&buffer[..n])?;
        progress = Instant::now();
    }
    drop(encrypted);
    // Even after stdout EOF, a utility could still hang. Keep the
    // existing idle deadline and never block in Child::wait on success.
    while !children_done(tar, gpg)? {
        let remaining = idle_timeout
            .checked_sub(progress.elapsed())
            .context("archive/encryption process idle timeout waiting for utility exit")?;
        std::thread::sleep(remaining.min(CHILD_POLL));
    }
    ensure!(bytes > 0, "empty encrypted archive");
    Ok((bytes, hex::encode(digest.finalize())))
}

fn reviewed_command(binary: &str) -> Result<Command> {
    let metadata = std::fs::metadata(binary)
        .with_context(|| format!("required local utility unavailable: {binary}"))?;
    ensure!(
        metadata.is_file() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0,
        "required encryption utility must be system-owned and not writable by others"
    );
    let mut cmd = Command::new(binary);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C");
    Ok(cmd)
}

fn tar_stream(manifest: &File, disk: &File) -> Result<ChildGuard> {
    let manifest_fd = manifest.as_raw_fd().to_string();
    let disk_fd = disk.as_raw_fd().to_string();
    let directory = format!("/proc/{}/fd", std::process::id());
    let mut command = reviewed_command(TAR)?;
    // The only followed links are our already-open descriptor references,
    // whose inode identities are checked before/after streaming. Fixed
    // names, normalized timestamps/owners and sparse POSIX archive format.
    command
        .args([
            "--format=posix",
            "--sparse",
            "--create",
            "--file=-",
            "--dereference",
            "--numeric-owner",
            "--owner=0",
            "--group=0",
            "--mode=0600",
            "--mtime=@0",
            "--pax-option=delete=atime,delete=ctime",
        ])
        .arg(format!("--transform=s|^{manifest_fd}$|manifest.json|"))
        .arg(format!("--transform=s|^{disk_fd}$|rootfs.ext4|"))
        .arg("--directory")
        .arg(directory)
        .arg("--")
        .arg(manifest_fd)
        .arg(disk_fd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    Ok(ChildGuard(command.spawn().context("start GNU tar stream")?))
}

fn encrypt_stream(
    stage: &EncryptStage,
    manifest: &File,
    disk: &File,
    recipient: &File,
    max_ciphertext: u64,
) -> Result<(u64, String)> {
    let mut tar = tar_stream(manifest, disk)?;
    let tar_out = tar.0.stdout.take().context("missing archive stream")?;
    let mut command = reviewed_command(GPG)?;
    command
        .args(["--no-options", "--homedir"])
        .arg(procfd(&stage.home.0))
        .args([
            "--no-default-keyring",
            "--no-keyring",
            "--batch",
            "--no-tty",
            "--no-autostart",
            "--disable-dirmngr",
            "--no-auto-key-locate",
            "--no-auto-key-retrieve",
            "--no-auto-key-import",
            "--no-symkey-cache",
            "--recipient-file",
        ])
        .arg(procfd(recipient))
        .args([
            "--force-aead",
            "--aead-algo",
            "OCB",
            "--cipher-algo",
            "AES256",
            "--compress-algo",
            "none",
            "--output",
            "-",
            "--encrypt",
        ])
        .stdin(Stdio::from(tar_out))
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let spawned_gpg = command.spawn();
    // Command retains its configured stdin descriptor after spawn. Drop
    // that extra pipe read-end so an early GnuPG exit cannot strand tar.
    drop(command);
    let mut gpg = ChildGuard(spawned_gpg.context("start isolated GnuPG AEAD encryption")?);
    let mut output = stage.dir.new_file(CIPHERTEXT)?;
    let encrypted = gpg
        .0
        .stdout
        .take()
        .context("missing encrypted output stream")?;
    let result = drain_ciphertext(
        encrypted,
        &mut tar,
        &mut gpg,
        &mut output,
        max_ciphertext,
        IDLE_TIMEOUT,
    )?;
    output.sync_all()?;
    Ok(result)
}

/// Independently reject MDC/plaintext or unexpected recipient packet layout.
/// No decryption/private material is available; this is framing evidence
/// that the successful GnuPG operation actually emitted AEAD, not proof that
/// a recipient currently possesses the corresponding private key.
fn check_aead_header(file: &mut File) -> Result<()> {
    file.seek(SeekFrom::Start(0))?;
    let (tag, size) = packet_header(file, false)?;
    ensure!(
        tag == 1 && (1..=RECIPIENT_LIMIT).contains(&size),
        "encrypted archive lacks a single public-recipient session key packet"
    );
    file.seek(SeekFrom::Current(size as i64))?;
    let (tag, size) = packet_header(file, true)?;
    ensure!(
        matches!(tag, 18 | 20) && size >= 4,
        "encrypted archive lacks an AEAD data packet"
    );
    let mut header = [0; 4];
    file.read_exact(&mut header)?;
    ensure!(
        (tag == 20 && header[0] == 1 || tag == 18 && header[0] == 2)
            && header[1] == 9
            && header[2] == 2,
        "GnuPG did not emit authenticated AES-256 OCB data"
    );
    Ok(())
}

fn verify_ciphertext(stage: &EncryptStage, size: u64, expected: &str) -> Result<()> {
    let mut file = stage.dir.regular(CIPHERTEXT)?;
    Directory::require_local_file(&file)?;
    let before = file.metadata()?;
    ensure!(before.len() == size, "ciphertext length changed");
    check_aead_header(&mut file)?;
    file.seek(SeekFrom::Start(0))?;
    let mut hash = Sha256::new();
    let mut remaining = size;
    let mut buffer = vec![0u8; 1024 * 1024];
    while remaining > 0 {
        let n = remaining.min(buffer.len() as u64) as usize;
        file.read_exact(&mut buffer[..n])?;
        hash.update(&buffer[..n]);
        remaining -= n as u64;
    }
    ensure!(
        file.read(&mut buffer[..1])? == 0
            && stable(&before, &file.metadata()?)
            && hex::encode(hash.finalize()) == expected,
        "ciphertext changed during verification"
    );
    Ok(())
}

pub(in super::super) fn encrypt(
    bundle: &Path,
    recipient_file: &Path,
    destination: &Path,
    max_bytes: u64,
) -> Result<EncryptionReport> {
    check_max(max_bytes)?;
    ensure!(
        destination.to_str().is_some(),
        "destination path must be UTF-8 for the encryption receipt"
    );
    ensure!(
        !destination.starts_with(bundle),
        "destination must be outside the input bundle"
    );
    let source_dir = Directory::open_absolute(bundle, true, None)?;
    source_dir.require_local_filesystem()?;
    let source_stat = source_dir.0.metadata()?;
    let source = inspect(&source_dir, None, max_bytes)?;
    let recipient_bytes = read_recipient(recipient_file)?;
    let recipient_digest = hex::encode(Sha256::digest(&recipient_bytes));
    let target = Directory::open_absolute(destination, true, Some(&source_stat))?;
    target.require_local_filesystem()?;
    let target_stat = target.0.metadata()?;
    let name = format!(
        "{}__{}.tar.gpg",
        source.manifest.cell_name, source.manifest.snapshot_id
    );
    target.require_absent(&name)?;

    // Verify source before streaming its original immutable inode via procfd.
    hash_disk(&source, None)?;
    recheck_source(&source_dir, &source)?;
    let manifest = sealed_memory(&source.manifest_bytes)?;
    let recipient = sealed_memory(&recipient_bytes)?;
    // Bound actual ciphertext writes independently of the logical input cap;
    // allow archive/AEAD overhead without an unbounded utility output.
    let max_ciphertext = source
        .manifest
        .disk_bytes
        .checked_add(source.manifest_bytes.len() as u64)
        .context("archive size overflow")?
        .checked_add(source.manifest.disk_bytes / 100)
        .context("archive size overflow")?
        .checked_add(64 * 1024 * 1024)
        .context("archive size overflow")?;
    let stage = EncryptStage::new(&target)?;
    let (size, ciphertext_digest) =
        encrypt_stream(&stage, &manifest, &source.disk, &recipient, max_ciphertext)?;
    verify_ciphertext(&stage, size, &ciphertext_digest)?;
    stage.remove_home()?;

    let current_source = Directory::open_absolute(bundle, true, None)?;
    ensure!(
        same_inode(&source_stat, &current_source.0.metadata()?),
        "input bundle directory changed during encryption"
    );
    recheck_source(&current_source, &source)?;
    ensure!(
        current_source.entries()? == [MANIFEST, DISK],
        "input bundle entry list changed during encryption"
    );
    ensure!(
        same_inode(
            &target_stat,
            &Directory::open_absolute(destination, true, Some(&source_stat))?
                .0
                .metadata()?
        ),
        "destination directory changed during encryption"
    );
    stage
        .publish(&name)
        .context("atomic encrypted archive publication failed; existing data is not replaced")?;
    stage.dir.sync().and_then(|_| target.sync()).context(
        "encrypted archive published but final directory sync failed; inspect before transfer",
    )?;
    Ok(EncryptionReport {
        encrypted: true,
        source_verified: true,
        cell_name: source.manifest.cell_name,
        snapshot_id: source.manifest.snapshot_id,
        source_sha256: source.manifest.sha256,
        recipient_file_sha256: recipient_digest,
        ciphertext_sha256: ciphertext_digest,
        ciphertext_bytes: size,
        encryption: "OpenPGP AES-256 OCB AEAD (GnuPG)",
        archive: destination.join(name),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const PUBLIC: &[u8] = include_bytes!("../../tests/fixtures/bacula-test-public.gpg");

    #[test]
    fn public_only_recipient_requires_one_primary_and_finite_packet_lengths() {
        assert!(validate_public_recipient(PUBLIC).is_ok());
        let doubled = [PUBLIC, PUBLIC].concat();
        assert!(validate_public_recipient(&doubled)
            .unwrap_err()
            .to_string()
            .contains("exactly one"));
        for tag in [5, 7] {
            // Merely a synthetic packet header + dummy byte, never actual
            // private key material.
            let forbidden = [0xc0 | tag, 1, 0];
            assert!(validate_public_recipient(&forbidden)
                .unwrap_err()
                .to_string()
                .contains("non-public"));
        }
        assert!(validate_public_recipient(b"-----BEGIN PGP PUBLIC KEY BLOCK-----").is_err());
        assert!(validate_public_recipient(&[0xc6, 224, 0]).is_err());
        assert!(validate_public_recipient(&[0xc6, 10, 0]).is_err());
    }

    #[test]
    fn archive_stream_contains_only_fixed_member_names() {
        let manifest = sealed_memory(b"dummy manifest bytes").unwrap();
        let disk = sealed_memory(b"dummy disk bytes").unwrap();
        let mut tar = tar_stream(&manifest, &disk).unwrap();
        let output = reviewed_command(TAR)
            .unwrap()
            .args(["--list", "--file=-"])
            .stdin(Stdio::from(tar.0.stdout.take().unwrap()))
            .stderr(Stdio::null())
            .output()
            .unwrap();
        assert!(output.status.success() && tar.0.wait().unwrap().success());
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "manifest.json\nrootfs.ext4\n"
        );
    }

    // Actual child processes, not a mocked clock. exec avoids leaving
    // shell descendants behind when the guard kills its owned child.
    fn sleeper(close_stdout: bool) -> ChildGuard {
        let script = if close_stdout {
            "exec 1>&-; exec /usr/bin/sleep 30"
        } else {
            "exec /usr/bin/sleep 30"
        };
        ChildGuard(
            Command::new("/bin/sh")
                .args(["-c", script])
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        )
    }

    #[test]
    fn idle_pipeline_times_out_with_open_or_closed_stdout() {
        for close_stdout in [false, true] {
            let mut tar = sleeper(false);
            let mut gpg = sleeper(close_stdout);
            let encrypted = gpg.0.stdout.take().unwrap();
            let start = Instant::now();
            let error = drain_ciphertext(
                encrypted,
                &mut tar,
                &mut gpg,
                &mut Vec::new(),
                1024,
                Duration::from_millis(150),
            )
            .unwrap_err();
            assert!(error.to_string().contains("idle timeout"), "{error:#}");
            drop(gpg);
            drop(tar);
            assert!(start.elapsed() < Duration::from_secs(3));
        }
    }

    #[test]
    fn early_consumer_failure_does_not_wait_for_producer() {
        let mut tar = sleeper(false);
        let mut gpg = ChildGuard(
            Command::new("/bin/sh")
                .args(["-c", "exit 1"])
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let encrypted = gpg.0.stdout.take().unwrap();
        let start = Instant::now();
        let error = drain_ciphertext(
            encrypted,
            &mut tar,
            &mut gpg,
            &mut Vec::new(),
            1024,
            Duration::from_secs(10),
        )
        .unwrap_err();
        assert!(error.to_string().contains("process failed"), "{error:#}");
        drop(gpg);
        drop(tar);
        assert!(start.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn packet_header_rejects_non_aead_or_wrong_cipher() {
        let mut file = sealed_memory(&[0xc1, 1, 0, 0xd2, 4, 1, 9, 2, 16]).unwrap();
        assert!(check_aead_header(&mut file).is_err()); // tag18 v1 MDC
        let mut file = sealed_memory(&[0xc1, 1, 0, 0xd4, 4, 1, 7, 2, 16]).unwrap();
        assert!(check_aead_header(&mut file).is_err()); // wrong cipher
        let mut file = sealed_memory(&[0xc1, 1, 0, 0xc1, 1, 0, 0xd4, 4, 1, 9, 2, 16]).unwrap();
        assert!(check_aead_header(&mut file).is_err()); // multiple recipients
        let mut file = sealed_memory(&[0xc1, 1, 0, 0xd4, 4, 1, 9, 2, 16]).unwrap();
        assert!(check_aead_header(&mut file).is_ok());
    }
}

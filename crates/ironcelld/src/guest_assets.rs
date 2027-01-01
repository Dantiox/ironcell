// SPDX-License-Identifier: AGPL-3.0-only
//! Runtime guest bundle integrity and supported build metadata. The manifest
//! is local build evidence, not an independently authenticated signature.

use anyhow::{bail, ensure, Context, Result};
use ironcell_core::{RuntimeConfig, GuestVariant, GuestBundlePin};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File, Metadata, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Mutex,
    time::Duration,
};
use tokio::sync::Semaphore;

const KERNEL_RELEASE: &str = "ch-release-v7.2.8-20261223";
const KERNEL_SHA256: &str = "e9ddc7a90e57e9b193b8b00c9ab2d4df979f161277db9a912104f2e4c6330cdf";
const FEDORA_BASE: &str = "quay.io/fedora/fedora-minimal";
const FEDORA_TAG: &str = "45";
const MIB: u64 = 1 << 20;
const MANIFEST: &str = "SHA256SUMS.txt";
const KERNEL: &str = "vmlinux";
const ROOTFS: &str = "rootfs.ext4";
const BUILD: &str = "GUEST-BUILD.txt";
const RPMS: &str = "GUEST-RPMS.txt";
const FILES: [(&str, u64); 5] = [
    (MANIFEST, 4096),
    (KERNEL, 128 * MIB),
    (ROOTFS, 8 * 1024 * MIB),
    (BUILD, 16 * 1024),
    (RPMS, 2 * MIB),
];
const VERIFY_TIMEOUT: Duration = Duration::from_secs(90);
static VERIFY_SLOT: Semaphore = Semaphore::const_new(1);
static CACHE: Mutex<Option<CacheEntry>> = Mutex::new(None);
static REMAP_CACHE: Mutex<Option<CacheEntry>> = Mutex::new(None);
const REMAP_DIRECTORY:&str="/usr/share/ironcell/guest-remap-v1";

struct CacheEntry {
    bundle: VerifiedBundle,
    verified: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Readiness {
    Verified,
    Invalid,
    Pending,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Stamp {
    dev: u64,
    ino: u64,
    mode: u32,
    nlink: u64,
    uid: u32,
    gid: u32,
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}
impl From<Metadata> for Stamp {
    fn from(meta: Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            mode: meta.mode(),
            nlink: meta.nlink(),
            uid: meta.uid(),
            gid: meta.gid(),
            size: meta.len(),
            mtime: (meta.mtime(), meta.mtime_nsec()),
            ctime: (meta.ctime(), meta.ctime_nsec()),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct VerifiedBundle {
    directory: PathBuf,
    kernel_pin: String,
    variant: GuestVariant,
    directory_stamp: Stamp,
    files: BTreeMap<&'static str, Stamp>,
}

fn stamp_directory(path: &Path) -> Result<Stamp> {
    let meta = fs::symlink_metadata(path)
        .map_err(|_| anyhow::anyhow!("guest asset directory unavailable"))?;
    ensure!(
        meta.is_dir() && meta.mode() & 0o022 == 0,
        "guest asset directory must be a non-symlink directory not writable by group/others"
    );
    Ok(meta.into())
}

fn stamp_file(path: &Path, name: &str, limit: u64) -> Result<Stamp> {
    let meta = fs::symlink_metadata(path)
        .map_err(|_| anyhow::anyhow!("required guest asset unavailable: {name}"))?;
    ensure!(
        meta.is_file() && meta.mode() & 0o022 == 0,
        "guest asset must be regular and not group/other writable: {name}"
    );
    ensure!(
        meta.len() > 0 && meta.len() <= limit,
        "guest asset empty or exceeds size bound: {name}"
    );
    Ok(meta.into())
}

impl VerifiedBundle {
    pub(crate) fn kernel(&self)->PathBuf{self.directory.join(KERNEL)}
    pub(crate) fn rootfs(&self)->PathBuf{self.directory.join(ROOTFS)}
    pub(crate) fn pin(&self)->Result<GuestBundlePin>{
        let raw=self.small(MANIFEST)?;
        let entries=manifest(&raw)?;
        self.unchanged()?;
        Ok(GuestBundlePin{manifest_sha256:hex::encode(Sha256::digest(&raw)), kernel_sha256:entries[KERNEL].into(), rootfs_sha256:entries[ROOTFS].into()})
    }
    pub(crate) fn unchanged(&self) -> Result<()> {
        ensure!(
            stamp_directory(&self.directory)? == self.directory_stamp,
            "guest asset directory changed during verification or preparation"
        );
        for (name, limit) in FILES {
            ensure!(
                stamp_file(&self.directory.join(name), name, limit)? == self.files[name],
                "guest asset changed during verification or preparation: {name}"
            );
        }
        Ok(())
    }

    fn open(&self, name: &'static str) -> Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.directory.join(name))
            .map_err(|_| anyhow::anyhow!("cannot safely open guest asset: {name}"))?;
        self.check_open(name, &file)?;
        Ok(file)
    }

    fn check_open(&self, name: &'static str, file: &File) -> Result<()> {
        let meta = file
            .metadata()
            .map_err(|_| anyhow::anyhow!("cannot inspect opened guest asset: {name}"))?;
        ensure!(
            Stamp::from(meta) == self.files[name],
            "guest asset changed while open: {name}"
        );
        Ok(())
    }

    fn small(&self, name: &'static str) -> Result<Vec<u8>> {
        let mut file = self.open(name)?;
        let size = self.files[name].size;
        let mut bytes = Vec::with_capacity(size as usize);
        (&mut file)
            .take(size + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| anyhow::anyhow!("cannot read guest asset: {name}"))?;
        ensure!(
            bytes.len() as u64 == size,
            "guest asset size changed while read: {name}"
        );
        self.check_open(name, &file)?;
        Ok(bytes)
    }

    fn digest(&self, name: &'static str) -> Result<String> {
        let mut file = self.open(name)?;
        let mut hash = Sha256::new();
        let size = self.files[name].size;
        let mut remaining = size;
        let mut buf = vec![0u8; 1024 * 1024];
        while remaining != 0 {
            let count = remaining.min(buf.len() as u64) as usize;
            let read = file
                .read(&mut buf[..count])
                .map_err(|_| anyhow::anyhow!("cannot hash guest asset: {name}"))?;
            ensure!(read > 0, "guest asset truncated while hashed: {name}");
            hash.update(&buf[..read]);
            remaining -= read as u64;
        }
        ensure!(
            file.read(&mut [0u8; 1])
                .map_err(|_| anyhow::anyhow!("cannot verify guest asset size: {name}"))?
                == 0,
            "guest asset grew while hashed: {name}"
        );
        self.check_open(name, &file)?;
        Ok(hex::encode(hash.finalize()))
    }
}

fn configured_directory(cfg: &RuntimeConfig) -> Result<PathBuf> {
    let dir = cfg
        .guest_kernel
        .parent()
        .context("guest kernel directory missing")?;
    ensure!(
        dir.is_absolute()
            && cfg.guest_kernel == dir.join(KERNEL)
            && cfg.guest_rootfs == dir.join(ROOTFS),
        "guest kernel and root filesystem must be canonical siblings with their build manifest"
    );
    Ok(dir.to_owned())
}

fn lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn strict_text(bytes: &[u8]) -> Result<&str> {
    ensure!(
        bytes.is_ascii() && bytes.ends_with(b"\n"),
        "guest asset evidence must contain newline-terminated ASCII entries"
    );
    std::str::from_utf8(bytes).context("invalid guest asset evidence text")
}

fn manifest(bytes: &[u8]) -> Result<BTreeMap<&str, &str>> {
    let mut entries = BTreeMap::new();
    for line in strict_text(bytes)?.split_terminator('\n') {
        let (digest, name) = line
            .split_once("  ")
            .context("malformed guest checksum entry")?;
        ensure!(
            matches!(name, KERNEL | ROOTFS | BUILD | RPMS) && lower_hex(digest, 64),
            "unexpected guest checksum filename or digest"
        );
        ensure!(
            entries.insert(name, digest).is_none(),
            "duplicate guest checksum entry"
        );
    }
    ensure!(entries.len() == 4, "incomplete guest checksum manifest");
    Ok(entries)
}

fn evidence(bytes: &[u8], pinned_kernel: &str, rootfs_size: u64,variant:GuestVariant) -> Result<()> {
    ensure!(!matches!(variant,GuestVariant::DisjointNumericEchoReleaseV1|GuestVariant::DisjointNumericEchoSealedV1),"numeric release runtime unavailable");
    let mut fields = BTreeMap::new();
    let mut expected_fields = vec![
        "schema",
        "source_commit",
        "guest_base",
        "guest_base_original_tag",
        "guest_arch",
        "kernel_release",
        "kernel_sha256",
        "guestd_sha256",
        "rootfs_size_mib",
    ];
    if variant==GuestVariant::WorkloadRootRemapV1 { expected_fields.extend(["guest_variant","outer_uid_count","outer_gid_count","init_sha256"]); }
    for line in strict_text(bytes)?.split_terminator('\n') {
        let (key, value) = line
            .split_once('=')
            .context("malformed guest build evidence")?;
        ensure!(
            expected_fields.contains(&key)
                && !value.is_empty()
                && fields.insert(key, value).is_none(),
            "unexpected, empty or duplicate guest build evidence field"
        );
    }
    ensure!(
        fields.len() == expected_fields.len(),
        "incomplete guest build evidence"
    );
    ensure!(
        fields["schema"] == (if variant.is_standard(){"1"}else{"2"}) && fields["guest_arch"] == "amd64",
        "unsupported guest build evidence schema or architecture"
    );
    if variant==GuestVariant::WorkloadRootRemapV1 {
        ensure!(fields["guest_variant"]=="workload_root_remap_v1"
            && fields["outer_uid_count"]=="131072" && fields["outer_gid_count"]=="131072"
            && lower_hex(fields["init_sha256"],64) && lower_hex(fields["source_commit"],40),
            "unsupported remap guest build evidence");
    }
    ensure!(
        fields["kernel_release"] == KERNEL_RELEASE && fields["kernel_sha256"] == pinned_kernel,
        "guest kernel release or digest violates pinned kernel policy"
    );
    ensure!(
        fields["guest_base_original_tag"] == format!("{FEDORA_BASE}:{FEDORA_TAG}")
            && fields["guest_base"]
                .strip_prefix(&format!("{FEDORA_BASE}@sha256:"))
                .is_some_and(|digest| lower_hex(digest, 64)),
        "unsupported Fedora guest base or malformed recorded base digest"
    );
    ensure!(
        fields["source_commit"] == "unknown" || lower_hex(fields["source_commit"], 40),
        "invalid recorded guest source revision"
    );
    ensure!(
        lower_hex(fields["guestd_sha256"], 64),
        "invalid recorded guest agent digest"
    );
    ensure!(
        fields["rootfs_size_mib"]
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            && fields["rootfs_size_mib"]
                .parse::<u64>()
                .ok()
                .and_then(|size| size.checked_mul(MIB))
                == Some(rootfs_size),
        "guest root filesystem size differs from build evidence"
    );
    Ok(())
}

fn inspect_directory(directory: &Path, kernel_pin: &str, variant:GuestVariant) -> Result<VerifiedBundle> {
    let directory_stamp = stamp_directory(directory)?;
    let mut files = BTreeMap::new();
    for (name, limit) in FILES {
        files.insert(name, stamp_file(&directory.join(name), name, limit)?);
    }
    let bundle = VerifiedBundle {
        directory: directory.to_owned(),
        kernel_pin: kernel_pin.to_owned(),
        variant,
        directory_stamp,
        files,
    };
    Ok(bundle)
}

fn inspect_evidence(bundle: &VerifiedBundle) -> Result<BTreeMap<String, String>> {
    let raw = bundle.small(MANIFEST)?;
    let entries = manifest(&raw)?;
    ensure!(
        entries[KERNEL] == bundle.kernel_pin,
        "guest kernel checksum violates pinned kernel policy"
    );
    let metadata = bundle.small(BUILD)?;
    ensure!(
        hex::encode(Sha256::digest(&metadata)) == entries[BUILD],
        "guest checksum mismatch: {BUILD}"
    );
    evidence(&metadata, &bundle.kernel_pin, bundle.files[ROOTFS].size,bundle.variant)?;
    bundle.unchanged()?;
    Ok(entries.into_iter().map(|(key, value)| (key.to_owned(), value.to_owned())).collect())
}

fn verify_bundle(bundle: &VerifiedBundle) -> Result<()> {
    let entries = inspect_evidence(bundle)?;
    for name in [KERNEL, ROOTFS, RPMS] {
        ensure!(
            bundle.digest(name)? == entries[name],
            "guest checksum mismatch: {name}"
        );
    }
    bundle.unchanged()
}

#[cfg(test)]
fn verify_directory(directory: &Path, kernel_pin: &str) -> Result<VerifiedBundle> {
    let bundle = inspect_directory(directory, kernel_pin,GuestVariant::Standard)?;
    verify_bundle(&bundle)?;
    Ok(bundle)
}

fn verify_cached_in(
    directory: &Path,
    kernel_pin: &str,
    cache: &Mutex<Option<CacheEntry>>,
) -> Result<VerifiedBundle> {
    verify_cached_variant(directory,kernel_pin,GuestVariant::Standard,cache)
}
fn verify_cached_variant(directory:&Path,kernel_pin:&str,variant:GuestVariant,cache:&Mutex<Option<CacheEntry>>)->Result<VerifiedBundle>{
    let mut cache = cache
        .lock()
        .map_err(|_| anyhow::anyhow!("guest verification cache unavailable"))?;
    if let Some(entry) = cache.as_ref() {
        let bundle = &entry.bundle;
        if entry.verified
            && bundle.directory == directory
            && bundle.kernel_pin == kernel_pin
            && bundle.variant==variant
            && bundle.unchanged().is_ok()
        {
            return Ok(bundle.clone());
        }
    }
    *cache = None;
    let bundle = inspect_directory(directory, kernel_pin,variant)?;
    let result = verify_bundle(&bundle);
    // Keep an unchanged rejected stamp for diagnostics, but never trust or
    // short-circuit a failed spawn verification: transient I/O may recover.
    if bundle.unchanged().is_ok() {
        *cache = Some(CacheEntry {
            bundle: bundle.clone(),
            verified: result.is_ok(),
        });
    }
    result?;
    Ok(bundle)
}

fn readiness_in(
    directory: &Path,
    kernel_pin: &str,
    cache: &Mutex<Option<CacheEntry>>,
) -> Readiness {
    // At most the small evidence files are read. The diagnostic endpoint
    // never hashes large payloads, waits for a running verifier, nor changes
    // the spawn verifier's cache.
    let Ok(bundle) = inspect_directory(directory, kernel_pin,GuestVariant::Standard) else {
        return Readiness::Invalid;
    };
    if inspect_evidence(&bundle).is_err() {
        return Readiness::Invalid;
    }
    let Ok(cache) = cache.try_lock() else {
        return Readiness::Pending;
    };
    match cache.as_ref().filter(|entry| entry.bundle == bundle) {
        Some(entry) if entry.verified => Readiness::Verified,
        Some(_) => Readiness::Invalid,
        None => Readiness::Pending,
    }
}

pub(crate) fn readiness(cfg: &RuntimeConfig) -> Readiness {
    match configured_directory(cfg) {
        Ok(directory) => readiness_in(&directory, KERNEL_SHA256, &CACHE),
        Err(_) => Readiness::Invalid,
    }
}

/// A first explicit diagnostics request may establish readiness without a
/// workload boot. Existing unchanged results, including rejection, are reused;
/// competing diagnostics never queue a hash. The same worker and bounds are
/// used as spawn, and timed-out work retains its slot until it really exits.
pub(crate) async fn verify_for_diagnostics(cfg: &RuntimeConfig) -> Readiness {
    let Ok(directory) = configured_directory(cfg) else {
        return Readiness::Invalid;
    };
    let Ok(permit) = VERIFY_SLOT.try_acquire() else {
        return Readiness::Pending;
    };
    let task = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let status = readiness_in(&directory, KERNEL_SHA256, &CACHE);
        match status {
            Readiness::Pending => match verify_cached_in(&directory, KERNEL_SHA256, &CACHE) {
                Ok(bundle) if bundle.unchanged().is_ok() => Readiness::Verified,
                Ok(_) | Err(_) => Readiness::Invalid,
            },
            _ => status,
        }
    });
    match tokio::time::timeout(VERIFY_TIMEOUT, task).await {
        Ok(Ok(status)) => status,
        _ => Readiness::Pending,
    }
}

pub(crate) async fn verify_for_spawn(cfg: &RuntimeConfig) -> Result<VerifiedBundle> {
    verify_for_variant(cfg,GuestVariant::Standard).await
}
#[cfg(test)]
tokio::task_local!{pub(crate) static REMAP_BUNDLE_UNAVAILABLE: bool;}
pub(crate) async fn verify_for_variant(cfg:&RuntimeConfig,variant:GuestVariant)->Result<VerifiedBundle>{
    #[cfg(test)]
    if variant==GuestVariant::WorkloadRootRemapV1 && REMAP_BUNDLE_UNAVAILABLE.try_with(|v|*v).unwrap_or(false){
        bail!("fixture remap bundle unavailable");
    }
    let (directory,cache)=match variant {
        GuestVariant::Standard=>(configured_directory(cfg).context("guest asset policy")?,&CACHE),
        GuestVariant::WorkloadRootRemapV1=>(PathBuf::from(REMAP_DIRECTORY),&REMAP_CACHE),
        GuestVariant::DisjointNumericEchoReleaseV1|GuestVariant::DisjointNumericEchoSealedV1=>bail!("numeric release runtime unavailable"),
    };
    // A timed-out hashing task retains the slot until it exits. Mutations
    // serialize spawn requests; they wait for a single diagnostic flight
    // within the same total deadline and reuse its successful result.
    let deadline = tokio::time::Instant::now() + VERIFY_TIMEOUT;
    let permit = tokio::time::timeout_at(deadline, VERIFY_SLOT.acquire())
        .await
        .map_err(|_| anyhow::anyhow!("guest asset policy: verifier busy"))?
        .map_err(|_| anyhow::anyhow!("guest asset policy: verifier unavailable"))?;
    let task = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        verify_cached_variant(&directory,KERNEL_SHA256,variant,cache)
    });
    let outcome = tokio::time::timeout_at(deadline, task).await;
    match outcome {
        Ok(Ok(result)) => result.map_err(|error| anyhow::anyhow!("guest asset policy: {error}")),
        Ok(Err(_)) => bail!("guest asset policy: verification task failed"),
        Err(_) => bail!("guest asset policy: verification timed out"),
    }
}

#[cfg(test)]
mod numeric_release;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        api::{build_router, AppState},
        audit::AuditLog,
    };
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use ironcell_core::{auth::hash_token, CellState, Config};
    use std::{
        os::unix::fs::{symlink, PermissionsExt},
        sync::Arc,
        time::Instant,
    };
    use tokio::sync::RwLock;
    use tower::ServiceExt;

    struct Fixture {
        root: PathBuf,
        directory: PathBuf,
        pin: String,
    }

    fn digest(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }
    fn put(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
    }
    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir()
                .join(format!("ironcell-guest-policy-{}", uuid::Uuid::new_v4()));
            let directory = root.join("guest");
            fs::create_dir_all(&directory).unwrap();
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
            let pin = digest(b"synthetic kernel fixture");
            let fixture = Self {
                root,
                directory,
                pin,
            };
            put(&fixture.directory.join(KERNEL), b"synthetic kernel fixture");
            put(&fixture.directory.join(ROOTFS), &vec![7u8; MIB as usize]);
            put(&fixture.directory.join(RPMS), b"podman-test\n");
            let build = format!(
                "schema=1\nsource_commit=unknown\nguest_base={FEDORA_BASE}@sha256:{}\nguest_base_original_tag={FEDORA_BASE}:{FEDORA_TAG}\nguest_arch=amd64\nkernel_release={KERNEL_RELEASE}\nkernel_sha256={}\nguestd_sha256={}\nrootfs_size_mib=1\n",
                "a".repeat(64), fixture.pin, "b".repeat(64),
            );
            put(&fixture.directory.join(BUILD), build.as_bytes());
            fixture.manifest();
            fixture
        }
        fn manifest(&self) {
            let mut manifest = String::new();
            for name in [KERNEL, ROOTFS, BUILD, RPMS] {
                manifest.push_str(&format!(
                    "{}  {name}\n",
                    digest(&fs::read(self.directory.join(name)).unwrap())
                ));
            }
            put(&self.directory.join(MANIFEST), manifest.as_bytes());
        }
        fn cfg(&self) -> Config {
            Config {
                state_dir: self.root.join("state"),
                audit_log_path: self.root.join("audit.jsonl"),
                runtime: RuntimeConfig {
                    guest_kernel: self.directory.join(KERNEL),
                    guest_rootfs: self.directory.join(ROOTFS),
                    cloud_hypervisor_bin: self.root.join("no-vmm"),
                    run_dir: self.root.join("run"),
                    ..Default::default()
                },
                ..Default::default()
            }
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn variant_evidence_is_exact_and_cache_is_not_cross_compatible() {
        let f=Fixture::new();
        let cache=Mutex::new(None);
        assert!(verify_cached_variant(&f.directory,&f.pin,GuestVariant::Standard,&cache).is_ok());
        assert!(verify_cached_variant(&f.directory,&f.pin,GuestVariant::WorkloadRootRemapV1,&cache).is_err());
        let build=fs::read_to_string(f.directory.join(BUILD)).unwrap()
            .replace("schema=1","schema=2").replace("source_commit=unknown",&format!("source_commit={}","b".repeat(40)));
        let build=build+&format!("guest_variant=workload_root_remap_v1\nouter_uid_count=131072\nouter_gid_count=131072\ninit_sha256={}\n","c".repeat(64));
        put(&f.directory.join(BUILD),build.as_bytes());f.manifest();
        let verified=verify_cached_variant(&f.directory,&f.pin,GuestVariant::WorkloadRootRemapV1,&cache).unwrap();
        let pin=verified.pin().unwrap();
        assert!(pin.valid());
        assert_eq!(pin.kernel_sha256,f.pin);
        assert_eq!(pin.manifest_sha256,digest(&fs::read(f.directory.join(MANIFEST)).unwrap()));
        assert!(verify_cached_variant(&f.directory,&f.pin,GuestVariant::Standard,&cache).is_err());
        for malformed in [build.replace("outer_uid_count=131072","outer_uid_count=65536"),
            build.replace("workload_root_remap_v1","standard"),
            build.replace(&"c".repeat(64),"invalid"),format!("{build}outer_gid_count=131072\n")] {
            put(&f.directory.join(BUILD),malformed.as_bytes());f.manifest();
            assert!(verify_cached_variant(&f.directory,&f.pin,GuestVariant::WorkloadRootRemapV1,&cache).is_err());
        }
        put(&f.directory.join(BUILD),build.as_bytes());f.manifest();
        put(&f.directory.join(ROOTFS),&vec![8u8;MIB as usize]);f.manifest();
        let changed=verify_cached_variant(&f.directory,&f.pin,GuestVariant::WorkloadRootRemapV1,&cache).unwrap().pin().unwrap();
        assert_ne!(pin,changed);
        assert_ne!(pin.rootfs_sha256,changed.rootfs_sha256);
    }

    #[test]
    fn production_kernel_and_fedora_pins_match_guest_builder() {
        let builder = include_str!("../../../scripts/build-guest.sh");
        for line in [
            format!("KERNEL_TAG=\"{KERNEL_RELEASE}\""),
            format!("KERNEL_SHA256=\"{KERNEL_SHA256}\""),
            format!("GUEST_BASE_REPO=\"{FEDORA_BASE}\""),
            format!("GUEST_BASE_TAG=\"{FEDORA_TAG}\""),
        ] {
            assert!(
                builder.lines().any(|actual| actual == line),
                "builder pin changed: {line}"
            );
        }
    }

    #[test]
    fn strict_manifest_and_evidence_reject_self_consistent_wrong_version() {
        let f = Fixture::new();
        assert!(verify_directory(&f.directory, &f.pin).is_ok());
        let original = fs::read_to_string(f.directory.join(BUILD)).unwrap();
        for wrong in [
            original.replace("schema=1", "schema=2"),
            original.replace("guest_arch=amd64", "guest_arch=arm64"),
            original.replace(
                &format!("kernel_release={KERNEL_RELEASE}"),
                "kernel_release=other",
            ),
            original.replace(&format!(":{FEDORA_TAG}"), ":other"),
            original.replace("rootfs_size_mib=1", "rootfs_size_mib=2"),
            original.replace("source_commit=unknown", "source_commit=arbitrary"),
        ] {
            put(&f.directory.join(BUILD), wrong.as_bytes());
            f.manifest(); // matching digest does not bypass the policy
            assert!(verify_directory(&f.directory, &f.pin).is_err());
        }
        put(&f.directory.join(BUILD), original.as_bytes());
        f.manifest();
        let original_manifest = fs::read_to_string(f.directory.join(MANIFEST)).unwrap();
        for bad in [
            format!("{original_manifest}{original_manifest}"),
            original_manifest.replace(ROOTFS, "../rootfs.ext4"),
            original_manifest.replace(RPMS, "extra.txt"),
            original_manifest.trim_end().to_owned(),
        ] {
            put(&f.directory.join(MANIFEST), bad.as_bytes());
            assert!(verify_directory(&f.directory, &f.pin).is_err());
        }
        put(&f.directory.join(MANIFEST), original_manifest.as_bytes());
        assert!(verify_directory(&f.directory, KERNEL_SHA256).is_err());
    }

    #[test]
    fn cache_does_not_accept_same_path_mutation_or_replaced_directory() {
        let f = Fixture::new();
        let cache = Mutex::new(None);
        let verified = verify_cached_in(&f.directory, &f.pin, &cache).unwrap();
        assert!(verified.unchanged().is_ok());
        assert!(verify_cached_in(&f.directory, &f.pin, &cache).is_ok());

        // Same inode, same length, changed bytes must invalidate the cache.
        put(&f.directory.join(ROOTFS), &vec![8u8; MIB as usize]);
        assert!(verified.unchanged().is_err());
        assert!(verify_cached_in(&f.directory, &f.pin, &cache).is_err());
        assert!(!cache.lock().unwrap().as_ref().unwrap().verified);
        put(&f.directory.join(ROOTFS), &vec![7u8; MIB as usize]);
        let verified = verify_cached_in(&f.directory, &f.pin, &cache).unwrap();
        let old = f.root.join("old-directory");
        fs::rename(&f.directory, &old).unwrap();
        fs::create_dir(&f.directory).unwrap();
        fs::set_permissions(&f.directory, fs::Permissions::from_mode(0o755)).unwrap();
        for (name, _) in FILES {
            fs::copy(old.join(name), f.directory.join(name)).unwrap();
        }
        assert!(verified.unchanged().is_err());
        put(&f.directory.join(KERNEL), b"changed kernel bytes");
        assert!(verify_cached_in(&f.directory, &f.pin, &cache).is_err());
    }

    #[test]
    fn diagnostics_require_shared_current_verification_and_reject_bad_evidence() {
        let f = Fixture::new();
        let cache = Mutex::new(None);
        let status = || readiness_in(&f.directory, &f.pin, &cache);
        assert_eq!(status(), Readiness::Pending);
        {
            let _guard = cache.lock().unwrap();
            assert_eq!(status(), Readiness::Pending);
        }
        let manifest_before = fs::read(f.directory.join(MANIFEST)).unwrap();
        fs::remove_file(f.directory.join(MANIFEST)).unwrap();
        assert_eq!(status(), Readiness::Invalid);
        put(&f.directory.join(MANIFEST), b"malformed\n");
        assert_eq!(status(), Readiness::Invalid);
        put(&f.directory.join(MANIFEST), &manifest_before);
        assert_eq!(status(), Readiness::Pending);
        verify_cached_in(&f.directory, &f.pin, &cache).unwrap();
        assert_eq!(status(), Readiness::Verified);
        put(&f.directory.join(ROOTFS), &vec![8u8; MIB as usize]);
        assert_eq!(status(), Readiness::Pending); // a new stamp needs a fresh full hash
        assert!(verify_cached_in(&f.directory, &f.pin, &cache).is_err());
        assert_eq!(status(), Readiness::Invalid); // unchanged rejected content
        put(&f.directory.join(ROOTFS), &vec![7u8; MIB as usize]);
        assert_eq!(status(), Readiness::Pending);
        verify_cached_in(&f.directory, &f.pin, &cache).unwrap();
        assert_eq!(status(), Readiness::Verified);
        let build = fs::read_to_string(f.directory.join(BUILD)).unwrap();
        put(&f.directory.join(BUILD), build.replace("schema=1", "schema=2").as_bytes());
        assert_eq!(status(), Readiness::Invalid);
        f.manifest();
        assert_eq!(status(), Readiness::Invalid); // self-consistent unsupported evidence
    }

    #[test]
    fn unsafe_and_oversized_assets_refused_before_hashing() {
        let f = Fixture::new();
        let path = f.directory.join(RPMS);
        let data = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        let other = f.root.join("other");
        put(&other, &data);
        symlink(&other, &path).unwrap();
        assert!(verify_directory(&f.directory, &f.pin).is_err());
        fs::remove_file(&path).unwrap();
        // bootc/OSTree may legitimately hardlink immutable package files.
        // The inode's bytes still have to match and alias writes invalidate it.
        fs::hard_link(&other, &path).unwrap();
        let verified = verify_directory(&f.directory, &f.pin).unwrap();
        put(&other, b"tampered through an alias");
        assert!(verified.unchanged().is_err());
        assert!(verify_directory(&f.directory, &f.pin).is_err());
        fs::remove_file(&path).unwrap();
        put(&path, &data);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(verify_directory(&f.directory, &f.pin).is_err());
        put(&path, &data);
        File::options()
            .write(true)
            .open(f.directory.join(ROOTFS))
            .unwrap()
            .set_len(8 * 1024 * MIB + 1)
            .unwrap();
        assert!(verify_directory(&f.directory, &f.pin).is_err());
    }

    #[tokio::test]
    async fn actual_create_cell_route_denies_unpinned_kernel_before_spawn_effects() {
        let f = Fixture::new();
        let cfg = f.cfg();
        let state = AppState {
            audit: Arc::new(AuditLog::new(cfg.audit_log_path.clone())),
            cfg: Arc::new(cfg),
            started_at: Instant::now(),
            tls_fingerprint: Default::default(),
            token_hash: Arc::new(RwLock::new(hash_token("fixture-admin"))),
            credentials: Default::default(),
            maintenance: Default::default(),
            store: Default::default(),
            rate_limiter: Default::default(),
            request_metrics: Default::default(),
            mutation_lock: Default::default(),
            persistence_failed: Default::default(),
        };
        let app = build_router(state.clone(), true);
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/cells")
                    .header("content-type", "application/json")
                    .header("authorization", "Bearer fixture-admin")
                    .body(Body::from(r#"{"name":"bad-guest"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let error = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(
            error.contains("guest asset policy") && error.contains("pinned kernel policy"),
            "{error}"
        );
        let store = state.store.read().await;
        assert_eq!(store.cells["bad-guest"].state, CellState::Degraded);
        assert!(store.cells["bad-guest"].pid.is_none());
        assert!(store.port_forwards.is_empty());
        assert!(!state.cfg.runtime.run_dir.exists());
        assert!(
            !state.cfg.state_dir.join("vms").exists(),
            "no clone or VM storage should exist"
        );
    }
}

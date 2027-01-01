// SPDX-License-Identifier: AGPL-3.0-only
//! Held, test-only host verification contract. This module cannot select an
//! installed guest or initiate a VM. Exact expectations must ultimately come
//! from a trusted release/ledger, not a requester or the observed manifest.
//! The complete ext4 hash binds build-time extraction evidence; this verifier
//! does not itself extract init/agent or authenticate a release signature.

use super::*;

const DIRECTORY: &str = "/usr/share/ironcell/guest-remap-numeric-echo-v1";
const VARIANT: &str = "disjoint_numeric_echo_release_v1";

struct Expected {
    source: String,
    pin: GuestBundlePin,
    init: String,
    agent: String,
}

impl Expected {
    fn check(&self, kernel: &str) -> Result<()> {
        ensure!(
            lower_hex(&self.source, 40)
                && self.pin.valid()
                && self.pin.kernel_sha256 == kernel
                && lower_hex(&self.init, 64)
                && lower_hex(&self.agent, 64),
            "invalid trusted numeric guest expectation"
        );
        ensure!(
            [
                &self.source,
                &self.pin.manifest_sha256,
                &self.pin.kernel_sha256,
                &self.pin.rootfs_sha256,
                &self.init,
                &self.agent
            ]
            .iter()
            .all(|value| value.bytes().any(|b| b != b'0')),
            "empty trusted numeric guest expectation"
        );
        Ok(())
    }
}

fn evidence(raw: &[u8], expected: &Expected, rootfs_size: u64) -> Result<()> {
    let mut fields = BTreeMap::new();
    for row in strict_text(raw)?.split_terminator('\n') {
        let (key, value) = row
            .split_once('=')
            .context("invalid numeric guest build row")?;
        ensure!(
            !value.is_empty() && fields.insert(key, value).is_none(),
            "invalid numeric guest build field"
        );
    }
    let fixed = [
        ("schema", "4"),
        ("source_commit", expected.source.as_str()),
        (
            "guest_base_original_tag",
            "quay.io/fedora/fedora-minimal:45",
        ),
        ("guest_arch", "amd64"),
        ("kernel_release", KERNEL_RELEASE),
        ("kernel_sha256", expected.pin.kernel_sha256.as_str()),
        ("guestd_sha256", expected.agent.as_str()),
        ("guest_variant", VARIANT),
        ("outer_uid_count", "131072"),
        ("outer_gid_count", "131072"),
        ("init_sha256", expected.init.as_str()),
    ];
    ensure!(
        fields.len() == 13 && fixed.iter().all(|(k, v)| fields.get(k) == Some(v)),
        "numeric guest build identity mismatch"
    );
    ensure!(
        fields
            .get("guest_base")
            .and_then(|v| v.strip_prefix("quay.io/fedora/fedora-minimal@sha256:"))
            .is_some_and(|v| lower_hex(v, 64) && v.bytes().any(|b| b != b'0')),
        "invalid numeric guest base digest"
    );
    let size = fields
        .get("rootfs_size_mib")
        .context("missing numeric guest size")?;
    ensure!(
        !size.starts_with('0')
            && size.bytes().all(|b| b.is_ascii_digit())
            && size.parse::<u64>().ok().and_then(|v| v.checked_mul(MIB)) == Some(rootfs_size),
        "numeric guest disk size mismatch"
    );
    Ok(())
}

fn inventory(raw: &[u8]) -> Result<()> {
    let mut previous = None;
    let mut podman = false;
    for row in strict_text(raw)?.split_terminator('\n') {
        let (name, nevra) = row
            .split_once('\t')
            .context("invalid numeric guest RPM entry")?;
        ensure!(
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+._-".contains(&b))
                && !nevra.is_empty()
                && nevra
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+:._-~^".contains(&b))
                && previous.is_none_or(|p: &str| p < row)
                && name != "skopeo"
                && !name.starts_with("skopeo-")
                && !name.starts_with("qemu")
                && !name.starts_with("libvirt-daemon-driver-qemu"),
            "invalid or forbidden numeric guest RPM"
        );
        podman |= name == "podman";
        previous = Some(row);
    }
    ensure!(podman, "numeric guest Podman inventory missing");
    Ok(())
}

// The fixed path is intentionally not configurable. Check every component
// from the trusted starting directory, without accepting symlink aliases.
fn path_stamps(root: &Path, owner: u32) -> Result<Vec<(PathBuf, Stamp)>> {
    ensure!(root.is_absolute(), "numeric guest root is not absolute");
    let mut path = root.to_owned();
    let mut result = Vec::new();
    let tail = Path::new(DIRECTORY)
        .strip_prefix("/")
        .expect("fixed absolute path");
    for component in std::iter::once(None).chain(tail.components().map(Some)) {
        if let Some(component) = component {
            path.push(component);
        }
        let stamp = stamp_directory(&path)?;
        ensure!(
            stamp.uid == owner,
            "numeric guest directory is not trusted-owned"
        );
        result.push((path.clone(), stamp));
    }
    Ok(result)
}

// No shared cache, no successful result after changed bytes, and never
// return a spawn-capable bundle or paths. Expected pin must be independent.
fn verify_at(root: &Path, owner: u32, kernel: &str, expected: &Expected) -> Result<GuestBundlePin> {
    expected.check(kernel)?;
    let directories = path_stamps(root, owner)?;
    let directory = &directories
        .last()
        .context("missing numeric guest directory")?
        .0;
    let bundle = inspect_directory(
        directory,
        kernel,
        GuestVariant::DisjointNumericEchoReleaseV1,
    )?;
    for (name, _) in FILES {
        ensure!(
            bundle.files[name].uid == owner,
            "numeric guest file is not trusted-owned"
        );
    }
    // Closed ordinary five-file bundle; receipts/debug payloads are not
    // installed assets. Only immutable OSTree-style file hardlinks allowed,
    // with inode/content stamps rechecked around all bounded reads.
    let mut entries = fs::read_dir(directory)?
        .take(FILES.len() + 1)
        .collect::<std::io::Result<Vec<_>>>()?;
    ensure!(
        entries.len() == FILES.len(),
        "unexpected numeric guest bundle files"
    );
    entries.sort_by_key(|e| e.file_name());
    ensure!(
        entries
            .iter()
            .all(|e| FILES.iter().any(|(name, _)| e.file_name() == *name)),
        "unexpected numeric guest bundle filename"
    );
    let raw = bundle.small(MANIFEST)?;
    ensure!(
        hex::encode(Sha256::digest(&raw)) == expected.pin.manifest_sha256,
        "numeric guest manifest pin mismatch"
    );
    let hashes = manifest(&raw)?;
    ensure!(
        hashes[KERNEL] == expected.pin.kernel_sha256
            && hashes[ROOTFS] == expected.pin.rootfs_sha256,
        "numeric guest payload pin mismatch"
    );
    let build = bundle.small(BUILD)?;
    ensure!(
        hex::encode(Sha256::digest(&build)) == hashes[BUILD],
        "numeric guest build checksum mismatch"
    );
    evidence(&build, expected, bundle.files[ROOTFS].size)?;
    let rpms = bundle.small(RPMS)?;
    ensure!(
        hex::encode(Sha256::digest(&rpms)) == hashes[RPMS],
        "numeric guest RPM checksum mismatch"
    );
    inventory(&rpms)?;
    for name in [KERNEL, ROOTFS] {
        ensure!(
            bundle.digest(name)? == hashes[name],
            "numeric guest payload checksum mismatch"
        );
    }
    bundle.unchanged()?;
    ensure!(
        path_stamps(root, owner)? == directories,
        "numeric guest path changed"
    );
    Ok(expected.pin.clone())
}

// Fixed production-shaped entry point remains test-only, with exact
// installed path, uid 0 and stock kernel. No runtime call sites exist.
fn verify_installed(expected: &Expected) -> Result<GuestBundlePin> {
    verify_at(Path::new("/"), 0, KERNEL_SHA256, expected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn sha(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }
    struct Fixture {
        root: PathBuf,
        directory: PathBuf,
        expected: Expected,
        kernel: String,
        owner: u32,
    }
    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir()
                .join(format!("ironcell-numeric-bundle-{}", uuid::Uuid::new_v4()));
            let directory = root.join(DIRECTORY.trim_start_matches('/'));
            fs::create_dir_all(&directory).unwrap();
            let owner = fs::metadata(&root).unwrap().uid();
            let mut f = Self {
                root,
                directory,
                owner,
                kernel: sha(b"kernel"),
                expected: Expected {
                    source: "a".repeat(40),
                    pin: GuestBundlePin {
                        manifest_sha256: "b".repeat(64),
                        kernel_sha256: sha(b"kernel"),
                        rootfs_sha256: "c".repeat(64),
                    },
                    init: "d".repeat(64),
                    agent: "e".repeat(64),
                },
            };
            f.put(KERNEL, b"kernel");
            f.put(ROOTFS, &vec![7; MIB as usize]);
            f.put(RPMS, b"podman\t5:6.2.1-1.fc45.x86_64\n");
            let build = format!(
                "schema=4\nsource_commit={}\nguest_base=quay.io/fedora/fedora-minimal@sha256:{}\nguest_base_original_tag=quay.io/fedora/fedora-minimal:45\nguest_arch=amd64\nkernel_release={}\nkernel_sha256={}\nguestd_sha256={}\nrootfs_size_mib=1\nguest_variant={}\nouter_uid_count=131072\nouter_gid_count=131072\ninit_sha256={}\n",
                f.expected.source, "f".repeat(64), KERNEL_RELEASE, f.kernel, f.expected.agent, VARIANT, f.expected.init);
            f.put(BUILD, build.as_bytes());
            f.repin();
            f
        }
        fn put(&self, name: &str, bytes: &[u8]) {
            let path = self.directory.join(name);
            fs::write(&path, bytes).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
        }
        fn repin(&mut self) {
            let mut text = String::new();
            for name in [KERNEL, ROOTFS, BUILD, RPMS] {
                let digest = sha(&fs::read(self.directory.join(name)).unwrap());
                text.push_str(&format!("{digest}  {name}\n"));
                if name == ROOTFS {
                    self.expected.pin.rootfs_sha256 = digest;
                }
            }
            self.put(MANIFEST, text.as_bytes());
            self.expected.pin.manifest_sha256 = sha(text.as_bytes());
        }
        fn verify(&self) -> Result<GuestBundlePin> {
            verify_at(&self.root, self.owner, &self.kernel, &self.expected)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn exact_closed_bundle_and_independent_pins() {
        let mut f = Fixture::new();
        assert_eq!(f.verify().unwrap(), f.expected.pin);
        f.expected.pin.manifest_sha256 = "0".repeat(64);
        assert!(f.verify().is_err());
        f.repin();
        f.expected.source = "9".repeat(40);
        assert!(f.verify().is_err());
        // Typecheck the fixed installed entry point without reading host files.
        let _: fn(&Expected) -> Result<GuestBundlePin> = verify_installed;
    }

    #[test]
    fn self_consistent_wrong_schema_identity_fields_rejected() {
        let mut f = Fixture::new();
        let original = fs::read_to_string(f.directory.join(BUILD)).unwrap();
        let source = f.expected.source.clone();
        let init = f.expected.init.clone();
        let agent = f.expected.agent.clone();
        for (from, to) in [
            ("schema=4", "schema=3"),
            ("schema=4", "schema=2"),
            (VARIANT, "disjoint_numeric_v1"),
            (VARIANT, "workload_root_remap_v1"),
            ("guest_arch=amd64", "guest_arch=arm64"),
            ("outer_uid_count=131072", "outer_uid_count=65536"),
            ("outer_gid_count=131072", "outer_gid_count=65536"),
            ("rootfs_size_mib=1", "rootfs_size_mib=01"),
            ("rootfs_size_mib=1", "rootfs_size_mib=2"),
            (KERNEL_RELEASE, "other"),
            (source.as_str(), "unknown"),
            (init.as_str(), "invalid"),
            (agent.as_str(), "invalid"),
            ("schema=4", "schema=4\nschema=4"),
            ("schema=4", "schema=4\nfixture=1"),
        ] {
            f.put(BUILD, original.replace(from, to).as_bytes());
            f.repin();
            assert!(f.verify().is_err(), "{from}");
        }
    }

    #[test]
    fn fixture_inventory_extra_files_and_payload_tamper_rejected() {
        let mut f = Fixture::new();
        f.put(
            RPMS,
            b"podman\t5:6.2.1-1.fc45.x86_64\nskopeo\t1:1.25.1-2.fc45.x86_64\n",
        );
        f.repin();
        assert!(f.verify().is_err());
        f.put(RPMS, b"podman\t5:6.2.1-1.fc45.x86_64\n");
        f.repin();
        f.put("fixture", b"fixture");
        assert!(f.verify().is_err());
        fs::remove_file(f.directory.join("fixture")).unwrap();
        assert!(f.verify().is_ok());
        f.put(ROOTFS, &vec![8; MIB as usize]);
        assert!(f.verify().is_err());
        f.repin();
        assert!(f.verify().is_ok());
        f.put(KERNEL, b"other");
        f.repin();
        assert!(f.verify().is_err());
    }

    #[test]
    fn no_alias_writable_or_oversized_assets() {
        let f = Fixture::new();
        let path = f.directory.join(RPMS);
        let other = f.root.join("alias");
        fs::rename(&path, &other).unwrap();
        symlink(&other, &path).unwrap();
        assert!(f.verify().is_err());
        fs::remove_file(&path).unwrap();
        fs::rename(other, &path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(f.verify().is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let parent = f.directory.parent().unwrap();
        let moved = parent.with_file_name("other");
        fs::rename(parent, &moved).unwrap();
        symlink(&moved, parent).unwrap();
        assert!(f.verify().is_err());
        fs::remove_file(parent).unwrap();
        fs::rename(moved, parent).unwrap();
        File::options()
            .write(true)
            .open(f.directory.join(ROOTFS))
            .unwrap()
            .set_len(8 * 1024 * MIB + 1)
            .unwrap();
        assert!(f.verify().is_err());
    }

    #[tokio::test]
    async fn production_selector_still_refuses_numeric_variant() {
        let cfg = RuntimeConfig::default();
        let error = verify_for_variant(&cfg, GuestVariant::DisjointNumericEchoReleaseV1)
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "numeric release runtime unavailable");
    }
}

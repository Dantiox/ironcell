// SPDX-License-Identifier: AGPL-3.0-only
//! Held, test-only host verification contract. This module cannot select an
//! installed guest or initiate a VM. Exact expectations must ultimately come
//! from a trusted release/ledger, not a requester or the observed manifest.
//! The complete ext4 hash binds build-time extraction evidence; this verifier
//! does not itself extract init/agent or authenticate a release signature.

use super::*;

const DIRECTORY: &str = "/usr/share/ironcell/guest-remap-numeric-echo-v1";
const VARIANT: &str = "disjoint_numeric_echo_release_v1";

const SEALED_DIRECTORY: &str = "/usr/share/ironcell/guest-remap-numeric-echo-sealed-v1";
const SEALED_VARIANT: &str = "disjoint_numeric_echo_sealed_v1";
const SEALED_INIT: &str = "49147ec58b244b29c2aa00509035a9d2f3bd2a973b947210546f1c3f90696685";

// Internal compile-time choices only. No path, variant or expected pin is
// accepted from an API request or selected by package contents.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Contract {
    Release,
    Sealed,
}
impl Contract {
    fn directory(self) -> &'static str {
        match self {
            Self::Release => DIRECTORY,
            Self::Sealed => SEALED_DIRECTORY,
        }
    }
    fn variant(self) -> &'static str {
        match self {
            Self::Release => VARIANT,
            Self::Sealed => SEALED_VARIANT,
        }
    }
    fn schema(self) -> &'static str {
        match self {
            Self::Release => "4",
            Self::Sealed => "5",
        }
    }
    fn guest_variant(self) -> GuestVariant {
        match self {
            Self::Release => GuestVariant::DisjointNumericEchoReleaseV1,
            Self::Sealed => GuestVariant::DisjointNumericEchoSealedV1,
        }
    }
}

struct Expected {
    source: String,
    pin: GuestBundlePin,
    init: String,
    agent: String,
}

impl Expected {
    fn check(&self, kernel: &str, contract: Contract) -> Result<()> {
        ensure!(
            lower_hex(&self.source, 40)
                && self.pin.valid()
                && self.pin.kernel_sha256 == kernel
                && lower_hex(&self.init, 64)
                && lower_hex(&self.agent, 64)
                && (contract != Contract::Sealed || self.init == SEALED_INIT),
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

fn evidence(raw: &[u8], expected: &Expected, rootfs_size: u64, contract: Contract) -> Result<()> {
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
        ("schema", contract.schema()),
        ("source_commit", expected.source.as_str()),
        (
            "guest_base_original_tag",
            "quay.io/fedora/fedora-minimal:45",
        ),
        ("guest_arch", "amd64"),
        ("kernel_release", KERNEL_RELEASE),
        ("kernel_sha256", expected.pin.kernel_sha256.as_str()),
        ("guestd_sha256", expected.agent.as_str()),
        ("guest_variant", contract.variant()),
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

fn inventory(raw: &[u8], contract: Contract) -> Result<()> {
    let mut previous = None;
    let mut podman = false;
    for row in strict_text(raw)?.split_terminator('\n') {
        let (name, nevra) = row
            .split_once('\t')
            .context("invalid numeric guest RPM entry")?;
        let normalized = if contract == Contract::Sealed {
            name.to_ascii_lowercase()
        } else {
            name.to_owned()
        };
        // RPM6 represents imported GPG keys as a typed pseudo-package,
        // with literal architecture (none) rather than a normal RPM arch.
        // Never allow parentheses in arbitrary package NEVRAs.
        let valid_nevra = if name == "gpg-pubkey" {
            nevra
                .strip_prefix("0:")
                .and_then(|v| v.strip_suffix(".(none)"))
                .and_then(|v| v.split_once('-'))
                .is_some_and(|(fingerprint, release)| {
                    lower_hex(fingerprint, 40) && lower_hex(release, 8)
                })
        } else {
            !nevra.is_empty()
                && nevra
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+:._-~^".contains(&b))
        };
        ensure!(
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+._-".contains(&b))
                && valid_nevra
                && previous.is_none_or(|p: &str| p < row)
                && normalized != "skopeo"
                && !normalized.starts_with("skopeo-")
                && !normalized.starts_with("qemu")
                && !normalized.starts_with("libvirt-daemon-driver-qemu"),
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
fn path_stamps(root: &Path, owner: u32, contract: Contract) -> Result<Vec<(PathBuf, Stamp)>> {
    ensure!(root.is_absolute(), "numeric guest root is not absolute");
    let mut path = root.to_owned();
    let mut result = Vec::new();
    let tail = Path::new(contract.directory())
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
fn verify_at(
    root: &Path,
    owner: u32,
    kernel: &str,
    expected: &Expected,
    contract: Contract,
) -> Result<GuestBundlePin> {
    expected.check(kernel, contract)?;
    let directories = path_stamps(root, owner, contract)?;
    let directory = &directories
        .last()
        .context("missing numeric guest directory")?
        .0;
    let bundle = inspect_directory(directory, kernel, contract.guest_variant())?;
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
    evidence(&build, expected, bundle.files[ROOTFS].size, contract)?;
    let rpms = bundle.small(RPMS)?;
    ensure!(
        hex::encode(Sha256::digest(&rpms)) == hashes[RPMS],
        "numeric guest RPM checksum mismatch"
    );
    inventory(&rpms, contract)?;
    for name in [KERNEL, ROOTFS] {
        ensure!(
            bundle.digest(name)? == hashes[name],
            "numeric guest payload checksum mismatch"
        );
    }
    bundle.unchanged()?;
    ensure!(
        path_stamps(root, owner, contract)? == directories,
        "numeric guest path changed"
    );
    Ok(expected.pin.clone())
}

// Fixed production-shaped entry point remains test-only, with exact
// installed path, uid 0 and stock kernel. No runtime call sites exist.
fn verify_installed(expected: &Expected) -> Result<GuestBundlePin> {
    verify_at(
        Path::new("/"),
        0,
        KERNEL_SHA256,
        expected,
        Contract::Release,
    )
}

fn verify_sealed_installed(expected: &Expected) -> Result<GuestBundlePin> {
    verify_at(Path::new("/"), 0, KERNEL_SHA256, expected, Contract::Sealed)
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
        contract: Contract,
    }
    impl Fixture {
        fn new() -> Self {
            Self::for_contract(Contract::Release)
        }
        fn for_contract(contract: Contract) -> Self {
            let root = std::env::temp_dir()
                .join(format!("ironcell-numeric-bundle-{}", uuid::Uuid::new_v4()));
            let directory = root.join(contract.directory().trim_start_matches('/'));
            fs::create_dir_all(&directory).unwrap();
            let owner = fs::metadata(&root).unwrap().uid();
            let mut f = Self {
                root,
                directory,
                owner,
                contract,
                kernel: sha(b"kernel"),
                expected: Expected {
                    source: "a".repeat(40),
                    pin: GuestBundlePin {
                        manifest_sha256: "b".repeat(64),
                        kernel_sha256: sha(b"kernel"),
                        rootfs_sha256: "c".repeat(64),
                    },
                    init: if contract == Contract::Sealed {
                        SEALED_INIT.to_owned()
                    } else {
                        "d".repeat(64)
                    },
                    agent: "e".repeat(64),
                },
            };
            f.put(KERNEL, b"kernel");
            f.put(ROOTFS, &vec![7; MIB as usize]);
            f.put(RPMS, b"podman\t5:6.2.1-1.fc45.x86_64\n");
            let build = format!(
                "schema={}\nsource_commit={}\nguest_base=quay.io/fedora/fedora-minimal@sha256:{}\nguest_base_original_tag=quay.io/fedora/fedora-minimal:45\nguest_arch=amd64\nkernel_release={}\nkernel_sha256={}\nguestd_sha256={}\nrootfs_size_mib=1\nguest_variant={}\nouter_uid_count=131072\nouter_gid_count=131072\ninit_sha256={}\n",
                contract.schema(), f.expected.source, "f".repeat(64), KERNEL_RELEASE, f.kernel, f.expected.agent, contract.variant(), f.expected.init);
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
            verify_at(
                &self.root,
                self.owner,
                &self.kernel,
                &self.expected,
                self.contract,
            )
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

    #[test]
    fn sealed_schema5_has_independent_fixed_directory_and_identity() {
        let mut f = Fixture::for_contract(Contract::Sealed);
        assert_eq!(f.verify().unwrap(), f.expected.pin);
        let old = Fixture::new();
        assert!(verify_at(&f.root, f.owner, &f.kernel, &f.expected, Contract::Release).is_err());
        assert!(verify_at(
            &old.root,
            old.owner,
            &old.kernel,
            &old.expected,
            Contract::Sealed
        )
        .is_err());
        // Relabelled evidence cannot authorize the other variant even with a
        // fresh internally consistent manifest. The expectation is distinct.
        let original = fs::read_to_string(f.directory.join(BUILD)).unwrap();
        for (from, to) in [
            ("schema=5", "schema=4"),
            (SEALED_VARIANT, VARIANT),
            (SEALED_VARIANT, "disjoint_numeric_v1"),
            ("outer_uid_count=131072", "outer_uid_count=65536"),
            ("outer_gid_count=131072", "outer_gid_count=65536"),
            ("guest_arch=amd64", "guest_arch=arm64"),
            (SEALED_INIT, &"d".repeat(64)),
        ] {
            f.put(BUILD, original.replace(from, to).as_bytes());
            f.repin();
            assert!(f.verify().is_err(), "{from}");
        }
        f.put(BUILD, original.as_bytes());
        f.repin();
        assert!(f.verify().is_ok());
        // Expected metadata is independently supplied; matching build/file
        // hashes alone cannot substitute for the exact sealed init.
        f.expected.init = "d".repeat(64);
        assert!(f.verify().is_err());
        let _: fn(&Expected) -> Result<GuestBundlePin> = verify_sealed_installed;
    }

    #[test]
    fn sealed_bundle_rejects_forbidden_rpms_aliases_and_tamper() {
        let mut f = Fixture::for_contract(Contract::Sealed);
        for name in [
            "skopeo",
            "skopeo-tests",
            "Skopeo",
            "QEMU-system-x86",
            "qemu-system-x86",
            "libvirt-daemon-driver-qemu",
        ] {
            let mut rows = [
                "podman\t5:6.2.1-1.fc45.x86_64".to_owned(),
                format!("{name}\t0:1.0-1.fc45.x86_64"),
            ];
            rows.sort();
            f.put(RPMS, (rows.join("\n") + "\n").as_bytes());
            f.repin();
            assert!(f.verify().is_err(), "{name}");
        }
        f.put(RPMS, b"podman\t5:6.2.1-1.fc45.x86_64\n");
        f.repin();
        assert!(verify_at(
            &f.root,
            f.owner.wrapping_add(1),
            &f.kernel,
            &f.expected,
            Contract::Sealed
        )
        .is_err());
        let rpm_path = f.directory.join(RPMS);
        fs::set_permissions(&rpm_path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(f.verify().is_err());
        fs::set_permissions(&rpm_path, fs::Permissions::from_mode(0o644)).unwrap();
        f.put("fixture", b"fixture");
        assert!(f.verify().is_err());
        fs::remove_file(f.directory.join("fixture")).unwrap();
        let other = f.root.join("alias");
        fs::rename(&f.directory, &other).unwrap();
        symlink(&other, &f.directory).unwrap();
        assert!(f.verify().is_err());
        fs::remove_file(&f.directory).unwrap();
        fs::rename(other, &f.directory).unwrap();
        f.put(ROOTFS, &vec![9; MIB as usize]);
        assert!(f.verify().is_err());
        f.repin();
        assert!(f.verify().is_ok());
    }

    #[test]
    fn exact_fedora_rpm6_key_pseudo_nevra_only() {
        let key = "gpg-pubkey\t0:4f50a6114cd5c6976a7f1179655a4b02f577861e-6888bc98.(none)\n";
        let podman = "podman\t5:6.2.1-1.fc45.x86_64\n";
        for contract in [Contract::Release, Contract::Sealed] {
            let mut f = Fixture::for_contract(contract);
            f.put(RPMS, (key.to_owned() + podman).as_bytes());
            f.repin();
            assert!(f.verify().is_ok());
            for bad in [
                key.replace("gpg-pubkey", "other-package"),
                key.replace("0:4f50", "1:4f50"),
                key.replace("6888bc98", "6888bc9"),
                key.replace(".(none)", ".x86_64"),
                key.replace("4f50", "4F50"),
            ] {
                f.put(RPMS, (bad + podman).as_bytes());
                f.repin();
                assert!(f.verify().is_err());
            }
        }
    }

    #[tokio::test]
    async fn production_selector_still_refuses_numeric_variant() {
        let cfg = RuntimeConfig::default();
        for variant in [
            GuestVariant::DisjointNumericEchoReleaseV1,
            GuestVariant::DisjointNumericEchoSealedV1,
        ] {
            let error = verify_for_variant(&cfg, variant).await.unwrap_err();
            assert_eq!(error.to_string(), "numeric release runtime unavailable");
        }
    }
}

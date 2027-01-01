// SPDX-License-Identifier: AGPL-3.0-only
//! Held real read-only selected-init proof primitives, compiled only in
//! the existing remap test target. No route, workload launch, Podman command,
//! release marker, or live compatibility proof is provided. A future caller
//! must hold the mutation lock, supply bounded trusted local inspect output,
//! enforce the durable owner/variant/retirement ledger and bound the whole
//! operation. Do not copy this into production without separate review/KVM.
use super::super::super::{
    cgroup_leaf, directory, exact_pid_membership, field, hex_id, kernel_fs, kernel_read,
    kernel_text, outer_ready, relative, start_ticks, user_namespace, MAX_MAP,
};
use super::super::{verify_numeric_mapping, MappedIdentity};
use super::{static_identity, Candidate, Inspect, Intent};
use anyhow::{ensure, Result};
use std::{fs::File, os::unix::fs::MetadataExt, path::Path};

const INSPECT_LIMIT: usize = 8192;
const STATUS_LIMIT: u64 = 65536;
const DIRECTORY_FLAGS: i32 = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
const PATH_FLAGS: i32 = libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW;

#[derive(Debug, PartialEq, Eq)]
struct KernelObject {
    dev: u64,
    inode: u64,
}
fn object(file: &File) -> Result<KernelObject> {
    let m = file.metadata()?;
    ensure!(m.ino() > 0, "invalid kernel object inode");
    Ok(KernelObject {
        dev: m.dev(),
        inode: m.ino(),
    })
}

#[derive(Debug, PartialEq, Eq)]
struct DirectoryOwner {
    root: KernelObject,
    directory: KernelObject,
    uid: u32,
    gid: u32,
}

// No caller-provided path, symlink following, file contents or recursion.
// Kernel's one intentional proc root magic link is opened separately from
// all directory components. The caller retains the root and target FDs.
fn fixed_nginx_directory(root: &File) -> Result<(File, DirectoryOwner)> {
    ensure!(root.metadata()?.is_dir(), "process root not directory");
    let var = relative(root, "var", PATH_FLAGS)?;
    let cache = relative(&var, "cache", PATH_FLAGS)?;
    let nginx = relative(&cache, "nginx", PATH_FLAGS)?;
    let m = nginx.metadata()?;
    ensure!(m.is_dir(), "fixed nginx owner target not a directory");
    let owner = DirectoryOwner {
        root: object(root)?,
        directory: object(&nginx)?,
        uid: m.uid(),
        gid: m.gid(),
    };
    Ok((nginx, owner))
}
fn check_nginx_owner(owner: &DirectoryOwner) -> Result<()> {
    // Exact pinned source Dockerfile UID101:GID0; observed from the outer
    // namespace after shift. Inode group is not a process supplementary
    // group. No correction/repair if any actual ownership differs.
    ensure!(
        owner.uid == 65637 && owner.gid == 65536,
        "nginx image owner mismatch"
    );
    Ok(())
}

fn mount_namespace(proc: &File) -> Result<File> {
    let ns = relative(proc, "ns", DIRECTORY_FLAGS)?;
    // Fixed kernel magic link; not a path supplied by workload.
    let mnt = relative(&ns, "mnt", libc::O_RDONLY)?;
    kernel_fs(&mnt, libc::NSFS_MAGIC)?;
    Ok(mnt)
}

fn pinned_proc(pid: u32) -> Result<File> {
    ensure!(pid > 0 && pid <= i32::MAX as u32, "invalid selected PID");
    let proc = directory(Path::new("/proc"))?;
    kernel_fs(&proc, libc::PROC_SUPER_MAGIC)?;
    let selected = relative(&proc, &pid.to_string(), DIRECTORY_FLAGS)?;
    kernel_fs(&selected, libc::PROC_SUPER_MAGIC)?;
    Ok(selected)
}

fn pinned_cgroup(proc: &File, inspect: &Inspect) -> Result<File> {
    let leaf = cgroup_leaf(&kernel_text(proc, "cgroup", 4096)?, &inspect.id)?;
    let base = directory(Path::new("/sys/fs/cgroup"))?;
    kernel_fs(&base, libc::CGROUP2_SUPER_MAGIC)?;
    let parent = relative(&base, "libpod_parent", DIRECTORY_FLAGS)?;
    kernel_fs(&parent, libc::CGROUP2_SUPER_MAGIC)?;
    let cgroup = relative(&parent, &leaf, DIRECTORY_FLAGS)?;
    kernel_fs(&cgroup, libc::CGROUP2_SUPER_MAGIC)?;
    ensure!(
        kernel_read(&cgroup, "pids.max", 64)? == b"512\n",
        "actual pids limit mismatch"
    );
    exact_pid_membership(
        &kernel_text(&cgroup, "cgroup.procs", STATUS_LIMIT)?,
        inspect.pid,
    )?;
    Ok(cgroup)
}

fn parse_inspect(raw: &[u8], intent: &Intent) -> Result<Inspect> {
    intent.valid()?;
    ensure!(
        !raw.is_empty() && raw.len() <= INSPECT_LIMIT,
        "inspect output bound"
    );
    let mut i: Inspect = serde_json::from_slice(raw)?;
    // Existing Podman image verification accepts its known full bare ID
    // or sha256-prefixed ID spelling, never a short ID/name/tag.
    if hex_id(&i.image_id) {
        i.image_id = format!("sha256:{}", i.image_id);
    }
    static_identity(intent, &i)?;
    ensure!(i.running, "selected workload not running");
    Ok(i)
}

#[derive(Debug, PartialEq, Eq)]
struct Facts {
    ticks: u64,
    own_user: KernelObject,
    own_mount: KernelObject,
    child_user: KernelObject,
    child_mount: KernelObject,
    cgroup: KernelObject,
    mapped: MappedIdentity,
    groups: String,
    filters: String,
    owner: Option<DirectoryOwner>,
}

// Keep sampled namespace, cgroup and fixed directory/root FDs alive across
// re-inspection and comparison (not merely inode numbers). This prevents
// recycling an observed kernel object while the second sample is acquired.
struct PinnedSample {
    facts: Facts,
    _own_user: File,
    _own_mount: File,
    _child_user: File,
    _child_mount: File,
    _cgroup: File,
    _owner: Option<(File, File)>,
}

fn read_sample(own: &File, proc: &File, intent: &Intent, i: &Inspect) -> Result<PinnedSample> {
    outer_ready()?;
    static_identity(intent, i)?;
    ensure!(i.running, "selected workload not running");
    let ticks = start_ticks(i.pid, &kernel_text(proc, "stat", STATUS_LIMIT)?)?;
    let own_user = user_namespace(own)?;
    let own_mount = mount_namespace(own)?;
    let child_user = user_namespace(proc)?;
    let child_mount = mount_namespace(proc)?;
    let own_user_id = object(&own_user)?;
    let own_mount_id = object(&own_mount)?;
    let child_user_id = object(&child_user)?;
    let child_mount_id = object(&child_mount)?;
    ensure!(
        own_user_id != child_user_id && own_mount_id != child_mount_id,
        "workload namespace not distinct"
    );
    let expected = intent.candidate.spec().id;
    let status = kernel_text(proc, "status", STATUS_LIMIT)?;
    let mapped = verify_numeric_mapping(
        expected,
        expected,
        &kernel_read(own, "uid_map", MAX_MAP)?,
        &kernel_read(own, "gid_map", MAX_MAP)?,
        &kernel_read(proc, "uid_map", MAX_MAP)?,
        &kernel_read(proc, "gid_map", MAX_MAP)?,
        &status,
    )?;
    let cgroup = pinned_cgroup(proc, i)?;
    let cgroup_id = object(&cgroup)?;
    let (owner, owner_fds) = match intent.candidate {
        Candidate::HttpEcho1000 => (None, None),
        Candidate::Nginx101 => {
            // Fixed proc magic link only. Do not read an arbitrary process
            // root path or follow any symlink in the image directory chain.
            let root = relative(proc, "root", libc::O_PATH | libc::O_DIRECTORY)?;
            let (target, owner) = fixed_nginx_directory(&root)?;
            check_nginx_owner(&owner)?;
            (Some(owner), Some((root, target)))
        }
    };
    ensure!(
        ticks == start_ticks(i.pid, &kernel_text(proc, "stat", STATUS_LIMIT)?)?,
        "selected process changed during sample"
    );
    // Recheck identity of the process namespaces at the end of the sample;
    // a pinned FD alone is not proof the process is still in that namespace.
    ensure!(
        object(&user_namespace(proc)?)? == child_user_id
            && object(&mount_namespace(proc)?)? == child_mount_id,
        "selected process namespace changed"
    );
    Ok(PinnedSample {
        facts: Facts {
            ticks,
            own_user: own_user_id,
            own_mount: own_mount_id,
            child_user: child_user_id,
            child_mount: child_mount_id,
            cgroup: cgroup_id,
            mapped,
            groups: field(&status, "Groups:")?.into(),
            filters: field(&status, "Seccomp_filters:")?.into(),
            owner,
        },
        _own_user: own_user,
        _own_mount: own_mount,
        _child_user: child_user,
        _child_mount: child_mount,
        _cgroup: cgroup,
        _owner: owner_fds,
    })
}

#[derive(Debug, PartialEq, Eq)]
struct PrivateReceipt {
    container_id_sha256: String,
    guest_uid: u32,
    guest_gid: u32,
}

fn stable_receipt(
    intent: &Intent,
    first: &Inspect,
    before: &Facts,
    after: &Inspect,
    second: &Facts,
    durable_hash: Option<&str>,
) -> Result<PrivateReceipt> {
    let hash = static_identity(intent, first)?;
    ensure!(
        first.running && first == after && before == second,
        "selected object or process changed"
    );
    ensure!(
        before.own_user != before.child_user && before.own_mount != before.child_mount,
        "namespace not distinct"
    );
    let expected_mapped = 65536 + intent.candidate.spec().id;
    ensure!(
        before.mapped.guest_uid == expected_mapped && before.mapped.guest_gid == expected_mapped,
        "mapped identity mismatch"
    );
    match (intent.candidate, &before.owner) {
        (Candidate::HttpEcho1000, None) => {}
        (Candidate::Nginx101, Some(owner)) => check_nginx_owner(owner)?,
        _ => anyhow::bail!("directory ownership proof mismatch"),
    }
    if let Some(expected) = durable_hash {
        ensure!(
            hex_id(expected) && expected == hash,
            "durable object identity changed"
        );
    }
    Ok(PrivateReceipt {
        container_id_sha256: hash,
        guest_uid: before.mapped.guest_uid,
        guest_gid: before.mapped.guest_gid,
    })
}

// This is the actual read-only primitive, not a production route. Its
// caller must provide a fresh trusted projection from exactly one local
// Podman object, not user-supplied JSON. The closure runs one bounded
// reinspection between pinned kernel samples; it is not implemented here.
// Never expose Inspect/Facts/raw errors. Current guest health-only binary
// does not compile this module.
fn observe_selected(
    intent: &Intent,
    first_raw: &[u8],
    durable_hash: Option<&str>,
    reinspect: impl FnOnce() -> Result<Vec<u8>>,
) -> Result<PrivateReceipt> {
    let first = parse_inspect(first_raw, intent)?;
    if let Some(expected) = durable_hash {
        ensure!(
            hex_id(expected) && static_identity(intent, &first)? == expected,
            "durable object identity changed"
        );
    }
    outer_ready()?;
    let own = pinned_proc(std::process::id())?;
    let proc = pinned_proc(first.pid)?;
    let before = read_sample(&own, &proc, intent, &first)?;
    let after = parse_inspect(&reinspect()?, intent)?;
    ensure!(first == after, "selected inspected object changed");
    let second = read_sample(&own, &proc, intent, &after)?;
    stable_receipt(
        intent,
        &first,
        &before.facts,
        &after,
        &second.facts,
        durable_hash,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{symlink, DirBuilderExt},
        path::PathBuf,
    };
    fn inspected(intent: &Intent) -> Vec<u8> {
        let i = super::super::inspect(intent);
        serde_json::to_vec(
            &serde_json::json!({"id":i.id,"name":i.name,"image_id":i.image_id,
            "manifest":i.manifest,"label":i.label,"user":i.user,"running":i.running,"pid":i.pid,
            "status":i.status,"mount_count":i.mount_count,"port_count":i.port_count}),
        )
        .unwrap()
    }
    fn ko(n: u64) -> KernelObject {
        KernelObject { dev: 1, inode: n }
    }
    fn facts(candidate: Candidate) -> Facts {
        let id = 65536 + candidate.spec().id;
        Facts {
            ticks: 10,
            own_user: ko(1),
            own_mount: ko(2),
            child_user: ko(3),
            child_mount: ko(4),
            cgroup: ko(5),
            mapped: MappedIdentity {
                guest_uid: id,
                guest_gid: id,
            },
            groups: "".into(),
            filters: "1".into(),
            owner: (candidate == Candidate::Nginx101).then_some(DirectoryOwner {
                root: ko(6),
                directory: ko(7),
                uid: 65637,
                gid: 65536,
            }),
        }
    }
    #[test]
    fn exact_bounded_inspect_and_no_calls_before_mismatch() {
        for candidate in [Candidate::HttpEcho1000, Candidate::Nginx101] {
            let intent = super::super::intent(candidate);
            let raw = inspected(&intent);
            let first = parse_inspect(&raw, &intent).unwrap();
            let mut value: serde_json::Value = serde_json::from_slice(&raw).unwrap();
            value["image_id"] =
                serde_json::json!(candidate.spec().config.strip_prefix("sha256:").unwrap());
            assert_eq!(
                parse_inspect(&serde_json::to_vec(&value).unwrap(), &intent).unwrap(),
                first
            );
            for (key, bad) in [
                ("id", serde_json::json!("short")),
                ("image_id", serde_json::json!("bad")),
                ("manifest", serde_json::json!("bad")),
                ("label", serde_json::json!("wrong")),
                ("user", serde_json::json!("0:0")),
                ("pid", serde_json::json!(0)),
                ("running", serde_json::json!(false)),
                ("port_count", serde_json::json!(1)),
                ("mount_count", serde_json::json!(1)),
                ("extra", serde_json::json!(true)),
            ] {
                let mut wrong = value.clone();
                wrong[key] = bad;
                let wrong = serde_json::to_vec(&wrong).unwrap();
                assert!(
                    observe_selected(&intent, &wrong, None, || panic!("must not reinspect"))
                        .is_err()
                );
            }
            assert!(
                observe_selected(&intent, &raw, Some(&"b".repeat(64)), || panic!(
                    "wrong durable ID"
                ))
                .is_err()
            );
            let mut dup = String::from_utf8(raw.clone()).unwrap();
            dup.pop();
            dup.push_str(",\"id\":\"other\"}");
            assert!(parse_inspect(dup.as_bytes(), &intent).is_err());
            assert!(parse_inspect(&vec![0; INSPECT_LIMIT + 1], &intent).is_err());
        }
    }
    #[test]
    fn stable_selected_identity_and_volatile_facts_not_durable() {
        for candidate in [Candidate::HttpEcho1000, Candidate::Nginx101] {
            let intent = super::super::intent(candidate);
            let first = parse_inspect(&inspected(&intent), &intent).unwrap();
            let before = facts(candidate);
            let receipt =
                stable_receipt(&intent, &first, &before, &first, &facts(candidate), None).unwrap();
            assert_eq!(receipt.guest_uid, 65536 + candidate.spec().id);
            assert_eq!(receipt.guest_gid, receipt.guest_uid);
            assert!(stable_receipt(
                &intent,
                &first,
                &before,
                &first,
                &facts(candidate),
                Some(&receipt.container_id_sha256)
            )
            .is_ok());
            let mut changed = first.clone();
            changed.pid = 43;
            assert!(
                stable_receipt(&intent, &first, &before, &changed, &facts(candidate), None)
                    .is_err()
            );
            for n in 0..7 {
                let mut changed = facts(candidate);
                match n {
                    0 => changed.ticks += 1,
                    1 => changed.child_user.inode += 1,
                    2 => changed.child_mount.inode += 1,
                    3 => changed.cgroup.inode += 1,
                    4 => changed.groups = "65537".into(),
                    5 => changed.filters = "2".into(),
                    _ => changed.mapped.guest_uid += 1,
                }
                assert!(stable_receipt(&intent, &first, &before, &first, &changed, None).is_err());
            }
            let mut both_wrong = facts(candidate);
            both_wrong.mapped.guest_uid = 65536;
            assert!(
                stable_receipt(&intent, &first, &both_wrong, &first, &both_wrong, None).is_err()
            );
            if candidate == Candidate::Nginx101 {
                let mut both_wrong = facts(candidate);
                both_wrong.owner.as_mut().unwrap().uid = 101;
                assert!(
                    stable_receipt(&intent, &first, &both_wrong, &first, &both_wrong, None)
                        .is_err()
                );
            }
            let mut replacement = first.clone();
            replacement.id = "c".repeat(64);
            assert!(stable_receipt(
                &intent,
                &replacement,
                &before,
                &replacement,
                &facts(candidate),
                Some(&receipt.container_id_sha256)
            )
            .is_err());
        }
    }
    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    #[test]
    fn actual_fixed_path_fd_rejects_symlink_and_non_directory() {
        let path =
            std::env::temp_dir().join(format!("ironcell-numeric-owner-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let _scratch = Scratch(path.clone());
        fs::create_dir_all(path.join("var/cache/nginx")).unwrap();
        let root = directory(&path).unwrap();
        let (target, owner) = fixed_nginx_directory(&root).unwrap();
        let meta = target.metadata().unwrap();
        assert_eq!((owner.uid, owner.gid), (meta.uid(), meta.gid()));
        assert_eq!(owner.directory, object(&target).unwrap());
        // Not a test of shifted image ownership: explicitly synthetic
        // positive and negative inode metadata, no chown on the host.
        assert!(check_nginx_owner(&DirectoryOwner {
            root: ko(1),
            directory: ko(2),
            uid: 65637,
            gid: 65536
        })
        .is_ok());
        assert!(check_nginx_owner(&DirectoryOwner {
            root: ko(1),
            directory: ko(2),
            uid: 101,
            gid: 0
        })
        .is_err());
        drop(target);
        fs::remove_dir(path.join("var/cache/nginx")).unwrap();
        fs::create_dir(path.join("other")).unwrap();
        symlink(path.join("other"), path.join("var/cache/nginx")).unwrap();
        assert!(fixed_nginx_directory(&root).is_err());
        fs::remove_file(path.join("var/cache/nginx")).unwrap();
        fs::write(path.join("var/cache/nginx"), b"fixture").unwrap();
        assert!(fixed_nginx_directory(&root).is_err());
        fs::remove_file(path.join("var/cache/nginx")).unwrap();
        fs::remove_dir(path.join("var/cache")).unwrap();
        symlink(path.join("other"), path.join("var/cache")).unwrap();
        assert!(fixed_nginx_directory(&root).is_err());
        fs::remove_file(path.join("var/cache")).unwrap();
        fs::remove_dir(path.join("var")).unwrap();
        symlink(path.join("other"), path.join("var")).unwrap();
        assert!(fixed_nginx_directory(&root).is_err());
    }
    #[test]
    fn actual_proc_fd_and_namespace_type_are_read_only() {
        let proc = pinned_proc(std::process::id()).unwrap();
        assert!(kernel_fs(&proc, libc::PROC_SUPER_MAGIC).is_ok());
        assert!(kernel_fs(&user_namespace(&proc).unwrap(), libc::NSFS_MAGIC).is_ok());
        assert!(kernel_fs(&mount_namespace(&proc).unwrap(), libc::NSFS_MAGIC).is_ok());
        assert!(pinned_proc(0).is_err());
        assert!(pinned_proc(u32::MAX).is_err());
    }
}

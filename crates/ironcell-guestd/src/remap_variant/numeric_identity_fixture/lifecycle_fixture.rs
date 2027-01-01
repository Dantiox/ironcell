// SPDX-License-Identifier: AGPL-3.0-only
//! Test-only closed positive remap lifecycle oracle. Every receipt and
//! kernel sample is synthetic, not process/FD provenance or actual KVM.
//! No commands, sockets, paths, files, Podman, guest routes, or state writes.
use super::super::{cgroup_leaf, exact_pid_membership, field, hex_id, start_ticks};
use super::{status, verify_numeric_mapping, CHILD, OUTER};
use crate::image_policy;
use anyhow::{ensure, Result};
use ironcell_core::{
    HTTP_ECHO_REMAP_CONFIG_DIGEST, HTTP_ECHO_REMAP_IMAGE, HTTP_ECHO_REMAP_MANIFEST_DIGEST,
    NGINX_READONLY_IMAGE,
};
use serde::Deserialize;

mod kernel_proof;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Candidate {
    HttpEcho1000,
    Nginx101,
}

#[derive(Clone, Copy)]
struct Spec {
    image: &'static str,
    manifest: &'static str,
    config: &'static str,
    id: u32,
    label: &'static str,
}
impl Candidate {
    fn spec(self) -> Spec {
        match self {
            Self::HttpEcho1000 => Spec {
                image: HTTP_ECHO_REMAP_IMAGE,
                manifest: HTTP_ECHO_REMAP_MANIFEST_DIGEST,
                config: HTTP_ECHO_REMAP_CONFIG_DIGEST,
                id: 1000,
                label: "http_echo_1000_numeric_fixture_v1",
            },
            Self::Nginx101 => Spec {
                image: NGINX_READONLY_IMAGE,
                manifest: "sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8",
                config: "sha256:005e8888e201134b2cc14026d226638eb1ff8e3f011360b3cdd707c4c66cf4f1",
                id: 101,
                label: "nginx_101_numeric_fixture_v1",
            },
        }
    }
}

// Prospective internal input only. Fixed candidate chooses every policy
// detail; unknown fields including user, image, ports and argv are rejected.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    candidate: Candidate,
    name: String,
}
impl Intent {
    fn valid(&self) -> Result<()> {
        ironcell_core::validate_container_name(&self.name)?;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Reserved,
    Posting,
    Registered,
    Retired,
}
#[derive(Debug)]
struct Lifecycle {
    intent: Intent,
    phase: Phase,
    durable_hash: Option<String>,
}

impl Lifecycle {
    fn fresh(intent: Intent, exact_empty_inventory: bool, no_volumes: bool) -> Result<Self> {
        intent.valid()?;
        ensure!(
            exact_empty_inventory && no_volumes,
            "fresh guest not verified"
        );
        Ok(Self {
            intent,
            phase: Phase::Reserved,
            durable_hash: None,
        })
    }

    // The durable may-have-posted latch is a model of prerequisites from
    // the host ledger tests. Even failed preparation cannot retry here.
    fn begin(&mut self, pull: &[u8], metadata: &[u8]) -> Result<Vec<String>> {
        ensure!(self.phase == Phase::Reserved, "already attempted");
        self.phase = Phase::Posting;
        let spec = self.intent.candidate.spec();
        let image = match image_policy::select_numeric_fixture(pull, metadata, spec.image).and_then(
            |image| {
                image.verify_exact(spec.image, spec.config)?;
                Ok(image)
            },
        ) {
            Ok(image) => image,
            Err(error) => {
                self.phase = Phase::Retired;
                return Err(error);
            }
        };
        // An argv vector only: NEVER passed to Command. Stock entrypoint,
        // CMD and configured image ENV are untouched, no caller override.
        Ok([
            "run",
            "-d",
            "--log-driver=k8s-file",
            "--network=pasta",
            "--pull=never",
            "--image-volume=ignore",
            "--systemd=false",
            "--cap-drop=ALL",
            "--pids-limit=512",
            "--security-opt=no-new-privileges",
            "--uidmap=0:65536:65536",
            "--gidmap=0:65536:65536",
            "--memory=128m",
            "--cpus=1",
        ]
        .into_iter()
        .map(str::to_owned)
        .chain([
            format!("--name={}", self.intent.name),
            format!("--label=io.ironcell.runtime-profile={}", spec.label),
            format!(
                "--security-opt=seccomp={}",
                crate::security::VENDOR_SECCOMP_PROFILE
            ),
            format!("--user={}:{}", spec.id, spec.id),
            image.reference().to_owned(),
        ])
        .collect())
    }

    fn register(
        &mut self,
        before: &Inspect,
        first: &Sample,
        after: &Inspect,
        second: &Sample,
    ) -> Result<()> {
        ensure!(self.phase == Phase::Posting, "not posting");
        let hash = match running_proof(&self.intent, before, first, after, second) {
            Ok(hash) => hash,
            Err(error) => {
                self.phase = Phase::Retired;
                return Err(error);
            }
        };
        self.durable_hash = Some(hash);
        self.phase = Phase::Registered;
        Ok(())
    }

    fn same_object(&self, inspect: &Inspect) -> Result<()> {
        ensure!(self.phase == Phase::Registered, "not registered");
        let hash = static_identity(&self.intent, inspect)?;
        ensure!(
            self.durable_hash.as_deref() == Some(&hash),
            "object identity changed"
        );
        Ok(())
    }

    // A restart never calls begin/pull/run. PID/ticks and ns may change
    // across boot, but both same-boot samples and the durable ID must pass.
    fn reobserve(
        &self,
        before: &Inspect,
        first: &Sample,
        after: &Inspect,
        second: &Sample,
    ) -> Result<()> {
        self.same_object(before)?;
        let hash = running_proof(&self.intent, before, first, after, second)?;
        ensure!(
            self.durable_hash.as_deref() == Some(&hash),
            "object identity changed"
        );
        Ok(())
    }

    fn observe_stopped(&self, after: &Inspect) -> Result<()> {
        self.same_object(after)?;
        ensure!(!after.running && after.pid == 0, "stop unverified");
        Ok(())
    }

    fn retire(&mut self, stopped: &Inspect, empty_after_remove: bool) -> Result<()> {
        self.observe_stopped(stopped)?;
        // Once removal might happen, never permit new admission. Unknown
        // removal outcome is still retired/quarantined, not empty-reusable.
        self.phase = Phase::Retired;
        ensure!(empty_after_remove, "removal unverified");
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Inspect {
    id: String,
    name: String,
    image_id: String,
    manifest: String,
    label: String,
    user: String,
    running: bool,
    pid: u32,
    status: String,
    mount_count: usize,
    port_count: usize,
}

// Actual production must project these from bounded exact Podman inspect;
// a mock receipt or label cannot establish historical configuration.
fn static_identity(intent: &Intent, i: &Inspect) -> Result<String> {
    let spec = intent.candidate.spec();
    ensure!(
        i.name == intent.name
            && hex_id(&i.id)
            && i.id.bytes().any(|b| b != b'0')
            && i.image_id == spec.config
            && i.manifest == spec.manifest
            && i.label == spec.label
            && i.user == format!("{}:{}", spec.id, spec.id)
            && i.mount_count == 0
            && i.port_count == 0,
        "static identity mismatch"
    );
    ensure!(
        if i.running {
            i.pid > 1 && i.pid <= i32::MAX as u32 && i.status == "running"
        } else {
            i.pid == 0
                && matches!(
                    i.status.as_str(),
                    "configured" | "created" | "exited" | "stopped"
                )
        },
        "process state mismatch"
    );
    Ok(ironcell_core::auth::hash_token(&i.id))
}

// Synthetic projection of fixed /var/cache/nginx directory metadata. In a
// future real probe the trusted pinned /proc/PID/root FD must be acquired
// under stable procfs object identity, and each fixed relative component
// opened O_DIRECTORY|O_NOFOLLOW. fstat only; no contents, arbitrary path,
// symlink, recursive walk or ownership repair. The root FD pin and nofollow
// are merely modeled here, never claimed from caller booleans at runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DirectoryProof {
    pinned_process_root: bool,
    relative_no_follow: bool,
    fixed_components: [&'static str; 3],
    is_directory: bool,
    dev: u64,
    inode: u64,
    uid: u32,
    gid: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Sample {
    proc_pinned: bool,
    procfs: bool,
    stat_before: String,
    stat_after: String,
    own_namespace: (u64, u64),
    child_namespace: (u64, u64),
    nsfs: bool,
    outer_uid: Vec<u8>,
    outer_gid: Vec<u8>,
    child_uid: Vec<u8>,
    child_gid: Vec<u8>,
    status: String,
    cgroup: String,
    members: String,
    cgroup2: bool,
    cgroup_identity: (u64, u64),
    pids_max: String,
    directory: Option<DirectoryProof>,
}

fn check_sample(intent: &Intent, i: &Inspect, s: &Sample) -> Result<()> {
    ensure!(
        s.proc_pinned
            && s.procfs
            && s.nsfs
            && s.cgroup2
            && s.own_namespace != s.child_namespace
            && s.own_namespace.1 > 0
            && s.child_namespace.1 > 0
            && s.cgroup_identity.1 > 0,
        "kernel object provenance unverified"
    );
    ensure!(
        start_ticks(i.pid, &s.stat_before)? == start_ticks(i.pid, &s.stat_after)?,
        "process changed"
    );
    cgroup_leaf(&s.cgroup, &i.id)?;
    exact_pid_membership(&s.members, i.pid)?;
    ensure!(s.pids_max == "512\n", "pids limit mismatch");
    let expected = intent.candidate.spec().id;
    let mapped = verify_numeric_mapping(
        expected,
        expected,
        &s.outer_uid,
        &s.outer_gid,
        &s.child_uid,
        &s.child_gid,
        &s.status,
    )?;
    match (intent.candidate, &s.directory) {
        (Candidate::HttpEcho1000, None) => {}
        (Candidate::Nginx101, Some(d)) => {
            ensure!(
                d.pinned_process_root
                    && d.relative_no_follow
                    && d.is_directory
                    && d.fixed_components == ["var", "cache", "nginx"]
                    && d.inode > 0
                    && d.uid == mapped.guest_uid
                    && d.gid == 65536,
                "fixed nginx owner unverified"
            );
        }
        _ => anyhow::bail!("unexpected directory proof"),
    }
    Ok(())
}

fn running_proof(
    intent: &Intent,
    before: &Inspect,
    first: &Sample,
    after: &Inspect,
    second: &Sample,
) -> Result<String> {
    let hash = static_identity(intent, before)?;
    ensure!(
        before.running && before == after,
        "unstable inspected object"
    );
    check_sample(intent, before, first)?;
    check_sample(intent, after, second)?;
    // Compare stable selected facts, not unrelated mutable /proc/status
    // counters or the whole cgroup.procs membership of other processes.
    ensure!(
        start_ticks(before.pid, &first.stat_before)?
            == start_ticks(after.pid, &second.stat_before)?
            && first.own_namespace == second.own_namespace
            && first.child_namespace == second.child_namespace
            && first.cgroup_identity == second.cgroup_identity
            && first.directory == second.directory
            && field(&first.status, "Groups:")? == field(&second.status, "Groups:")?
            && field(&first.status, "Seccomp_filters:")?
                == field(&second.status, "Seccomp_filters:")?,
        "unstable selected process facts"
    );
    Ok(hash)
}

fn intent(candidate: Candidate) -> Intent {
    Intent {
        candidate,
        name: "numeric-test".into(),
    }
}
fn image_bytes(candidate: Candidate) -> (Vec<u8>, Vec<u8>) {
    let spec = candidate.spec();
    (
        format!("{}\n", spec.config).into_bytes(),
        serde_json::to_vec(&serde_json::json!({
            "id":spec.config, "digest":spec.manifest,"repo_digests":[spec.image],"volumes":null
        }))
        .unwrap(),
    )
}
fn inspect(intent: &Intent) -> Inspect {
    let spec = intent.candidate.spec();
    Inspect {
        id: "a".repeat(64),
        name: intent.name.clone(),
        image_id: spec.config.into(),
        manifest: spec.manifest.into(),
        label: spec.label.into(),
        user: format!("{}:{}", spec.id, spec.id),
        running: true,
        pid: 42,
        status: "running".into(),
        mount_count: 0,
        port_count: 0,
    }
}
fn stat(pid: u32, ticks: u64) -> String {
    let mut fields = vec!["S".to_owned(); 20];
    fields[19] = ticks.to_string();
    format!("{pid} (fixture) {}\n", fields.join(" "))
}
fn sample(intent: &Intent, i: &Inspect) -> Sample {
    let mapped = 65536 + intent.candidate.spec().id;
    Sample {
        proc_pinned: true,
        procfs: true,
        stat_before: stat(i.pid, 123),
        stat_after: stat(i.pid, 123),
        own_namespace: (1, 1),
        child_namespace: (1, 2),
        nsfs: true,
        outer_uid: OUTER.to_vec(),
        outer_gid: OUTER.to_vec(),
        child_uid: CHILD.to_vec(),
        child_gid: CHILD.to_vec(),
        status: status(mapped, mapped, ""),
        cgroup: format!("0::/libpod_parent/libpod-{}\n", i.id),
        members: format!("{}\n", i.pid),
        cgroup2: true,
        cgroup_identity: (3, 4),
        pids_max: "512\n".into(),
        directory: (intent.candidate == Candidate::Nginx101).then_some(DirectoryProof {
            pinned_process_root: true,
            relative_no_follow: true,
            fixed_components: ["var", "cache", "nginx"],
            is_directory: true,
            dev: 1,
            inode: 8,
            uid: 65637,
            gid: 65536,
        }),
    }
}
fn stopped(mut i: Inspect) -> Inspect {
    i.running = false;
    i.pid = 0;
    i.status = "stopped".into();
    i
}

#[test]
fn exact_closed_intent_does_not_allow_any_override() {
    let raw = serde_json::json!({"candidate":"http_echo1000","name":"numeric-test"});
    assert!(serde_json::from_value::<Intent>(raw.clone())
        .unwrap()
        .valid()
        .is_ok());
    for key in [
        "image",
        "user",
        "ports",
        "env",
        "volumes",
        "command",
        "entrypoint",
        "caps",
        "devices",
        "privileged",
        "exec",
        "runtime_profile",
        "publication_scope",
    ] {
        let mut bad = raw.clone();
        bad[key] = serde_json::json!(null);
        assert!(serde_json::from_value::<Intent>(bad).is_err());
    }
    assert!(serde_json::from_value::<Intent>(
        serde_json::json!({"candidate":"arbitrary","name":"numeric-test"})
    )
    .is_err());
    let mut invalid = intent(Candidate::HttpEcho1000);
    invalid.name = "../escape".into();
    assert!(Lifecycle::fresh(invalid, true, true).is_err());
    assert!(Lifecycle::fresh(intent(Candidate::HttpEcho1000), false, true).is_err());
    assert!(Lifecycle::fresh(intent(Candidate::HttpEcho1000), true, false).is_err());
}

#[test]
fn both_exact_images_and_same_object_lifecycle_without_ports_or_fallback() {
    for candidate in [Candidate::HttpEcho1000, Candidate::Nginx101] {
        let intent = intent(candidate);
        let spec = candidate.spec();
        let (pull, meta) = image_bytes(candidate);
        let mut cell = Lifecycle::fresh(intent.clone(), true, true).unwrap();
        let args = cell.begin(&pull, &meta).unwrap();
        assert_eq!(args.last().unwrap(), spec.config);
        assert!(args.contains(&format!("--user={}:{}", spec.id, spec.id)));
        assert!(
            args.contains(&"--uidmap=0:65536:65536".into())
                && args.contains(&"--gidmap=0:65536:65536".into())
        );
        for bad in [
            "-p",
            "--publish",
            "--volume",
            "--env",
            "--entrypoint",
            "--cap-add",
            "--group-add",
            "--replace",
            "--privileged",
            "--userns",
            "--device",
        ] {
            assert!(!args
                .iter()
                .any(|arg| arg == bad || arg.starts_with(&format!("{bad}="))));
        }
        assert!(cell.begin(&pull, &meta).is_err());
        let before = inspect(&intent);
        let first = sample(&intent, &before);
        cell.register(&before, &first, &before, &first).unwrap();
        assert_eq!(
            cell.durable_hash.as_deref(),
            Some(ironcell_core::auth::hash_token(&before.id).as_str())
        );
        cell.observe_stopped(&stopped(before.clone())).unwrap();
        let mut reboot = before.clone();
        reboot.pid = 84;
        let mut after = sample(&intent, &reboot);
        after.stat_before = stat(84, 321);
        after.stat_after = stat(84, 321);
        after.child_namespace = (1, 3);
        cell.reobserve(&reboot, &after, &reboot, &after).unwrap();
        cell.retire(&stopped(reboot), true).unwrap();
        assert!(cell.begin(&pull, &meta).is_err());
        assert_eq!(cell.phase, Phase::Retired);
    }
}

#[test]
fn selected_image_and_metadata_never_fall_back() {
    let candidate = Candidate::HttpEcho1000;
    let (pull, meta) = image_bytes(candidate);
    let value: serde_json::Value = serde_json::from_slice(&meta).unwrap();
    let mut failures = Vec::new();
    for (field, bad) in [
        (
            "id",
            serde_json::json!(format!("sha256:{}", "f".repeat(64))),
        ),
        (
            "digest",
            serde_json::json!(format!("sha256:{}", "f".repeat(64))),
        ),
        ("repo_digests", serde_json::json!([])),
        ("volumes", serde_json::json!({"/data":{}})),
    ] {
        let mut changed = value.clone();
        changed[field] = bad;
        failures.push((pull.clone(), serde_json::to_vec(&changed).unwrap()));
    }
    let mut missing = value.clone();
    missing.as_object_mut().unwrap().remove("volumes");
    failures.push((pull.clone(), serde_json::to_vec(&missing).unwrap()));
    failures.push((b"short\n".to_vec(), meta.clone()));
    failures.push((vec![0; 257], meta.clone()));
    failures.push((pull.clone(), vec![0; 32769]));
    for (p, m) in failures {
        let mut cell = Lifecycle::fresh(intent(candidate), true, true).unwrap();
        assert!(cell.begin(&p, &m).is_err());
        assert_eq!(cell.phase, Phase::Retired);
        assert!(cell.begin(&pull, &meta).is_err());
        let i = inspect(&cell.intent);
        let s = sample(&cell.intent, &i);
        assert!(cell.register(&i, &s, &i, &s).is_err());
    }
}

#[test]
fn fails_closed_on_static_or_kernel_binding_mismatch() {
    let intent = intent(Candidate::Nginx101);
    let i = inspect(&intent);
    let s = sample(&intent, &i);
    for n in 0..10 {
        let mut wrong = i.clone();
        match n {
            0 => wrong.id = "b".repeat(64),
            1 => wrong.name = "other".into(),
            2 => wrong.image_id = "wrong".into(),
            3 => wrong.manifest = "wrong".into(),
            4 => wrong.label = "other".into(),
            5 => wrong.user = "0:0".into(),
            6 => wrong.mount_count = 1,
            7 => wrong.port_count = 1,
            8 => wrong.pid = 43,
            _ => wrong.status = "unknown".into(),
        }
        assert!(running_proof(&intent, &wrong, &s, &wrong, &s).is_err());
        assert!(running_proof(&intent, &i, &s, &wrong, &s).is_err());
    }
    for n in 0..17 {
        let mut wrong = s.clone();
        match n {
            0 => wrong.proc_pinned = false,
            1 => wrong.procfs = false,
            2 => wrong.nsfs = false,
            3 => wrong.cgroup2 = false,
            4 => wrong.child_namespace = wrong.own_namespace,
            5 => wrong.cgroup = format!("0::/libpod_parent/libpod-{}\n", "b".repeat(64)),
            6 => wrong.members = "142\n".into(),
            7 => wrong.pids_max = "max\n".into(),
            8 => wrong.stat_after = stat(42, 124),
            9 => wrong.child_uid = b"0 0 65536\n".to_vec(),
            10 => wrong.outer_gid = b"0 0 65536\n".to_vec(),
            11 => wrong.status = status(65637, 65637, "65536"),
            12 => wrong.directory.as_mut().unwrap().uid = 101,
            13 => wrong.directory.as_mut().unwrap().gid = 65637,
            14 => wrong.directory.as_mut().unwrap().relative_no_follow = false,
            15 => wrong.directory.as_mut().unwrap().pinned_process_root = false,
            _ => wrong.directory.as_mut().unwrap().fixed_components = ["var", "cache", "other"],
        }
        assert!(running_proof(&intent, &i, &wrong, &i, &wrong).is_err());
        assert!(running_proof(&intent, &i, &s, &i, &wrong).is_err());
    }
    let mut changed = s.clone();
    changed.cgroup_identity.1 += 1;
    assert!(running_proof(&intent, &i, &s, &i, &changed).is_err());
    let mut changed = s.clone();
    changed.directory.as_mut().unwrap().inode += 1;
    assert!(running_proof(&intent, &i, &s, &i, &changed).is_err());
    let mut changed = s.clone();
    changed.stat_before = stat(i.pid, 124);
    changed.stat_after = stat(i.pid, 124);
    assert!(running_proof(&intent, &i, &s, &i, &changed).is_err());
    let mut changed = s.clone();
    changed.status = status(65637, 65637, "65637");
    assert!(running_proof(&intent, &i, &s, &i, &changed).is_err());
    let mut changed = s.clone();
    changed.status = changed
        .status
        .replace("Seccomp_filters:\t1", "Seccomp_filters:\t2");
    assert!(running_proof(&intent, &i, &s, &i, &changed).is_err());
    let mut changed = s.clone();
    changed.status.push_str("voluntary_ctxt_switches:\t42\n");
    changed.members.push_str("43\n");
    assert!(running_proof(&intent, &i, &s, &i, &changed).is_ok());
}

#[test]
fn failed_proof_or_remove_never_admits_again_and_durable_hash_is_required() {
    let intent = intent(Candidate::HttpEcho1000);
    let (p, m) = image_bytes(intent.candidate);
    let i = inspect(&intent);
    let s = sample(&intent, &i);
    let mut cell = Lifecycle::fresh(intent.clone(), true, true).unwrap();
    cell.begin(&p, &m).unwrap();
    let mut wrong = s.clone();
    wrong.members = "43\n".into();
    assert!(cell.register(&i, &wrong, &i, &wrong).is_err());
    assert_eq!(cell.phase, Phase::Retired);
    assert!(cell.register(&i, &s, &i, &s).is_err());
    assert!(cell.begin(&p, &m).is_err());
    assert!(cell.reobserve(&i, &s, &i, &s).is_err());
    // Separate successful posting, then replacement with perfectly consistent
    // synthetic process proof is still refused by the durable full-ID digest.
    let mut cell = Lifecycle::fresh(intent.clone(), true, true).unwrap();
    cell.begin(&p, &m).unwrap();
    cell.register(&i, &s, &i, &s).unwrap();
    let mut replacement = i.clone();
    replacement.id = "c".repeat(64);
    let new = sample(&intent, &replacement);
    assert!(running_proof(&intent, &replacement, &new, &replacement, &new).is_ok());
    assert!(cell
        .reobserve(&replacement, &new, &replacement, &new)
        .is_err());
    assert!(cell.observe_stopped(&stopped(replacement)).is_err());
    assert!(cell.retire(&stopped(i), false).is_err());
    assert_eq!(cell.phase, Phase::Retired);
    assert!(cell.begin(&p, &m).is_err());
}

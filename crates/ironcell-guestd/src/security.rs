// SPDX-License-Identifier: AGPL-3.0-only
//! Narrow preflight for the distribution's vendor seccomp profile.
//! Do not assemble a new syscall allowlist or accept a caller profile.

use serde::de::{Error, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Number, Value};
use std::fmt;
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

pub(super) const VENDOR_SECCOMP_PROFILE: &str = "/usr/share/containers/seccomp.json";
const KERNEL_SECCOMP_ACTIONS: &str = "/proc/sys/kernel/seccomp/actions_avail";
const MAX_PROFILE_BYTES: usize = 256 * 1024;
const MAX_ACTIONS_BYTES: usize = 4096;
const MAX_SYSCALL_RULES: usize = 2048;

// Reject duplicate object members, including nested configuration, so the
// sanity check and the Podman/libseccomp parser never disagree about which
// duplicate value was selected. This is not a custom seccomp compiler.
struct StrictJson(Value);

impl<'de> Deserialize<'de> for StrictJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrictVisitor;
        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictJson;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("JSON without duplicate keys")
            }

            fn visit_bool<E: Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(StrictJson(Value::Bool(value)))
            }
            fn visit_i64<E: Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(StrictJson(Value::Number(Number::from(value))))
            }
            fn visit_u64<E: Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(StrictJson(Value::Number(Number::from(value))))
            }
            fn visit_f64<E: Error>(self, value: f64) -> Result<Self::Value, E> {
                Number::from_f64(value)
                    .map(|number| StrictJson(Value::Number(number)))
                    .ok_or_else(|| E::custom("invalid number"))
            }
            fn visit_str<E: Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(StrictJson(Value::String(value.into())))
            }
            fn visit_unit<E: Error>(self) -> Result<Self::Value, E> {
                Ok(StrictJson(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut values: A) -> Result<Self::Value, A::Error> {
                let mut result = Vec::new();
                while let Some(StrictJson(value)) = values.next_element()? {
                    result.push(value);
                }
                Ok(StrictJson(Value::Array(result)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut values: A) -> Result<Self::Value, A::Error> {
                let mut result = Map::new();
                while let Some((key, StrictJson(value))) =
                    values.next_entry::<String, StrictJson>()?
                {
                    if result.insert(key, value).is_some() {
                        return Err(A::Error::custom("duplicate JSON key"));
                    }
                }
                Ok(StrictJson(Value::Object(result)))
            }
        }
        deserializer.deserialize_any(StrictVisitor)
    }
}

fn vendor_profile_shape(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_PROFILE_BYTES {
        return false;
    }
    let Ok(StrictJson(profile)) = serde_json::from_slice::<StrictJson>(bytes) else {
        return false;
    };
    // The Fedora/containers-common vendor profile uses ERRNO as deny
    // default. Refuse an allow-by-default substitute or a missing ruleset.
    if profile.get("defaultAction").and_then(Value::as_str) != Some("SCMP_ACT_ERRNO") {
        return false;
    }
    let Some(rules) = profile.get("syscalls").and_then(Value::as_array) else {
        return false;
    };
    if rules.is_empty() || rules.len() > MAX_SYSCALL_RULES {
        return false;
    }
    let mut allow_rule = false;
    for rule in rules {
        let Some(action) = rule.get("action").and_then(Value::as_str) else {
            return false;
        };
        // Require recognized libseccomp actions, not a notification/listener
        // policy. Podman remains responsible for complete profile semantics
        // and translating architecture/capability/argument conditions.
        if !matches!(
            action,
            "SCMP_ACT_ALLOW"
                | "SCMP_ACT_ERRNO"
                | "SCMP_ACT_KILL"
                | "SCMP_ACT_KILL_PROCESS"
                | "SCMP_ACT_KILL_THREAD"
                | "SCMP_ACT_TRAP"
        ) {
            return false;
        }
        allow_rule |= action == "SCMP_ACT_ALLOW";
        let Some(names) = rule.get("names").and_then(Value::as_array) else {
            return false;
        };
        if names.is_empty()
            || names.len() > 4096
            || names.iter().any(|name| {
                name.as_str().is_none_or(|name| {
                    name.is_empty()
                        || name.len() > 128
                        || !name
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                })
            })
        {
            return false;
        }
    }
    allow_rule
}

fn read_profile(path: &Path, owner: u32) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let before = file.metadata()?;
    if !before.is_file()
        || before.uid() != owner
        || before.mode() & 0o022 != 0
        || before.len() == 0
        || before.len() > MAX_PROFILE_BYTES as u64
    {
        return Err(io::Error::other("unsafe seccomp profile"));
    }
    let mut bytes = Vec::new();
    (&file)
        .take((MAX_PROFILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    let after = file.metadata()?;
    if bytes.len() as u64 != before.len()
        || bytes.len() > MAX_PROFILE_BYTES
        || before.len() != after.len()
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
        || before.ctime() != after.ctime()
        || before.ctime_nsec() != after.ctime_nsec()
    {
        return Err(io::Error::other(
            "seccomp profile changed during inspection",
        ));
    }
    Ok(bytes)
}

fn kernel_actions_supported(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_ACTIONS_BYTES || !bytes.is_ascii() {
        return false;
    }
    let tokens = bytes.split(|byte| byte.is_ascii_whitespace());
    // The proc file is the kernel's available filter-action metadata, not
    // a test that any particular workload already has a filter installed.
    tokens.clone().any(|token| token == b"allow") && tokens.clone().any(|token| token == b"errno")
}

fn read_kernel_actions(path: &Path) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("unexpected kernel seccomp metadata type"));
    }
    // procfs can report size zero. Bound the observed bytes instead.
    let mut bytes = Vec::new();
    file.take((MAX_ACTIONS_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn available_at(profile: &Path, kernel_actions: &Path, owner: u32) -> bool {
    read_profile(profile, owner).is_ok_and(|bytes| vendor_profile_shape(&bytes))
        && read_kernel_actions(kernel_actions).is_ok_and(|bytes| kernel_actions_supported(&bytes))
}

pub(super) fn available() -> bool {
    available_at(
        Path::new(VENDOR_SECCOMP_PROFILE),
        Path::new(KERNEL_SECCOMP_ACTIONS),
        0,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    const PROFILE: &[u8] = br#"{"defaultAction":"SCMP_ACT_ERRNO","syscalls":[{"names":["read","write"],"action":"SCMP_ACT_ALLOW"}]}"#;
    const ACTIONS: &[u8] = b"kill_process kill_thread trap errno user_notif trace log allow\n";

    struct Fixture(std::path::PathBuf);
    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "ironcell-seccomp-fixture-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir(&path).unwrap();
            fs::write(path.join("profile"), PROFILE).unwrap();
            fs::set_permissions(path.join("profile"), fs::Permissions::from_mode(0o644)).unwrap();
            fs::write(path.join("actions"), ACTIONS).unwrap();
            Self(path)
        }

        fn check(&self) -> bool {
            available_at(&self.0.join("profile"), &self.0.join("actions"), unsafe {
                libc::geteuid()
            })
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn private_validated_profile_with_production_argv_and_fake_child() {
        use super::super::{EnvironmentFile, GuestRunRequest, command_failed, podman_run_command};
        use axum::http::StatusCode;
        use tokio::process::Command;

        // Only the test parser receives these temporary paths and test owner.
        // The production availability predicate and fixed argv are unchanged.
        let fixture = Fixture::new();
        assert!(fixture.check());
        let request: GuestRunRequest = serde_json::from_value(serde_json::json!({
            "name": "fake-seccomp", "image": "alpine", "cap_add": ["NET_BIND_SERVICE"],
            "user": "0:0", "ports": [{"host_port": 8081, "container_port": 80}],
            "env": {"DEMO": "  private-fixture=with spaces  ", "LD_PRELOAD": "#workload-only"}
        })).unwrap();
        let file = EnvironmentFile::new(&request.env).unwrap();
        let generated = podman_run_command(&request, &super::super::image_policy::SelectedImage::fixture(), Some(&file), &[]);
        // Use the real argv builder but no Podman, PATH override or host
        // proc/sys/cgroup mutation. The fake child validates flags and
        // reads the real sealed procfd, then returns a synthetic failure.
        let fake = r#"
          set -eu
          [ "$1" = run ]
          sec=0; sys=0; cap=0; add=0; user=0; nn=0; pid=0; port=0; envfile=0; image=0; pull=0; vol=0
          while [ "$#" -gt 0 ]; do
            case "$1" in
              --security-opt=seccomp=/usr/share/containers/seccomp.json) sec=$((sec+1));;
              --systemd=false) sys=$((sys+1));;
              --cap-drop=ALL) cap=$((cap+1));;
              --cap-add=NET_BIND_SERVICE) add=$((add+1));;
              --user=0:0) user=$((user+1));;
              --security-opt=no-new-privileges) nn=$((nn+1));;
              --pids-limit=512) pid=$((pid+1));;
              8081:80/tcp) port=$((port+1));;
              --env-file)
                shift
                [ "$(cat "$1")" = "$(printf 'DEMO=  private-fixture=with spaces  \nLD_PRELOAD=#workload-only')" ]
                envfile=$((envfile+1));;
              --pull=never) pull=$((pull+1));;
              --image-volume=ignore) vol=$((vol+1));;
              sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa) image=$((image+1)); [ "$#" = 1 ];;
              --cap-add=*|--systemd=*|--security-opt=*|--pids-limit=*) exit 12;;
              *private-fixture*|*LD_PRELOAD*) exit 13;;
            esac
            shift
          done
          [ "$sec:$sys:$cap:$add:$user:$nn:$pid:$port:$envfile:$image:$pull:$vol" = 1:1:1:1:1:1:1:1:1:1:1:1 ]
          printf 'private-fixture' >&2
          exit 42
        "#;
        let output = Command::new("/bin/sh").arg("-c").arg(fake).arg("fake-podman")
            .args(generated.as_std().get_args()).output().await.unwrap();
        assert_eq!(output.status.code(), Some(42));
        assert_eq!(output.stderr, b"private-fixture");
        let response = command_failed(StatusCode::INTERNAL_SERVER_ERROR, "podman run", output.status);
        let body = axum::body::to_bytes(response.into_body(), 4096).await.unwrap();
        let text = std::str::from_utf8(&body).unwrap();
        assert!(text.contains("output withheld") && text.contains("exit status: 42"));
        assert!(!text.contains("private-fixture"));
    }

    #[test]
    fn bounded_vendor_shape_rejects_allow_default_missing_rules_and_duplicates() {
        assert!(vendor_profile_shape(PROFILE));
        for malformed in [
            br#"{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["read"],"action":"SCMP_ACT_ALLOW"}]}"#.as_slice(),
            br#"{"defaultAction":"SCMP_ACT_ERRNO","syscalls":[]}"#,
            br#"{"defaultAction":"SCMP_ACT_ERRNO","syscalls":[{"names":[],"action":"SCMP_ACT_ALLOW"}]}"#,
            br#"{"defaultAction":"SCMP_ACT_ALLOW","defaultAction":"SCMP_ACT_ERRNO","syscalls":[{"names":["read"],"action":"SCMP_ACT_ALLOW"}]}"#,
            br#"{"defaultAction":"SCMP_ACT_ERRNO","syscalls":[{"names":["read"],"action":"SCMP_ACT_ALLOW","args":[],"args":[]}]}"#,
            br#"{"defaultAction":"SCMP_ACT_ERRNO","syscalls":[{"names":["read"],"action":"SCMP_ACT_NOTIFY"}]}"#,
            br#"{"defaultAction":"SCMP_ACT_ERRNO","syscalls":[{"names":["read"],"action":"SCMP_ACT_ERRNO"}]}"#,
            b"not-json",
        ] {
            assert!(!vendor_profile_shape(malformed));
        }
        assert!(!vendor_profile_shape(&vec![b' '; MAX_PROFILE_BYTES + 1]));
    }

    #[test]
    fn fixed_profile_metadata_and_kernel_action_checks_are_fail_closed() {
        let fixture = Fixture::new();
        assert!(fixture.check());
        let profile = fixture.0.join("profile");
        let actions = fixture.0.join("actions");
        let wrong_owner = unsafe { libc::geteuid() }.wrapping_add(1);
        assert!(!available_at(&profile, &actions, wrong_owner));
        fs::set_permissions(&profile, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(!fixture.check());
        fs::set_permissions(&profile, fs::Permissions::from_mode(0o644)).unwrap();
        for malformed in [
            b"allow".as_slice(),
            b"errno",
            b"allow_extra errno",
            b"allow errno\xff",
        ] {
            fs::write(&actions, malformed).unwrap();
            assert!(!fixture.check());
        }
        fs::write(&actions, ACTIONS).unwrap();
        assert!(fixture.check());
        let known_profile = fixture.0.join("known-profile");
        fs::rename(&profile, &known_profile).unwrap();
        std::os::unix::fs::symlink(&known_profile, &profile).unwrap();
        assert!(!fixture.check());
        fs::remove_file(&profile).unwrap();
        assert!(!fixture.check());
        assert!(!kernel_actions_supported(&vec![
            b'a';
            MAX_ACTIONS_BYTES + 1
        ]));
    }
}

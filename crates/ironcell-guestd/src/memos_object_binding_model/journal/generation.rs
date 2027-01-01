// SPDX-License-Identifier: AGPL-3.0-only
//! Dormant fixture-only boot generation. No startup or HTTP caller.
use super::*;
use crate::memos_object_binding_model::{adapter, full_id};
use ironcell_core::auth::hash_token;
use serde::Deserialize;

const READY: &CStr = c"ready";
const USED: &CStr = c"used";
const MAX_RECORD: usize = 4096;
const MAX_CMDLINE: usize = 8192;
const MARKER: &str = "memos_object_binding_fixture_v1";

struct BootContext {
    source_commit: String,
    run_id: String,
    generation_sha256: String,
    token_sha256: String,
}

fn source_sha(s: &str) -> bool {
    s.len() == 40
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && s.bytes().any(|b| b != b'0')
}

fn run_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 20 && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit())
}

impl BootContext {
    fn parse(raw: &[u8], authenticated_token_hash: &str) -> Result<Self> {
        ensure!(raw.len() <= MAX_CMDLINE, "fixture boot context invalid");
        let text = std::str::from_utf8(raw)
            .map_err(|_| anyhow::anyhow!("fixture boot context invalid"))?;
        let unique = |key: &str| -> Result<String> {
            let mut found = text
                .split_ascii_whitespace()
                .filter_map(|part| part.strip_prefix(key));
            let value = found.next().context("fixture boot context missing")?;
            ensure!(found.next().is_none(), "fixture boot context ambiguous");
            Ok(value.to_owned())
        };
        let source_commit = unique("ironcell.memos_source=")?;
        let run_id = unique("ironcell.memos_run_id=")?;
        let generation_sha256 = unique("ironcell.memos_generation_hash=")?;
        let token_sha256 = unique("ironcell.token_hash=")?;
        ensure!(
            source_sha(&source_commit)
                && self::run_id(&run_id)
                && unique("ironcell.memos_run_attempt=")? == "1"
                && unique("ironcell.ip=")? == "192.0.2.2/30"
                && unique("ironcell.port=")? == "9444"
                && !text
                    .split_ascii_whitespace()
                    .any(|p| p.starts_with("ironcell.gw="))
                && full_id(&generation_sha256)
                && full_id(&token_sha256)
                && token_sha256 == authenticated_token_hash,
            "fixture boot context mismatch"
        );
        Ok(Self {
            source_commit,
            run_id,
            generation_sha256,
            token_sha256,
        })
    }
}

use anyhow::Context;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LaunchRecord {
    schema_version: u32,
    fixture: String,
    source_commit: String,
    run_id: String,
    run_attempt: String,
    generation: String,
    generation_sha256: String,
    descriptor_sha256: String,
    manifest_digest: String,
    config_digest: String,
    token_sha256: String,
}

fn verify_record(bytes: &[u8], boot: &BootContext) -> Result<()> {
    ensure!(bytes.len() <= MAX_RECORD, "fixture generation invalid");
    let r: LaunchRecord =
        serde_json::from_slice(bytes).map_err(|_| anyhow::anyhow!("fixture generation invalid"))?;
    ensure!(
        r.schema_version == 1
            && r.fixture == MARKER
            && r.source_commit == boot.source_commit
            && r.run_id == boot.run_id
            && r.run_attempt == "1"
            && full_id(&r.generation)
            && hash_token(&r.generation) == r.generation_sha256
            && r.generation_sha256 == boot.generation_sha256
            && r.token_sha256 == boot.token_sha256
            && r.descriptor_sha256 == adapter::descriptor_sha()
            && r.manifest_digest == MANIFEST
            && r.config_digest == CONFIG,
        "fixture generation mismatch"
    );
    Ok(())
}

fn read_record(parent: &File, name: &CStr) -> Result<(Metadata, Vec<u8>)> {
    let pinned = relative(parent, name, libc::O_PATH, 0)?;
    let before = private_record(&pinned)?;
    ensure!(
        before.len() > 0 && before.len() <= MAX_RECORD as u64,
        "fixture generation length invalid"
    );
    let f = File::open(format!("/proc/self/fd/{}", pinned.as_raw_fd()))?;
    ensure!(
        same_inode(&before, &private_record(&f)?),
        "fixture generation changed"
    );
    let mut bytes = Vec::new();
    f.take((MAX_RECORD + 1) as u64).read_to_end(&mut bytes)?;
    let after = private_record(&pinned)?;
    let named = private_record(&relative(parent, name, libc::O_PATH, 0)?)?;
    ensure!(
        same_inode(&before, &after)
            && same_inode(&before, &named)
            && before.len() == bytes.len() as u64
            && before.len() == after.len()
            && before.mtime() == after.mtime()
            && before.mtime_nsec() == after.mtime_nsec()
            && before.ctime() == after.ctime()
            && before.ctime_nsec() == after.ctime_nsec(),
        "fixture generation changed"
    );
    Ok((after, bytes))
}

// Consume by no-replace rename, then durable re-read. No retry on failure;
// the invocation may have renamed or synced even if its result is unknown.
pub(in crate::memos_object_binding_model) struct GenerationPermit {
    parent: File,
    permit: FreshFixturePermit,
}
impl GenerationPermit {
    pub(in crate::memos_object_binding_model) fn generation(&self) -> &str {
        self.permit
            .generation
            .as_deref()
            .expect("verified generation")
    }
    pub(in crate::memos_object_binding_model) fn claim(mut self) -> Result<PostedIntent> {
        self.permit.claim(&self.parent)
    }
}

fn consume(
    parent: File,
    boot: &BootContext,
    sync: impl FnOnce(&File) -> Result<()>,
) -> Result<GenerationPermit> {
    private_directory(&parent)?;
    let (before, bytes) = read_record(&parent, READY)?;
    verify_record(&bytes, boot)?;
    // SAFETY: fixed components, same pinned private directory.
    ensure!(
        unsafe {
            libc::renameat2(
                parent.as_raw_fd(),
                READY.as_ptr(),
                parent.as_raw_fd(),
                USED.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        } == 0,
        "fixture generation already consumed or unavailable"
    );
    sync(&parent)?;
    let (after, readback) = read_record(&parent, USED)?;
    ensure!(
        same_inode(&before, &after) && readback == bytes,
        "fixture generation changed"
    );
    Ok(GenerationPermit {
        parent,
        permit: FreshFixturePermit {
            unused: true,
            generation: Some(boot.generation_sha256.clone()),
        },
    })
}

// Fixed guest files only; never called by the currently refused startup.
// The separate host launch guard must ensure one launch of a fresh clone.
// A trusted-root deletion/rollback is not detectable from this guest alone.
pub(in crate::memos_object_binding_model) fn consume_boot(
    authenticated_token_hash: &str,
) -> Result<GenerationPermit> {
    ensure!(uid() == 0, "fixture requires guest root");
    let mut raw = Vec::new();
    File::open("/proc/cmdline")?
        .take((MAX_CMDLINE + 1) as u64)
        .read_to_end(&mut raw)?;
    let boot = BootContext::parse(&raw, authenticated_token_hash)?;
    let mut parent = File::open("/")?;
    for part in [c"var", c"lib", c"ironcell-fixture", c"launch"] {
        parent = relative(&parent, part, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        let m = parent.metadata()?;
        ensure!(
            m.uid() == 0 && m.mode() & 0o022 == 0,
            "fixture launch parent unsafe"
        );
    }
    consume(parent, &boot, |dir| Ok(dir.sync_all()?))
}

pub(in crate::memos_object_binding_model) fn configured_token_hash() -> Result<String> {
    ensure!(uid() == 0, "fixture requires guest root");
    let mut parent = File::open("/")?;
    for part in [c"run", c"ironcell-guest"] {
        parent = relative(&parent, part, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        let m = parent.metadata()?;
        ensure!(
            m.uid() == 0 && m.mode() & 0o022 == 0,
            "fixture auth parent unsafe"
        );
    }
    let (_, bytes) = read_record(&parent, c"token.sha256")?;
    let token = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|s| s.strip_suffix('\n'))
        .filter(|s| full_id(s))
        .context("fixture auth hash invalid")?;
    Ok(token.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    fn context() -> (String, String, BootContext) {
        let nonce = "a".repeat(64);
        let token = "b".repeat(64);
        let cmd = format!("ironcell.ip=192.0.2.2/30 ironcell.port=9444 ironcell.memos_source={} ironcell.memos_run_id=123 ironcell.memos_run_attempt=1 ironcell.memos_generation_hash={} ironcell.token_hash={token}", "c".repeat(40), hash_token(&nonce));
        let boot = BootContext::parse(cmd.as_bytes(), &token).unwrap();
        (nonce, cmd, boot)
    }
    fn ready(f: &Fixture, boot: &BootContext, nonce: &str) {
        let json = serde_json::json!({"schema_version":1,"fixture":MARKER,"source_commit":boot.source_commit,"run_id":boot.run_id,"run_attempt":"1","generation":nonce,"generation_sha256":boot.generation_sha256,"descriptor_sha256":adapter::descriptor_sha(),"manifest_digest":MANIFEST,"config_digest":CONFIG,"token_sha256":boot.token_sha256});
        std::fs::write(f.path.join("ready"), json.to_string()).unwrap();
        std::fs::set_permissions(f.path.join("ready"), std::fs::Permissions::from_mode(0o600))
            .unwrap();
    }
    #[test]
    fn exact_boot_and_consumed_generation_bind_journal() {
        let (nonce, cmd, boot) = context();
        assert!(BootContext::parse(
            format!("{cmd} ironcell.token_hash={}", boot.token_sha256).as_bytes(),
            &boot.token_sha256
        )
        .is_err());
        assert!(BootContext::parse(cmd.as_bytes(), &"d".repeat(64)).is_err());
        let f = Fixture::new();
        ready(&f, &boot, &nonce);
        let permit = consume(f.parent.try_clone().unwrap(), &boot, |dir| {
            Ok(dir.sync_all()?)
        })
        .unwrap();
        assert!(consume(f.parent.try_clone().unwrap(), &boot, |_| Ok(())).is_err());
        permit.claim().unwrap();
        assert!(std::fs::read_to_string(f.record())
            .unwrap()
            .contains(&format!("generation_sha256={}\n", boot.generation_sha256)));
        ready(&f, &boot, &nonce);
        assert!(consume(f.parent.try_clone().unwrap(), &boot, |_| Ok(())).is_err());
    }
    #[test]
    fn generation_single_link_private_closed_record_and_race() {
        use std::os::unix::fs::symlink;
        let (nonce, _, boot) = context();
        let f = Fixture::new();
        ready(&f, &boot, &nonce);
        let path = f.path.join("ready");
        let alias = f.path.join("alias");
        std::fs::hard_link(&path, &alias).unwrap();
        assert!(consume(f.parent.try_clone().unwrap(), &boot, |_| Ok(())).is_err());
        std::fs::remove_file(&path).unwrap();
        symlink(&alias, &path).unwrap();
        assert!(consume(f.parent.try_clone().unwrap(), &boot, |_| Ok(())).is_err());
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_file(&alias).unwrap();
        ready(&f, &boot, &nonce);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(consume(f.parent.try_clone().unwrap(), &boot, |_| Ok(())).is_err());
        ready(&f, &boot, &nonce);
        let mut bytes = std::fs::read_to_string(&path).unwrap();
        bytes.insert_str(1, "\"schema_version\":1,");
        std::fs::write(&path, bytes).unwrap();
        assert!(consume(f.parent.try_clone().unwrap(), &boot, |_| Ok(())).is_err());
        ready(&f, &boot, &nonce);
        let barrier = std::sync::Barrier::new(2);
        let outcomes = std::thread::scope(|scope| {
            let run = || {
                barrier.wait();
                consume(f.parent.try_clone().unwrap(), &boot, |dir| {
                    Ok(dir.sync_all()?)
                })
                .is_ok()
            };
            let a = scope.spawn(run);
            let b = scope.spawn(run);
            [a.join().unwrap(), b.join().unwrap()]
        });
        assert_eq!(outcomes.into_iter().filter(|v| *v).count(), 1);
    }

    #[test]
    fn uncertain_sync_or_wrong_generation_never_grants_permit() {
        let (nonce, _, boot) = context();
        let f = Fixture::new();
        ready(&f, &boot, &"d".repeat(64));
        assert!(consume(f.parent.try_clone().unwrap(), &boot, |_| Ok(())).is_err());
        ready(&f, &boot, &nonce);
        assert!(
            consume(f.parent.try_clone().unwrap(), &boot, |_| anyhow::bail!(
                "injected sync failure"
            ))
            .is_err()
        );
        assert!(f.path.join("used").exists());
        assert!(consume(f.parent.try_clone().unwrap(), &boot, |_| Ok(())).is_err());
        assert!(!f.journal().exists());
    }
}

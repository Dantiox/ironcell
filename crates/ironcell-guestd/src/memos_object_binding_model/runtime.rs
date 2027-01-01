// SPDX-License-Identifier: AGPL-3.0-only
//! Dormant dev-only actual primitives. No caller/route before hosted launch
//! guard and one-use generation integration; never run locally.
use super::{adapter, journal::PostedIntent, parse_inspection, volume_name, CONFIG, MANIFEST};
use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{process::Stdio, time::Duration};
use tokio::{io::AsyncReadExt, process::Command, sync::oneshot};

const SOURCE: &str = "dir:/var/lib/ironcell-fixture/memos-dir";
const LOCAL: &str = "containers-storage:[vfs@/var/lib/containers/storage+/run/containers/storage]@a950c1e80f4f9df9baf7f65a21590b076bab594045b588e2b92aea8e155a3eb3";
const IMAGE_FORMAT: &str = r#"{"id":{{json .ID}},"volumes":{{json .Config.Volumes}}}"#;

// One shared deadline/cancellation receiver for all subprocesses, including
// the post-capture checks. Child cleanup is bounded separately; no outcome
// is positive after cancellation or expiration.
struct Operation {
    cancel: oneshot::Receiver<()>,
    end: tokio::time::Instant,
}
impl Operation {
    fn new(cancel: oneshot::Receiver<()>, total: Duration) -> Self {
        Self {
            cancel,
            end: tokio::time::Instant::now() + total,
        }
    }
    fn ready(&mut self) -> Result<()> {
        ensure!(
            tokio::time::Instant::now() < self.end
                && matches!(
                    self.cancel.try_recv(),
                    Err(oneshot::error::TryRecvError::Empty)
                ),
            "fixture interrupted"
        );
        Ok(())
    }
    async fn bounded(
        &mut self,
        mut command: Command,
        limit_time: Duration,
        limit: usize,
    ) -> Result<Vec<u8>> {
        self.ready()?;
        let deadline = self.end.min(tokio::time::Instant::now() + limit_time);
        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| anyhow::anyhow!("fixture child unavailable"))?;
        let result = tokio::select! {
            biased;
            _ = &mut self.cancel => None,
            result = tokio::time::timeout_at(deadline, async {
                let mut bytes = Vec::new();
                child.stdout.take().context("missing output")?.take((limit+1) as u64)
                    .read_to_end(&mut bytes).await?;
                ensure!(bytes.len() <= limit && child.wait().await?.success(), "fixture child output invalid");
                Ok::<_, anyhow::Error>(bytes)
            }) => result.ok().and_then(Result::ok),
        };
        if let Some(bytes) = result {
            self.ready()?;
            return Ok(bytes);
        }
        let _ = child.start_kill();
        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        anyhow::bail!("fixture child unavailable")
    }
}

#[derive(Clone, Copy)]
enum ImageLocation {
    Source,
    Local,
}

fn raw_command(location: ImageLocation, config: bool) -> Command {
    let mut command = Command::new("/usr/bin/skopeo");
    command
        .env_clear()
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .env("HOME", "/root")
        .env("STORAGE_DRIVER", "vfs")
        .env("LC_ALL", "C")
        .args(["inspect", "--raw"]);
    if config {
        command.arg("--config");
    }
    command.arg(match location {
        ImageLocation::Source => SOURCE,
        ImageLocation::Local => LOCAL,
    });
    command
}

async fn exact_raw(
    operation: &mut Operation,
    location: ImageLocation,
    config: bool,
) -> Result<String> {
    let bytes = operation
        .bounded(
            raw_command(location, config),
            Duration::from_secs(10),
            131072,
        )
        .await?;
    let observed = format!("sha256:{:x}", Sha256::digest(bytes));
    let expected = if config { CONFIG } else { MANIFEST };
    ensure!(observed == expected, "fixed offline raw bytes mismatch");
    Ok(observed)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyVolume {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExactVolumes {
    #[serde(rename = "/var/opt/memos")]
    _target: EmptyVolume,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalImage {
    id: String,
    #[serde(rename = "volumes")]
    _volumes: ExactVolumes,
}

fn local_content_id(bytes: &[u8]) -> Result<String> {
    ensure!(bytes.len() <= 8192, "image metadata bound");
    let image: LocalImage = serde_json::from_slice(bytes)?;
    let id = image.id.strip_prefix("sha256:").unwrap_or(&image.id);
    ensure!(
        Some(id) == CONFIG.strip_prefix("sha256:"),
        "content ID mismatch"
    );
    Ok(CONFIG.into())
}

// PostedIntent is available only after the actual durable journal claim;
// the feature has no non-test permit construction or host entry yet.
// Import is deliberately not implemented: host seed and generation guards
// are pending, and this function only accepts already-existing exact bytes.
async fn verify_offline_image(
    operation: &mut Operation,
    _intent: &PostedIntent,
) -> Result<adapter::OfflineImage> {
    let source_manifest = exact_raw(operation, ImageLocation::Source, false).await?;
    let source_config = exact_raw(operation, ImageLocation::Source, true).await?;
    let local_manifest = exact_raw(operation, ImageLocation::Local, false).await?;
    let local_config = exact_raw(operation, ImageLocation::Local, true).await?;
    let mut command = adapter::local_podman();
    command.args(["image", "inspect", "--format", IMAGE_FORMAT, CONFIG]);
    let local_id = local_content_id(
        &operation
            .bounded(command, Duration::from_secs(5), 8192)
            .await?,
    )?;
    let evidence = serde_json::json!({"source_manifest_digest":source_manifest,
        "source_config_digest":source_config,"local_manifest_digest":local_manifest,
        "local_config_digest":local_config,"local_content_id":local_id,
        "declared_volumes":["/var/opt/memos"]});
    adapter::verified_content_id(&serde_json::to_vec(&evidence)?)
        .context("exact offline image unavailable")
}

async fn inspect_full_id(
    operation: &mut Operation,
    _intent: &PostedIntent,
    _image: &adapter::OfflineImage,
    id: &str,
) -> Result<super::InspectIdentity> {
    let command = adapter::inspect_command(id).context("invalid captured object ID")?;
    let raw = operation
        .bounded(command, Duration::from_secs(3), 8192)
        .await?;
    // Offline registry association may be absent; only a verified exact
    // raw manifest/config/local ID token enables that narrow parser mode.
    parse_inspection(id, &raw, true).context("fixed object metadata unavailable")
}

const VOLUME_FORMAT: &str = r#"{"Name":{{json .Name}},"Driver":{{json .Driver}},"Scope":{{json .Scope}},"Labels":{{json .Labels}},"Options":{{json .Options}}}"#;
async fn verify_owner_volume(operation: &mut Operation, _intent: &PostedIntent) -> Result<()> {
    let mut command = adapter::local_podman();
    command.args([
        "volume",
        "inspect",
        "--format",
        VOLUME_FORMAT,
        &volume_name(),
    ]);
    let bytes = operation
        .bounded(command, Duration::from_secs(5), 8192)
        .await?;
    crate::volumes::verify_memos_fixture_volume(&bytes)
}

fn inventory_command() -> Command {
    let mut command = adapter::local_podman();
    // Include stopped and external storage containers, and disallow
    // ambiguity or short IDs. No name filter, no lossy JSON projection.
    command.args([
        "ps",
        "--all",
        "--external",
        "--no-trunc",
        "--format",
        "{{.ID}}",
    ]);
    command
}

fn exact_inventory(bytes: &[u8], expected: Option<&str>) -> bool {
    match expected {
        None => bytes.is_empty(),
        Some(id) => super::full_id(id) && bytes == format!("{id}\n").as_bytes(),
    }
}

async fn verify_inventory(
    operation: &mut Operation,
    _intent: &PostedIntent,
    expected: Option<&str>,
) -> Result<()> {
    let bytes = operation
        .bounded(inventory_command(), Duration::from_secs(5), 8192)
        .await?;
    ensure!(
        exact_inventory(&bytes, expected),
        "fixture inventory mismatch"
    );
    Ok(())
}

struct CapturedObject {
    id: String,
    first: super::InspectIdentity,
    second: super::InspectIdentity,
}

// Dormant executable primitive, not a fully guarded fixture entry.
// Caller must still prove fresh image/volume/mount inventory, storage and
// security readiness, acquire/import and create the sole managed volume
// after the same intent. Never issue another permit on any failure.
async fn run_and_inspect(
    intent: PostedIntent,
    cancel: oneshot::Receiver<()>,
) -> Result<CapturedObject> {
    let mut operation = Operation::new(cancel, Duration::from_secs(240));
    verify_inventory(&mut operation, &intent, None).await?;
    let image = verify_offline_image(&mut operation, &intent).await?;
    verify_owner_volume(&mut operation, &intent).await?;
    verify_inventory(&mut operation, &intent, None).await?;
    let bytes = operation
        .bounded(adapter::run_command(image), Duration::from_secs(60), 65)
        .await?;
    let id = super::captured_id(true, &bytes).context("fixture creation outcome unavailable")?;
    verify_inventory(&mut operation, &intent, Some(&id)).await?;
    let image = verify_offline_image(&mut operation, &intent).await?;
    let first = inspect_full_id(&mut operation, &intent, &image, &id).await?;
    operation.ready()?;
    // Pin the exact proc FD and first live cgroup/credential sample.
    let first_kernel = crate::init_security_observation::memos_fixture_begin(&id, first.pid)?;
    operation.ready()?;
    verify_owner_volume(&mut operation, &intent).await?;
    let image = verify_offline_image(&mut operation, &intent).await?;
    let second = inspect_full_id(&mut operation, &intent, &image, &id).await?;
    ensure!(first == second, "fixture object changed");
    verify_inventory(&mut operation, &intent, Some(&id)).await?;
    operation.ready()?;
    // Same pinned proc FD, independent second sample after exact ID inspect
    // and inventory. No receipt if either object/kernel facts drift.
    first_kernel.finish(&id, second.pid)?;
    operation.ready()?;
    Ok(CapturedObject { id, first, second })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_volume_projection_requires_unique_exact_owner_fields() {
        let good = serde_json::json!({"Name":volume_name(),"Driver":"local","Scope":"local",
            "Labels":{"io.ironcell.volume.owner":"memos-binding-fixture",
                "io.ironcell.volume.claim":"data","io.ironcell.volume.schema":"1"},"Options":null});
        let raw = good.to_string();
        assert!(crate::volumes::verify_memos_fixture_volume(raw.as_bytes()).is_ok());
        let mut no_options = good.clone();
        no_options["Options"] = serde_json::json!({});
        assert!(
            crate::volumes::verify_memos_fixture_volume(no_options.to_string().as_bytes()).is_ok()
        );
        for malformed in [
            raw.replace("\"Options\":null","\"Options\":null,\"Options\":{}"),
            raw.replace("\"io.ironcell.volume.owner\":\"memos-binding-fixture\"",
                "\"io.ironcell.volume.owner\":\"other\",\"io.ironcell.volume.owner\":\"memos-binding-fixture\""),
            raw.replace("\"Driver\":\"local\"","\"Driver\":\"other\""),
            raw.replace("\"Options\":null","\"Options\":{\"device\":\"other\"}"),
        ] {
            assert!(crate::volumes::verify_memos_fixture_volume(malformed.as_bytes()).is_err());
        }
        let mut missing = good;
        missing.as_object_mut().unwrap().remove("Options");
        assert!(
            crate::volumes::verify_memos_fixture_volume(missing.to_string().as_bytes()).is_err()
        );
    }

    #[test]
    fn complete_inventory_requires_exact_zero_or_one_full_id() {
        let id = "a".repeat(64);
        let line = format!("{id}\n");
        assert!(exact_inventory(b"", None));
        assert!(exact_inventory(line.as_bytes(), Some(&id)));
        for bad in [b"\n".as_slice(), b"[]", b"\xff", line.as_bytes()] {
            assert!(!exact_inventory(bad, None));
        }
        for bad in [
            id.clone(),
            format!("{line}{line}"),
            format!("{}\n", "b".repeat(64)),
            format!("sha256:{line}"),
            format!("{id}\r\n"),
            format!("/{line}"),
        ] {
            assert!(!exact_inventory(bad.as_bytes(), Some(&id)));
        }
        assert!(!exact_inventory(line.as_bytes(), Some("short")));
        let cmd = inventory_command();
        assert_eq!(cmd.as_std().get_program(), "/usr/bin/podman");
        assert_eq!(
            cmd.as_std()
                .get_args()
                .map(|arg| arg.to_str().unwrap())
                .collect::<Vec<_>>(),
            [
                "--remote=false",
                "ps",
                "--all",
                "--external",
                "--no-trunc",
                "--format",
                "{{.ID}}"
            ]
        );
    }

    #[tokio::test]
    async fn shared_operation_refuses_post_capture_cancel_and_deadline() {
        fn child(script: &str) -> Command {
            let mut command = Command::new("/usr/bin/python3");
            command.args(["-I", "-S", "-c", script]).env_clear();
            command
        }
        let (send, cancel) = oneshot::channel();
        let mut operation = Operation::new(cancel, Duration::from_secs(5));
        let raw = operation
            .bounded(
                child("import os; os.write(1,b'a'*64+b'\\n')"),
                Duration::from_secs(2),
                65,
            )
            .await
            .unwrap();
        assert!(super::super::captured_id(true, &raw).is_some());
        // Cancellation after a successful child must invalidate all later
        // checks (and not spawn the next child).
        send.send(()).unwrap();
        assert!(operation.ready().is_err());
        assert!(operation
            .bounded(child("raise SystemExit(0)"), Duration::from_secs(2), 1)
            .await
            .is_err());
        let (_send, cancel) = oneshot::channel();
        let mut operation = Operation::new(cancel, Duration::from_millis(100));
        assert!(operation
            .bounded(
                child("import time; time.sleep(60)"),
                Duration::from_secs(5),
                1
            )
            .await
            .is_err());
        assert!(operation.ready().is_err());
    }
    #[test]
    fn exact_local_config_id_and_only_declared_volume() {
        let value = serde_json::json!({"id":CONFIG,"volumes":{"/var/opt/memos":{}}});
        assert_eq!(
            local_content_id(value.to_string().as_bytes()).unwrap(),
            CONFIG
        );
        for bad in [
            serde_json::json!({"id":CONFIG,"volumes":{}}),
            serde_json::json!({"id":CONFIG,"volumes":null}),
            serde_json::json!({"id":CONFIG,"volumes":{"/var/opt/memos":{},"/tmp":{}}}),
            serde_json::json!({"id":CONFIG,"volumes":{"/var/opt/memos":{"unexpected":true}}}),
            serde_json::json!({"id":MANIFEST,"volumes":{"/var/opt/memos":{}}}),
            serde_json::json!({"id":CONFIG,"volumes":{"/var/opt/memos":{}},"repo_digests":[]}),
        ] {
            assert!(local_content_id(bad.to_string().as_bytes()).is_err());
        }
        let duplicate = value.to_string().replace(
            "\"/var/opt/memos\":{}",
            "\"/var/opt/memos\":{},\"/var/opt/memos\":{}",
        );
        assert!(local_content_id(duplicate.as_bytes()).is_err());
        for (location, config, expected) in [
            (
                ImageLocation::Source,
                false,
                vec!["inspect", "--raw", SOURCE],
            ),
            (
                ImageLocation::Local,
                true,
                vec!["inspect", "--raw", "--config", LOCAL],
            ),
        ] {
            let cmd = raw_command(location, config);
            assert_eq!(cmd.as_std().get_program(), "/usr/bin/skopeo");
            assert_eq!(
                cmd.as_std()
                    .get_args()
                    .map(|arg| arg.to_str().unwrap())
                    .collect::<Vec<_>>(),
                expected
            );
        }
    }

    #[test]
    fn offline_inspection_does_not_invent_registry_association() {
        let id = "a".repeat(64);
        let mut value = super::super::inspect_fixture(&id);
        value["digest"] = serde_json::json!("");
        assert!(parse_inspection(&id, value.to_string().as_bytes(), true).is_some());
        assert!(parse_inspection(&id, value.to_string().as_bytes(), false).is_none());
        value["digest"] = serde_json::json!(CONFIG);
        assert!(parse_inspection(&id, value.to_string().as_bytes(), true).is_none());
        assert!(super::super::startup_disabled().is_err());
    }
}

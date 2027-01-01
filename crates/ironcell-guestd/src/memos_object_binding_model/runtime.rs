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

async fn bounded(mut command: Command, deadline: Duration, limit: usize) -> Result<Vec<u8>> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| anyhow::anyhow!("fixture child unavailable"))?;
    let result = tokio::time::timeout(deadline, async {
        let mut bytes = Vec::new();
        child
            .stdout
            .take()
            .context("missing output")?
            .take((limit + 1) as u64)
            .read_to_end(&mut bytes)
            .await?;
        ensure!(
            bytes.len() <= limit && child.wait().await?.success(),
            "fixture child output invalid"
        );
        Ok::<_, anyhow::Error>(bytes)
    })
    .await;
    if let Ok(Ok(bytes)) = result {
        return Ok(bytes);
    }
    let _ = child.start_kill();
    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
    anyhow::bail!("fixture child unavailable")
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

async fn exact_raw(location: ImageLocation, config: bool) -> Result<String> {
    let bytes = bounded(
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
async fn verify_offline_image(_intent: &PostedIntent) -> Result<adapter::OfflineImage> {
    let source_manifest = exact_raw(ImageLocation::Source, false).await?;
    let source_config = exact_raw(ImageLocation::Source, true).await?;
    let local_manifest = exact_raw(ImageLocation::Local, false).await?;
    let local_config = exact_raw(ImageLocation::Local, true).await?;
    let mut command = adapter::local_podman();
    command.args(["image", "inspect", "--format", IMAGE_FORMAT, CONFIG]);
    let local_id = local_content_id(&bounded(command, Duration::from_secs(5), 8192).await?)?;
    let evidence = serde_json::json!({"source_manifest_digest":source_manifest,
        "source_config_digest":source_config,"local_manifest_digest":local_manifest,
        "local_config_digest":local_config,"local_content_id":local_id,
        "declared_volumes":["/var/opt/memos"]});
    adapter::verified_content_id(&serde_json::to_vec(&evidence)?)
        .context("exact offline image unavailable")
}

async fn inspect_full_id(
    _intent: &PostedIntent,
    _image: &adapter::OfflineImage,
    id: &str,
) -> Result<super::InspectIdentity> {
    let command = adapter::inspect_command(id).context("invalid captured object ID")?;
    let raw = bounded(command, Duration::from_secs(3), 8192).await?;
    // Offline registry association may be absent; only a verified exact
    // raw manifest/config/local ID token enables that narrow parser mode.
    parse_inspection(id, &raw, true).context("fixed object metadata unavailable")
}

async fn verify_owner_volume(_intent: &PostedIntent) -> Result<()> {
    let mut command = adapter::local_podman();
    command.args(["volume", "inspect", &volume_name()]);
    let bytes = bounded(command, Duration::from_secs(5), 32768).await?;
    crate::volumes::verify_memos_fixture_volume(&bytes)
}

struct CapturedObject {
    id: String,
    first: super::InspectIdentity,
    second: super::InspectIdentity,
}

// This is an executable *primitive*, not a complete fixture entry. A future
// caller must prove fresh storage and exact inventory, acquire/import and
// create the one managed volume under the same intent/mutation guard first.
// The intent is consumed even if cancellation or the child outcome is lost.
async fn run_and_inspect(
    intent: PostedIntent,
    mut cancel: oneshot::Receiver<()>,
) -> Result<CapturedObject> {
    ensure!(
        matches!(cancel.try_recv(), Err(oneshot::error::TryRecvError::Empty)),
        "fixture cancelled"
    );
    let image = verify_offline_image(&intent).await?;
    verify_owner_volume(&intent).await?;
    ensure!(
        matches!(cancel.try_recv(), Err(oneshot::error::TryRecvError::Empty)),
        "fixture cancelled"
    );
    let mut child = adapter::run_command(image)
        .spawn()
        .map_err(|_| anyhow::anyhow!("fixture child unavailable"))?;
    let id = super::capture_child(&mut child, Duration::from_secs(60), cancel)
        .await
        .context("fixture creation outcome unavailable")?;
    let image = verify_offline_image(&intent).await?;
    let first = inspect_full_id(&intent, &image, &id).await?;
    verify_owner_volume(&intent).await?;
    let image = verify_offline_image(&intent).await?;
    let second = inspect_full_id(&intent, &image, &id).await?;
    ensure!(first == second, "fixture object changed");
    Ok(CapturedObject { id, first, second })
}

#[cfg(test)]
mod tests {
    use super::*;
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

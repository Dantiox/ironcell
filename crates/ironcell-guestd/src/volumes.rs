// SPDX-License-Identifier: AGPL-3.0-only
//! Guest-local named volumes. Only fixed local-driver volume creation and
//! OCI mount argv are permitted. Caller never supplies a storage source,
//! mount flags, labels, drivers, host path or Podman option.
use anyhow::{ensure, Context, Result};
use ironcell_core::volumes::VolumeMount;
use serde::{Deserialize, Deserializer};
use std::{collections::BTreeMap, process::Stdio, time::Duration};
use tokio::{io::AsyncReadExt, process::Command};

const OWNER: &str = "io.ironcell.volume.owner";
const CLAIM: &str = "io.ironcell.volume.claim";
const SCHEMA: &str = "io.ironcell.volume.schema";
const OUTPUT_LIMIT: usize = 64 * 1024;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

fn required_options<'de, D>(deserializer: D) -> Result<Option<BTreeMap<String, String>>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::deserialize(deserializer)
}

#[derive(Debug)]
pub(super) struct ManagedMount {
    storage: String,
    target: String,
    labels: BTreeMap<String, String>,
}

impl ManagedMount {
    fn new(workload: &str, mount: &VolumeMount) -> Result<Self> {
        Ok(Self {
            storage: mount.storage_name(workload)?,
            target: mount.target().into(),
            labels: BTreeMap::from([
                (OWNER.into(), workload.into()),
                (CLAIM.into(), mount.claim().into()),
                (SCHEMA.into(), "1".into()),
            ]),
        })
    }

    pub(super) fn arg(&self) -> String {
        // Podman accepts the named-volume NAME:TARGET:nocopy form.
        // Neither the generated NAME nor validated TARGET can contain
        // colon/comma/options or a caller-controlled source path.
        format!("{}:{}:nocopy", self.storage, self.target)
    }

    fn create_args(&self) -> Vec<String> {
        let mut args = vec![
            "volume".into(),
            "create".into(),
            "--ignore".into(),
            "--driver".into(),
            "local".into(),
        ];
        for (key, value) in &self.labels {
            args.push("--label".into());
            args.push(format!("{key}={value}"));
        }
        args.push(self.storage.clone());
        args
    }

    fn verify_volume(&self, bytes: &[u8]) -> Result<()> {
        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct VolumeInfo {
            name: String,
            driver: String,
            scope: String,
            labels: BTreeMap<String, String>,
            #[serde(deserialize_with = "required_options")]
            options: Option<BTreeMap<String, String>>,
        }
        let info: Vec<VolumeInfo> = serde_json::from_slice(bytes)
            .map_err(|_| anyhow::anyhow!("invalid volume inspection"))?;
        ensure!(info.len() == 1, "ambiguous volume inspection");
        let info = &info[0];
        ensure!(
            info.name == self.storage
                && info.driver == "local"
                && info.scope == "local"
                && info.labels == self.labels
                && info.options.as_ref().is_none_or(BTreeMap::is_empty),
            "existing volume is not an IronCell-owned local named volume"
        );
        Ok(())
    }
}

// Fixture-only fresh volume creation: use the common generated owner args
// but never its ordinary same-owner --ignore reuse behavior.
#[cfg(feature="kvm-memos-object-binding")]
pub(super) fn memos_fixture_create_args()->Result<Vec<String>>{
    let claims=ironcell_core::volumes::parse_volume_claims(&["data:/var/opt/memos".into()])?;
    let mut args=ManagedMount::new("memos-binding-fixture",&claims[0])?.create_args();
    ensure!(args.get(2).map(String::as_str)==Some("--ignore"),"fixture volume argument mismatch");
    args.remove(2);
    Ok(args)
}

// Fixture-only strict projected owner metadata; normal inspection is unchanged.
#[cfg(feature="kvm-memos-object-binding")]
pub(super) fn verify_memos_fixture_volume(bytes: &[u8]) -> Result<()> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Labels {
        #[serde(rename="io.ironcell.volume.owner")]
        owner: String,
        #[serde(rename="io.ironcell.volume.claim")]
        claim: String,
        #[serde(rename="io.ironcell.volume.schema")]
        schema: String,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct EmptyOptions {}
    fn options<'de,D:Deserializer<'de>>(d:D)->Result<Option<EmptyOptions>,D::Error>{
        Option::deserialize(d)
    }
    #[derive(Deserialize)]
    #[serde(rename_all="PascalCase",deny_unknown_fields)]
    struct Projected {
        name: String, driver: String, scope: String, labels: Labels,
        #[serde(rename="Options",deserialize_with="options")]
        _options: Option<EmptyOptions>,
    }
    ensure!(bytes.len()<=8192,"fixture volume metadata bound");
    let info:Projected=serde_json::from_slice(bytes)?;
    let claims = ironcell_core::volumes::parse_volume_claims(&["data:/var/opt/memos".into()])?;
    let managed=ManagedMount::new("memos-binding-fixture",&claims[0])?;
    ensure!(info.name==managed.storage && info.driver=="local" && info.scope=="local"
        && managed.labels.get(OWNER)==Some(&info.labels.owner)
        && managed.labels.get(CLAIM)==Some(&info.labels.claim)
        && managed.labels.get(SCHEMA)==Some(&info.labels.schema),"fixture volume owner mismatch");
    Ok(())
}

async fn inspect(args: &[&str]) -> Result<Vec<u8>> {
    tokio::time::timeout(COMMAND_TIMEOUT, async {
        let mut child = Command::new("podman")
            .args(args)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let stdout = child
            .stdout
            .take()
            .context("missing Podman inspection output")?;
        let mut bytes = Vec::new();
        stdout
            .take((OUTPUT_LIMIT + 1) as u64)
            .read_to_end(&mut bytes)
            .await?;
        ensure!(
            bytes.len() <= OUTPUT_LIMIT,
            "Podman inspection exceeds bound"
        );
        ensure!(child.wait().await?.success(), "Podman inspection failed");
        Ok(bytes)
    })
    .await
    .context("Podman volume inspection timed out")?
}

pub(super) async fn prepare(workload: &str, mounts: &[VolumeMount]) -> Result<Vec<ManagedMount>> {
    let mut managed = Vec::with_capacity(mounts.len());
    for volume in mounts {
        let mount = ManagedMount::new(workload, volume)?;
        // Existing volume names are never replaced. Validate the returned
        // driver, options and labels before allowing the mount.
        let status = tokio::time::timeout(
            COMMAND_TIMEOUT,
            Command::new("podman")
                .args(mount.create_args())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .status(),
        )
        .await
        .context("Podman volume creation timed out")??;
        ensure!(status.success(), "Podman volume creation failed");
        mount.verify_volume(&inspect(&["volume", "inspect", &mount.storage]).await?)?;
        managed.push(mount);
    }
    Ok(managed)
}

fn verify_mounts(bytes: &[u8], expected: &[ManagedMount]) -> Result<()> {
    verify_mounts_policy(bytes, expected, false)
}

fn verify_mounts_policy(bytes: &[u8], expected: &[ManagedMount], deny_extra_volumes: bool) -> Result<()> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct ActualMount {
        #[serde(rename = "Type")]
        kind: String,
        #[serde(default)]
        name: String,
        destination: String,
        #[serde(rename = "RW")]
        writable: bool,
    }
    let records: Option<Vec<ActualMount>> = serde_json::from_slice(bytes)
        .map_err(|_| anyhow::anyhow!("invalid container mount inspection"))?;
    let records = records.unwrap_or_default();
    if deny_extra_volumes {
        ensure!(records.iter().filter(|actual| actual.kind == "volume").count() == expected.len(),
            "unexpected container volume mount");
    }
    for mount in expected {
        let mut at_target = records
            .iter()
            .filter(|actual| actual.destination == mount.target);
        let actual = at_target
            .next()
            .context("requested named volume mount missing")?;
        ensure!(
            at_target.next().is_none()
                && actual.kind == "volume"
                && actual.name == mount.storage
                && actual.writable,
            "requested named volume mount does not match inspected container"
        );
    }
    Ok(())
}

pub(super) async fn verify_container(workload: &str, mounts: &[ManagedMount]) -> Result<()> {
    // Ask only for mount metadata: the ordinary inspect JSON includes
    // process environment and application secrets.
    let bytes = inspect(&[
        "container",
        "inspect",
        "--format",
        "{{json .Mounts}}",
        workload,
    ])
    .await?;
    verify_mounts_policy(&bytes, mounts, true)
}

/// Observe only metadata; never create, mount, list unrelated volumes or read data.
/// Caller bounds the whole operation, including all individual inspections.
pub(super) async fn observe(workload: &str, mounts: &[VolumeMount]) -> Result<()> {
    observe_with(workload, mounts, |args| async move {
        inspect(&args.iter().map(String::as_str).collect::<Vec<_>>()).await
    }).await
}

async fn observe_with<F, Fut>(workload: &str, mounts: &[VolumeMount], mut read: F) -> Result<()>
where
    F: FnMut(Vec<String>) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<u8>>>,
{
    ensure!(!mounts.is_empty(), "no named volume declarations");
    let mut managed = Vec::with_capacity(mounts.len());
    for volume in mounts {
        let mount = ManagedMount::new(workload, volume)?;
        mount.verify_volume(&read(vec!["volume".into(), "inspect".into(), mount.storage.clone()]).await?)?;
        managed.push(mount);
    }
    let bytes = read(vec!["container".into(), "inspect".into(), "--format".into(),
                          "{{json .Mounts}}".into(), workload.into()]).await?;
    verify_mounts(&bytes, &managed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ironcell_core::volumes::parse_volume_claims;
    use serde_json::json;

    fn fixture() -> ManagedMount {
        ManagedMount::new(
            "owner",
            &parse_volume_claims(&["claim:/data".into()]).unwrap()[0],
        )
        .unwrap()
    }

    #[test]
    fn managed_volume_options_labels_and_driver_fail_closed() {
        let mount = fixture();
        let data = json!([{"Name": mount.storage, "Driver":"local", "Scope":"local", "Labels":mount.labels,"Options":{}}]);
        assert!(mount.verify_volume(data.to_string().as_bytes()).is_ok());
        let mut wrong = data.clone();
        wrong[0]["Driver"] = json!("nfs");
        assert!(mount.verify_volume(wrong.to_string().as_bytes()).is_err());
        let mut wrong = data.clone();
        wrong[0]["Scope"] = json!("global");
        assert!(mount.verify_volume(wrong.to_string().as_bytes()).is_err());
        let mut wrong = data.clone();
        wrong[0].as_object_mut().unwrap().remove("Options");
        assert!(mount.verify_volume(wrong.to_string().as_bytes()).is_err());
        let mut wrong = data.clone();
        wrong[0]["Options"] = json!({"device":"/etc","o":"bind"});
        assert!(mount.verify_volume(wrong.to_string().as_bytes()).is_err());
        let mut wrong = data.clone();
        wrong[0]["Labels"] = json!({});
        assert!(mount.verify_volume(wrong.to_string().as_bytes()).is_err());
        let mut wrong = data.clone();
        wrong[0]["Labels"][OWNER] = json!("another-owner");
        assert!(mount.verify_volume(wrong.to_string().as_bytes()).is_err());
        assert_eq!(mount.arg(), format!("{}:/data:nocopy", mount.storage));
        assert!(mount
            .create_args()
            .windows(2)
            .any(|w| w == ["--driver", "local"]));
        assert!(!mount.create_args().iter().any(|a| a == "--opt"));
    }

    #[tokio::test]
    async fn observation_reads_only_fixed_metadata_and_fails_closed() {
        let claims = parse_volume_claims(&["claim:/data".into()]).unwrap();
        let mount = fixture();
        let volume = json!([{"Name": mount.storage, "Driver":"local", "Scope":"local",
            "Labels":mount.labels,"Options":{}, "Mountpoint":"/private/guest/mount"}]);
        let actual = json!([{"Type":"volume","Name":mount.storage,"Destination":"/data","RW":true,
            "Source":"/private/guest/mount"}]);
        let volume_args = vec!["volume".to_owned(), "inspect".to_owned(), mount.storage.clone()];
        let container_args: Vec<String> = ["container", "inspect", "--format", "{{json .Mounts}}", "owner"]
            .map(String::from).to_vec();
        let mut calls = Vec::new();
        observe_with("owner", &claims, |args| {
            let bytes = if args == volume_args { volume.to_string() } else { actual.to_string() };
            calls.push(args);
            std::future::ready(Ok(bytes.into_bytes()))
        }).await.unwrap();
        assert_eq!(calls, [volume_args, container_args]);
        let bad = json!([{"Name": mount.storage, "Driver":"nfs", "Scope":"local", "Labels":mount.labels,"Options":{}}]);
        let mut count = 0;
        assert!(observe_with("owner", &claims, |_| { count += 1;
            std::future::ready(Ok(bad.to_string().into_bytes())) }).await.is_err());
        assert_eq!(count, 1);
    }

    #[test]
    fn verify_oci_mount_is_exact_local_named_and_writable() {
        let mount = fixture();
        let data = json!([{"Type":"volume","Name":mount.storage,"Destination":"/data","RW":true}]);
        assert!(verify_mounts(data.to_string().as_bytes(), std::slice::from_ref(&mount)).is_ok());
        for (field, invalid) in [
            ("Name", json!("wrong")),
            ("Type", json!("bind")),
            ("Destination", json!("/other")),
            ("RW", json!(false)),
        ] {
            let mut wrong = data.clone();
            wrong[0][field] = invalid;
            assert!(
                verify_mounts(wrong.to_string().as_bytes(), std::slice::from_ref(&mount)).is_err()
            );
        }
        assert!(verify_mounts(b"[]", &[mount]).is_err());
    }
    #[test]
    fn new_mount_verification_refuses_anonymous_or_extra_volume() {
        let mount=fixture();
        assert!(verify_mounts_policy(b"[]",&[],true).is_ok());
        assert!(verify_mounts_policy(b"null",&[],true).is_ok());
        let unnamed=serde_json::json!([{"Type":"volume","Name":"unmanaged","Destination":"/data","RW":true}]);
        assert!(verify_mounts_policy(unnamed.to_string().as_bytes(),&[],true).is_err());
        let extra=serde_json::json!([
            {"Type":"volume","Name":mount.storage,"Destination":"/data","RW":true},
            {"Type":"volume","Name":"anonymous","Destination":"/other","RW":true}
        ]);
        assert!(verify_mounts_policy(extra.to_string().as_bytes(),std::slice::from_ref(&mount),true).is_err());
        assert!(verify_mounts_policy(extra.to_string().as_bytes(),&[mount],false).is_ok());
    }

}

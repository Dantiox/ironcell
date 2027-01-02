// SPDX-License-Identifier: AGPL-3.0-only
//! New workload image selection: local content ID, bounded metadata, no
//! implicit anonymous image volumes. Existing containers are never changed.
use anyhow::{ensure, Context, Result};
use ironcell_core::volumes::VolumeMount;
use serde::{de::{MapAccess, Visitor}, Deserialize, Deserializer};
use std::{collections::BTreeSet, fmt, process::Stdio, time::Duration};
use tokio::{io::AsyncReadExt, process::Command};

const LIMIT: usize = 32768;
const PULL_TIMEOUT: Duration = Duration::from_secs(120);
const INSPECT_TIMEOUT: Duration = Duration::from_secs(10);

fn id(value: &str) -> Option<&str> {
    let value = value.strip_prefix("sha256:").unwrap_or(value);
    (value.len()==64 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))).then_some(value)
}
fn full_digest(value: &str) -> bool {value.starts_with("sha256:") && id(value).is_some()}
fn pull_id(bytes:&[u8])->Result<String>{
    let s=std::str::from_utf8(bytes)?.strip_suffix('\n').context("invalid image selection")?;
    let hex=id(s).context("invalid image selection")?;
    Ok(format!("sha256:{hex}"))
}
#[derive(Debug)]
pub(super) struct SelectedImage { id: String, manifest: String }
impl SelectedImage {
    pub(super) fn reference(&self)->&str{&self.id}
    pub(super) fn verify_exact(&self, image:&str, config:&str)->Result<()> {
        let (_,manifest)=normalized_pinned(image).context("fixed image must be pinned")?;
        ensure!(full_digest(manifest) && full_digest(config) && self.manifest==manifest && self.id==config,
            "fixed image manifest or config mismatch");
        Ok(())
    }
}
#[cfg(test)]
impl SelectedImage {pub(super) fn fixture()->Self{Self{id:format!("sha256:{}", "a".repeat(64)),manifest:format!("sha256:{}", "b".repeat(64))}}}
// Test seam for the exact existing bounded pull-ID and inspect metadata
// parsers, without invoking Podman or accepting caller-supplied receipts.
#[cfg(all(test, feature="guest-remap-v1"))]
pub(super) fn select_numeric_fixture(pull:&[u8],metadata:&[u8],requested:&str)->Result<SelectedImage>{
    ensure!(pull.len()<=256 && metadata.len()<=LIMIT,"fixture output exceeds bound");
    let selected=pull_id(pull)?;
    let manifest=check_metadata(metadata,&selected,requested,&[])?;
    Ok(SelectedImage{id:selected,manifest})
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    id:String,
    digest:String,
    #[serde(deserialize_with="required_repo_digests")]
    repo_digests:Option<Vec<String>>,
    // The presence of the field is mandatory, even if its value is null.
    #[serde(deserialize_with="image_volumes")]
    volumes:BTreeSet<String>,
}
fn required_repo_digests<'de,D:Deserializer<'de>>(d:D)->Result<Option<Vec<String>>,D::Error>{Option::deserialize(d)}
fn image_volumes<'de,D:Deserializer<'de>>(d:D)->Result<BTreeSet<String>,D::Error>{
    struct V;
    impl<'de> Visitor<'de> for V {
        type Value=BTreeSet<String>;
        fn expecting(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{f.write_str("null or image volume object")}
        fn visit_none<E:serde::de::Error>(self)->Result<Self::Value,E>{Ok(BTreeSet::new())}
        fn visit_unit<E:serde::de::Error>(self)->Result<Self::Value,E>{Ok(BTreeSet::new())}
        fn visit_map<M:MapAccess<'de>>(self,mut map:M)->Result<Self::Value,M::Error>{
            let mut paths=BTreeSet::new();
            while let Some((path,value))=map.next_entry::<String,serde_json::Value>()? {
                if paths.len()>=8 || !value.as_object().is_some_and(serde_json::Map::is_empty) || !paths.insert(path) {
                    return Err(serde::de::Error::custom("invalid or duplicate image volume declaration"));
                }
            }
            Ok(paths)
        }
    }
    d.deserialize_any(V)
}
fn normalized_pinned(reference:&str)->Option<(String,&str)> {
    let (repo,digest)=reference.rsplit_once('@')?;
    let slash=repo.rfind('/').map_or(0,|i|i+1);
    let repo=repo[slash..].rfind(':').map_or(repo,|i|&repo[..slash+i]);
    let canon=if !repo.contains('/') {format!("docker.io/library/{repo}")}
    else if repo.split('/').next().is_some_and(|x|!x.contains('.')&&!x.contains(':')&&x!="localhost"){format!("docker.io/{repo}")}
    else {repo.to_owned()};
    Some((canon,digest))
}
fn check_metadata(bytes:&[u8],selected:&str,requested:&str,claims:&[VolumeMount])->Result<String> {
    let m:Metadata=serde_json::from_slice(bytes).map_err(|_|anyhow::anyhow!("invalid image metadata"))?;
    ensure!(id(&m.id).is_some_and(|v|Some(v)==id(selected)) && full_digest(&m.digest),"image identity mismatch");
    ensure!(m.repo_digests.as_ref().is_none_or(|items|items.len()<=128 && items.iter().all(|entry|entry.len()<=512)), "image receipt exceeds bound");
    if requested.contains('@') {
        let (repo,digest)=normalized_pinned(requested).context("invalid pinned image reference")?;
        ensure!(full_digest(digest),"invalid pinned image digest");
        let expected=format!("{repo}@{digest}");
        let receipts=m.repo_digests.as_ref().context("missing pinned image receipt")?;
        ensure!(receipts.len()<=128 && receipts.iter().any(|entry|entry==&expected),"pinned image reference not verified");
    }
    // A caller may intentionally mount extra state paths, but every declared
    // image volume must have one exact canonical managed claim. No ancestor,
    // implicit mount, path normalization, or fallback can satisfy it.
    ensure!(m.volumes.iter().all(|path|claims.iter().any(|c|c.target()==path)),"image declares an unmatched managed volume");
    Ok(m.digest)
}
// The same bounded process exchange underlies every caller. Preserve the
// existing anyhow error for legacy callers; sealed pull alone projects its
// fixed local outcome class, never stderr, exit number or untrusted values.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum CommandOutcome { Timeout, Spawn, Io, OutputLimit, ExitNonzero, Signaled }
type CommandError=(CommandOutcome,anyhow::Error);
async fn bounded_command_classified(mut command:Command,deadline:Duration,limit:usize)->std::result::Result<Vec<u8>,CommandError> {
    use CommandOutcome::*;
    tokio::time::timeout(deadline,async{
        let mut child=command.stdin(Stdio::null()).stderr(Stdio::null()).stdout(Stdio::piped())
            .kill_on_drop(true).spawn().map_err(|e|(Spawn,e.into()))?;
        let mut bytes=Vec::new();
        child.stdout.take().context("missing image selection output").map_err(|e|(Io,e))?
            .take((limit+1) as u64).read_to_end(&mut bytes).await.map_err(|e|(Io,e.into()))?;
        if bytes.len()>limit {return Err((OutputLimit,anyhow::anyhow!("image selection failed")));}
        let status=child.wait().await.map_err(|e|(Io,e.into()))?;
        if !status.success() {
            return Err((if status.code().is_none(){Signaled}else{ExitNonzero},anyhow::anyhow!("image selection failed")));
        }
        Ok(bytes)
    }).await.context("image selection timed out").map_err(|e|(Timeout,e))?
}
async fn bounded_command(command:Command,deadline:Duration,limit:usize)->Result<Vec<u8>> {
    bounded_command_classified(command,deadline,limit).await.map_err(|(_,error)|error)
}
async fn command(args:&[&str],deadline:Duration,limit:usize)->Result<Vec<u8>> {
    let mut command=Command::new("podman");
    command.args(args);
    bounded_command(command,deadline,limit).await
}
// Go template fields follow ImageData.ID, not the JSON alias Id.
const IMAGE_FORMAT:&str=r#"{"id":{{json .ID}},"digest":{{json .Digest}},"repo_digests":{{json .RepoDigests}},"volumes":{{json .Config.Volumes}}}"#;
pub(super) async fn select(requested:&str,claims:&[VolumeMount])->Result<SelectedImage> {
    // Preserve former run default pull=missing, but use the full ID returned
    // by this explicit pull, never resolve the mutable name a second time.
    let bytes=command(&["pull","--policy=missing","--quiet","--",requested],PULL_TIMEOUT,256).await
        .inspect_err(|_| {
            #[cfg(debug_assertions)]
            let _=std::io::Write::write_all(&mut std::io::stderr(),b"IronCell guest admission failed at image-pull\n");
        })?;
    let selected=pull_id(&bytes).inspect_err(|_| {
        #[cfg(debug_assertions)]
        let _=std::io::Write::write_all(&mut std::io::stderr(),b"IronCell guest admission failed at image-id\n");
    })?;
    let metadata=command(&["image","inspect","--format",IMAGE_FORMAT,&selected],INSPECT_TIMEOUT,LIMIT).await
        .inspect_err(|_| {
            #[cfg(debug_assertions)]
            let _=std::io::Write::write_all(&mut std::io::stderr(),b"IronCell guest admission failed at image-inspect\n");
        })?;
    let manifest=check_metadata(&metadata,&selected,requested,claims).inspect_err(|_| {
        #[cfg(debug_assertions)]
        let _=std::io::Write::write_all(&mut std::io::stderr(),b"IronCell guest admission failed at image-metadata\n");
    })?;
    Ok(SelectedImage{id:selected,manifest})
}
// Release numeric Echo only. Fixed local Podman, clean guest environment,
// immutable public registry request and the same strict canonical metadata
// parser as ordinary admission. Never consult a caller path or offline seed.
#[cfg(any(feature="guest-remap-numeric-echo-v1",feature="guest-remap-numeric-echo-sealed-v1"))]
fn numeric_release_command(args:&[&str])->Command {
    let mut cmd=Command::new("/usr/bin/podman");
    cmd.env_clear().env("PATH","/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
        .env("HOME","/root").env("STORAGE_DRIVER","vfs").env("LC_ALL","C")
        .arg("--remote=false").args(args);
    cmd
}
#[cfg(any(feature="guest-remap-numeric-echo-v1",feature="guest-remap-numeric-echo-sealed-v1"))]
async fn inspect_numeric_release(selected:String)->Result<SelectedImage> {
    const IMAGE:&str=ironcell_core::HTTP_ECHO_REMAP_IMAGE;
    const CONFIG:&str=ironcell_core::HTTP_ECHO_REMAP_CONFIG_DIGEST;
    let metadata=bounded_command(numeric_release_command(&["image","inspect","--format",IMAGE_FORMAT,&selected]),INSPECT_TIMEOUT,LIMIT).await?;
    let manifest=check_metadata(&metadata,&selected,IMAGE,&[])?;
    let selected=SelectedImage{id:selected,manifest};
    selected.verify_exact(IMAGE,CONFIG)?;
    Ok(selected)
}
#[cfg(feature="guest-remap-numeric-echo-v1")]
pub(super) async fn select_numeric_release()->Result<SelectedImage>{
    let raw=bounded_command(numeric_release_command(&["pull","--policy=always","--quiet","--retry=0","--",ironcell_core::HTTP_ECHO_REMAP_IMAGE]),PULL_TIMEOUT,256).await?;
    inspect_numeric_release(pull_id(&raw)?).await
}
#[cfg(feature="guest-remap-numeric-echo-sealed-v1")]
pub(super) enum SealedAcquireImageFailure {
    PullTimeout, PullSpawn, PullIo, PullOutputLimit, PullExitNonzero, PullSignaled,
    PullId, InspectCommand, InspectMetadata, PinnedIdentity,
}
#[cfg(feature="guest-remap-numeric-echo-sealed-v1")]
pub(super) async fn acquire_numeric_sealed()->std::result::Result<SelectedImage,SealedAcquireImageFailure>{
    use SealedAcquireImageFailure::*;
    const IMAGE:&str=ironcell_core::HTTP_ECHO_REMAP_IMAGE;
    const CONFIG:&str=ironcell_core::HTTP_ECHO_REMAP_CONFIG_DIGEST;
    let raw=bounded_command_classified(numeric_release_command(&["pull","--policy=always","--quiet","--retry=0","--",IMAGE]),Duration::from_secs(75),256).await.map_err(|(outcome,_)|match outcome {
        CommandOutcome::Timeout=>PullTimeout, CommandOutcome::Spawn=>PullSpawn,
        CommandOutcome::Io=>PullIo, CommandOutcome::OutputLimit=>PullOutputLimit,
        CommandOutcome::ExitNonzero=>PullExitNonzero, CommandOutcome::Signaled=>PullSignaled,
    })?;
    let selected=pull_id(&raw).map_err(|_|PullId)?;
    let metadata=bounded_command(numeric_release_command(&["image","inspect","--format",IMAGE_FORMAT,&selected]),INSPECT_TIMEOUT,LIMIT).await.map_err(|_|InspectCommand)?;
    let manifest=check_metadata(&metadata,&selected,IMAGE,&[]).map_err(|_|InspectMetadata)?;
    let selected=SelectedImage{id:selected,manifest};
    selected.verify_exact(IMAGE,CONFIG).map_err(|_|PinnedIdentity)?;
    Ok(selected)
}
#[cfg(feature="guest-remap-numeric-echo-sealed-v1")]
pub(super) async fn select_numeric_sealed_cache()->Result<SelectedImage>{
    // Exact local ID only; no tag, external transport, pull or retry.
    inspect_numeric_release(ironcell_core::HTTP_ECHO_REMAP_CONFIG_DIGEST.to_owned()).await
}
// Disposable numeric echo offline content verification ONLY. No asserted
// registry association; fixture independently hashes local raw manifest.
#[cfg(feature="kvm-numeric-echo-proof")]
pub(super) fn offline_numeric_selected(bytes:&[u8],config:&str,manifest:&str)->Result<SelectedImage>{
    ensure!(bytes.len()<=LIMIT && full_digest(config) && full_digest(manifest),"offline image receipt invalid");
    ensure!(check_metadata(bytes,config,config,&[])?==manifest,"offline stored manifest mismatch");
    Ok(SelectedImage{id:config.into(),manifest:manifest.into()})
}
// Disposable seed only: the preparation VM has no uplink. The only TLS
// route is a fixed private CONNECT proxy configured by its hosted harness.
// Never inherit ambient proxy configuration or change ordinary image pulls.
#[cfg(feature="kvm-app-prefetch")]
const SEED_PROXY:&str="http://192.0.2.1:3128";
#[cfg(feature="kvm-app-prefetch")]
pub(super) const AMBIENT_PROXY_KEYS:[&str;8]=["HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","NO_PROXY",
    "http_proxy","https_proxy","all_proxy","no_proxy"];
#[cfg(feature="kvm-app-prefetch")]
fn seed_pull_command(requested:&str,authfile:&str,registries_file:&str)->Command {
    let mut pull=Command::new("/usr/bin/podman");
    pull.args(["--remote=false","pull","--policy=missing","--quiet","--tls-verify=true","--retry=0",
        "--authfile",authfile,"--",requested])
        .env("CONTAINERS_REGISTRIES_CONF",registries_file)
        .env_remove("CONTAINERS_REGISTRIES_CONF_OVERRIDE");
    for key in AMBIENT_PROXY_KEYS {pull.env_remove(key);}
    pull.env("HTTPS_PROXY",SEED_PROXY);
    pull
}
// Disposable seed only: exact image selection, fixed anonymous registry
// settings, and *equality* of declared volumes (never create a mount).
#[cfg(feature="kvm-app-prefetch")]
#[derive(Debug,Clone,Copy)]
pub(super) enum PrefetchImageFailure { Pull, Inspect }
#[cfg(feature="kvm-app-prefetch")]
pub(super) async fn prefetch_exact(requested:&str,config:&str,claims:&[VolumeMount],
    authfile:&str,registries_file:&str)->std::result::Result<(),PrefetchImageFailure> {
    let pull=seed_pull_command(requested,authfile,registries_file);
    let output=bounded_command(pull,PULL_TIMEOUT,256).await.map_err(|_|PrefetchImageFailure::Pull)?;
    let selected=pull_id(&output).map_err(|_|PrefetchImageFailure::Pull)?;
    let mut inspect=Command::new("/usr/bin/podman");
    inspect.args(["--remote=false","image","inspect","--format",IMAGE_FORMAT,&selected]);
    let bytes=bounded_command(inspect,INSPECT_TIMEOUT,LIMIT).await.map_err(|_|PrefetchImageFailure::Inspect)?;
    check_prefetch_metadata(&bytes,&selected,requested,config,claims).map_err(|_|PrefetchImageFailure::Inspect)
}
#[cfg(feature="kvm-app-prefetch")]
fn check_prefetch_metadata(bytes:&[u8],selected:&str,requested:&str,config:&str,claims:&[VolumeMount])->Result<()> {
    let manifest=check_metadata(bytes,selected,requested,claims)?;
    SelectedImage{id:selected.to_owned(),manifest}.verify_exact(requested,config)?;
    let metadata:Metadata=serde_json::from_slice(bytes).map_err(|_|anyhow::anyhow!("invalid image metadata"))?;
    ensure!(metadata.volumes==claims.iter().map(|claim|claim.target().to_owned()).collect(),
        "fixed prefetch volume declarations mismatch");
    Ok(())
}
pub(super) async fn verify_container(workload:&str,selected:&SelectedImage)->Result<()> {
    const FORMAT:&str=r#"{"id":{{json .Image}},"digest":{{json .ImageDigest}}}"#;
    let output=command(&["container","inspect","--format",FORMAT,workload],INSPECT_TIMEOUT,512).await?;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Actual {id:String,digest:String}
    let actual:Actual=serde_json::from_slice(&output).map_err(|_|anyhow::anyhow!("invalid container image identity"))?;
    ensure!(id(&actual.id).is_some_and(|v|Some(v)==id(selected.reference())) && actual.digest==selected.manifest,
        "container image identity mismatch");
    Ok(())
}
#[cfg(test)]
mod tests{
    use super::*;
    fn digest(c:char)->String{format!("sha256:{}",c.to_string().repeat(64))}
    fn receipt(volumes:serde_json::Value)->Vec<u8>{
        serde_json::to_vec(&serde_json::json!({"id":digest('a'),"digest":digest('b'),
            "repo_digests":[format!("docker.io/library/demo@{}",digest('b'))],"volumes":volumes})).unwrap()
    }
    #[test] fn exact_selected_identity_and_claim_paths(){
        let empty=[];
        let claims=ironcell_core::volumes::parse_volume_claims(&["data:/data".into()]).unwrap();
        let image=format!("docker.io/library/demo:v1@{}",digest('b'));
        assert!(check_metadata(&receipt(serde_json::Value::Null),&digest('a'),&image,&empty).is_ok());
        assert!(check_metadata(&receipt(serde_json::json!({})),&digest('a'),&image,&empty).is_ok());
        assert!(check_metadata(&receipt(serde_json::json!({"/data":{}})),&digest('a'),&image,&claims).is_ok());
        for v in [serde_json::json!({"/data/child":{}}),serde_json::json!({"/data/":{}}),
            serde_json::json!({"/data":{},"/other":{}}),serde_json::json!({"/data":null}),serde_json::json!(["/data"])]{
            assert!(check_metadata(&receipt(v),&digest('a'),&image,&claims).is_err());
        }
        assert!(check_metadata(&receipt(serde_json::json!({"/data":{}})),&digest('a'),&image,&empty).is_err());
        assert!(check_metadata(&receipt(serde_json::Value::Null),&digest('c'),&image,&empty).is_err());
        assert!(check_metadata(&receipt(serde_json::Value::Null),&digest('a'),&format!("docker.io/library/demo@{}",digest('c')),&empty).is_err());
        assert!(check_metadata(&receipt(serde_json::Value::Null),&digest('a'),&format!("quay.io/library/demo@{}",digest('b')),&empty).is_err());
        let duplicate=format!(r#"{{"id":"{}","digest":"{}","repo_digests":[],"volumes":{{"/data":{{}},"/data":{{}}}}}}"#,digest('a'),digest('b'));
        assert!(check_metadata(duplicate.as_bytes(),&digest('a'),"demo",&claims).is_err());
        let missing=format!(r#"{{"id":"{}","digest":"{}","repo_digests":[]}}"#,digest('a'),digest('b'));
        assert!(check_metadata(missing.as_bytes(),&digest('a'),"demo",&empty).is_err());
    }
    #[test] fn manifest_list_receipt_is_not_config_or_selected_manifest_identity() {
        let index=digest('c');
        let child=digest('b');
        let selected=digest('a');
        let image=format!("docker.io/library/demo@{index}");
        let bytes=serde_json::to_vec(&serde_json::json!({"id":selected,"digest":child,
             "repo_digests":[format!("docker.io/library/demo@{index}"),format!("docker.io/library/demo@{child}")],"volumes":null})).unwrap();
        assert_eq!(check_metadata(&bytes,&selected,&image,&[]).unwrap(),child);
        assert!(check_metadata(&bytes,&child,&image,&[]).is_err());
    }
    #[test] fn fixed_profile_checks_selected_manifest_and_config_separately() {
        let selected=SelectedImage::fixture();
        let image=format!("ghcr.io/traefik/whoami@{}",digest('b'));
        assert!(selected.verify_exact(&image,&digest('a')).is_ok());
        assert!(selected.verify_exact(&image,&digest('b')).is_err());
        assert!(selected.verify_exact(&format!("ghcr.io/traefik/whoami@{}",digest('c')),&digest('a')).is_err());
        assert!(selected.verify_exact("ghcr.io/traefik/whoami:v1",&digest('a')).is_err());
    }
    #[cfg(feature="kvm-app-prefetch")]
    #[test] fn seed_proxy_is_fixed_tls_verified_and_never_ambient() {
        let c=seed_pull_command("docker.io/library/demo@sha256:fixed","/fixed/auth","/fixed/registries");
        let args=c.as_std().get_args().map(|arg|arg.to_str().unwrap()).collect::<Vec<_>>();
        assert_eq!(args,["--remote=false","pull","--policy=missing","--quiet","--tls-verify=true","--retry=0",
            "--authfile","/fixed/auth","--","docker.io/library/demo@sha256:fixed"]);
        let env=c.as_std().get_envs().map(|(key,value)|(key.to_str().unwrap(),value.map(|s|s.to_str().unwrap())))
            .collect::<std::collections::BTreeMap<_,_>>();
        for key in AMBIENT_PROXY_KEYS {
            assert_eq!(env[key],if key=="HTTPS_PROXY"{Some(SEED_PROXY)}else{None});
        }
        assert_eq!(env["CONTAINERS_REGISTRIES_CONF"],Some("/fixed/registries"));
        assert_eq!(env["CONTAINERS_REGISTRIES_CONF_OVERRIDE"],None);
    }
    #[cfg(feature="kvm-app-prefetch")]
    #[test] fn seed_requires_exact_config_manifest_and_volume_set() {
        let claims=ironcell_core::volumes::parse_volume_claims(&["data:/data".into()]).unwrap();
        let image=format!("docker.io/library/demo@{}",digest('b'));
        assert!(check_prefetch_metadata(&receipt(serde_json::json!({"/data":{}})),&digest('a'),&image,&digest('a'),&claims).is_ok());
        assert!(check_prefetch_metadata(&receipt(serde_json::Value::Null),&digest('a'),&image,&digest('a'),&[]).is_ok());
        assert!(check_prefetch_metadata(&receipt(serde_json::Value::Null),&digest('a'),&image,&digest('a'),&claims).is_err());
        assert!(check_prefetch_metadata(&receipt(serde_json::json!({"/data":{}})),&digest('a'),&image,&digest('c'),&claims).is_err());
        assert!(check_prefetch_metadata(&receipt(serde_json::json!({"/data":{},"/other":{}})),&digest('a'),&image,&digest('a'),&claims).is_err());
    }
    #[test] fn exact_single_pull_id_only(){
        assert_eq!(pull_id(format!("{}\n",digest('a')).as_bytes()).unwrap(),digest('a'));
        assert_eq!(pull_id(format!("{}\n","a".repeat(64)).as_bytes()).unwrap(),digest('a'));
        for bad in ["warning\nabc\n", "a", "sha256:abcdef\n","\n"] {assert!(pull_id(bad.as_bytes()).is_err());}
        assert!(pull_id(format!("{}\n{}\n",digest('a'),digest('b')).as_bytes()).is_err());
    }
}

#[cfg(test)]
mod classified_command_tests {
    use super::*;
    fn shell(script:&str)->Command {
        let mut command=Command::new("/bin/sh");
        command.args(["-c",script]);
        command
    }
    #[tokio::test]
    async fn fixed_command_outcomes_keep_legacy_behavior() {
        let deadline=Duration::from_secs(2);
        let exact=bounded_command_classified(shell("printf abcd"),deadline,4).await.unwrap();
        assert_eq!(exact,b"abcd");
        for (command,expected) in [
            (shell("printf abcde"),CommandOutcome::OutputLimit),
            (shell("exit 125"),CommandOutcome::ExitNonzero),
            (shell("kill -TERM $$"),CommandOutcome::Signaled),
            (Command::new("/nonexistent/ironcell-fixed-command"),CommandOutcome::Spawn),
        ] {
            let (category,_)=bounded_command_classified(command,deadline,4).await.unwrap_err();
            assert_eq!(category,expected);
        }
        let (category,_)=bounded_command_classified(shell("exec sleep 2"),Duration::from_millis(100),4).await.unwrap_err();
        assert_eq!(category,CommandOutcome::Timeout);
        assert_eq!(bounded_command(shell("printf abcd"),deadline,4).await.unwrap(),b"abcd");
        assert_eq!(bounded_command(shell("exit 125"),deadline,4).await.unwrap_err().to_string(),"image selection failed");
    }
}

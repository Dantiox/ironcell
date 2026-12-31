// SPDX-License-Identifier: AGPL-3.0-only
//! Debug-only, closed seed preparation agent for a disposable direct-boot VM.
//! No caller-selected image, registry, path, command, workload, or volume.
//! The seed agent must be removed offline before any measured guest boots.
use super::{check_auth, err_resp, image_policy, AppState};
use anyhow::{ensure, Context, Result};
use axum::{extract::{Request, State}, http::{HeaderMap, StatusCode}, response::{IntoResponse, Response}, Json};
use serde::Deserialize;
use std::{collections::BTreeSet, fs::{self, DirBuilder, File, OpenOptions}, io::{self, Read, Write},
    os::unix::{fs::{DirBuilderExt, MetadataExt, OpenOptionsExt}, ffi::OsStrExt}, path::Path,
    process::Stdio, sync::atomic::{AtomicBool, Ordering}, time::Duration};
use tokio::{io::AsyncReadExt, process::Command};

const PROFILE:&str="paired_app_prefetch_v1";
const NGINX:&str="docker.io/nginx/nginx-unprivileged@sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8";
const NGINX_CONFIG:&str="sha256:005e8888e201134b2cc14026d226638eb1ff8e3f011360b3cdd707c4c66cf4f1";
const POSTGRES:&str="docker.io/library/postgres@sha256:a14efa697bb582f59212a4f2005ba9429e8d5d1211c0473420c5355b81413006";
const POSTGRES_CONFIG:&str="sha256:14ade0acda6af2a51c3d6710bc2b8a16f12e58eb147907ec754ae7c332cb8178";
const POSTGRES_CLAIM:&str="data:/var/lib/postgresql/data";
const AUTH_DIR:&str="/run/ironcell-guest/app-prefetch-v1";
const AUTH_FILE:&str="/run/ironcell-guest/app-prefetch-v1/auth.json";
const REGISTRIES_FILE:&str="/run/ironcell-guest/app-prefetch-v1/registries.conf";
const AUTH_CONTENT:&[u8]=b"{\"auths\":{}}\n";
const REGISTRIES_CONTENT:&[u8]=b"credential-helpers=[\"containers-auth.json\"]\n";
const HALT_READY:&str="/run/ironcell-guest/app-prefetch-halt.ready";
const HALT_TEMP:&str="/run/ironcell-guest/app-prefetch-halt.tmp";
const HALT_BYTES:&[u8]=b"paired_app_prefetch_halt_v1\n";
const LIMIT:usize=8192;
const DEADLINE:Duration=Duration::from_secs(8);
static ATTEMPTED:AtomicBool=AtomicBool::new(false);
static COMPLETED:AtomicBool=AtomicBool::new(false);
static HALT_REQUESTED:AtomicBool=AtomicBool::new(false);

// Closed authenticated diagnostic categories. Never retain or serialize
// arbitrary anyhow chains, subprocess stdout/stderr, paths or values.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum SeedStage {
    Namespace, Ambient, StorageInfo, StoragePath, PreContainers, PreMounts,
    PreVolumes, PreImages, Authfile, NginxPull, NginxInspect, PostgresPull,
    PostgresInspect, AuthCleanup, PostAmbient, PostStorageInfo, PostStoragePath,
    PostContainers, PostMounts, PostVolumes, PostImages, Sync, Timeout,
}
impl SeedStage {
    fn code(self)->&'static str {
        match self {
            Self::Namespace=>"namespace",Self::Ambient=>"ambient",
            Self::StorageInfo=>"storage_info",Self::StoragePath=>"storage_path",
            Self::PreContainers=>"pre_containers",Self::PreMounts=>"pre_mounts",
            Self::PreVolumes=>"pre_volumes",Self::PreImages=>"pre_images",
            Self::Authfile=>"authfile",Self::NginxPull=>"nginx_pull",Self::NginxInspect=>"nginx_inspect",
            Self::PostgresPull=>"postgres_pull",Self::PostgresInspect=>"postgres_inspect",
            Self::AuthCleanup=>"auth_cleanup",Self::PostAmbient=>"post_ambient",
            Self::PostStorageInfo=>"post_storage_info",Self::PostStoragePath=>"post_storage_path",
            Self::PostContainers=>"post_containers",Self::PostMounts=>"post_mounts",
            Self::PostVolumes=>"post_volumes",Self::PostImages=>"post_images",
            Self::Sync=>"sync",Self::Timeout=>"timeout",
        }
    }
}
type SeedResult<T>=std::result::Result<T,SeedStage>;
fn at<T,E>(result:std::result::Result<T,E>,stage:SeedStage)->SeedResult<T>{
    result.map_err(|_|stage)
}
fn exact_map(bytes:&[u8])->bool {
    std::str::from_utf8(bytes).is_ok_and(|s|s.ends_with('\n') && s.lines().count()==1
        && s.split_whitespace().eq(["0","0","65536"]))
}
pub(super) fn outer_ready()->Result<()> {
    // SAFETY: libc getresuid/getresgid write three initialized slots.
    let (mut r,mut e,mut s)=(u32::MAX,u32::MAX,u32::MAX);
    ensure!(unsafe {libc::getresuid(&mut r,&mut e,&mut s)}==0 && [r,e,s]==[0;3],"seed namespace mismatch");
    ensure!(unsafe {libc::getresgid(&mut r,&mut e,&mut s)}==0 && [r,e,s]==[0;3],"seed namespace mismatch");
    for path in ["/proc/self/uid_map","/proc/self/gid_map"] {
        let mut bytes=Vec::new();
        File::open(path)?.take(257).read_to_end(&mut bytes)?;
        ensure!(bytes.len()<=256 && exact_map(&bytes),"seed namespace mismatch");
    }
    Ok(())
}
fn absent(path:&Path)->Result<()> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind()==io::ErrorKind::NotFound=>Ok(()),
        _=>anyhow::bail!("unexpected seed auth material"),
    }
}
fn no_ambient_auth()->Result<()> {
    // Explicit auth and registry config isolate the pull; also reject known
    // persistent or runtime credential files and caller environment overrides.
    for key in ["REGISTRY_AUTH_FILE","DOCKER_CONFIG","DOCKER_AUTH_CONFIG","CONTAINER_HOST",
        "CONTAINER_CONNECTION","DOCKER_HOST","CONTAINERS_REGISTRIES_CONF","CONTAINERS_REGISTRIES_CONF_OVERRIDE"] {
        ensure!(std::env::var_os(key).is_none(),"unexpected seed environment");
    }
    for key in image_policy::AMBIENT_PROXY_KEYS {
        ensure!(std::env::var_os(key).is_none(),"unexpected seed proxy environment");
    }
    ensure!(std::env::var("HOME").as_deref()==Ok("/root") &&
        std::env::var("STORAGE_DRIVER").as_deref()==Ok("vfs"),"seed guest storage environment mismatch");
    for path in ["/root/.docker/config.json","/root/.dockercfg","/root/.config/containers/auth.json",
        "/run/containers/0/auth.json","/run/user/0/containers/auth.json"] { absent(Path::new(path))?; }
    Ok(())
}
fn run_is_tmpfs()->Result<()> {
    let path=Path::new("/run");
    let c=std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let mut info=std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fixed NUL-terminated path; statfs fills the struct on success.
    ensure!(unsafe {libc::statfs(c.as_ptr(),info.as_mut_ptr())}==0,"seed runtime mount unavailable");
    let info=unsafe {info.assume_init()};
    ensure!(info.f_type==0x0102_1994,"seed runtime mount is not tmpfs");
    Ok(())
}
struct AnonymousFiles;
impl AnonymousFiles {
    fn create()->Result<Self> {
        run_is_tmpfs()?;
        let parent=fs::symlink_metadata("/run/ironcell-guest")?;
        ensure!(parent.is_dir() && parent.uid()==0 && parent.mode() & 0o022 == 0,
            "seed runtime directory mismatch");
        DirBuilder::new().mode(0o700).create(AUTH_DIR)?;
        let guard=Self;
        for (path,bytes) in [(AUTH_FILE,AUTH_CONTENT),(REGISTRIES_FILE,REGISTRIES_CONTENT)] {
            let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600)
                .custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path)?;
            f.write_all(bytes)?;
        }
        Ok(guard)
    }
    fn finish(self)->Result<()> {
        fs::remove_file(AUTH_FILE)?;
        fs::remove_file(REGISTRIES_FILE)?;
        fs::remove_dir(AUTH_DIR)?;
        Ok(())
    }
}
impl Drop for AnonymousFiles {
    fn drop(&mut self) {
        // Only owned fixed files, never recursive cleanup.
        let _=fs::remove_file(AUTH_FILE);
        let _=fs::remove_file(REGISTRIES_FILE);
        let _=fs::remove_dir(AUTH_DIR);
    }
}
async fn command(mut command:Command)->Result<Vec<u8>> {
    tokio::time::timeout(DEADLINE,async{
        let mut child=command.stdin(Stdio::null()).stderr(Stdio::null()).stdout(Stdio::piped())
            .kill_on_drop(true).spawn()?;
        let mut output=Vec::new();
        child.stdout.take().context("missing seed metadata")?.take((LIMIT+1) as u64).read_to_end(&mut output).await?;
        ensure!(output.len()<=LIMIT && child.wait().await?.success(),"seed metadata unavailable");
        Ok(output)
    }).await.context("seed operation timed out")?
}
async fn podman(args:&[&str])->Result<Vec<u8>> {
    let mut child=Command::new("/usr/bin/podman");
    child.arg("--remote=false").args(args);
    command(child).await
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Storage { driver:String, graphroot:String, runroot:String }
fn storage_verified(bytes:&[u8])->Result<()> {
    let data:Storage=serde_json::from_slice(bytes)?;
    ensure!(data.driver=="vfs" && data.graphroot=="/var/lib/containers/storage"
        && data.runroot=="/run/containers/storage","seed storage driver or root mismatch");
    Ok(())
}
async fn storage(info_stage:SeedStage,path_stage:SeedStage)->SeedResult<()> {
    const FORMAT:&str=r#"{"driver":{{json .Store.GraphDriverName}},"graphroot":{{json .Store.GraphRoot}},"runroot":{{json .Store.RunRoot}}}"#;
    let bytes=at(podman(&["info","--format",FORMAT]).await,info_stage)?;
    at(storage_verified(&bytes),info_stage)?;
    for path in ["/var/lib/containers/storage","/run/containers/storage"]{
        if at(fs::canonicalize(path),path_stage)?!=Path::new(path) {
            return Err(path_stage);
        }
    }
    at(run_is_tmpfs(),path_stage)?;
    Ok(())
}
fn empty_array(bytes:&[u8])->Result<()> {
    ensure!(serde_json::from_slice::<Vec<serde_json::Value>>(bytes)?.is_empty(),"seed inventory not empty");
    Ok(())
}
fn image_ids(bytes:&[u8])->Result<BTreeSet<String>> {
    let s=std::str::from_utf8(bytes)?;
    ensure!(s.is_empty() || s.ends_with('\n'),"seed inventory framing mismatch");
    let mut ids=BTreeSet::new();
    for row in s.lines() {
        let hex=row.strip_prefix("sha256:").unwrap_or(row);
        ensure!(hex.len()==64 && hex.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)),
            "seed image identity mismatch");
        ensure!(ids.insert(format!("sha256:{hex}")),"duplicate seed image identity");
    }
    Ok(ids)
}
async fn inventory(expected:&BTreeSet<String>,stages:[SeedStage;4])->SeedResult<()> {
    let [containers,mounts,volumes,images]=stages;
    at(empty_array(&at(podman(&["ps","--all","--external","--format","json"]).await,containers)?),containers)?;
    // Fixed no-argument image mount with JSON format only lists already
    // mounted images in Podman 6.2.1; no mounting command is issued.
    at(empty_array(&at(podman(&["image","mount","--format","json"]).await,mounts)?),mounts)?;
    at(empty_array(&at(podman(&["volume","ls","--format","json"]).await,volumes)?),volumes)?;
    let ids=at(image_ids(&at(podman(&["image","list","--all","--no-trunc","--format","{{.ID}}"]).await,images)?),images)?;
    if &ids!=expected {return Err(images);}
    Ok(())
}
fn exact_images()->BTreeSet<String>{[NGINX_CONFIG.to_owned(),POSTGRES_CONFIG.to_owned()].into_iter().collect()}
fn receipt()->serde_json::Value {
    serde_json::json!({"profile":PROFILE,"version":1,"outer_uid_count":65536,"outer_gid_count":65536,
        "storage_driver":"vfs","graphroot_verified":true,"containers_empty":true,"volumes_empty":true,
        "mounted_images_empty":true,"anonymous_pull":true,"synced":true,
        "images":{
            "nginx":{"manifest_digest":NGINX.rsplit_once('@').unwrap().1,"config_digest":NGINX_CONFIG,"declared_volumes":0},
            "postgres":{"manifest_digest":POSTGRES.rsplit_once('@').unwrap().1,"config_digest":POSTGRES_CONFIG,"declared_volumes":1}
        }})
}
async fn seed()->SeedResult<()> {
    use SeedStage as Stage;
    use image_policy::PrefetchImageFailure as Image;
    at(outer_ready(),Stage::Namespace)?;
    at(no_ambient_auth(),Stage::Ambient)?;
    at(absent(Path::new(HALT_READY)),Stage::Ambient)?;
    at(absent(Path::new(HALT_TEMP)),Stage::Ambient)?;
    storage(Stage::StorageInfo,Stage::StoragePath).await?;
    inventory(&BTreeSet::new(),[Stage::PreContainers,Stage::PreMounts,Stage::PreVolumes,Stage::PreImages]).await?;
    let auth=at(AnonymousFiles::create(),Stage::Authfile)?;
    image_policy::prefetch_exact(NGINX,NGINX_CONFIG,&[],AUTH_FILE,REGISTRIES_FILE).await
        .map_err(|error|match error{Image::Pull=>Stage::NginxPull,Image::Inspect=>Stage::NginxInspect})?;
    let claim=at(ironcell_core::volumes::parse_volume_claims(&[POSTGRES_CLAIM.into()]),Stage::PostgresInspect)?;
    // Semantic claim only: never prepare, create or mount a volume.
    image_policy::prefetch_exact(POSTGRES,POSTGRES_CONFIG,&claim,AUTH_FILE,REGISTRIES_FILE).await
        .map_err(|error|match error{Image::Pull=>Stage::PostgresPull,Image::Inspect=>Stage::PostgresInspect})?;
    at(auth.finish(),Stage::AuthCleanup)?;
    at(no_ambient_auth(),Stage::PostAmbient)?;
    at(absent(Path::new(AUTH_DIR)),Stage::PostAmbient)?;
    at(outer_ready(),Stage::Namespace)?;
    storage(Stage::PostStorageInfo,Stage::PostStoragePath).await?;
    inventory(&exact_images(),[Stage::PostContainers,Stage::PostMounts,Stage::PostVolumes,Stage::PostImages]).await?;
    if !at(command(Command::new("/usr/bin/sync")).await,Stage::Sync)?.is_empty() {
        return Err(Stage::Sync);
    }
    Ok(())
}
pub(super) async fn health(headers:HeaderMap,State(state):State<AppState>)->Response {
    if let Err(response)=check_auth(&headers,&state){return response;}
    if outer_ready().is_err(){return unavailable();}
    Json(serde_json::json!({"status":"ok","agent":"ironcell-guestd","fixture":PROFILE})).into_response()
}
fn prefetch_failure(stage:SeedStage)->Response {
    (StatusCode::SERVICE_UNAVAILABLE,Json(serde_json::json!({
        "error":"fixed app prefetch not verified; discard preparation VM","category":stage.code()
    }))).into_response()
}
fn unavailable()->Response{err_resp(StatusCode::SERVICE_UNAVAILABLE,"fixed app prefetch not verified; discard preparation VM".into())}
pub(super) async fn prefetch(State(state):State<AppState>,request:Request)->Response {
    if let Err(response)=check_auth(request.headers(),&state){return response;}
    if !empty_input(request).await {
        return err_resp(StatusCode::BAD_REQUEST,"fixed prefetch accepts no inputs".into());
    }
    if outer_ready().is_err(){return prefetch_failure(SeedStage::Namespace);}
    let Ok(_guard)=state.mutation_lock.try_lock() else {
        return err_resp(StatusCode::CONFLICT,"seed operation busy".into());
    };
    if ATTEMPTED.swap(true,Ordering::SeqCst){
        return err_resp(StatusCode::CONFLICT,"seed preparation already attempted; discard VM".into());
    }
    // Individual child timeouts plus overall bound; no automatic API retry.
    match tokio::time::timeout(Duration::from_secs(360),seed()).await {
        Ok(Ok(()))=>(),
        Ok(Err(stage))=>return prefetch_failure(stage),
        Err(_)=>return prefetch_failure(SeedStage::Timeout),
    }
    COMPLETED.store(true,Ordering::SeqCst);
    Json(receipt()).into_response()
}

async fn empty_input(request:Request)->bool {
    request.uri().query().is_none() &&
        matches!(tokio::time::timeout(Duration::from_secs(3),axum::body::to_bytes(request.into_body(),0)).await,Ok(Ok(bytes)) if bytes.is_empty())
}

// Publish the fixed marker atomically without replacing anything. A direct
// create of the final name could expose an incomplete marker to initial
// namespace PID1. Create a private file with O_EXCL, sync it, then link it
// under the final name (also exclusive) on the same volatile /run fs.
fn publish_halt_marker(temp:&Path,ready:&Path)->Result<()> {
    let mut file=OpenOptions::new().write(true).create_new(true).mode(0o600)
        .custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(temp)?;
    let result=(||->Result<()>{
        file.write_all(HALT_BYTES)?;
        file.sync_all()?;
        fs::hard_link(temp,ready)?;
        Ok(())
    })();
    let cleanup=fs::remove_file(temp);
    result?;
    cleanup?;
    Ok(())
}

pub(super) async fn halt(State(state):State<AppState>,request:Request)->Response {
    if let Err(response)=check_auth(request.headers(),&state){return response;}
    if !empty_input(request).await {
        return err_resp(StatusCode::BAD_REQUEST,"fixed prefetch halt accepts no inputs".into());
    }
    let Ok(_guard)=state.mutation_lock.try_lock() else {
        return err_resp(StatusCode::CONFLICT,"seed operation busy".into());
    };
    if !COMPLETED.load(Ordering::SeqCst) {
        return err_resp(StatusCode::CONFLICT,"seed preparation not completed".into());
    }
    if HALT_REQUESTED.swap(true,Ordering::SeqCst) {
        return err_resp(StatusCode::CONFLICT,"seed halt already requested".into());
    }
    let result=(||->Result<()>{
        outer_ready()?;
        run_is_tmpfs()?;
        let parent=fs::symlink_metadata("/run/ironcell-guest")?;
        ensure!(parent.is_dir() && parent.uid()==0 && parent.mode() & 0o022 == 0,
            "seed runtime directory mismatch");
        publish_halt_marker(Path::new(HALT_TEMP),Path::new(HALT_READY))
    })();
    if result.is_err(){return unavailable();}
    Json(serde_json::json!({"halt_ready":true})).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test] async fn only_closed_prefetch_categories_are_serialized() {
        use SeedStage as Stage;
        for (stage,code) in [(Stage::Namespace,"namespace"),(Stage::Ambient,"ambient"),
            (Stage::StorageInfo,"storage_info"),(Stage::StoragePath,"storage_path"),
            (Stage::PreContainers,"pre_containers"),(Stage::PreMounts,"pre_mounts"),
            (Stage::PreVolumes,"pre_volumes"),(Stage::PreImages,"pre_images"),
            (Stage::Authfile,"authfile"),(Stage::NginxPull,"nginx_pull"),(Stage::NginxInspect,"nginx_inspect"),
            (Stage::PostgresPull,"postgres_pull"),(Stage::PostgresInspect,"postgres_inspect"),
            (Stage::AuthCleanup,"auth_cleanup"),(Stage::PostAmbient,"post_ambient"),
            (Stage::PostStorageInfo,"post_storage_info"),(Stage::PostStoragePath,"post_storage_path"),
            (Stage::PostContainers,"post_containers"),(Stage::PostMounts,"post_mounts"),
            (Stage::PostVolumes,"post_volumes"),(Stage::PostImages,"post_images"),
            (Stage::Sync,"sync"),(Stage::Timeout,"timeout")] {
            let raw:SeedResult<()> = at(Err(anyhow::anyhow!("private path, token, process stderr")),stage);
            let response=prefetch_failure(raw.unwrap_err());
            assert_eq!(response.status(),StatusCode::SERVICE_UNAVAILABLE);
            let bytes=axum::body::to_bytes(response.into_body(),4096).await.unwrap();
            assert_eq!(serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),serde_json::json!({
                "error":"fixed app prefetch not verified; discard preparation VM","category":code
            }));
        }
    }
    #[test] fn exact_identity_storage_empty_and_image_inventory() {
        assert!(exact_map(b"         0          0      65536\n"));
        for bad in [b"0 0 65536".as_slice(),b"0 0 131072\n",b"0 0 65536\n1 1 1\n",b"0 65536 65536\n"]{
            assert!(!exact_map(bad));
        }
        let good=br#"{"driver":"vfs","graphroot":"/var/lib/containers/storage","runroot":"/run/containers/storage"}"#;
        assert!(storage_verified(good).is_ok());
        assert!(storage_verified(br#"{"driver":"overlay","graphroot":"/var/lib/containers/storage","runroot":"/run/containers/storage"}"#).is_err());
        assert!(storage_verified(br#"{"driver":"vfs","graphroot":"/other","runroot":"/run/containers/storage"}"#).is_err());
        for bad in [b"null".as_slice(),b"[{}]",b"{}",b""]{assert!(empty_array(bad).is_err());}
        assert!(empty_array(b"[]\n").is_ok());
        assert!(image_ids(b"").unwrap().is_empty());
        assert_eq!(image_ids(format!("{NGINX_CONFIG}\n{POSTGRES_CONFIG}\n").as_bytes()).unwrap(),exact_images());
        assert!(image_ids(format!("{NGINX_CONFIG}\n{NGINX_CONFIG}\n").as_bytes()).is_err());
        assert!(image_ids(b"short\n").is_err());
        assert_eq!(receipt()["images"]["postgres"]["declared_volumes"],1);
    }
    #[test] fn halt_marker_is_exact_private_and_never_replaces_existing_file() {
        let dir=std::env::temp_dir().join(format!("ironcell-prefetch-marker-{}",ironcell_core::auth::generate_token().unwrap()));
        DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let temp=dir.join("tmp");
        let ready=dir.join("ready");
        let result=(||->Result<()>{
            publish_halt_marker(&temp,&ready)?;
            assert_eq!(fs::read(&ready)?,HALT_BYTES);
            let meta=fs::symlink_metadata(&ready)?;
            assert!(meta.is_file() && meta.mode() & 0o777==0o600 && meta.nlink()==1);
            assert!(!temp.exists());
            assert!(publish_halt_marker(&temp,&ready).is_err());
            assert_eq!(fs::read(&ready)?,HALT_BYTES);
            assert!(!temp.exists());
            fs::remove_file(&ready)?;
            std::os::unix::fs::symlink("missing",&ready)?;
            assert!(publish_halt_marker(&temp,&ready).is_err());
            assert!(fs::symlink_metadata(&ready)?.file_type().is_symlink());
            Ok(())
        })();
        fs::remove_dir_all(&dir).unwrap();
        result.unwrap();
    }
    #[tokio::test] async fn closed_router_auth_and_no_input_without_invoking_podman() {
        use tokio::io::{AsyncReadExt,AsyncWriteExt};
        let state=AppState{token_hash:std::sync::Arc::new(Some(ironcell_core::auth::hash_token("fixture"))),
            listen_port:9444,pids_controller_ready:true,vendor_seccomp_ready:true,mutation_lock:Default::default()};
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr=listener.local_addr().unwrap();
        let server=tokio::spawn(async move{axum::serve(listener,super::super::guest_router(state)).await.unwrap()});
        async fn request(addr:std::net::SocketAddr,method:&str,path:&str,auth:bool,body:&str)->String{
            let mut socket=tokio::net::TcpStream::connect(addr).await.unwrap();
            let header=if auth{"Authorization: Bearer fixture\r\n"}else{""};
            let request=format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{header}Content-Length: {}\r\n\r\n{body}",body.len());
            socket.write_all(request.as_bytes()).await.unwrap();
            let mut bytes=Vec::new();
            tokio::time::timeout(Duration::from_secs(5),socket.read_to_end(&mut bytes)).await.unwrap().unwrap();
            String::from_utf8(bytes).unwrap()
        }
        for (method,path) in [("GET","/guest/v1/health"),("POST","/guest/v1/kvm/app-prefetch"),("POST","/guest/v1/kvm/app-prefetch-halt")]{
            assert!(request(addr,method,path,false,"").await.starts_with("HTTP/1.1 401 "));
        }
        assert!(request(addr,"POST","/guest/v1/kvm/app-prefetch",true,"x").await.starts_with("HTTP/1.1 400 "));
        assert!(request(addr,"POST","/guest/v1/kvm/app-prefetch?image=other",true,"").await.starts_with("HTTP/1.1 400 "));
        assert!(request(addr,"POST","/guest/v1/kvm/app-prefetch-halt?path=other",true,"").await.starts_with("HTTP/1.1 400 "));
        assert!(request(addr,"POST","/guest/v1/kvm/app-prefetch-halt",true,"x").await.starts_with("HTTP/1.1 400 "));
        assert!(request(addr,"POST","/guest/v1/kvm/app-prefetch-halt",true,"").await.starts_with("HTTP/1.1 409 "));
        for (method,path) in [("GET","/guest/v1/containers"),("POST","/guest/v1/containers"),
            ("POST","/guest/v1/containers/foo/start"),("POST","/guest/v1/containers/foo/start-checked"),
            ("POST","/guest/v1/containers/foo/stop"),("DELETE","/guest/v1/containers/foo"),
            ("POST","/guest/v1/quiesce"),("GET","/guest/v1/containers/foo/logs"),
            ("POST","/guest/v1/containers/foo/volumes/observe"),("GET","/guest/v1/kvm/readonly-observe"),
            ("GET","/guest/v1/kvm/remap-observe"),("GET","/guest/v1/debug/whoami-readonly")]{
            assert!(request(addr,method,path,true,"").await.starts_with("HTTP/1.1 404 "));
        }
        server.abort();
    }
}

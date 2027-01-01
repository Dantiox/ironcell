// SPDX-License-Identifier: AGPL-3.0-only
//! Closed production variant: only one dedicated immutable remapped workload.
//! No generic Podman API, raw inspect/exec/logs or debug fixture routes.
use super::{check_auth, err_resp, AppState};
use anyhow::{ensure, Context, Result};
use axum::{extract::{Path as ExtractPath, State}, http::{HeaderMap, StatusCode}, response::{IntoResponse, Response}, Json};
use ironcell_core::{GuestContainerSummary,GuestRunRequest,RemapEvidence,RuntimeProfile};
use serde::Deserialize;
use std::{ffi::CString,fs::File,io::Read,os::fd::{AsRawFd,FromRawFd},os::unix::fs::{MetadataExt,OpenOptionsExt},path::Path,process::Stdio,time::Duration};
use tokio::{io::AsyncReadExt,process::Command};

const VARIANT: &str = "workload_root_remap_v1";
const PROFILE: RuntimeProfile = RuntimeProfile::HttpEchoRemapV1;
const LABEL: &str = "http_echo_remap_v1";
const MAX_MAP: u64 = 128;
// Prospective numeric proof is deliberately absent from release code.
#[cfg(test)]
mod numeric_identity_fixture;
pub(super) const ARGS:&[&str]=&["--uidmap=0:65536:65536","--gidmap=0:65536:65536","--label=io.ironcell.runtime-profile=http_echo_remap_v1"];

fn exact_map(bytes:&[u8],base:&str,count:&str)->bool{
    let Ok(text)=std::str::from_utf8(bytes) else{return false;};
    let Some(row)=text.strip_suffix('\n') else{return false;};
    row.bytes().all(|b|b.is_ascii_digit()||matches!(b,b' '|b'\t')) &&
        row.split_ascii_whitespace().eq(["0",base,count])
}
fn exact_outer_map(bytes:&[u8])->bool{exact_map(bytes,"0","131072")}
fn read(path:&Path,limit:u64)->Result<Vec<u8>>{
    let mut bytes=Vec::new();
    File::open(path)?.take(limit+1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64<=limit && bytes.last()==Some(&b'\n'),"invalid bounded kernel observation");
    Ok(bytes)
}
fn read_exact(path:&Path)->Result<()> {
    ensure!(exact_outer_map(&read(path,MAX_MAP)?),"guest outer identity map mismatch");
    Ok(())
}
pub(super) fn outer_ready()->Result<()> {
    let (mut r,mut e,mut s)=(u32::MAX,u32::MAX,u32::MAX);
    // SAFETY: libc writes initialized uid/gid slots.
    ensure!(unsafe {libc::getresuid(&mut r,&mut e,&mut s)}==0 && [r,e,s]==[0;3],"guest outer UID identity mismatch");
    ensure!(unsafe {libc::getresgid(&mut r,&mut e,&mut s)}==0 && [r,e,s]==[0;3],"guest outer GID identity mismatch");
    read_exact(Path::new("/proc/self/uid_map"))?;
    read_exact(Path::new("/proc/self/gid_map"))?;
    Ok(())
}
fn health_body(ready:bool)->serde_json::Value{
    let mut value=serde_json::json!({"status":"ok","agent":"ironcell-guestd","guest_variant":VARIANT});
    if ready{
        value["http_echo_remap_profile"]=serde_json::json!(1);
        value["admission_inventory"]=serde_json::json!(1);
        value["minimal_capabilities"]=serde_json::json!(ironcell_core::MINIMAL_CAPABILITIES_VERSION);
        value["managed_image_volume_policy"]=serde_json::json!(1);
        value["explicit_identity_policy"]=serde_json::json!(ironcell_core::EXPLICIT_IDENTITY_POLICY_VERSION);
        value["fixed_pids_limit"]=serde_json::json!(ironcell_core::FIXED_WORKLOAD_PIDS_LIMIT);
        value["vendor_seccomp_policy"]=serde_json::json!(ironcell_core::VENDOR_SECCOMP_POLICY_VERSION);
    }
    value
}
fn ready(state:&AppState)->bool{
    state.vendor_seccomp_ready && state.pids_controller_ready &&
        super::security::available() && super::pids_controller_ready()
}
fn unavailable()->Response{err_resp(StatusCode::SERVICE_UNAVAILABLE,"remap workload identity or operation not verified; reconcile locally".into())}
fn busy()->Response{err_resp(StatusCode::CONFLICT,"guest operation busy".into())}
fn authorized_outer(headers:&HeaderMap,state:&AppState)->std::result::Result<(),Response>{
    check_auth(headers,state)?;
    outer_ready().map_err(|_|unavailable())
}
pub(super) async fn health(headers:HeaderMap,State(state):State<AppState>)->Response{
    if let Err(r)=authorized_outer(&headers,&state){return r;}
    Json(health_body(ready(&state))).into_response()
}
async fn bounded(mut command:Command,deadline:Duration,limit:usize)->Result<Vec<u8>>{
    tokio::time::timeout(deadline,async{
        let mut child=command.stdin(Stdio::null()).stderr(Stdio::null()).stdout(Stdio::piped()).kill_on_drop(true).spawn()?;
        let mut bytes=Vec::new();
        child.stdout.take().context("missing output")?.take((limit+1) as u64).read_to_end(&mut bytes).await?;
        ensure!(bytes.len()<=limit && child.wait().await?.success(),"guest operation failed");
        Ok(bytes)
    }).await.context("guest operation deadline")?
}
async fn podman(args:&[&str],seconds:u64,limit:usize)->Result<Vec<u8>>{
    let mut cmd=Command::new("podman");cmd.args(args);
    bounded(cmd,Duration::from_secs(seconds),limit).await
}
#[derive(Debug,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct Identity{ id:String,name:String,digest:String,image_id:String,pid:u32,running:bool,status:String,user:String,label:Option<String>,mount_count:usize }
fn hex_id(id:&str)->bool{id.len()==64&&id.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn static_identity(i:&Identity,name:&str)->Result<()> {
    let spec=PROFILE.spec();
    let (_,manifest)=spec.image.rsplit_once('@').context("fixed image not pinned")?;
    ensure!(i.name==name && hex_id(&i.id) && i.digest==manifest
        && i.image_id.strip_prefix("sha256:").unwrap_or(&i.image_id)==spec.config_digest.strip_prefix("sha256:").context("fixed config invalid")?
        && i.user=="0:0" && i.label.as_deref()==Some(LABEL) && i.mount_count==0,
        "workload static identity mismatch");
    ensure!(if i.running {i.status=="running"&&i.pid>1&&i.pid<=i32::MAX as u32}
        else {matches!(i.status.as_str(),"configured"|"created"|"exited"|"stopped")&&i.pid==0},"workload state not verified");
    Ok(())
}
async fn inspect(name:&str)->Result<Identity>{
    ironcell_core::validate::validate_container_name(name)?;
    const FORMAT:&str=r#"{"id":{{json .ID}},"name":{{json .Name}},"digest":{{json .ImageDigest}},"image_id":{{json .Image}},"pid":{{.State.Pid}},"running":{{json .State.Running}},"status":{{json .State.Status}},"user":{{json .Config.User}},"label":{{json (index .Config.Labels "io.ironcell.runtime-profile")}},"mount_count":{{len .Mounts}}}"#;
    let bytes=podman(&["container","inspect","--format",FORMAT,name],3,8192).await?;
    let i:Identity=serde_json::from_slice(&bytes)?;
    static_identity(&i,name)?;Ok(i)
}
async fn sole()->std::result::Result<Option<Identity>,Response>{
    let records=super::guest_inventory().await?;
    match records.as_slice(){
        []=>Ok(None),
        [record]=>inspect(&record.name).await.map(Some).map_err(|_|unavailable()),
        _=>Err(unavailable()),
    }
}
async fn exact_owner(name:&str)->std::result::Result<Identity,Response>{
    if ironcell_core::validate::validate_container_name(name).is_err(){return Err(err_resp(StatusCode::BAD_REQUEST,"invalid workload name".into()));}
    let Some(i)=sole().await? else{return Err(unavailable());};
    if i.name!=name{return Err(unavailable());}
    Ok(i)
}
fn start_ticks(pid:u32,value:&str)->Result<u64>{
    ensure!(value.starts_with(&format!("{pid} (")),"pid mismatch");
    let mut fields=value[value.rfind(')').context("bad process stat")?+1..].split_whitespace();
    ensure!(!matches!(fields.next(),None|Some("Z"|"X"|"x")),"not running");
    let ticks=fields.nth(18).context("missing start ticks")?.parse::<u64>()?;
    ensure!(ticks>0,"invalid ticks");Ok(ticks)
}
fn field<'a>(value:&'a str,key:&str)->Result<&'a str>{
    let mut fields=value.lines().filter_map(|line|line.strip_prefix(key));
    let v=fields.next().context("missing kernel field")?.trim();
    ensure!(fields.next().is_none(),"duplicate kernel field");Ok(v)
}
fn check_status(value:&str)->Result<()>{
    for key in ["Uid:","Gid:"] {ensure!(field(value,key)?.split_whitespace().eq(["65536";4]),"identity not remapped");}
    ensure!(field(value,"Groups:")?.split_whitespace().all(|v|v.parse::<u32>().is_ok_and(|id|(65536..131072).contains(&id))),"unmapped supplementary group");
    for key in ["CapInh:","CapPrm:","CapEff:","CapBnd:","CapAmb:"] {ensure!(u64::from_str_radix(field(value,key)?,16)?==0,"capability present");}
    ensure!(field(value,"NoNewPrivs:")?=="1"&&field(value,"Seccomp:")?=="2"&&field(value,"Seccomp_filters:")?.parse::<u32>()?>0,"filter missing");
    Ok(())
}
// Keep the already accepted ordinary observer unchanged. The production
// remap proof uses the same fixed kernel binding, plus its existing map
// and namespace checks. No alternative cgroup layout or PID-only proof.
fn directory(path:&Path)->Result<File>{
    Ok(std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY|libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path)?)
}
fn relative(parent:&File,component:&str,flags:i32)->Result<File>{
    ensure!(!component.is_empty()&&!matches!(component,"."|"..")&&!component.contains('/'),"invalid kernel component");
    let component=CString::new(component)?;
    // SAFETY: NUL terminated fixed component, live parent descriptor;
    // successful openat returns an owned descriptor.
    let fd=unsafe{libc::openat(parent.as_raw_fd(),component.as_ptr(),flags|libc::O_CLOEXEC)};
    if fd<0{return Err(std::io::Error::last_os_error().into());}
    Ok(unsafe{File::from_raw_fd(fd)})
}
fn kernel_fs(file:&File,expected:libc::c_long)->Result<()> {
    let mut result=std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: live descriptor and writable statfs buffer.
    ensure!(unsafe{libc::fstatfs(file.as_raw_fd(),result.as_mut_ptr())}==0,"kernel filesystem unavailable");
    // SAFETY: successful fstatfs initialized the structure.
    ensure!(unsafe{result.assume_init()}.f_type==expected,"wrong kernel filesystem");
    Ok(())
}
fn kernel_read(parent:&File,name:&str,limit:u64)->Result<Vec<u8>>{
    let mut bytes=Vec::new();
    relative(parent,name,libc::O_RDONLY|libc::O_NOFOLLOW|libc::O_NONBLOCK)?.take(limit+1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64<=limit&&bytes.last()==Some(&b'\n'),"invalid bounded kernel observation");
    Ok(bytes)
}
fn kernel_text(parent:&File,name:&str,limit:u64)->Result<String>{
    Ok(String::from_utf8(kernel_read(parent,name,limit)?)?)
}
// Podman v6.2.1 cgroupfs default parent/leaf: libpod/container.go:31,
// runtime_ctr.go:389-415, container_internal_linux.go:372-375.
fn cgroup_leaf(value:&str,id:&str)->Result<String>{
    ensure!(hex_id(id),"invalid container identity");
    let leaf=format!("libpod-{id}");
    ensure!(value==format!("0::/libpod_parent/{leaf}\n"),"cgroup owner unverified");
    Ok(leaf)
}
fn exact_pid_membership(value:&str,pid:u32)->Result<()> {
    ensure!(value.len()<=65536&&value.ends_with('\n'),"invalid cgroup membership");
    let mut count=0;
    for line in value.lines(){
        ensure!(!line.is_empty()&&!line.starts_with('0')&&line.bytes().all(|b|b.is_ascii_digit()),"invalid member");
        let member=line.parse::<u32>()?;
        ensure!(member>0&&member<=i32::MAX as u32,"invalid member");
        if member==pid{count+=1;}
    }
    ensure!(count==1,"selected process is not an exact cgroup member");
    Ok(())
}
#[derive(Debug,PartialEq,Eq)]
struct CgroupBinding{dev:u64,inode:u64}
fn check_pids(proc:&File,identity:&Identity)->Result<CgroupBinding>{
    let leaf=cgroup_leaf(&kernel_text(proc,"cgroup",4096)?,&identity.id)?;
    let base=directory(Path::new("/sys/fs/cgroup"))?;
    kernel_fs(&base,libc::CGROUP2_SUPER_MAGIC)?;
    let parent=relative(&base,"libpod_parent",libc::O_RDONLY|libc::O_DIRECTORY|libc::O_NOFOLLOW)?;
    let cgroup=relative(&parent,&leaf,libc::O_RDONLY|libc::O_DIRECTORY|libc::O_NOFOLLOW)?;
    kernel_fs(&cgroup,libc::CGROUP2_SUPER_MAGIC)?;
    let metadata=cgroup.metadata()?;
    ensure!(kernel_read(&cgroup,"pids.max",64)?==b"512\n","actual pids limit mismatch");
    exact_pid_membership(&kernel_text(&cgroup,"cgroup.procs",65536)?,identity.pid)?;
    Ok(CgroupBinding{dev:metadata.dev(),inode:metadata.ino()})
}
fn user_namespace(proc:&File)->Result<File>{
    let ns=relative(proc,"ns",libc::O_RDONLY|libc::O_DIRECTORY|libc::O_NOFOLLOW)?;
    // This one fixed proc magic link is intentionally followed to pin the
    // kernel namespace inode; verify NSFS rather than trusting its text.
    let user=relative(&ns,"user",libc::O_RDONLY)?;
    kernel_fs(&user,libc::NSFS_MAGIC)?;
    Ok(user)
}
fn observed_group_and_filters(value:&str)->Result<(String,String)>{
    check_status(value)?;
    Ok((field(value,"Groups:")?.into(),field(value,"Seccomp_filters:")?.into()))
}
#[derive(Debug,PartialEq,Eq)]
struct Sample{ticks:u64,namespace:(u64,u64),cgroup:CgroupBinding,groups_and_filters:(String,String)}
fn sample(proc:&File,identity:&Identity)->Result<Sample>{
    let ticks=start_ticks(identity.pid,&kernel_text(proc,"stat",65536)?)?;
    let ns=user_namespace(proc)?.metadata()?;
    for name in ["uid_map","gid_map"]{
        ensure!(exact_map(&kernel_read(proc,name,MAX_MAP)?,"65536","65536"),"child map mismatch");
    }
    let groups_and_filters=observed_group_and_filters(&kernel_text(proc,"status",65536)?)?;
    let cgroup=check_pids(proc,identity)?;
    ensure!(ticks==start_ticks(identity.pid,&kernel_text(proc,"stat",65536)?)?,"process changed");
    Ok(Sample{ticks,namespace:(ns.dev(),ns.ino()),cgroup,groups_and_filters})
}
fn stable_identity(first:&Identity,before:&Sample,after:&Identity,second:&Sample,own:(u64,u64))->Result<()>{
    ensure!(first==after&&before==second&&before.namespace!=own,"container or process identity changed");
    Ok(())
}
async fn evidence(first:&Identity)->Result<RemapEvidence>{
    outer_ready()?;
    ensure!(first.running,"workload not running");
    let proc=directory(Path::new("/proc").join(first.pid.to_string()).as_path())?;
    kernel_fs(&proc,libc::PROC_SUPER_MAGIC)?;
    let own=File::open("/proc/self/ns/user")?;
    kernel_fs(&own,libc::NSFS_MAGIC)?;
    let own=own.metadata()?;
    let before=sample(&proc,first)?;
    let after=inspect(&first.name).await?;
    ensure!(*first==after,"container identity changed");
    let second=sample(&proc,&after)?;
    stable_identity(first,&before,&after,&second,(own.dev(),own.ino()))?;
    let proof=RemapEvidence{profile:PROFILE,version:1,container_id_sha256:ironcell_core::auth::hash_token(&first.id),
        manifest_digest:first.digest.clone(),config_digest:PROFILE.spec().config_digest.to_owned(),outer_uid_count:131072,outer_gid_count:131072,
        child_uid_base:65536,child_gid_base:65536,child_uid_count:65536,child_gid_count:65536,guest_uid:65536,guest_gid:65536,
        distinct_user_namespace:true,zero_capabilities:true,no_new_privileges:true,seccomp_filter:true,pids_limit:512};
    ensure!(proof.valid(),"invalid remap receipt");Ok(proof)
}
async fn checked_evidence(i:&Identity)->std::result::Result<RemapEvidence,Response>{
    tokio::time::timeout(Duration::from_secs(8),evidence(i)).await.map_err(|_|unavailable())?.map_err(|_|unavailable())
}
fn summary(i:&Identity)->GuestContainerSummary{GuestContainerSummary{name:i.name.clone(),image:PROFILE.spec().image.into(),status:if i.running{"running"}else{"stopped"}.into()}}
pub(super) async fn inventory(headers:HeaderMap,State(state):State<AppState>)->std::result::Result<Json<Vec<GuestContainerSummary>>,Response>{
    authorized_outer(&headers,&state)?;
    let _guard=state.mutation_lock.try_lock().map_err(|_|busy())?;
    let Some(i)=sole().await? else{return Ok(Json(vec![]));};
    if i.running{checked_evidence(&i).await?;}
    Ok(Json(vec![summary(&i)]))
}
pub(super) async fn proof(headers:HeaderMap,State(state):State<AppState>,ExtractPath(name):ExtractPath<String>)->std::result::Result<Json<RemapEvidence>,Response>{
    authorized_outer(&headers,&state)?;
    let _guard=state.mutation_lock.try_lock().map_err(|_|busy())?;
    let i=exact_owner(&name).await?;
    Ok(Json(checked_evidence(&i).await?))
}
fn exact_request(req:&GuestRunRequest,listen_port:u16)->bool{
    req.runtime_profile==Some(PROFILE)&&super::validate_guest_request(req,listen_port).is_ok()
        && ironcell_core::validate::validate_new_guest_identity(req).is_ok()
}
pub(super) async fn run(headers:HeaderMap,State(state):State<AppState>,request:std::result::Result<Json<GuestRunRequest>,axum::extract::rejection::JsonRejection>)
    ->std::result::Result<(StatusCode,Json<GuestContainerSummary>),Response>{
    authorized_outer(&headers,&state)?;
    let Ok(Json(req))=request else{return Err(err_resp(StatusCode::BAD_REQUEST,"invalid remap request".into()));};
    if !exact_request(&req,state.listen_port){return Err(err_resp(StatusCode::BAD_REQUEST,"only exact typed remap workload is supported".into()));}
    let _guard=state.mutation_lock.try_lock().map_err(|_|busy())?;
    if !ready(&state){return Err(unavailable());}
    if sole().await?.is_some(){return Err(err_resp(StatusCode::CONFLICT,"remap requires empty dedicated guest".into()));}
    let selected=super::image_policy::select(&req.image,&[]).await.map_err(|_|unavailable())?;
    selected.verify_exact(PROFILE.spec().image,PROFILE.spec().config_digest).map_err(|_|unavailable())?;
    let command=super::podman_run_command(&req,&selected,None,&[]);
    bounded(command,Duration::from_secs(45),8192).await.map_err(|_|unavailable())?;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let i=exact_owner(&req.name).await?;
    checked_evidence(&i).await?;
    Ok((StatusCode::CREATED,Json(summary(&i))))
}
// Use the same typed wire receipt as run/inventory. The host's checked
// start consumes all three fields before independently asking for proof.
fn running_start_receipt(i:&Identity)->std::result::Result<Json<GuestContainerSummary>,Response>{
    if !i.running{return Err(unavailable());}
    Ok(Json(summary(i)))
}
pub(super) async fn start(headers:HeaderMap,State(state):State<AppState>,ExtractPath(name):ExtractPath<String>)->std::result::Result<Json<GuestContainerSummary>,Response>{
    authorized_outer(&headers,&state)?;
    let _guard=state.mutation_lock.try_lock().map_err(|_|busy())?;
    if !ready(&state){return Err(unavailable());}
    let before=exact_owner(&name).await?;
    if !before.running{podman(&["start",&before.id],30,8192).await.map_err(|_|unavailable())?;}
    tokio::time::sleep(Duration::from_millis(500)).await;
    let after=exact_owner(&name).await?;
    if before.id!=after.id{return Err(unavailable());}
    checked_evidence(&after).await?;
    running_start_receipt(&after)
}
async fn stop_exact(before:&Identity)->std::result::Result<(),Response>{
    if before.running {podman(&["stop","-t","10",&before.id],15,8192).await.map_err(|_|unavailable())?;}
    let after=exact_owner(&before.name).await?;
    if after.running || before.id!=after.id{return Err(unavailable());}Ok(())
}
pub(super) async fn stop(headers:HeaderMap,State(state):State<AppState>,ExtractPath(name):ExtractPath<String>)->std::result::Result<Json<serde_json::Value>,Response>{
    authorized_outer(&headers,&state)?;
    let _guard=state.mutation_lock.try_lock().map_err(|_|busy())?;
    let i=exact_owner(&name).await?;stop_exact(&i).await?;
    Ok(Json(serde_json::json!({"status":"stopped","name":name})))
}
pub(super) async fn remove(headers:HeaderMap,State(state):State<AppState>,ExtractPath(name):ExtractPath<String>)->std::result::Result<Json<serde_json::Value>,Response>{
    authorized_outer(&headers,&state)?;
    let _guard=state.mutation_lock.try_lock().map_err(|_|busy())?;
    let i=exact_owner(&name).await?;stop_exact(&i).await?;
    podman(&["rm",&i.id],15,8192).await.map_err(|_|unavailable())?;
    if sole().await?.is_some(){return Err(unavailable());}
    Ok(Json(serde_json::json!({"status":"deleted","name":name})))
}
pub(super) async fn quiesce(headers:HeaderMap,State(state):State<AppState>)->std::result::Result<Json<serde_json::Value>,Response>{
    authorized_outer(&headers,&state)?;
    let _guard=state.mutation_lock.try_lock().map_err(|_|busy())?;
    if let Some(i)=sole().await?{stop_exact(&i).await?;}
    bounded(Command::new("sync"),Duration::from_secs(15),1024).await.map_err(|_|unavailable())?;
    Ok(Json(serde_json::json!({"synced":true})))
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test] fn exact_maps_and_process_identity_only(){
        assert!(exact_outer_map(b"         0          0     131072\n"));
        assert!(exact_map(b"0 65536 65536\n","65536","65536"));
        for malformed in [b"0 0 65536\n".as_slice(),b"0 1 131072\n",b"1 0 131072\n",b"0 0 131072\n1 2 3\n",b"0 0 131072\n\n",b"0 0 131072",b"0 0 131072\r\n",b"0 0 +131072\n",b"0 0 131073\n",b"\xff"] {
            assert!(!exact_outer_map(malformed));
        }
        let status="Uid: 65536 65536 65536 65536\nGid: 65536 65536 65536 65536\nGroups: 65536\nCapInh: 0\nCapPrm: 0\nCapEff: 0\nCapBnd: 0\nCapAmb: 0\nNoNewPrivs: 1\nSeccomp: 2\nSeccomp_filters: 1\n";
        assert!(check_status(status).is_ok());
        for (old,new) in [("Uid: 65536","Uid: 0"),("Gid: 65536","Gid: 0"),("Groups: 65536","Groups: 0"),("CapEff: 0","CapEff: 1"),
            ("CapBnd: 0","CapBnd: 1"),("NoNewPrivs: 1","NoNewPrivs: 0"),("Seccomp: 2","Seccomp: 0"),("Seccomp_filters: 1","Seccomp_filters: 0")]{
            assert!(check_status(&status.replace(old,new)).is_err());
        }
        assert!(check_status(&format!("{status}Uid: 0\n")).is_err());
        let mut fields=vec!["S";20];fields[19]="4231";
        let stat=format!("42 (name with ) parens) {}\n",fields.join(" "));
        assert_eq!(start_ticks(42,&stat).unwrap(),4231);
        assert!(start_ticks(43,&stat).is_err());
    }
    #[test] fn exact_cgroup_path_and_pid_membership(){
        let id="a".repeat(64);
        assert_eq!(cgroup_leaf(&format!("0::/libpod_parent/libpod-{id}\n"),&id).unwrap(),format!("libpod-{id}"));
        for invalid in [format!("0::/libpod_parent/libpod-{}\n","b".repeat(64)),format!("0::/wrong/libpod-{id}\n"),
            format!("0::/libpod_parent/libpod-{id}/child\n"),format!("0::/libpod_parent/libpod-{id}.scope\n"),
            format!("0::/libpod_parent/libpod-{id}"),format!("0::/../libpod-{id}\n"),
            format!("0::/libpod_parent/libpod-{id}\n1:x:/other\n"),"0::/\n".into()]{
            assert!(cgroup_leaf(&invalid,&id).is_err());
        }
        assert!(exact_pid_membership("42\n100\n",42).is_ok());
        for invalid in ["142\n","42\n42\n","042\n","42","42\n0\n","42\ninvalid\n","42\n4294967295\n"]{
            assert!(exact_pid_membership(invalid,42).is_err());
        }
    }
    #[test] fn stable_binding_rejects_replaced_pid_object_namespace_or_cgroup(){
        let make=||Sample{ticks:123,namespace:(9,9),cgroup:CgroupBinding{dev:1,inode:2},groups_and_filters:("65536".into(),"1".into())};
        let identity=||Identity{id:"a".repeat(64),name:"demo".into(),digest:"d".into(),image_id:"i".into(),
            pid:42,running:true,status:"running".into(),user:"0:0".into(),label:Some(LABEL.into()),mount_count:0};
        let first=identity();let before=make();
        assert!(stable_identity(&first,&before,&identity(),&make(),(1,1)).is_ok());
        assert!(stable_identity(&first,&before,&identity(),&make(),(9,9)).is_err());
        let mut changed=identity();changed.id="b".repeat(64);
        assert!(stable_identity(&first,&before,&changed,&make(),(1,1)).is_err());
        let mut changed=identity();changed.pid=43;
        assert!(stable_identity(&first,&before,&changed,&make(),(1,1)).is_err());
        for n in 0..4{
            let mut changed=make();
            match n{0=>changed.ticks+=1,1=>changed.namespace.1+=1,2=>changed.cgroup.inode+=1,_=>changed.groups_and_filters.0="65537".into()}
            assert!(stable_identity(&first,&before,&identity(),&changed,(1,1)).is_err());
        }
    }
    #[test] fn only_pinned_profile_and_exact_args(){
        let base=serde_json::json!({"name":"remap-demo","image":PROFILE.spec().image,"runtime_profile":"http_echo_remap_v1",
            "identity_policy":"remapped_root_acknowledged","user":"0:0","vcpus":1,"memory_mib":128,
            "ports":[{"host_port":23006,"container_port":5678,"protocol":"tcp"}]});
        let req:GuestRunRequest=serde_json::from_value(base.clone()).unwrap();
        assert!(exact_request(&req,9444));
        for (field,bad) in [("runtime_profile",serde_json::Value::Null),("identity_policy",serde_json::json!("explicit_user_acknowledged")),
            ("user",serde_json::json!("65534:65534")),("command",serde_json::json!(["echo"])),("env",serde_json::json!({"X":"Y"})),
            ("volumes",serde_json::json!(["claim:/data"])),("cap_add",serde_json::json!(["NET_BIND_SERVICE"])),
            ("memory_mib",serde_json::json!(256)),("ports",serde_json::json!([{"host_port":80,"container_port":5678,"protocol":"tcp"}]))] {
            let mut item=base.clone();item[field]=bad;
            assert!(!exact_request(&serde_json::from_value(item).unwrap(),9444),"{field}");
        }
        let command=super::super::podman_run_command(&req,&super::super::image_policy::SelectedImage::fixture(),None,&[]);
        let args:Vec<_>=command.as_std().get_args().map(|arg|arg.to_str().unwrap()).collect();
        let image=args.iter().position(|arg|*arg==super::super::image_policy::SelectedImage::fixture().reference()).unwrap();
        assert!(ARGS.iter().all(|flag|args[..image].iter().filter(|arg|*arg==flag).count()==1));
        for flag in ["--user=0:0","--cap-drop=ALL","--image-volume=ignore","--pull=never","--pids-limit=512","--security-opt=no-new-privileges"]{
            assert_eq!(args[..image].iter().filter(|arg|**arg==flag).count(),1);
        }
        assert!(args[image+1..].is_empty());
    }
    #[test] fn static_identity_requires_exact_label_image_and_no_mounts(){
        let spec=PROFILE.spec();
        let base=serde_json::json!({"id":"a".repeat(64),"name":"demo","digest":spec.image.rsplit_once('@').unwrap().1,
            "image_id":spec.config_digest,"pid":42,"running":true,"status":"running","user":"0:0","label":LABEL,"mount_count":0});
        assert!(static_identity(&serde_json::from_value(base.clone()).unwrap(),"demo").is_ok());
        for (field,bad) in [("id",serde_json::json!("short")),("name",serde_json::json!("other")),("digest",serde_json::json!("wrong")),
            ("image_id",serde_json::json!("wrong")),("user",serde_json::json!("root")),("label",serde_json::Value::Null),
            ("mount_count",serde_json::json!(1)),("status",serde_json::json!("stopped")),("pid",serde_json::json!(0))] {
            let mut item=base.clone();item[field]=bad;
            assert!(static_identity(&serde_json::from_value(item).unwrap(),"demo").is_err(),"{field}");
        }
        let mut stopped=base;stopped["pid"]=serde_json::json!(0);stopped["running"]=serde_json::json!(false);stopped["status"]=serde_json::json!("exited");
        assert!(static_identity(&serde_json::from_value(stopped).unwrap(),"demo").is_ok());
    }
    #[tokio::test]
    async fn remap_start_receipt_is_the_exact_running_summary_wire(){
        use axum::response::IntoResponse;
        let spec=PROFILE.spec();
        let mut i:Identity=serde_json::from_value(serde_json::json!({"id":"a".repeat(64),"name":"demo",
            "digest":spec.image.rsplit_once('@').unwrap().1,"image_id":spec.config_digest,"pid":42,
            "running":true,"status":"running","user":"0:0","label":LABEL,"mount_count":0})).unwrap();
        assert!(static_identity(&i,"demo").is_ok());
        // This is the production handler's final response seam, after the
        // real evidence check. The host's shared type must parse its body.
        let response=running_start_receipt(&i).unwrap().into_response();
        assert_eq!(response.status(),StatusCode::OK);
        let bytes=axum::body::to_bytes(response.into_body(),4096).await.unwrap();
        let receipt:GuestContainerSummary=serde_json::from_slice(&bytes).unwrap();
        assert_eq!(receipt.name,"demo");
        assert_eq!(receipt.image,spec.image);
        assert_eq!(receipt.status,"running");
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),serde_json::json!({
            "name":"demo","image":spec.image,"status":"running"}));
        i.running=false;i.pid=0;i.status="exited".into();
        assert!(static_identity(&i,"demo").is_ok());
        assert_eq!(running_start_receipt(&i).unwrap_err().status(),StatusCode::SERVICE_UNAVAILABLE);
    }
    #[test] fn health_never_advertises_profile_when_security_missing(){
        let h=health_body(false);
        assert!(h.get("http_echo_remap_profile").is_none());
        let h=health_body(true);
        assert_eq!(h["http_echo_remap_profile"],1);
        assert_eq!(h["guest_variant"],VARIANT);
        assert!(h.get("named_volume_mounts").is_none());
        assert!(h.get("nginx_readonly_profile").is_none());
    }
    #[tokio::test] async fn variant_routes_require_auth_and_no_debug_or_generic_extra_routes(){
        use tokio::io::{AsyncReadExt,AsyncWriteExt};
        use std::sync::Arc;
        let state=AppState{token_hash:Arc::new(Some(ironcell_core::auth::hash_token("fixture"))),listen_port:9444,
            pids_controller_ready:true,vendor_seccomp_ready:true,mutation_lock:Default::default()};
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr=listener.local_addr().unwrap();
        let server=tokio::spawn(async move{axum::serve(listener,super::super::guest_router(state)).await.unwrap()});
        async fn request(addr:std::net::SocketAddr,method:&str,path:&str,auth:bool)->String{
            let mut socket=tokio::net::TcpStream::connect(addr).await.unwrap();
            let header=if auth{"Authorization: Bearer fixture\r\n"}else{""};
            let text=format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\n{header}Content-Length: 0\r\nConnection: close\r\n\r\n");
            socket.write_all(text.as_bytes()).await.unwrap();let mut result=Vec::new();
            tokio::time::timeout(Duration::from_secs(5),socket.read_to_end(&mut result)).await.unwrap().unwrap();
            String::from_utf8(result).unwrap()
        }
        for (method,path) in [("GET","/guest/v1/health"),("POST","/guest/v1/quiesce"),("GET","/guest/v1/containers"),("POST","/guest/v1/containers"),
            ("POST","/guest/v1/containers/name/start"),("POST","/guest/v1/containers/name/stop"),("DELETE","/guest/v1/containers/name"),
            ("GET","/guest/v1/containers/name/remap-proof")]{
            assert!(request(addr,method,path,false).await.starts_with("HTTP/1.1 401 "));
            if outer_ready().is_err(){assert!(request(addr,method,path,true).await.starts_with("HTTP/1.1 503 "));}
        }
        for (method,path) in [("GET","/guest/v1/containers/name/logs"),("POST","/guest/v1/containers/name/volumes/observe"),
            ("POST","/guest/v1/containers/name/start-checked"),
            ("GET","/guest/v1/containers/name/security/observe"),
            ("GET","/guest/v1/kvm/readonly-observe"),("GET","/guest/v1/kvm/remap-observe"),("GET","/guest/v1/debug/whoami-readonly")]{
            assert!(request(addr,method,path,true).await.starts_with("HTTP/1.1 404 "));
        }
        server.abort();
    }
}

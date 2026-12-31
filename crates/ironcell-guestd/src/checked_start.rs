// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit start of a currently stopped, uniquely typed readonly object.
//! This is an inspected OCI configuration receipt, not kernel attestation
//! or historical identity proof. No pull/run/create/replace or relabel.
use super::{check_auth,err_resp,AppState};
use anyhow::{ensure,Context,Result};
use axum::{extract::{Path,State},http::{HeaderMap,StatusCode},response::Response,Json};
use ironcell_core::RuntimeProfile;
use serde::{Deserialize,Deserializer,Serialize,de::{MapAccess,Visitor}};
use std::{collections::{BTreeMap,BTreeSet},fmt,process::Stdio,time::Duration};
use tokio::{io::AsyncReadExt,process::Command};

pub(super) fn supported(profile:RuntimeProfile)->bool{
    matches!(profile,RuntimeProfile::NginxReadonlyV1|RuntimeProfile::WhoamiReadonlyV1|RuntimeProfile::CyberchefReadonlyV1)
}
#[derive(Debug,Deserialize)]
#[serde(deny_unknown_fields)]
struct Port{host_port:u16,container_port:u16,protocol:String}
#[derive(Debug,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request{runtime_profile:RuntimeProfile,ports:Vec<Port>}
#[derive(Debug,Serialize)]
pub(super) struct Receipt{name:String,image:String,status:&'static str,runtime_profile:RuntimeProfile,container_id_sha256:String}
fn valid_request(req:&Request,name:&str,listen_port:u16)->bool{
    supported(req.runtime_profile)&&ironcell_core::validate::validate_container_name(name).is_ok()
        &&req.ports.len()<=1&&req.ports.iter().all(|p|p.host_port!=listen_port&&p.container_port==8080&&p.protocol=="tcp"
            &&ironcell_core::validate::validate_port_mapping(&ironcell_core::PortMapping{host_port:p.host_port,container_port:p.container_port,protocol:p.protocol.clone()},ironcell_core::DEFAULT_API_PORT).is_ok())
}
#[derive(Debug,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct Binding{
    #[serde(rename="HostIp")]
    host_ip:String,
    #[serde(rename="HostPort")]
    host_port:String,
}
fn strict_map<'de,D:Deserializer<'de>,T:Deserialize<'de>>(d:D)->Result<BTreeMap<String,T>,D::Error>{
    struct V<T>(std::marker::PhantomData<T>);
    impl<'de,T:Deserialize<'de>> Visitor<'de> for V<T>{
        type Value=BTreeMap<String,T>;
        fn expecting(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{f.write_str("bounded map")}
        fn visit_map<M:MapAccess<'de>>(self,mut map:M)->Result<Self::Value,M::Error>{
            let mut items=BTreeMap::new();
            while let Some((key,value))=map.next_entry::<String,T>()?{
                if items.len()>=8||items.insert(key,value).is_some(){return Err(serde::de::Error::custom("invalid or duplicate inspect map"));}
            }
            Ok(items)
        }
    }
    d.deserialize_map(V(std::marker::PhantomData))
}
#[derive(Debug,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct Identity{
    id:String,name:String,digest:String,image_id:String,status:String,pid:u32,running:bool,
    user:String,label:String,path:String,args:Vec<String>,readonly:bool,privileged:bool,systemd:bool,
    mount_count:usize,bind_count:usize,added_caps:usize,effective_caps:usize,bounding_caps:usize,
    security:Vec<String>,pids_limit:i64,memory:i64,cpu_period:u64,cpu_quota:i64,
    net_mode:String,publish_all:bool,
    #[serde(deserialize_with="strict_map")] tmpfs:BTreeMap<String,String>,
    #[serde(deserialize_with="strict_map")] ports:BTreeMap<String,Vec<Binding>>,
}
fn exact_tmpfs(profile:RuntimeProfile,tmpfs:&BTreeMap<String,String>)->bool{
    if profile==RuntimeProfile::WhoamiReadonlyV1{return tmpfs.is_empty();}
    let Some(options)=tmpfs.get("/tmp").filter(|_|tmpfs.len()==1)else{return false;};
    let mut flags=BTreeSet::new();
    if options.split(',').any(|flag|!flags.insert(flag)){return false;}
    if !["rw","nosuid","nodev","noexec","mode=1777"].iter().all(|flag|flags.contains(flag)){return false;}
    let sizes=flags.iter().filter(|s|matches!(**s,"size=16m"|"size=16777216"|"size=16384k")).count();
    sizes==1&&flags.iter().all(|flag|matches!(*flag,"rw"|"nosuid"|"nodev"|"noexec"|"mode=1777"|"size=16m"|"size=16777216"|"size=16384k"|"notmpcopyup"|"rprivate"|"private"))
}
fn exact_ports(expected:&[Port],actual:&BTreeMap<String,Vec<Binding>>)->bool{
    match expected{
        []=>actual.is_empty(),
        [port]=>actual.len()==1&&actual.get("8080/tcp").is_some_and(|bindings|{
            bindings.len()==1&&matches!(bindings[0].host_ip.as_str(),""|"0.0.0.0")
                &&bindings[0].host_port==port.host_port.to_string()
        }),
        _=>false,
    }
}
fn valid_identity(i:&Identity,req:&Request,name:&str,running:bool)->Result<()>{
    let spec=req.runtime_profile.spec();
    let (_,digest)=spec.image.rsplit_once('@').context("profile image unpinned")?;
    let config=spec.config_digest.strip_prefix("sha256:").context("profile config invalid")?;
    let user=spec.user.unwrap_or("101");
    let (path,args):(&str,&[&str])=if req.runtime_profile==RuntimeProfile::WhoamiReadonlyV1 {
        ("/whoami",&["--port=8080"])
    }else{("/docker-entrypoint.sh",&["nginx","-g","daemon off;"])};
    ensure!(i.name==name&&i.id.len()==64&&i.id.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))
        &&i.digest==digest&&i.image_id.strip_prefix("sha256:").unwrap_or(&i.image_id)==config
        &&i.user==user&&i.label==spec.name&&i.path==path&&i.args.iter().map(String::as_str).eq(args.iter().copied()),"profile identity mismatch");
    ensure!(i.running==running&&if running{i.status=="running"&&i.pid>1&&i.pid<=i32::MAX as u32}
        else {matches!(i.status.as_str(),"exited"|"stopped")&&i.pid==0},"workload state not verified");
    ensure!(i.readonly&&!i.privileged&&!i.systemd&&i.mount_count==0&&i.bind_count==0
        &&i.added_caps==0&&i.effective_caps==0&&i.bounding_caps==0
        &&i.pids_limit==512&&i.memory==128*1024*1024&&i.cpu_period>0&&i.cpu_quota>0&&i.cpu_period==i.cpu_quota as u64
        &&i.net_mode=="pasta"&&!i.publish_all&&exact_ports(&req.ports,&i.ports)&&exact_tmpfs(req.runtime_profile,&i.tmpfs),"profile configuration mismatch");
    let security:BTreeSet<_>=i.security.iter().map(String::as_str).collect();
    ensure!(i.security.len()==2&&security==BTreeSet::from(["no-new-privileges","seccomp=/usr/share/containers/seccomp.json"]),"security settings mismatch");
    Ok(())
}
const FORMAT:&str=r#"{"id":{{json .ID}},"name":{{json .Name}},"digest":{{json .ImageDigest}},"image_id":{{json .Image}},"status":{{json .State.Status}},"pid":{{.State.Pid}},"running":{{json .State.Running}},"user":{{json .Config.User}},"label":{{json (index .Config.Labels "io.ironcell.runtime-profile")}},"path":{{json .Path}},"args":{{json .Args}},"readonly":{{json .HostConfig.ReadonlyRootfs}},"privileged":{{json .HostConfig.Privileged}},"systemd":{{json .Config.SystemdMode}},"mount_count":{{len .Mounts}},"bind_count":{{len .HostConfig.Binds}},"added_caps":{{len .HostConfig.CapAdd}},"effective_caps":{{len .EffectiveCaps}},"bounding_caps":{{len .BoundingCaps}},"security":{{json .HostConfig.SecurityOpt}},"pids_limit":{{.HostConfig.PidsLimit}},"memory":{{.HostConfig.Memory}},"cpu_period":{{.HostConfig.CpuPeriod}},"cpu_quota":{{.HostConfig.CpuQuota}},"net_mode":{{json .HostConfig.NetworkMode}},"publish_all":{{json .HostConfig.PublishAllPorts}},"tmpfs":{{json .HostConfig.Tmpfs}},"ports":{{json .HostConfig.PortBindings}}}"#;
async fn bounded(mut command:Command,deadline:Duration,limit:usize)->Result<Vec<u8>>{
    tokio::time::timeout(deadline,async{
        let mut child=command.stdin(Stdio::null()).stderr(Stdio::null()).stdout(Stdio::piped()).kill_on_drop(true).spawn()?;
        let mut bytes=Vec::new();
        child.stdout.take().context("missing inspect output")?.take((limit+1) as u64).read_to_end(&mut bytes).await?;
        ensure!(bytes.len()<=limit&&child.wait().await?.success(),"checked start subprocess failed");
        Ok(bytes)
    }).await.context("checked start subprocess timed out")?
}
async fn inspect(name:String)->Result<Identity>{
    let mut cmd=Command::new("podman");cmd.args(["container","inspect","--format",FORMAT,&name]);
    let bytes=bounded(cmd,Duration::from_secs(3),16384).await?;
    Ok(serde_json::from_slice(&bytes)?)
}
fn unavailable()->Response{err_resp(StatusCode::SERVICE_UNAVAILABLE,"checked profile start could not be verified; reconcile locally (historical unlabeled objects are unsupported)".into())}
fn conflict()->Response{err_resp(StatusCode::CONFLICT,"checked profile start requires exactly one stopped verified profile object".into())}
async fn start_id(id:String)->Result<()> {
    let mut cmd=Command::new("podman");cmd.args(["start",&id]);
    bounded(cmd,Duration::from_secs(15),4096).await?;Ok(())
}
async fn transition<I,IF,S,SF>(name:&str,req:&Request,mut inspect:I,start:S)->std::result::Result<Receipt,Response>
where I:FnMut(String)->IF,IF:std::future::Future<Output=Result<Identity>>,
    S:FnOnce(String)->SF,SF:std::future::Future<Output=Result<()>>,
{
    let before=inspect(name.to_owned()).await.map_err(|_|unavailable())?;
    if before.running{return Err(conflict());}
    valid_identity(&before,req,name,false).map_err(|_|unavailable())?;
    // Start the full inspected immutable object ID, never its mutable name.
    start(before.id.clone()).await.map_err(|_|unavailable())?;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let after=inspect(name.to_owned()).await.map_err(|_|unavailable())?;
    valid_identity(&after,req,name,true).map_err(|_|unavailable())?;
    if before.id!=after.id{return Err(unavailable());}
    Ok(Receipt{name:name.to_owned(),image:req.runtime_profile.spec().image.to_owned(),status:"running",runtime_profile:req.runtime_profile,
        container_id_sha256:ironcell_core::auth::hash_token(&after.id)})
}
async fn operation(name:&str,req:&Request)->std::result::Result<Receipt,Response>{
    let records=super::guest_inventory().await?;
    if records.len()!=1||records[0].name!=name{return Err(conflict());}
    transition(name,req,inspect,start_id).await
}
pub(super) async fn start(headers:HeaderMap,State(state):State<AppState>,Path(name):Path<String>,body:std::result::Result<Json<Request>,axum::extract::rejection::JsonRejection>)
    ->std::result::Result<Json<Receipt>,Response>{
    check_auth(&headers,&state)?;
    let Ok(Json(req))=body else{return Err(err_resp(StatusCode::BAD_REQUEST,"invalid checked start request".into()));};
    if !valid_request(&req,&name,state.listen_port){return Err(err_resp(StatusCode::BAD_REQUEST,"unsupported checked start profile or port".into()));}
    let _guard=state.mutation_lock.try_lock().map_err(|_|err_resp(StatusCode::CONFLICT,"guest operation busy".into()))?;
    if !(state.pids_controller_ready&&state.vendor_seccomp_ready&&super::pids_controller_ready()&&super::security::available()){
        return Err(unavailable());
    }
    Ok(Json(tokio::time::timeout(Duration::from_secs(27),operation(&name,&req)).await.map_err(|_|unavailable())??))
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::{collections::VecDeque,sync::{Arc,Mutex}};
    fn request(profile:RuntimeProfile)->Request{Request{runtime_profile:profile,ports:vec![Port{host_port:23011,container_port:8080,protocol:"tcp".into()}]}}
    fn fixture(req:&Request,running:bool)->serde_json::Value{
        let spec=req.runtime_profile.spec();
        let whoami=req.runtime_profile==RuntimeProfile::WhoamiReadonlyV1;
        serde_json::json!({"id":"a".repeat(64),"name":"demo","digest":spec.image.rsplit_once('@').unwrap().1,"image_id":spec.config_digest,
            "status":if running{"running"}else{"exited"},"pid":if running{42}else{0},"running":running,
            "user":spec.user.unwrap_or("101"),"label":spec.name,"path":if whoami{"/whoami"}else{"/docker-entrypoint.sh"},
            "args":if whoami{vec!["--port=8080"]}else{vec!["nginx","-g","daemon off;"]},
            "readonly":true,"privileged":false,"systemd":false,"mount_count":0,"bind_count":0,"added_caps":0,"effective_caps":0,"bounding_caps":0,
            "security":["no-new-privileges","seccomp=/usr/share/containers/seccomp.json"],"pids_limit":512,"memory":134217728,"cpu_period":100000,"cpu_quota":100000,
            "net_mode":"pasta","publish_all":false,"tmpfs":if whoami{serde_json::json!({})}else{serde_json::json!({"/tmp":"rw,nosuid,nodev,noexec,size=16m,mode=1777,notmpcopyup"})},
            "ports":{"8080/tcp":[{"HostIp":"","HostPort":"23011"}]}})
    }
    #[test] fn exact_profile_configuration_only(){
        for profile in [RuntimeProfile::NginxReadonlyV1,RuntimeProfile::WhoamiReadonlyV1,RuntimeProfile::CyberchefReadonlyV1]{
            let req=request(profile);assert!(valid_request(&req,"demo",9444));
            let base=fixture(&req,false);
            assert!(valid_identity(&serde_json::from_value(base.clone()).unwrap(),&req,"demo",false).is_ok());
            for (field,bad) in [("id",serde_json::json!("short")),("name",serde_json::json!("other")),("digest",serde_json::json!("wrong")),
                ("image_id",serde_json::json!("wrong")),("user",serde_json::json!("0:0")),("label",serde_json::json!("")),
                ("args",serde_json::json!(["sh"])),("path",serde_json::json!("/bin/sh")),("readonly",serde_json::json!(false)),
                ("privileged",serde_json::json!(true)),("systemd",serde_json::json!(true)),("mount_count",serde_json::json!(1)),
                ("bind_count",serde_json::json!(1)),("added_caps",serde_json::json!(1)),("effective_caps",serde_json::json!(1)),("bounding_caps",serde_json::json!(1)),
                ("security",serde_json::json!(["no-new-privileges","seccomp=unconfined"])),("pids_limit",serde_json::json!(1024)),
                ("memory",serde_json::json!(1)),("cpu_quota",serde_json::json!(200000)),("net_mode",serde_json::json!("host")),
                ("publish_all",serde_json::json!(true)),("tmpfs",serde_json::json!({"/var/tmp":"rw"})),("ports",serde_json::json!({})),
                ("ports",serde_json::json!({"8080/tcp":[{"HostIp":"127.0.0.1","HostPort":"23011"}]})),("status",serde_json::json!("paused"))]{
                let mut item=base.clone();item[field]=bad;
                assert!(valid_identity(&serde_json::from_value(item).unwrap(),&req,"demo",false).is_err(),"{field}");
            }
            let mut item=base.clone();item.as_object_mut().unwrap().remove("label");
            assert!(serde_json::from_value::<Identity>(item).is_err());
        }
        let mut req=request(RuntimeProfile::NginxReadonlyV1);req.ports.clear();
        let mut item=fixture(&req,false);item["ports"]=serde_json::json!({});
        assert!(valid_identity(&serde_json::from_value(item).unwrap(),&req,"demo",false).is_ok());
        assert!(!valid_request(&request(RuntimeProfile::HttpEchoRemapV1),"demo",9444));
        assert!(serde_json::from_str::<Request>(r#"{"runtime_profile":"whoami_readonly_v1","ports":[],"image":"x"}"#).is_err());
        assert!(serde_json::from_str::<Request>(r#"{"runtime_profile":"whoami_readonly_v1","ports":[{"host_port":23011,"container_port":8080,"protocol":"tcp","unknown":true}]}"#).is_err());
    }
    #[tokio::test] async fn start_only_after_exact_stopped_inspect_and_same_id_after(){
        let req=request(RuntimeProfile::WhoamiReadonlyV1);
        for case in ["success","historical","malformed","running","wrong_id","post_stopped","post_malformed","failed_start"]{
            let mut first=fixture(&req,false);let mut second=fixture(&req,true);
            match case {
                "historical"=>{first["label"]=serde_json::json!("");},
                "running"=>{first=fixture(&req,true);},
                "wrong_id"=>{second["id"]=serde_json::json!("b".repeat(64));},
                "post_stopped"=>{second=fixture(&req,false);},
                _=>(),
            }
            let queue=Arc::new(Mutex::new(VecDeque::from([first,second])));
            let inspect_queue=queue.clone();
            let calls=Arc::new(Mutex::new(Vec::new()));let recorded=calls.clone();
            let result=transition("demo",&req,move|name|{
                assert_eq!(name,"demo");
                let mut q=inspect_queue.lock().unwrap();
                let item=q.pop_front().unwrap();
                let malformed=case=="malformed"||case=="post_malformed"&&q.is_empty();
                std::future::ready(if malformed{Err(anyhow::anyhow!("discarded private fixture"))}else{serde_json::from_value(item).map_err(Into::into)})
            },move|id|{
                recorded.lock().unwrap().push(id);
                std::future::ready(if case=="failed_start"{Err(anyhow::anyhow!("private fixture"))}else{Ok(())})
            }).await;
            if case=="success"{
                assert_eq!(result.unwrap().container_id_sha256,ironcell_core::auth::hash_token(&"a".repeat(64)));
            }else{assert!(result.is_err(),"{case}");}
            let calls=calls.lock().unwrap();
            if matches!(case,"historical"|"malformed"|"running"){assert!(calls.is_empty());}
            else{assert_eq!(calls.as_slice(),["a".repeat(64)]);}
        }
    }
    #[tokio::test] async fn bounded_subprocess_never_returns_failure_or_oversize_output(){
        let shell=|script:&str|{let mut cmd=Command::new("/bin/sh");cmd.args(["-c",script]);cmd};
        assert_eq!(bounded(shell("printf ok"),Duration::from_secs(1),3).await.unwrap(),b"ok");
        assert!(bounded(shell("printf private >&2; exit 1"),Duration::from_secs(1),8).await.is_err());
        assert!(bounded(shell("printf '123456789'"),Duration::from_secs(1),8).await.is_err());
        assert!(bounded(shell("exec sleep 2"),Duration::from_millis(20),8).await.is_err());
    }
    #[tokio::test] async fn auth_invalid_and_missing_security_refuse_before_podman(){
        let state=AppState{token_hash:Arc::new(Some(ironcell_core::auth::hash_token("fixture"))),listen_port:9444,
            pids_controller_ready:false,vendor_seccomp_ready:false,mutation_lock:Default::default()};
        let mut headers=HeaderMap::new();
        let result=start(headers.clone(),State(state.clone()),Path("demo".into()),Ok(Json(request(RuntimeProfile::WhoamiReadonlyV1)))).await;
        assert!(matches!(result,Err(r) if r.status()==StatusCode::UNAUTHORIZED));
        headers.insert(axum::http::header::AUTHORIZATION,"Bearer fixture".parse().unwrap());
        let result=start(headers.clone(),State(state.clone()),Path("demo".into()),Ok(Json(request(RuntimeProfile::HttpEchoRemapV1)))).await;
        assert!(matches!(result,Err(r) if r.status()==StatusCode::BAD_REQUEST));
        let result=start(headers,State(state),Path("demo".into()),Ok(Json(request(RuntimeProfile::WhoamiReadonlyV1)))).await;
        assert!(matches!(result,Err(r) if r.status()==StatusCode::SERVICE_UNAVAILABLE));
    }
}

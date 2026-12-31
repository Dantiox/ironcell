// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit start of one already-registered typed profile. This path never
//! allocates, boots, pulls, recreates, or delegates to legacy batch/reapply.
use super::*;
use ironcell_core::{RuntimeProfile,PortMapping};
use std::time::Duration;

pub(super) const UNCERTAIN:&str="checked start incomplete; explicit workload stop or delete required";
const CONFIRMED_UNFINISHED:&str="checked start confirmed but publication incomplete; explicit workload stop or delete required";
pub(super) fn fenced(item:&ContainerInfo)->bool{
    matches!(item.last_error.as_deref(),Some(UNCERTAIN|CONFIRMED_UNFINISHED))
}

#[derive(Serialize)]
struct CheckedGuestRequest {
    runtime_profile:RuntimeProfile,
    ports:Vec<PortMapping>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckedGuestReceipt {
    name:String,
    image:String,
    status:String,
    runtime_profile:RuntimeProfile,
    container_id_sha256:String,
}
type Failure=(StatusCode,String);
fn conflict(text:&str)->Failure{(StatusCode::CONFLICT,text.into())}
fn unavailable(text:&str)->Failure{(StatusCode::SERVICE_UNAVAILABLE,text.into())}
fn gateway(text:&str)->Failure{(StatusCode::BAD_GATEWAY,text.into())}
fn hash_valid(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}

#[derive(Clone)]
struct Target{
    info:ContainerInfo,
    cell:CellInfo,
    token:String,
    profile:RuntimeProfile,
    rules:Vec<PortForwardRule>,
    remap_id:Option<String>,
    previous_cell_desired:bool,
}

fn select(state:&AppState,store:&PersistedState,name:&str)->Result<Target,Failure>{
    if store.pending_deployments.contains_key(name){return Err(conflict("pending deployment requires reconciliation"));}
    let info=store.containers.get(name).ok_or((StatusCode::NOT_FOUND,"container not found".into()))?;
    if info.name!=name{return Err(conflict("registered workload identity uncertain"));}
    let profile=info.runtime_profile.ok_or(conflict("explicit start currently requires a typed workload profile"))?;
    if !matches!(info.state.as_str(),"stopped"|"exited") || fenced(info) || store.desired_containers.contains(name){
        return Err(conflict("workload must be explicitly stopped and reconciled before start"));
    }
    let cell=store.cells.get(&info.cell_name).ok_or(conflict("registered cell missing"))?;
    if cell.name!=info.cell_name{return Err(conflict("registered cell identity uncertain"));}
    if cell.state!=CellState::Running || cell.last_error.is_some() || cell.pid.is_none() || cell.process_identity.is_none(){
        return Err(conflict("existing verified running cell required; start its cell separately"));
    }
    validate_runtime_profiles(store).map_err(|_|conflict("runtime profile registration uncertain"))?;
    validate_remap_reservations(store).map_err(|_|conflict("remap ownership or identity uncertain"))?;
    if !cell.pending_deployments.is_empty() || store.pending_deployments.values().any(|p|p.cell_name==cell.name){
        return Err(conflict("cell has pending workload deployment"));
    }
    let spec=profile.spec();
    if cell.kind!=ironcell_core::CellKind::Isolated || cell.container_count!=1
        || cell.reserved_memory_mib!=spec.memory_mib || cell.vcpus<spec.vcpus
        || cell.memory_mib<spec.memory_mib || cell.volume_owner.is_some()
        || store.containers.values().filter(|item|item.cell_name==cell.name).count()!=1
        || info.image!=spec.image || info.placement.cell_name!=cell.name
        || info.placement.cell_kind!=ironcell_core::CellKind::Isolated || !info.placement.create_new_cell
        || !store.spec_hashes.get(name).is_some_and(|s|hash_valid(s))
    {return Err(conflict("registered typed profile or dedicated allocation uncertain"));}
    let ip:std::net::Ipv4Addr=cell.ip_address.as_deref().and_then(|s|s.parse().ok()).ok_or(conflict("invalid registered guest address"))?;
    let octet=ip.octets()[3];
    if ip.to_string()!=format!("{}.{}",state.cfg.network.subnet_prefix,octet)
        || octet<state.cfg.network.dhcp_start_octet || octet>state.cfg.network.dhcp_end_octet
        || store.cells.values().any(|c|c.name!=cell.name && c.ip_address==cell.ip_address){
        return Err(conflict("registered guest address ownership uncertain"));
    }
    let token=store.guest_tokens.get(&cell.name).filter(|s|!s.is_empty()).ok_or(unavailable("guest credential unavailable"))?.clone();
    let mut keys=BTreeSet::new();
    let mut rules=Vec::new();
    let reserved_api=state.cfg.api.tcp_addr.rsplit(':').next().and_then(|p|p.parse().ok()).unwrap_or(9443);
    for p in &info.ports{
        ironcell_core::validate_port_mapping(p,reserved_api).map_err(|_|conflict("registered publication invalid"))?;
        if p.host_port==state.cfg.runtime.guest_agent_port && p.protocol=="tcp"{return Err(conflict("registered publication conflicts with guest control"));}
    }
    for rule in store.port_forwards.iter().filter(|r|r.container_name==name||r.cell_name==cell.name){
        if rule.container_name!=name || rule.cell_name!=cell.name || rule.target_ip!=ip.to_string()
            || !info.ports.iter().any(|p|p.host_port==rule.host_port&&p.container_port==rule.container_port&&p.protocol==rule.protocol)
            || !keys.insert((rule.host_port,rule.protocol.clone()))
            || store.port_forwards.iter().filter(|r|r.host_port==rule.host_port&&r.protocol==rule.protocol).count()!=1
            || store.pending_deployments.values().flat_map(|p|&p.port_intents).any(|p|p.host_port==rule.host_port&&p.protocol==rule.protocol){
            return Err(conflict("registered publication identity uncertain"));
        }
        rules.push(rule.clone());
    }
    // Never invent a publication after configuration changes. Existing disabled
    // forwarding intents may be withdrawn, not newly activated.
    if state.cfg.network.auto_port_forward && rules.len()!=info.ports.len(){
        return Err(conflict("registered publication intents incomplete"));
    }
    let remap_id=if profile==RuntimeProfile::HttpEchoRemapV1{
        Some(store.remap_container_ids.get(name).filter(|s|hash_valid(s)).ok_or(conflict("remap stable identity unavailable"))?.clone())
    }else{None};
    Ok(Target{info:info.clone(),cell:cell.clone(),token,profile,rules,remap_id,previous_cell_desired:store.desired_cells.contains(&cell.name)})
}

async fn verify_vmm(state:&AppState,t:&Target)->Result<(),Failure>{
    // Exact PID / boot ID / start ticks from the durable record plus guest IP
    // and token, rechecked before and after the operation under mutation lock.
    let same={
        let store=state.store.read().await;
        store.cells.get(&t.cell.name).is_some_and(|c|c.state==CellState::Running&&c.pid==t.cell.pid
            &&c.process_identity==t.cell.process_identity&&c.ip_address==t.cell.ip_address
            &&c.guest_variant==t.cell.guest_variant&&c.guest_bundle_pin==t.cell.guest_bundle_pin)
            &&store.guest_tokens.get(&t.cell.name)==Some(&t.token)
    };
    if !same || !crate::vmm::recover_process_identity(&state.cfg,&t.cell).unwrap_or(false){
        return Err(unavailable("running guest VMM identity no longer verified"));
    }
    if !t.cell.guest_variant.is_standard(){
        let checked=verified_remap_pin(state,t).await;
        if checked.is_none() || checked!=t.cell.guest_bundle_pin{return Err(unavailable("remap guest bundle unavailable or changed"));}
    }
    Ok(())
}

#[cfg(test)]
tokio::task_local!{static TEST_REMAP_PIN:ironcell_core::GuestBundlePin;}
async fn verified_remap_pin(state:&AppState,t:&Target)->Option<ironcell_core::GuestBundlePin>{
    #[cfg(test)]
    if let Ok(pin)=TEST_REMAP_PIN.try_with(Clone::clone){return Some(pin);}
    crate::guest_assets::verify_for_variant(&state.cfg.runtime,t.cell.guest_variant).await
        .ok().and_then(|bundle|bundle.pin().ok())
}

async fn health(client:&ApiClient,t:&Target)->Result<(),Failure>{
    let health=tokio::time::timeout(Duration::from_secs(5),client.request_with_response_limit::<(),serde_json::Value>("GET","/guest/v1/health",None,64*1024))
        .await.ok().and_then(Result::ok).ok_or(unavailable("guest checked start health unavailable"))?;
    let spec=t.profile.spec();
    if health["status"]!="ok" || health["agent"]!="ironcell-guestd"
        || health[spec.health_key]!=spec.health_version
        || health["admission_inventory"]!=1
        || health["minimal_capabilities"]!=ironcell_core::MINIMAL_CAPABILITIES_VERSION
        || health["managed_image_volume_policy"]!=1
        || health["explicit_identity_policy"]!=ironcell_core::EXPLICIT_IDENTITY_POLICY_VERSION
        || health["fixed_pids_limit"]!=ironcell_core::FIXED_WORKLOAD_PIDS_LIMIT
        || health["vendor_seccomp_policy"]!=ironcell_core::VENDOR_SECCOMP_POLICY_VERSION
        || if t.remap_id.is_some(){health["guest_variant"]!="workload_root_remap_v1"}
            else{!health["guest_variant"].is_null()||health["checked_profile_start"]!=1}{
        return Err(unavailable("guest does not advertise exact checked profile start policy"));
    }
    Ok(())
}

fn guest_error(error:anyhow::Error)->Failure{
    if error.downcast_ref::<ironcell_client::ApiHttpError>().is_some_and(|e|e.status==409){
        conflict("guest refused exact checked profile start; explicit reconciliation required")
    }else{gateway("guest checked start confirmation unavailable; explicit reconciliation required")}
}

#[cfg(test)]
tokio::task_local!{static TEST_START_TIMEOUT:Duration;}
async fn start_guest(client:&ApiClient,t:&Target)->Result<(),Failure>{
    let deadline=Duration::from_secs(45);
    #[cfg(test)]
    let deadline=TEST_START_TIMEOUT.try_with(|v|*v).unwrap_or(deadline);
    let name=&t.info.name;
    if let Some(expected)=&t.remap_id{
        let summary=tokio::time::timeout(deadline,client.request_with_response_limit::<(),ironcell_core::GuestContainerSummary>(
            "POST",&format!("/guest/v1/containers/{name}/start"),None,4096)).await
            .map_err(|_|(StatusCode::GATEWAY_TIMEOUT,"guest start timed out; explicit reconciliation required".into()))?
            .map_err(guest_error)?;
        if summary.name!=*name || summary.image!=t.info.image||summary.status!="running"{return Err(gateway("guest remap start confirmation invalid"));}
        let proof=workload_admission::remap_proof(client,name).await?;
        if proof.container_id_sha256!=*expected{return Err(gateway("remap stable identity mismatch"));}
    }else{
        let body=CheckedGuestRequest{runtime_profile:t.profile,ports:t.info.ports.clone()};
        let receipt=tokio::time::timeout(deadline,client.request_with_response_limit::<CheckedGuestRequest,CheckedGuestReceipt>(
            "POST",&format!("/guest/v1/containers/{name}/start-checked"),Some(&body),4096)).await
            .map_err(|_|(StatusCode::GATEWAY_TIMEOUT,"guest start timed out; explicit reconciliation required".into()))?
            .map_err(guest_error)?;
        if receipt.name!=*name || receipt.image!=t.info.image||receipt.status!="running"
            || receipt.runtime_profile!=t.profile||!hash_valid(&receipt.container_id_sha256){return Err(gateway("guest checked start receipt invalid"));}
    }
    Ok(())
}

fn matches_rule(left:&PortForwardRule,right:&PortForwardRule)->bool{
    left.host_port==right.host_port&&left.container_port==right.container_port&&left.protocol==right.protocol
        &&left.cell_name==right.cell_name&&left.target_ip==right.target_ip&&left.container_name==right.container_name
}

async fn write_fence(state:&AppState,t:&Target,confirmed:bool)->Result<(),Failure>{
    {
        let mut store=state.store.write().await;
        let item=store.containers.get_mut(&t.info.name).ok_or(conflict("registered workload disappeared"))?;
        item.state="unknown".into();
        item.last_error=Some(if confirmed{CONFIRMED_UNFINISHED}else{UNCERTAIN}.into());
        // Retain desired=false in both incomplete phases. An older reader
        // does not recognize these markers but still must not auto-resume.
        store.desired_containers.remove(&t.info.name);
        for rule in store.port_forwards.iter_mut().filter(|r|t.rules.iter().any(|p|matches_rule(r,p))){rule.active=false;}
    }
    state.save_state().await
}

#[cfg(test)]
tokio::task_local!{static TEST_NETWORK:Arc<TestNetwork>;}
#[cfg(test)]
#[derive(Default)]
struct TestNetwork{
    adds:std::sync::atomic::AtomicUsize,
    removes:std::sync::atomic::AtomicUsize,
    fail_add:AtomicBool,
    fail_remove:AtomicBool,
    delay_add:AtomicBool,
}
async fn publish(state:&AppState,rule:&PortForwardRule)->anyhow::Result<()>{
    super::ensure_not_guest_only_port(state,rule).await?;
    anyhow::ensure!(!state.store.read().await.cells.get(&rule.cell_name)
        .is_some_and(|cell|cell.state==CellState::RecoveryRequired),
        "interrupted VM launch; operator reconciliation required");
    #[cfg(test)]
    if let Ok(net)=TEST_NETWORK.try_with(Clone::clone){
        let disk=read_state(&state.cfg.state_dir.join("state.json"))?;
        assert_eq!(disk.containers[&rule.container_name].last_error.as_deref(),Some(CONFIRMED_UNFINISHED));
        assert!(!disk.desired_containers.contains(&rule.container_name));
        assert!(disk.port_forwards.iter().any(|p|matches_rule(p,rule)&&!p.active));
        net.adds.fetch_add(1,Ordering::SeqCst);
        if net.delay_add.load(Ordering::SeqCst){tokio::time::sleep(Duration::from_secs(30)).await;}
        anyhow::ensure!(!net.fail_add.load(Ordering::SeqCst),"fixture add failure");
        return Ok(());
    }
    apply_port_forward(&state.cfg.network,rule).await
}
#[cfg(test)]
pub(super) async fn test_publish(state:&AppState,rule:&PortForwardRule)->anyhow::Result<()>{
    publish(state,rule).await
}
pub(super) async fn withdraw(state:&AppState,rule:&PortForwardRule)->anyhow::Result<()>{
    #[cfg(test)]
    if let Ok(net)=TEST_NETWORK.try_with(Clone::clone){
        net.removes.fetch_add(1,Ordering::SeqCst);
        anyhow::ensure!(!net.fail_remove.load(Ordering::SeqCst),"fixture withdrawal failure");
        return Ok(());
    }
    remove_port_forward(&state.cfg.network,rule).await
}

/// Quarantine before returning any ambiguous failure. If a rule withdrawal
/// cannot be confirmed, retain its active flag as uncertainty and latch
/// persistence_failed to block further host mutations.
async fn compensate(state:&AppState,t:&Target)->Result<(),Failure>{
    let mut uncertain=Vec::new();
    for rule in &t.rules{
        if withdraw(state,rule).await.is_err(){uncertain.push(rule.clone());}
    }
    {
        let mut store=state.store.write().await;
        if let Some(item)=store.containers.get_mut(&t.info.name){item.state="unknown".into();item.last_error=Some(UNCERTAIN.into());}
        store.desired_containers.remove(&t.info.name);
        if t.remap_id.is_some(){
            if t.previous_cell_desired{store.desired_cells.insert(t.cell.name.clone());}
            else{store.desired_cells.remove(&t.cell.name);}
        }
        for rule in store.port_forwards.iter_mut().filter(|r|t.rules.iter().any(|p|matches_rule(r,p))){
            rule.active=uncertain.iter().any(|p|matches_rule(rule,p));
        }
    }
    state.save_state().await?;
    if !uncertain.is_empty(){
        state.persistence_failed.store(true,Ordering::Release);
        return Err(unavailable("registered port withdrawal uncertain; operator recovery required"));
    }
    Ok(())
}

/// If an HTTP client disconnects while a rule is being added, the durable
/// marker still prevents automatic recovery. Also withdraw the exact rule
/// identities promptly on a detached cleanup task, using the same mutation
/// lock rather than racing the next management operation.
struct CancellationFence{
    state:AppState,
    target:Option<Target>,
    #[cfg(test)]
    net:Option<Arc<TestNetwork>>,
}
impl CancellationFence{
    fn new(state:&AppState,target:&Target)->Self{
        Self{state:state.clone(),target:Some(target.clone()),
            #[cfg(test)]
            net:TEST_NETWORK.try_with(Clone::clone).ok()}
    }
    fn disarm(&mut self){self.target=None;}
}
impl Drop for CancellationFence{
    fn drop(&mut self){
        let Some(target)=self.target.take() else{return};
        let Ok(runtime)=tokio::runtime::Handle::try_current() else{return};
        let state=self.state.clone();
        #[cfg(test)]
        let net=self.net.clone();
        runtime.spawn(async move{
            let cleanup=async{
                let _guard=state.mutation_lock.lock().await;
                let needs_cleanup={
                    let store=state.store.read().await;
                    let same=store.containers.get(&target.info.name).is_some_and(|item|
                        item.created_at==target.info.created_at && item.cell_name==target.info.cell_name
                        &&item.runtime_profile==Some(target.profile))
                        &&store.cells.get(&target.cell.name).is_some_and(|cell|cell.created_at==target.cell.created_at);
                    let incomplete=store.containers.get(&target.info.name).is_some_and(fenced)
                        || read_state(&state.cfg.state_dir.join("state.json")).ok().is_none_or(|disk|
                            disk.containers.get(&target.info.name).is_some_and(fenced));
                    if same && incomplete && !target.rules.iter().all(|rule|
                        store.port_forwards.iter().any(|r|matches_rule(r,rule))
                        &&store.port_forwards.iter().filter(|r|r.host_port==rule.host_port&&r.protocol==rule.protocol).count()==1){
                        state.persistence_failed.store(true,Ordering::Release);
                        false
                    }else{same && incomplete}
                };
                if needs_cleanup && compensate(&state,&target).await.is_err(){
                    state.persistence_failed.store(true,Ordering::Release);
                }
            };
            #[cfg(test)]
            if let Some(net)=net{TEST_NETWORK.scope(net,cleanup).await;return;}
            cleanup.await;
        });
    }
}

async fn execute(state:&AppState,t:Target)->Result<ContainerInfo,Failure>{
    verify_vmm(state,&t).await?;
    let ip=t.cell.ip_address.as_deref().ok_or(conflict("registered guest address unavailable"))?;
    let client=ApiClient::new(&format!("http://{ip}:{}",state.cfg.runtime.guest_agent_port),Some(t.token.clone()),None,None)
        .map_err(|_|unavailable("invalid registered guest endpoint"))?;
    health(&client,&t).await?;
    verify_vmm(state,&t).await?;
    // Unknown, desired=false, exact durable rule identities before any guest
    // mutation; if canceled, startup recognizes the marker and never retries.
    write_fence(state,&t,false).await?;
    let mut cancellation=CancellationFence::new(state,&t);
    for rule in &t.rules{
        if withdraw(state,rule).await.is_err(){
            let cleanup=compensate(state,&t).await;
            cancellation.disarm();
            cleanup?;
            return Err(unavailable("registered port withdrawal failed; start not issued"));
        }
    }
    let result=async{
        verify_vmm(state,&t).await?;
        start_guest(&client,&t).await?;
        verify_vmm(state,&t).await?;
        // Guest confirmed; persist a distinct still-incomplete observation,
        // exact durable ports and desired=false before publication. No
        // incomplete operation can silently become an automatic retry.
        write_fence(state,&t,true).await?;
        if state.cfg.network.auto_port_forward{
            for rule in &t.rules{publish(state,rule).await.map_err(|_|gateway("registered port publication failed"))?;}
        }
        verify_vmm(state,&t).await?;
        let info={
            let mut store=state.store.write().await;
            for rule in store.port_forwards.iter_mut().filter(|r|t.rules.iter().any(|p|matches_rule(r,p))){rule.active=state.cfg.network.auto_port_forward;}
            store.desired_containers.insert(t.info.name.clone());
            // Only the verified exclusive remap cell may regain its intent
            // after earlier quarantine; no VM boot or sibling intent change.
            if t.remap_id.is_some(){store.desired_cells.insert(t.cell.name.clone());}
            let item=store.containers.get_mut(&t.info.name).ok_or(conflict("registered workload disappeared"))?;
            item.state="running".into();
            item.last_error=None;
            item.clone()
        };
        state.save_state().await?;
        Ok(info)
    }.await;
    let result=match result{
        Ok(info)=>Ok(info),
        Err(error)=>match compensate(state,&t).await{Ok(())=>Err(error),Err(cleanup)=>Err(cleanup)}
    };
    cancellation.disarm();
    result
}

pub(super) async fn start(State(state):State<AppState>,Path(name):Path<String>,req:Request<Body>)->Response{
    let meta=meta_of(req.extensions());
    let result=async{
        validate_container_name(&name).map_err(|_|(StatusCode::BAD_REQUEST,"invalid container name".into()))?;
        let bytes=axum::body::to_bytes(req.into_body(),64).await.map_err(|_|(StatusCode::BAD_REQUEST,"checked start accepts only an empty body".into()))?;
        if !bytes.is_empty() && !serde_json::from_slice::<serde_json::Value>(&bytes).ok().and_then(|v|v.as_object().map(|o|o.is_empty())).unwrap_or(false){
            return Err((StatusCode::BAD_REQUEST,"checked start accepts only an empty body or object".into()));
        }
        // Router middleware already serializes and checks RBAC/maintenance;
        // repeat local state guards immediately before entering the operation.
        if state.persistence_failed.load(Ordering::Acquire)||state.maintenance.read().await.enabled(){return Err(unavailable("workload admission unavailable"));}
        let target={
            let store=state.store.read().await;
            checked_node_usage(&state.cfg,&store)?;
            select(&state,&store,&name)?
        };
        execute(&state,target).await
    }.await;
    state.audit.record(&AuditEvent::new(&meta.request_id,&meta.actor,&meta.source,"container.start",&name,
        if result.is_ok(){AuditOutcome::Success}else{AuditOutcome::Failure},None)).await;
    match result{
        Ok(info)=>([(header::CACHE_CONTROL,"no-store")],Json(info)).into_response(),
        Err((code,message))=>json_err(code,&message,&meta.request_id),
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    use axum::{routing::{get,post},http::HeaderMap};
    use tower::ServiceExt;
    use std::{path::PathBuf,sync::atomic::{AtomicU8,AtomicUsize}};
    struct Fixture{
        dir:PathBuf,state:AppState,app:Router,mode:Arc<AtomicU8>,starts:Arc<AtomicUsize>,
        net:Arc<TestNetwork>,task:tokio::task::JoinHandle<()>,pin:Option<ironcell_core::GuestBundlePin>,
    }
    impl Drop for Fixture{
        fn drop(&mut self){self.task.abort();let _=std::fs::remove_dir_all(&self.dir);}
    }
    async fn request(app:Router,path:&str,token:Option<&str>,body:&str)->Response{
        let mut builder=Request::builder().method("POST").uri(path).header(header::CONTENT_TYPE,"application/json");
        if let Some(token)=token{builder=builder.header(header::AUTHORIZATION,format!("Bearer {token}"));}
        app.oneshot(builder.body(Body::from(body.to_owned())).unwrap()).await.unwrap()
    }
    async fn fixture(profile:RuntimeProfile)->Fixture{
        let dir=std::env::temp_dir().join(format!("ironcell-typed-start-{}",uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port=listener.local_addr().unwrap().port();
        let mut cfg=Config{state_dir:dir.join("state"),audit_log_path:dir.join("audit.jsonl"),..Default::default()};
        cfg.runtime.guest_agent_port=port;
        cfg.network.subnet_prefix="127.0.0".into();cfg.network.dhcp_start_octet=1;cfg.network.dhcp_end_octet=10;
        let spec=profile.spec();
        let remap=profile==RuntimeProfile::HttpEchoRemapV1;
        let name="target";
        let req:DeployContainerRequest=serde_json::from_value(serde_json::json!({"name":name,"image":spec.image,
            "runtime_profile":profile,"identity_policy":spec.identity_policy,"user":spec.user,"command":spec.command,
            "placement":"isolated","vcpus":spec.vcpus,"memory_mib":spec.memory_mib,
            "ports":[{"host_port":23015,"container_port":spec.container_port,"protocol":"tcp"}]})).unwrap();
        let decision=ironcell_core::placement::decide_placement(&req,&[],&cfg.placement);
        let cell_name=decision.cell_name.clone();
        let pid=std::process::id();
        let boot_id=std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap().trim().to_owned();
        let stat=std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        let start_ticks=stat.rsplit_once(')').unwrap().1.split_whitespace().nth(19).unwrap().parse().unwrap();
        let pin=remap.then(||ironcell_core::GuestBundlePin{manifest_sha256:"a".repeat(64),kernel_sha256:"b".repeat(64),rootfs_sha256:"c".repeat(64)});
        let cell=CellInfo{guest_variant:if remap{ironcell_core::GuestVariant::WorkloadRootRemapV1}else{Default::default()},
            guest_bundle_pin:pin.clone(),remap_owner:remap.then(||name.into()),name:cell_name.clone(),kind:ironcell_core::CellKind::Isolated,
            state:CellState::Running,vcpus:2,memory_mib:1024,reserved_memory_mib:128,disk_gib:8,ip_address:Some("127.0.0.1".into()),
            socket_path:"unused".into(),pid:Some(pid),process_identity:Some(ironcell_core::ProcessIdentity{boot_id,start_ticks}),
            container_count:1,pending_deployments:vec![],volume_owner:None,created_at:Utc::now(),last_error:None};
        let item=ContainerInfo{ publication_scope:None,runtime_profile:Some(profile),colocation_verified:false,name:name.into(),image:spec.image.into(),
            cell_name:cell_name.clone(),state:"stopped".into(),ports:req.ports.clone(),volumes:vec![],stack:None,memory_mib:128,vcpus:Some(1),
            placement:decision,created_at:Utc::now(),last_error:None};
        let mut store=PersistedState{schema_version:8,..Default::default()};
        store.cells.insert(cell_name.clone(),cell.clone());
        store.containers.insert(name.into(),item.clone());
        store.spec_hashes.insert(name.into(),recovery::spec_hash(&req).unwrap());
        store.guest_tokens.insert(cell_name.clone(),"guest-fixture".into());
        if !remap{store.desired_cells.insert(cell_name.clone());}
        if remap{store.remap_container_ids.insert(name.into(),"a".repeat(64));}
        store.port_forwards.push(PortForwardRule{host_port:23015,container_port:spec.container_port,protocol:"tcp".into(),
            cell_name:cell_name.clone(),target_ip:"127.0.0.1".into(),container_name:name.into(),active:true});
        let mut sibling_cell=cell;
        sibling_cell.name="iso-sibling".into();sibling_cell.guest_variant=Default::default();
        sibling_cell.guest_bundle_pin=None;sibling_cell.remap_owner=None;sibling_cell.state=CellState::Stopped;
        sibling_cell.pid=None;sibling_cell.process_identity=None;sibling_cell.ip_address=Some("127.0.0.2".into());
        store.cells.insert(sibling_cell.name.clone(),sibling_cell.clone());
        let mut sibling=item;
        sibling.name="sibling".into();sibling.runtime_profile=None;sibling.image="alpine".into();sibling.cell_name=sibling_cell.name;
        sibling.ports.clear();sibling.placement.cell_name=sibling.cell_name.clone();
        store.containers.insert("sibling".into(),sibling);
        store.desired_containers.insert("sibling".into());
        let state=AppState{audit:Arc::new(AuditLog::new(cfg.audit_log_path.clone())),cfg:Arc::new(cfg),
            started_at:Instant::now(),tls_fingerprint:Arc::new(None),token_hash:Arc::new(RwLock::new(hash_token("fixture"))),
            credentials:Default::default(),maintenance:Default::default(),store:Arc::new(RwLock::new(store)),
            rate_limiter:Arc::new(RwLock::new(HashMap::new())),request_metrics:Default::default(),
            mutation_lock:Arc::new(Mutex::new(())),persistence_failed:Arc::new(AtomicBool::new(false))};
        state.save_state().await.unwrap();
        let mode=Arc::new(AtomicU8::new(0));
        let starts=Arc::new(AtomicUsize::new(0));
        let net=Arc::new(TestNetwork::default());
        let health_value=serde_json::json!({"status":"ok","agent":"ironcell-guestd","admission_inventory":1,
            "minimal_capabilities":ironcell_core::MINIMAL_CAPABILITIES_VERSION,"managed_image_volume_policy":1,
            "explicit_identity_policy":ironcell_core::EXPLICIT_IDENTITY_POLICY_VERSION,"fixed_pids_limit":ironcell_core::FIXED_WORKLOAD_PIDS_LIMIT,
            "vendor_seccomp_policy":ironcell_core::VENDOR_SECCOMP_POLICY_VERSION});
        let path=state.cfg.state_dir.join("state.json");
        let starts_check=starts.clone();
        let mode_check=mode.clone();
        let path_check=path.clone();
        let checked=post(move |headers:HeaderMap,Json(body):Json<serde_json::Value>|{
            let starts=starts_check.clone();let mode=mode_check.clone();let path=path_check.clone();
            async move{
                assert_eq!(headers.get("authorization").unwrap(),"Bearer guest-fixture");
                starts.fetch_add(1,Ordering::SeqCst);
                assert_eq!(body,serde_json::json!({"runtime_profile":profile,"ports":[{"host_port":23015,"container_port":spec.container_port,"protocol":"tcp"}]}));
                let disk=read_state(&path).unwrap();
                assert_eq!(disk.containers["target"].state,"unknown");
                assert_eq!(disk.containers["target"].last_error.as_deref(),Some(UNCERTAIN));
                assert!(!disk.desired_containers.contains("target"));
                assert!(!disk.port_forwards[0].active);
                let current=mode.load(Ordering::SeqCst);
                if current==3{tokio::time::sleep(Duration::from_millis(400)).await;}
                if current==2{return StatusCode::CONFLICT.into_response();}
                Json(serde_json::json!({"name":"target","image":spec.image,"status":"running","runtime_profile":profile,
                    "container_id_sha256":if current==1{"short".into()}else{"b".repeat(64)}})).into_response()
            }
        });
        let starts_remap=starts.clone();
        let path_remap=path.clone();
        let mode_remap=mode.clone();
        let remap_start=post(move |headers:HeaderMap|{
            let starts=starts_remap.clone();let path=path_remap.clone();let mode=mode_remap.clone();
            async move{
                assert_eq!(headers.get("authorization").unwrap(),"Bearer guest-fixture");
                starts.fetch_add(1,Ordering::SeqCst);
                let disk=read_state(&path).unwrap();
                assert_eq!(disk.containers["target"].last_error.as_deref(),Some(UNCERTAIN));
                assert!(!disk.desired_containers.contains("target"));
                let receipt=match mode.load(Ordering::SeqCst){
                    // Actual old production remap start shape lacked image.
                    7=>serde_json::json!({"name":"target","status":"running"}),
                    8=>serde_json::json!({"name":"target","image":"wrong","status":"running"}),
                    _=>serde_json::to_value(ironcell_core::GuestContainerSummary{
                        name:"target".into(),image:spec.image.into(),status:"running".into()}).unwrap(),
                };
                Json(receipt)
            }
        });
        let mode_proof=mode.clone();
        let proof=serde_json::json!({"profile":"http_echo_remap_v1","version":1,"container_id_sha256":"a".repeat(64),
            "manifest_digest":ironcell_core::HTTP_ECHO_REMAP_MANIFEST_DIGEST,"config_digest":ironcell_core::HTTP_ECHO_REMAP_CONFIG_DIGEST,
            "outer_uid_count":131072,"outer_gid_count":131072,"child_uid_base":65536,"child_gid_base":65536,
            "child_uid_count":65536,"child_gid_count":65536,"guest_uid":65536,"guest_gid":65536,
            "distinct_user_namespace":true,"zero_capabilities":true,"no_new_privileges":true,"seccomp_filter":true,"pids_limit":512});
        let mode_health=mode.clone();
        let server=Router::new()
            .route("/guest/v1/health",get(move |headers:HeaderMap|{
                let mut value=health_value.clone();let mode=mode_health.clone();
                async move{
                    assert_eq!(headers.get("authorization").unwrap(),"Bearer guest-fixture");
                    value[spec.health_key]=spec.health_version.into();
                    if remap{value["guest_variant"]="workload_root_remap_v1".into();}
                    else if mode.load(Ordering::SeqCst)!=6{value["checked_profile_start"]=1.into();}
                    Json(value)
                }
            }))
            .route("/guest/v1/containers/target/start-checked",checked)
            .route("/guest/v1/containers/target/start",remap_start)
            .route("/guest/v1/containers/target/remap-proof",get(move |headers:HeaderMap|{
                let mut proof=proof.clone();let mode=mode_proof.clone();async move{
                    assert_eq!(headers.get("authorization").unwrap(),"Bearer guest-fixture");
                    if mode.load(Ordering::SeqCst)==4{proof["container_id_sha256"]="b".repeat(64).into();}
                    if mode.load(Ordering::SeqCst)==5{proof["zero_capabilities"]=false.into();}
                    Json(proof)
                }
            }))
            .route("/guest/v1/containers/target/stop",post(|headers:HeaderMap|async move{
                assert_eq!(headers.get("authorization").unwrap(),"Bearer guest-fixture");
                Json(serde_json::json!({"name":"target","status":"stopped"}))
            }));
        let task=tokio::spawn(async move{axum::serve(listener,server).await.unwrap()});
        let app=build_router(state.clone(),false);
        Fixture{dir,state,app,mode,starts,net,task,pin}
    }
    async fn start_route(f:&Fixture)->Response{
        let call=request(f.app.clone(),"/v1/containers/target/start",Some("fixture"),"{}");
        if let Some(pin)=&f.pin{TEST_NETWORK.scope(f.net.clone(),TEST_REMAP_PIN.scope(pin.clone(),call)).await}
        else{TEST_NETWORK.scope(f.net.clone(),call).await}
    }
    async fn assert_unknown(f:&Fixture){
        let disk=AppState::load_state(&f.state.cfg).unwrap();
        assert_eq!(disk.containers["target"].state,"unknown");
        assert!(fenced(&disk.containers["target"]));
        assert!(!disk.desired_containers.contains("target"));
        assert!(disk.desired_containers.contains("sibling"));
    }
    #[tokio::test]
    async fn exact_typed_start_route_publication_and_reconcile(){
        let f=fixture(RuntimeProfile::WhoamiReadonlyV1).await;
        let credential=request(f.app.clone(),"/v1/auth/credentials",Some("fixture"),r#"{"label":"operator","role":"operator","ttl_seconds":3600}"#).await;
        assert_eq!(credential.status(),StatusCode::CREATED);
        let value:serde_json::Value=serde_json::from_slice(&axum::body::to_bytes(credential.into_body(),8192).await.unwrap()).unwrap();
        let operator=value["token"].as_str().unwrap();
        assert_eq!(TEST_NETWORK.scope(f.net.clone(),request(f.app.clone(),"/v1/containers/target/start",Some(operator),"")).await.status(),StatusCode::OK);
        let disk=AppState::load_state(&f.state.cfg).unwrap();
        assert_eq!(disk.containers["target"].state,"running");
        assert!(!fenced(&disk.containers["target"]));
        assert!(disk.desired_containers.contains("target")&&disk.desired_containers.contains("sibling"));
        assert!(disk.port_forwards[0].active);
        assert_eq!(f.net.adds.load(Ordering::SeqCst),1);
        assert_eq!(f.net.removes.load(Ordering::SeqCst),1);
        assert_eq!(start_route(&f).await.status(),StatusCode::CONFLICT);
        assert_eq!(f.starts.load(Ordering::SeqCst),1);
        let bad=fixture(RuntimeProfile::CyberchefReadonlyV1).await;
        bad.mode.store(1,Ordering::SeqCst);
        assert_eq!(start_route(&bad).await.status(),StatusCode::BAD_GATEWAY);
        assert_unknown(&bad).await;
        assert_eq!(bad.net.adds.load(Ordering::SeqCst),0);
        assert!(!AppState::load_state(&bad.state.cfg).unwrap().port_forwards[0].active);
        assert_eq!(start_route(&bad).await.status(),StatusCode::CONFLICT);
        assert_eq!(bad.starts.load(Ordering::SeqCst),1);
        let stop=TEST_NETWORK.scope(bad.net.clone(),request(bad.app.clone(),"/v1/containers/target/stop",Some("fixture"),"")).await;
        assert_eq!(stop.status(),StatusCode::OK);
        assert_eq!(AppState::load_state(&bad.state.cfg).unwrap().containers["target"].last_error,None);
        bad.mode.store(0,Ordering::SeqCst);
        assert_eq!(start_route(&bad).await.status(),StatusCode::OK);
    }
    #[tokio::test]
    async fn checked_start_partial_network_and_timeout_no_retry(){
        for operation in ["publish","withdraw","timeout","guest_conflict"]{
            let f=fixture(RuntimeProfile::NginxReadonlyV1).await;
            let response=match operation{
                "publish"=>{f.net.fail_add.store(true,Ordering::SeqCst);start_route(&f).await}
                "withdraw"=>{f.net.fail_remove.store(true,Ordering::SeqCst);start_route(&f).await}
                "timeout"=>{f.mode.store(3,Ordering::SeqCst);TEST_START_TIMEOUT.scope(Duration::from_millis(100),start_route(&f)).await}
                _=>{f.mode.store(2,Ordering::SeqCst);start_route(&f).await}
            };
            assert_eq!(response.status(),match operation{"publish"=>StatusCode::BAD_GATEWAY,"withdraw"=>StatusCode::SERVICE_UNAVAILABLE,"timeout"=>StatusCode::GATEWAY_TIMEOUT,_=>StatusCode::CONFLICT});
            assert_unknown(&f).await;
            let disk=AppState::load_state(&f.state.cfg).unwrap();
            assert_eq!(disk.port_forwards[0].active,operation=="withdraw");
            assert_eq!(f.net.adds.load(Ordering::SeqCst),usize::from(operation=="publish"));
            assert_eq!(f.starts.load(Ordering::SeqCst),usize::from(operation!="withdraw"));
            assert_eq!(f.state.persistence_failed.load(Ordering::Acquire),operation=="withdraw");
            assert!(matches!(start_route(&f).await.status(),StatusCode::CONFLICT|StatusCode::SERVICE_UNAVAILABLE));
        }
    }
    #[tokio::test]
    async fn remap_checked_start_mismatch_no_publication_and_exact_success(){
        for mode in [4,5,7,8,0]{
            let f=fixture(RuntimeProfile::HttpEchoRemapV1).await;
            f.mode.store(mode,Ordering::SeqCst);
            let result=start_route(&f).await;
            if mode==0{assert_eq!(result.status(),StatusCode::OK);}
            else{assert_eq!(result.status(),StatusCode::BAD_GATEWAY);assert_unknown(&f).await;}
            let disk=AppState::load_state(&f.state.cfg).unwrap();
            assert_eq!(disk.remap_container_ids["target"],"a".repeat(64));
            assert_eq!(disk.cells["iso-target"].remap_owner.as_deref(),Some("target"));
            assert_eq!(disk.desired_cells.contains("iso-target"),mode==0);
            assert_eq!(disk.port_forwards[0].active,mode==0);
            assert_eq!(f.net.adds.load(Ordering::SeqCst),usize::from(mode==0));
            assert_eq!(f.starts.load(Ordering::SeqCst),1);
            if mode!=0{
                assert!(f.net.removes.load(Ordering::SeqCst)>=2);
                // No retry from an incomplete receipt, even with valid proof.
                assert_eq!(start_route(&f).await.status(),StatusCode::CONFLICT);
                assert_eq!(f.starts.load(Ordering::SeqCst),1);
                assert_eq!(f.net.adds.load(Ordering::SeqCst),0);
            }
        }
    }
    #[tokio::test]
    async fn checked_start_canceled_after_publication_withdraws_exact_intents(){
        let f=fixture(RuntimeProfile::WhoamiReadonlyV1).await;
        f.net.delay_add.store(true,Ordering::SeqCst);
        let app=f.app.clone();let net=f.net.clone();
        let task=tokio::spawn(async move{TEST_NETWORK.scope(net,request(app,"/v1/containers/target/start",Some("fixture"),"{}")).await});
        tokio::time::timeout(Duration::from_secs(3),async{
            while f.net.adds.load(Ordering::SeqCst)==0{tokio::time::sleep(Duration::from_millis(5)).await;}
        }).await.unwrap();
        task.abort();assert!(task.await.unwrap_err().is_cancelled());
        tokio::time::timeout(Duration::from_secs(3),async{
            loop{
                let disk=AppState::load_state(&f.state.cfg).unwrap();
                if f.net.removes.load(Ordering::SeqCst)>=2 && disk.containers["target"].last_error.as_deref()==Some(UNCERTAIN){break;}
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }).await.unwrap();
        assert_unknown(&f).await;
        assert_eq!(f.net.adds.load(Ordering::SeqCst),1);
        assert_eq!(f.starts.load(Ordering::SeqCst),1);
        assert!(!AppState::load_state(&f.state.cfg).unwrap().port_forwards[0].active);
    }

    #[tokio::test]
    async fn checked_start_rejects_pending_generic_stopped_or_stale_vmm_and_unhealthy_state(){
        let f=fixture(RuntimeProfile::WhoamiReadonlyV1).await;
        let before=std::fs::read(f.state.cfg.state_dir.join("state.json")).unwrap();
        assert_eq!(request(f.app.clone(),"/v1/containers/sibling/start",Some("fixture"),"").await.status(),StatusCode::CONFLICT);
        assert_eq!(request(f.app.clone(),"/v1/containers/missing/start",Some("fixture"),"").await.status(),StatusCode::NOT_FOUND);
        // Observed stopped while still desired is not an explicit user stop.
        // Leave the earlier recovery intent unchanged and do not contact guest.
        f.state.store.write().await.desired_containers.insert("target".into());
        assert_eq!(start_route(&f).await.status(),StatusCode::CONFLICT);
        assert!(f.state.store.read().await.desired_containers.contains("target"));
        f.state.store.write().await.desired_containers.remove("target");
        {
            let mut store=f.state.store.write().await;
            store.pending_deployments.insert("foreign".into(),workload_admission::PendingDeployment{ publication_scope:None,
                cell_name:"iso-target".into(),runtime_profile:Some(RuntimeProfile::WhoamiReadonlyV1),vmm_identity:None,named_volumes:false,port_intents:vec![]});
        }
        assert_eq!(start_route(&f).await.status(),StatusCode::CONFLICT);
        {
            let mut store=f.state.store.write().await;
            store.pending_deployments.clear();
            store.cells.get_mut("iso-target").unwrap().state=CellState::Stopped;
        }
        assert_eq!(start_route(&f).await.status(),StatusCode::CONFLICT);
        {
            let mut store=f.state.store.write().await;
            let cell=store.cells.get_mut("iso-target").unwrap();
            cell.state=CellState::Running;cell.process_identity.as_mut().unwrap().start_ticks+=1;
        }
        assert_eq!(start_route(&f).await.status(),StatusCode::SERVICE_UNAVAILABLE);
        f.state.persistence_failed.store(true,Ordering::Release);
        assert_eq!(start_route(&f).await.status(),StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(f.starts.load(Ordering::SeqCst),0);
        assert_eq!(f.net.adds.load(Ordering::SeqCst),0);
        assert_eq!(f.net.removes.load(Ordering::SeqCst),0);
        assert_eq!(std::fs::read(f.state.cfg.state_dir.join("state.json")).unwrap(),before);
    }

    #[tokio::test]
    async fn checked_start_preflight_and_crash_marker_refuse_side_effects(){
        let f=fixture(RuntimeProfile::WhoamiReadonlyV1).await;
        let before=std::fs::read(f.state.cfg.state_dir.join("state.json")).unwrap();
        assert_eq!(request(f.app.clone(),"/v1/containers/target/start",None,"").await.status(),StatusCode::UNAUTHORIZED);
        let credential=request(f.app.clone(),"/v1/auth/credentials",Some("fixture"),r#"{"label":"viewer","role":"viewer","ttl_seconds":3600}"#).await;
        assert_eq!(credential.status(),StatusCode::CREATED);
        let value:serde_json::Value=serde_json::from_slice(&axum::body::to_bytes(credential.into_body(),8192).await.unwrap()).unwrap();
        let viewer=value["token"].as_str().unwrap();
        assert_eq!(request(f.app.clone(),"/v1/containers/target/start",Some(viewer),"").await.status(),StatusCode::FORBIDDEN);
        assert_eq!(request(f.app.clone(),"/v1/containers/target/start",Some("fixture"),r#"{"force":true}"#).await.status(),StatusCode::BAD_REQUEST);
        f.mode.store(6,Ordering::SeqCst);
        assert_eq!(start_route(&f).await.status(),StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(f.starts.load(Ordering::SeqCst),0);
        assert_eq!(std::fs::read(f.state.cfg.state_dir.join("state.json")).unwrap(),before);
        let f=fixture(RuntimeProfile::WhoamiReadonlyV1).await;
        let before2=std::fs::read(f.state.cfg.state_dir.join("state.json")).unwrap();
        assert_eq!(request(f.app.clone(),"/v1/maintenance",Some("fixture"),r#"{"enabled":true}"#).await.status(),StatusCode::OK);
        assert_eq!(start_route(&f).await.status(),StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(f.starts.load(Ordering::SeqCst),0);
        assert_eq!(std::fs::read(f.state.cfg.state_dir.join("state.json")).unwrap(),before2);
        let f=fixture(RuntimeProfile::WhoamiReadonlyV1).await;
        let t={let store=f.state.store.read().await;select(&f.state,&store,"target").unwrap()};
        write_fence(&f.state,&t,true).await.unwrap();
        let mut disk=AppState::load_state(&f.state.cfg).unwrap();
        assert_eq!(disk.containers["target"].last_error.as_deref(),Some(CONFIRMED_UNFINISHED));
        assert!(!disk.desired_containers.contains("target"));
        disk.prepare_recovery(&f.state.cfg,false);
        assert_eq!(disk.containers["target"].state,"unknown");
        assert!(!disk.desired_containers.contains("target"));
        // Simulate older recovery's state normalization: marker remains,
        // desired remains false, and current start still rejects it.
        disk.containers.get_mut("target").unwrap().state="stopped".into();
        assert!(select(&f.state,&disk,"target").is_err());
        assert!(!disk.desired_containers.contains("target"));
        assert!(!before.is_empty());
    }
}

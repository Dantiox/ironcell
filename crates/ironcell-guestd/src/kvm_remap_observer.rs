// SPDX-License-Identifier: AGPL-3.0-only
//! Disposable-only root remap experiment. No production profile or generic flags.
use super::{check_auth, err_resp, AppState};
use anyhow::{ensure, Context, Result};
use axum::{extract::State, http::{HeaderMap, StatusCode}, response::{IntoResponse, Response}, Json};
use serde::Deserialize;
use std::{fs::File, io::Read, os::unix::fs::MetadataExt, path::{Path, PathBuf}, process::Stdio};
use tokio::{io::AsyncReadExt, process::Command};

pub(super) const NAME: &str = "remap-demo";
const IMAGE: &str = "docker.io/hashicorp/http-echo@sha256:2c213d6c05a0f68adfe9c7fe1a78a314e5c4fee783e2ee8592d49f10d0c4513f";
const MANIFEST: &str = "sha256:2c213d6c05a0f68adfe9c7fe1a78a314e5c4fee783e2ee8592d49f10d0c4513f";
const CONFIG: &str = "04fa556e62bddac2a783622a3cccc35d6d5c599199eecf75b6b4f2bc76c8c825";
pub(super) const ARGS: &[&str] = &["--uidmap=0:65536:65536","--gidmap=0:65536:65536","--image-volume=ignore","--label=io.ironcell.kvm.remap=fixture-v1"];

pub(super) fn allowed(req: &ironcell_core::GuestRunRequest) -> bool {
    req.name == NAME && req.image == IMAGE && req.user.as_deref() == Some("0:0")
      && req.runtime_profile.is_none() && !req.privileged && req.command.is_empty() && req.env.is_empty()
      && req.volumes.is_empty() && req.cap_add.is_empty() && req.vcpus == Some(1) && req.memory_mib == Some(128)
      && req.ports.len() == 1 && req.ports[0].host_port == 23006 && req.ports[0].container_port == 5678
      && req.ports[0].protocol == "tcp"
}
fn read(path: &Path) -> Result<String> {
    let mut bytes=Vec::new();
    File::open(path)?.take(65537).read_to_end(&mut bytes)?;
    ensure!(bytes.len()<=65536 && bytes.last()==Some(&b'\n'),"invalid proc observation");
    Ok(String::from_utf8(bytes)?)
}
fn map(text: &str, parent: u32, length: u32) -> bool {
    let mut lines=text.lines();
    let values=lines.next().unwrap_or("").split_whitespace().map(str::parse::<u32>).collect::<std::result::Result<Vec<_>,_>>();
    lines.next().is_none() && values.is_ok_and(|v|v==[0,parent,length])
}
pub(super) fn outer_ready() -> Result<()> {
    for name in ["uid_map","gid_map"] {
        ensure!(map(&read(&Path::new("/proc/self").join(name))?,0,131072),"outer map mismatch");
    }
    ensure!(unsafe {libc::geteuid()==0 && libc::getegid()==0},"outer identity mismatch");
    Ok(())
}
#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Identity { id:String, name:String, digest:String, image_id:String, pid:u32, running:bool, user:String, label:Option<String>, mount_count:usize }
async fn inspect() -> Result<Identity> {
    const FORMAT:&str=r#"{"id":{{json .ID}},"name":{{json .Name}},"digest":{{json .ImageDigest}},"image_id":{{json .Image}},"pid":{{.State.Pid}},"running":{{json .State.Running}},"user":{{json .Config.User}},"label":{{json (index .Config.Labels "io.ironcell.kvm.remap")}},"mount_count":{{len .Mounts}}}"#;
    let mut child=Command::new("podman").args(["container","inspect","--format",FORMAT,NAME])
        .stdin(Stdio::null()).stderr(Stdio::null()).stdout(Stdio::piped()).kill_on_drop(true).spawn()?;
    let mut bytes=Vec::new();
    child.stdout.take().context("missing inspect output")?.take(8193).read_to_end(&mut bytes).await?;
    ensure!(bytes.len()<=8192 && child.wait().await?.success(),"inspect failed");
    let i:Identity=serde_json::from_slice(&bytes)?;
    ensure!(i.name==NAME && i.id.len()==64 && i.id.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))
        && i.digest==MANIFEST && i.image_id.strip_prefix("sha256:").unwrap_or(&i.image_id)==CONFIG
        && i.pid>1 && i.pid<=i32::MAX as u32 && i.running && i.user=="0:0" && i.label.as_deref()==Some("fixture-v1") && i.mount_count==0,
        "candidate identity mismatch");
    Ok(i)
}
fn ticks(pid:u32,text:&str)->Result<u64>{
    ensure!(text.starts_with(&format!("{pid} (")),"pid mismatch");
    let mut fields=text[text.rfind(')').context("bad process stat")?+1..].split_whitespace();
    ensure!(!matches!(fields.next(),None|Some("Z"|"X"|"x")),"not running");
    let value=fields.nth(18).context("missing start ticks")?.parse::<u64>()?;
    ensure!(value>0,"invalid ticks");Ok(value)
}
fn field<'a>(text:&'a str,key:&str)->Result<&'a str>{
    let mut fields=text.lines().filter_map(|line|line.strip_prefix(key));
    let value=fields.next().context("missing status field")?.trim();
    ensure!(fields.next().is_none(),"duplicate status field");Ok(value)
}
fn check_status(text:&str)->Result<()> {
    for key in ["Uid:","Gid:"] {ensure!(field(text,key)?.split_whitespace().eq(["65536";4]),"identity not remapped");}
    ensure!(field(text,"Groups:")?.split_whitespace().all(|v|v.parse::<u32>().is_ok_and(|id|(65536..131072).contains(&id))),"unmapped supplementary group");
    for key in ["CapInh:","CapPrm:","CapEff:","CapBnd:","CapAmb:"] {ensure!(u64::from_str_radix(field(text,key)?,16)?==0,"capability present");}
    ensure!(field(text,"NoNewPrivs:")?=="1" && field(text,"Seccomp:")?=="2" && field(text,"Seccomp_filters:")?.parse::<u32>()?>0,"filter missing");
    Ok(())
}
async fn verified()->Result<()>{
    outer_ready()?;
    let first=inspect().await?;
    let proc=PathBuf::from(format!("/proc/{}",first.pid));
    let before=ticks(first.pid,&read(&proc.join("stat"))?)?;
    let ns=File::open(proc.join("ns/user"))?.metadata()?;
    let own=File::open("/proc/self/ns/user")?.metadata()?;
    ensure!((ns.dev(),ns.ino())!=(own.dev(),own.ino()),"same user namespace");
    for name in ["uid_map","gid_map"] {ensure!(map(&read(&proc.join(name))?,65536,65536),"child map mismatch");}
    check_status(&read(&proc.join("status"))?)?;
    let after=inspect().await?;
    let ns_after=File::open(proc.join("ns/user"))?.metadata()?;
    ensure!(first==after && before==ticks(after.pid,&read(&proc.join("stat"))?)?
       && (ns.dev(),ns.ino())==(ns_after.dev(),ns_after.ino()),"process identity changed");
    Ok(())
}
pub(super) async fn observe(headers:HeaderMap,State(state):State<AppState>)->Response {
    if let Err(r)=check_auth(&headers,&state){return r;}
    let Ok(_guard)=state.mutation_lock.try_lock() else{return err_resp(StatusCode::CONFLICT,"guest operation busy".into());};
    if !matches!(tokio::time::timeout(std::time::Duration::from_secs(8),verified()).await,Ok(Ok(()))){
        return err_resp(StatusCode::SERVICE_UNAVAILABLE,"remap fixture observation not verified".into());
    }
    Json(serde_json::json!({"verified":true,"outer_ids":131072,"child_ids":65536,"child_root_guest_uid":65536,
       "child_root_guest_gid":65536,"distinct_user_namespace":true,"zero_capabilities":true,"seccomp_filter":true})).into_response()
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test] fn only_fixed_request_is_admitted() {
        let req: ironcell_core::GuestRunRequest = serde_json::from_value(serde_json::json!({
            "name": NAME, "image": IMAGE, "user":"0:0", "memory_mib":128, "vcpus":1,
            "ports":[{"host_port":23006,"container_port":5678,"protocol":"tcp"}]
        })).unwrap();
        assert!(allowed(&req));
        for (field, value) in [("user",serde_json::json!("1000:1000")),("volumes",serde_json::json!(["data:/data"])),
            ("command",serde_json::json!(["sh"])),("env",serde_json::json!({"X":"Y"})),
            ("name",serde_json::json!("other")),("cap_add",serde_json::json!(["NET_BIND_SERVICE"]))] {
            let mut modified=serde_json::to_value(&req).unwrap();modified[field]=value;
            assert!(!allowed(&serde_json::from_value(modified).unwrap()));
        }
    }
    #[test] fn exact_maps_only(){
        assert!(map(" 0 65536 65536\n",65536,65536));
        for value in ["0 0 65536\n","0 65536 65535\n","0 65536 65536\n65536 0 1\n","1 65536 65536\n"] {assert!(!map(value,65536,65536));}
    }
    #[test] fn actual_remapped_status(){
        let status="Uid:\t65536 65536 65536 65536\nGid:\t65536 65536 65536 65536\nGroups:\t65536\nCapInh:\t0\nCapPrm:\t0\nCapEff:\t0\nCapBnd:\t0\nCapAmb:\t0\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n";
        assert!(check_status(status).is_ok());
        assert!(check_status(&status.replace("65536 65536 65536 65536","0 0 0 0")).is_err());
        assert!(check_status(&status.replace("Groups:\t65536","Groups:\t0")).is_err());
        assert!(check_status(&status.replace("CapEff:\t0","CapEff:\t1")).is_err());
    }
}

// SPDX-License-Identifier: AGPL-3.0-only
//! Strict input validation preventing command injection, path traversal, and reserved port hijack.

use crate::config::DEFAULT_API_PORT;
use crate::placement::{compute_risk_score, PlacementMode};
use crate::types::{ContainerCapability, DeployContainerRequest, GuestRunRequest, PortMapping};
use crate::config::PlacementConfig;
use std::collections::BTreeSet;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ValidationError {
    #[error("invalid identifier '{0}': must be 1..=48 chars of [a-z0-9-] starting with alphanumeric")]
    InvalidName(String),
    #[error("invalid container image reference '{0}'")]
    InvalidImage(String),
    #[error("invalid environment variable key '{0}'")]
    InvalidEnvKey(String),
    #[error("invalid port mapping: {0}")]
    InvalidPort(String),
    #[error("workload rejected: {0}")]
    InvalidWorkload(&'static str),
}

fn is_valid_slug(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 48 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

pub fn validate_cell_name(name: &str) -> Result<(), ValidationError> {
    if is_valid_slug(name) {
        Ok(())
    } else {
        Err(ValidationError::InvalidName(name.to_string()))
    }
}

pub fn validate_container_name(name: &str) -> Result<(), ValidationError> {
    if is_valid_slug(name) {
        Ok(())
    } else {
        Err(ValidationError::InvalidName(name.to_string()))
    }
}

pub fn validate_container_image(image: &str) -> Result<(), ValidationError> {
    let trimmed = image.trim();
    if trimmed != image || trimmed.is_empty() || trimmed.len() > 256 || trimmed.starts_with('-') {
        return Err(ValidationError::InvalidImage(image.to_string()));
    }
    let ok = trimmed.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'/' | b':' | b'@')
    });
    if ok {
        Ok(())
    } else {
        Err(ValidationError::InvalidImage(image.to_string()))
    }
}

pub fn validate_env_key(key: &str) -> Result<(), ValidationError> {
    let bytes = key.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return Err(ValidationError::InvalidEnvKey(key.to_string()));
    }
    if !bytes[0].is_ascii_alphabetic() && bytes[0] != b'_' {
        return Err(ValidationError::InvalidEnvKey(key.to_string()));
    }
    if bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        Ok(())
    } else {
        Err(ValidationError::InvalidEnvKey(key.to_string()))
    }
}

pub fn validate_port_mapping(port: &PortMapping, reserved_api_port: u16) -> Result<(), ValidationError> {
    if port.host_port == 0 || port.container_port == 0 {
        return Err(ValidationError::InvalidPort("port 0 is not allowed".to_string()));
    }
    if port.host_port == reserved_api_port || port.host_port == DEFAULT_API_PORT {
        return Err(ValidationError::InvalidPort(format!(
            "host port {} is reserved for IronCell API",
            port.host_port
        )));
    }
    if port.protocol != "tcp" && port.protocol != "udp" {
        return Err(ValidationError::InvalidPort(format!(
            "unsupported protocol '{}', expected tcp or udp",
            port.protocol
        )));
    }
    Ok(())
}

/// Explicit identity override is a bounded OCI USER or USER:GROUP string.
/// Omitted USER preserves the image's configured identity, which may be UID 0.
pub fn validate_workload_identity(user: Option<&str>, cap_add: &[ContainerCapability]) -> Result<(), ValidationError> {
    fn part(value: &str) -> bool {
        !value.is_empty() && value.len() <= 64
            && (value.as_bytes()[0].is_ascii_alphanumeric() || value.as_bytes()[0] == b'_')
            && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
            && (!value.bytes().all(|b| b.is_ascii_digit())
                || value.parse::<u32>().is_ok_and(|id| id != u32::MAX))
    }
    if let Some(user) = user {
        let valid = match user.split_once(':') {
            Some((name, group)) => part(name) && part(group),
            None => part(user),
        };
        if !valid {
            return Err(ValidationError::InvalidWorkload("user must be a bounded USER or USER:GROUP (name or numeric ID)"));
        }
    }
    let mut seen = BTreeSet::new();
    if cap_add.iter().any(|cap| !seen.insert(cap.as_str())) {
        return Err(ValidationError::InvalidWorkload("duplicate requested capability"));
    }
    Ok(())
}

/// No arbitrary mount profile or entrypoint override. The fixed image's
/// checked OCI config declares UID 101, TCP 8080 and no image volumes.
/// Other profiles/images must be reviewed independently.
fn validate_runtime_profile(
    profile: crate::RuntimeProfile,image:&str,command:&[String],env:&std::collections::BTreeMap<String,String>,
    ports:&[PortMapping],storage_and_caps:(&[String],&[ContainerCapability]),
    identity:(Option<crate::IdentityPolicy>,Option<&str>),
)->Result<(),ValidationError>{
    let spec=profile.spec();
    let (volumes,cap_add)=storage_and_caps;
    if image!=spec.image || !command.iter().map(String::as_str).eq(spec.command.iter().copied()) || !env.is_empty()
        || !volumes.is_empty() || !cap_add.is_empty() || identity!=(spec.identity_policy,spec.user)
        || ports.len()>1 || ports.iter().any(|port|port.container_port!=spec.container_port || port.protocol!="tcp"
            || (profile==crate::RuntimeProfile::HttpEchoRemapV1 && port.host_port<1024)){
        return Err(ValidationError::InvalidWorkload("runtime profile requires its exact pinned image, identity and fixed argv, no overrides or volumes, and at most one approved TCP publication"));
    }
    Ok(())
}

/// Validate before planning or mutating any host resources. Unsupported
/// security-sensitive fields must never silently become no-ops.
pub fn validate_deploy_request(
    req: &DeployContainerRequest,
    cfg: &PlacementConfig,
    reserved_api_port: u16,
    guest_port: u16,
) -> Result<(), ValidationError> {
    validate_container_name(&req.name)?;
    validate_container_image(&req.image)?;
    if req.publication_scope.is_some() && (req.placement != PlacementMode::Isolated
        || req.runtime_profile.is_some() || req.ports.len()!=1 || req.ports[0].protocol!="tcp") {
        return Err(ValidationError::InvalidWorkload("guest-only publication requires explicit isolated standard workload and exactly one TCP mapping"));
    }
    validate_workload_identity(req.user.as_deref(), &req.cap_add)?;
    if let Some(profile)=req.runtime_profile {
        let spec=profile.spec();
        validate_runtime_profile(profile,&req.image,&req.command,&req.env,&req.ports,(&req.volumes,&req.cap_add),(req.identity_policy,req.user.as_deref()))?;
        if req.placement != PlacementMode::Isolated || req.stack.is_some()
            || req.memory_mib.unwrap_or(128) != spec.memory_mib || req.vcpus.unwrap_or(1) != spec.vcpus {
            return Err(ValidationError::InvalidWorkload("runtime profile requires a fresh dedicated isolated cell, 1 vCPU and 128 MiB"));
        }
    }

    if let Some(stack) = &req.stack { validate_cell_name(stack)?; }
    if let PlacementMode::Named(name) = &req.placement { validate_cell_name(name)?; }
    if req.privileged { return Err(ValidationError::InvalidWorkload("privileged execution requires a future explicit policy profile")); }
    if req.host_network { return Err(ValidationError::InvalidWorkload("host networking is not supported")); }
    if !req.devices.is_empty() { return Err(ValidationError::InvalidWorkload("device passthrough is not supported")); }
    crate::volumes::parse_volume_claims(&req.volumes)?;
    if !req.volumes.is_empty() && req.placement != PlacementMode::Isolated {
        return Err(ValidationError::InvalidWorkload("named volumes currently require explicit dedicated isolated placement"));
    }
    let risk = compute_risk_score(req).0;
    let memory = req.memory_mib.unwrap_or(128);
    if (req.sensitive || risk >= cfg.isolate_risk_threshold || memory >= cfg.isolate_memory_threshold_mib)
        && matches!(req.placement, PlacementMode::Shared | PlacementMode::Named(_)) {
        return Err(ValidationError::InvalidWorkload("required isolation cannot be overridden by shared or named placement"));
    }
    validate_guest_fields(req.memory_mib, req.vcpus, &req.env, &req.ports, reserved_api_port, guest_port)
}

/// New-admission-only restrictions. Do not retroactively invalidate an
/// exact registered legacy request or existing lifecycle management.
pub fn validate_new_placement(req:&DeployContainerRequest,cfg:&PlacementConfig)->Result<(),ValidationError>{
    if !req.cap_add.is_empty() && matches!(req.placement,PlacementMode::Shared|PlacementMode::Named(_)){
        return Err(ValidationError::InvalidWorkload("added capabilities require dedicated isolated placement"));
    }
    if matches!(req.placement,PlacementMode::Shared) && !crate::placement::colocation_eligible(req,cfg){
        return Err(ValidationError::InvalidWorkload("shared placement requires explicit nonzero numeric UID:GID and no capabilities, environment values, volumes or elevated risk"));
    }
    Ok(())
}
pub fn validate_selected_placement(req:&DeployContainerRequest,cfg:&PlacementConfig,kind:crate::CellKind)->Result<(),ValidationError>{
    if kind!=crate::CellKind::Isolated && !crate::placement::colocation_eligible(req,cfg){
        return Err(ValidationError::InvalidWorkload("co-location requires explicit nonzero numeric UID:GID and no capabilities, environment values, volumes or elevated risk"));
    }
    Ok(())
}

/// Positive numeric UID:GID is explicit non-root intent, not measured identity.
pub fn numeric_non_root(user: &str) -> bool {
    fn positive(part: &str) -> bool {
        !part.is_empty() && !part.starts_with('0') && part.bytes().all(|b| b.is_ascii_digit())
            && part.parse::<u32>().is_ok_and(|v| v > 0 && v < u32::MAX)
    }
    user.split_once(':').is_some_and(|(uid,gid)| positive(uid) && positive(gid))
}

fn validate_new_identity(
    policy: Option<crate::IdentityPolicy>,
    user: Option<&str>,
    profile: Option<crate::RuntimeProfile>,
) -> Result<bool, ValidationError> {
    use crate::IdentityPolicy::*;
    let invalid = || ValidationError::InvalidWorkload("new workload requires explicit nonzero numeric UID:GID, or acknowledged image/explicit USER compatibility");
    if let Some(profile)=profile {
        // Closed fixed identity for each reviewed profile; never infer or
        // override the pinned NGINX image USER.
        let spec=profile.spec();
        return if (policy,user)==(spec.identity_policy,spec.user){Ok(false)}else{Err(invalid())};
    }
    match (policy,user) {
        (None | Some(NonRootNumeric), Some(user)) if numeric_non_root(user) => Ok(false),
        (Some(ImageUserAcknowledged), None) => Ok(true),
        (Some(ExplicitUserAcknowledged), Some(_)) => Ok(true),
        _ => Err(invalid()),
    }
}

pub fn compatibility_identity(policy: Option<crate::IdentityPolicy>) -> bool {
    matches!(policy,Some(crate::IdentityPolicy::ImageUserAcknowledged|crate::IdentityPolicy::ExplicitUserAcknowledged))
}

fn validate_identity_capabilities(policy: Option<crate::IdentityPolicy>, caps: &[ContainerCapability]) -> Result<(), ValidationError> {
    if !compatibility_identity(policy) && caps.iter().any(|cap| matches!(cap,ContainerCapability::Setuid|ContainerCapability::Setgid)) {
        return Err(ValidationError::InvalidWorkload("SETUID or SETGID requires explicit USER compatibility acknowledgement and isolated placement"));
    }
    Ok(())
}

/// Apply only to new admission, never an exact legacy match or lifecycle operation.
pub fn validate_new_workload_identity(req: &DeployContainerRequest) -> Result<(), ValidationError> {
    validate_workload_identity(req.user.as_deref(), &req.cap_add)?;
    let compatibility=validate_new_identity(req.identity_policy,req.user.as_deref(),req.runtime_profile)?;
    validate_identity_capabilities(req.identity_policy,&req.cap_add)?;
    if compatibility && req.placement != PlacementMode::Isolated {
        return Err(ValidationError::InvalidWorkload("acknowledged USER compatibility requires explicit isolated placement"));
    }
    Ok(())
}

pub fn validate_new_guest_identity(req: &GuestRunRequest) -> Result<(), ValidationError> {
    validate_workload_identity(req.user.as_deref(), &req.cap_add)?;
    validate_new_identity(req.identity_policy,req.user.as_deref(),req.runtime_profile)?;
    validate_identity_capabilities(req.identity_policy,&req.cap_add)
}

/// Defense in depth: the guest independently validates the subset of the
/// same contract that it executes.
pub fn validate_guest_request(req: &GuestRunRequest, guest_port: u16) -> Result<(), ValidationError> {
    validate_container_name(&req.name)?;
    validate_container_image(&req.image)?;
    validate_workload_identity(req.user.as_deref(), &req.cap_add)?;
    if let Some(profile)=req.runtime_profile {
        let spec=profile.spec();
        validate_runtime_profile(profile,&req.image,&req.command,&req.env,&req.ports,(&req.volumes,&req.cap_add),(req.identity_policy,req.user.as_deref()))?;
        if req.memory_mib.unwrap_or(128) != spec.memory_mib || req.vcpus.unwrap_or(1) != spec.vcpus {
            return Err(ValidationError::InvalidWorkload("runtime profile requires 1 vCPU and 128 MiB"));
        }
    }

    if req.privileged { return Err(ValidationError::InvalidWorkload("privileged execution is not supported")); }
    crate::volumes::parse_volume_claims(&req.volumes)?;
    validate_guest_fields(req.memory_mib, req.vcpus, &req.env, &req.ports, DEFAULT_API_PORT, guest_port)
}

fn validate_guest_fields(
    memory_mib: Option<u64>,
    vcpus: Option<u32>,
    env: &std::collections::BTreeMap<String, String>,
    ports: &[PortMapping],
    reserved_api_port: u16,
    guest_port: u16,
) -> Result<(), ValidationError> {
    if !matches!(memory_mib.unwrap_or(128), 16..=1_048_576) {
        return Err(ValidationError::InvalidWorkload("memory_mib must be between 16 and 1048576"));
    }
    if !matches!(vcpus.unwrap_or(1), 1..=64) {
        return Err(ValidationError::InvalidWorkload("vcpus must be between 1 and 64"));
    }
    for (key, value) in env {
        validate_env_key(key)?;
        // Podman --env-file has a line-delimited KEY=VALUE format. Reject
        // unsupported embedded record delimiters before any host mutation;
        // never include the secret value in the error.
        if value.bytes().any(|b| matches!(b, b'\0' | b'\r' | b'\n')) {
            return Err(ValidationError::InvalidWorkload("environment values cannot contain NUL, CR or LF"));
        }
        // Keep well below Podman's line scanner limit, accounting for the key.
        if key.len() + 1 + value.len() > 32 * 1024 {
            return Err(ValidationError::InvalidWorkload("environment entry exceeds 32 KiB"));
        }
    }
    let mut host_ports = BTreeSet::new();
    for port in ports {
        validate_port_mapping(port, reserved_api_port)?;
        if port.host_port == guest_port || port.container_port == guest_port {
            return Err(ValidationError::InvalidWorkload("guest agent port is reserved"));
        }
        if !host_ports.insert((port.host_port, port.protocol.as_str())) {
            return Err(ValidationError::InvalidWorkload("duplicate port mapping"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_only_is_closed_isolated_standard_tcp_scope(){
        let mut r=workload();
        r.publication_scope=Some(crate::PublicationScope::GuestOnly);
        r.placement=PlacementMode::Isolated;
        r.ports=vec![PortMapping{host_port:18080,container_port:8080,protocol:"tcp".into()}];
        let cfg=PlacementConfig::default();
        assert!(validate_deploy_request(&r,&cfg,9443,9444).is_ok());
        r.placement=PlacementMode::Auto;assert!(validate_deploy_request(&r,&cfg,9443,9444).is_err());
        r.placement=PlacementMode::Isolated;r.ports[0].protocol="udp".into();
        assert!(validate_deploy_request(&r,&cfg,9443,9444).is_err());
        r.ports.clear();assert!(validate_deploy_request(&r,&cfg,9443,9444).is_err());
        assert!(serde_json::from_str::<DeployContainerRequest>(r#"{"name":"a","image":"alpine","publication_scope":"oops"}"#).is_err());
    }

    #[test]
    fn new_identity_policy_is_explicit_and_legacy_serialization_unchanged() {
        let old = workload();
        let original = serde_json::to_string(&old).unwrap();
        assert_eq!(original, r#"{"name":"example","image":"docker.io/library/alpine:latest","command":[],"env":{},"ports":[],"volumes":[],"stack":null,"placement":"auto","memory_mib":null,"vcpus":null,"privileged":false,"cap_add":[],"user":null,"host_network":false,"sensitive":false,"devices":[]}"#);
        assert!(validate_new_workload_identity(&old).is_err());
        for v in ["1:1","1000:1000","4294967294:4294967294"] {
            assert!(numeric_non_root(v));
            let mut r = old.clone(); r.user=Some(v.into()); assert!(validate_new_workload_identity(&r).is_ok());
        }
        for v in ["0:0","0:1","1:0","01:1","1:01","1000","root","1:4294967295","1:4294967296","1:1:1"] {
            assert!(!numeric_non_root(v),"{v}");
        }
        let mut r=old.clone();
        r.identity_policy=Some(crate::IdentityPolicy::ImageUserAcknowledged);
        assert!(validate_new_workload_identity(&r).is_err());
        r.placement=PlacementMode::Isolated;
        assert!(validate_new_workload_identity(&r).is_ok());
        assert_ne!(serde_json::to_string(&r).unwrap(),original);
        r.user=Some("root".into()); assert!(validate_new_workload_identity(&r).is_err());
        let mut strict=old.clone();strict.user=Some("101:101".into());strict.cap_add=vec![ContainerCapability::Setuid];
        assert!(validate_new_workload_identity(&strict).is_err());
        strict.identity_policy=Some(crate::IdentityPolicy::ExplicitUserAcknowledged);strict.placement=PlacementMode::Isolated;
        assert!(validate_new_workload_identity(&strict).is_ok());
        r.identity_policy=Some(crate::IdentityPolicy::ExplicitUserAcknowledged);
        assert!(validate_new_workload_identity(&r).is_ok());
        r.user=Some("bad
name".into()); assert!(validate_new_workload_identity(&r).is_err());
        r.user=None; assert!(validate_new_workload_identity(&r).is_err());
        let mut guest:GuestRunRequest=serde_json::from_str(r#"{"name":"fixture","image":"alpine"}"#).unwrap();
        assert!(validate_new_guest_identity(&guest).is_err());
        guest.identity_policy=Some(crate::IdentityPolicy::ImageUserAcknowledged); assert!(validate_new_guest_identity(&guest).is_ok());
        guest.identity_policy=Some(crate::IdentityPolicy::NonRootNumeric);guest.user=Some("0:1".into());assert!(validate_new_guest_identity(&guest).is_err());
        guest.user=Some("101:101".into());assert!(validate_new_guest_identity(&guest).is_ok());
    }

    #[test]
    fn bounded_container_identity_and_unique_explicit_caps() {
        for user in [None, Some("postgres"), Some("1000:1000"), Some("0:0"), Some("app-user:app_group"), Some("42")] {
            assert!(validate_workload_identity(user, &[]).is_ok());
        }
        let long = "x".repeat(65);
        for user in ["", "-root", "../etc", "user:", ":group", "a:b:c", "a\nb", "a b", "4294967295", "4294967296", &long] {
            assert!(validate_workload_identity(Some(user), &[]).is_err());
        }
        use ContainerCapability::*;
        assert!(validate_workload_identity(Some("1000:1000"), &[NetBindService, Chown]).is_ok());
        assert!(validate_workload_identity(None, &[NetBindService, NetBindService]).is_err());
    }

    fn workload() -> DeployContainerRequest {
        toml::from_str(r#"name = "example"
image = "docker.io/library/alpine:latest""#).unwrap()
    }

    #[test]
    fn typed_nginx_readonly_is_exact_and_legacy_serialization_unchanged() {
        let cfg = PlacementConfig::default();
        let base = serde_json::json!({"name":"fixture","image":crate::NGINX_READONLY_IMAGE,
            "runtime_profile":"nginx_readonly_v1","placement":"isolated","memory_mib":128,"vcpus":1,
            "ports":[{"host_port":18080,"container_port":8080}]});
        let req: DeployContainerRequest = serde_json::from_value(base.clone()).unwrap();
        assert!(validate_deploy_request(&req,&cfg,9443,9444).is_ok());
        let mut guest_json=base.clone();
        guest_json.as_object_mut().unwrap().remove("placement");
        let guest: GuestRunRequest = serde_json::from_value(guest_json.clone()).unwrap();
        assert!(validate_guest_request(&guest,9444).is_ok());
        for (field, value) in [
            ("image", serde_json::json!("docker.io/nginx/nginx-unprivileged:stable-alpine")),
            ("command", serde_json::json!(["sh"])), ("env", serde_json::json!({"A":"secret"})),
            ("volumes", serde_json::json!(["claim:/data"])), ("cap_add", serde_json::json!(["NET_BIND_SERVICE"])),
            ("user", serde_json::json!("0:0")), ("memory_mib", serde_json::json!(64)), ("vcpus", serde_json::json!(2)),
            ("ports", serde_json::json!([{"host_port":18080,"container_port":80}])),
            ("privileged", serde_json::json!(true))
        ] {
            let mut item=base.clone(); item[field]=value.clone();
            assert!(validate_deploy_request(&serde_json::from_value(item).unwrap(),&cfg,9443,9444).is_err(),"{field}");
            let mut item=guest_json.clone(); item[field]=value;
            assert!(validate_guest_request(&serde_json::from_value(item).unwrap(),9444).is_err(),"{field}");
        }
        for (field,value) in [("placement",serde_json::json!("auto")),("stack",serde_json::json!("fixture"))] {
            let mut item=base.clone();item[field]=value;
            assert!(validate_deploy_request(&serde_json::from_value(item).unwrap(),&cfg,9443,9444).is_err());
        }
        for value in ["arbitrary", "read_only", "legacy"] {
            let mut item=base.clone();item["runtime_profile"]=serde_json::json!(value);
            assert!(serde_json::from_value::<DeployContainerRequest>(item).is_err());
        }
        let old=workload();
        assert_eq!(old.runtime_profile,None);
        assert!(serde_json::to_value(&old).unwrap().get("runtime_profile").is_none());
        // Exact pre-profile request bytes (field ordering matters to SHA).
        assert_eq!(serde_json::to_string(&old).unwrap(),
            r#"{"name":"example","image":"docker.io/library/alpine:latest","command":[],"env":{},"ports":[],"volumes":[],"stack":null,"placement":"auto","memory_mib":null,"vcpus":null,"privileged":false,"cap_add":[],"user":null,"host_network":false,"sensitive":false,"devices":[]}"#);

        let mut typed=serde_json::to_value(&old).unwrap();
        typed["runtime_profile"]=serde_json::Value::Null;
        let null: DeployContainerRequest=serde_json::from_value(typed).unwrap();
        assert_eq!(serde_json::to_vec(&old).unwrap(),serde_json::to_vec(&null).unwrap());
    }

    #[test]
    fn remap_profile_and_evidence_are_closed(){
        let cfg=PlacementConfig::default();
        let base=serde_json::json!({"name":"remap-test","image":crate::HTTP_ECHO_REMAP_IMAGE,
            "runtime_profile":"http_echo_remap_v1","identity_policy":"remapped_root_acknowledged","user":"0:0",
            "placement":"isolated","vcpus":1,"memory_mib":128,
            "ports":[{"host_port":23007,"container_port":5678,"protocol":"tcp"}]});
        let req:DeployContainerRequest=serde_json::from_value(base.clone()).unwrap();
        assert!(validate_deploy_request(&req,&cfg,9443,9444).is_ok());
        assert!(validate_new_workload_identity(&req).is_ok());
        let mut generic=req.clone();generic.runtime_profile=None;
        assert!(validate_new_workload_identity(&generic).is_err());
        for (field,val) in [("identity_policy",serde_json::json!("explicit_user_acknowledged")),
            ("user",serde_json::json!("1000:1000")),("image",serde_json::json!(crate::WHOAMI_READONLY_IMAGE)),
            ("command",serde_json::json!(["sh"])),("env",serde_json::json!({"A":"B"})),
            ("cap_add",serde_json::json!(["NET_BIND_SERVICE"])),("volumes",serde_json::json!(["data:/tmp"])),
            ("ports",serde_json::json!([{"host_port":80,"container_port":5678}])),("placement",serde_json::json!("auto"))]{
            let mut item=base.clone();item[field]=val;
            assert!(validate_deploy_request(&serde_json::from_value(item).unwrap(),&cfg,9443,9444).is_err(),"{field}");
        }
        let proof=serde_json::json!({"profile":"http_echo_remap_v1","version":1,"container_id_sha256":"a".repeat(64),
            "manifest_digest":crate::HTTP_ECHO_REMAP_MANIFEST_DIGEST,"config_digest":crate::HTTP_ECHO_REMAP_CONFIG_DIGEST,
            "outer_uid_count":131072,"outer_gid_count":131072,"child_uid_base":65536,"child_gid_base":65536,
            "child_uid_count":65536,"child_gid_count":65536,"guest_uid":65536,"guest_gid":65536,
            "distinct_user_namespace":true,"zero_capabilities":true,"no_new_privileges":true,"seccomp_filter":true,"pids_limit":512});
        assert!(serde_json::from_value::<crate::RemapEvidence>(proof.clone()).unwrap().valid());
        for (field,val) in [("guest_uid",serde_json::json!(0)),("outer_gid_count",serde_json::json!(65536)),
            ("container_id_sha256",serde_json::json!("invalid")),("pids_limit",serde_json::json!(0)),
            ("seccomp_filter",serde_json::json!(false)),("manifest_digest",serde_json::json!("sha256:bad"))]{
            let mut bad=proof.clone();bad[field]=val;
            assert!(!serde_json::from_value::<crate::RemapEvidence>(bad).unwrap().valid(),"{field}");
        }
    }

    #[test]
    fn whoami_readonly_exact_profile_cross_pin_and_no_overrides(){
        let cfg=PlacementConfig::default();
        let base=serde_json::json!({"name":"whoami-test","image":crate::WHOAMI_READONLY_IMAGE,
            "runtime_profile":"whoami_readonly_v1","identity_policy":"non_root_numeric","user":"65534:65534",
            "command":["--port=8080"],"placement":"isolated","vcpus":1,"memory_mib":128,
            "ports":[{"host_port":23007,"container_port":8080}]});
        let request:DeployContainerRequest=serde_json::from_value(base.clone()).unwrap();
        assert!(validate_deploy_request(&request,&cfg,9443,9444).is_ok());
        assert!(validate_new_workload_identity(&request).is_ok());
        let mut guest=base.clone(); guest.as_object_mut().unwrap().remove("placement");
        let req:GuestRunRequest=serde_json::from_value(guest.clone()).unwrap();
        assert!(validate_guest_request(&req,9444).is_ok());
        assert!(validate_new_guest_identity(&req).is_ok());
        for (field,value) in [
            ("image",serde_json::json!(crate::NGINX_READONLY_IMAGE)),
            ("runtime_profile",serde_json::json!("nginx_readonly_v1")),
            ("identity_policy",serde_json::json!(null)),
            ("user",serde_json::json!("0:0")),
            ("command",serde_json::json!([])),
            ("command",serde_json::json!(["--port=8080","--name=bad"])),
            ("env",serde_json::json!({"SECRET":"x"})),
            ("cap_add",serde_json::json!(["NET_BIND_SERVICE"])),
            ("volumes",serde_json::json!(["data:/tmp"])),
            ("memory_mib",serde_json::json!(256)),
            ("ports",serde_json::json!([{"host_port":23007,"container_port":80}])),
        ] {
            let mut bad=base.clone();bad[field]=value.clone();
            assert!(validate_deploy_request(&serde_json::from_value(bad).unwrap(),&cfg,9443,9444).is_err(),"{field}");
            let mut bad=guest.clone();bad[field]=value;
            assert!(validate_guest_request(&serde_json::from_value(bad).unwrap(),9444).is_err(),"{field}");
        }
        let mut bad=base.clone();bad["placement"]="auto".into();
        assert!(validate_deploy_request(&serde_json::from_value(bad).unwrap(),&cfg,9443,9444).is_err());
        let pinned=crate::RuntimeProfile::WhoamiReadonlyV1.spec();
        assert_eq!(pinned.config_digest,crate::WHOAMI_READONLY_CONFIG_DIGEST);
        assert_eq!(serde_json::to_value(crate::RuntimeProfile::NginxReadonlyV1).unwrap(),"nginx_readonly_v1");
    }

    #[test]
    fn cyberchef_readonly_profile_exact_descriptor_and_negative_overrides(){
        let cfg=PlacementConfig::default();
        let base=serde_json::json!({"name":"chef","image":crate::CYBERCHEF_READONLY_IMAGE,
            "runtime_profile":"cyberchef_readonly_v1","identity_policy":"non_root_numeric","user":"101:101",
            "placement":"isolated","vcpus":1,"memory_mib":128,
            "ports":[{"host_port":23011,"container_port":8080,"protocol":"tcp"}]});
        let mut guest=base.clone();guest.as_object_mut().unwrap().remove("placement");
        let deploy:DeployContainerRequest=serde_json::from_value(base.clone()).unwrap();
        let run:GuestRunRequest=serde_json::from_value(guest.clone()).unwrap();
        assert!(validate_deploy_request(&deploy,&cfg,9443,9444).is_ok());
        assert!(validate_new_workload_identity(&deploy).is_ok());
        assert!(validate_guest_request(&run,9444).is_ok());
        assert!(validate_new_guest_identity(&run).is_ok());
        for (field,val) in [
            ("image",serde_json::json!(crate::WHOAMI_READONLY_IMAGE)),
            ("runtime_profile",serde_json::json!("nginx_readonly_v1")),
            ("identity_policy",serde_json::json!("image_user_acknowledged")),
            ("user",serde_json::json!(null)),
            ("user",serde_json::json!("101:0")),
            ("command",serde_json::json!(["nginx"])),
            ("env",serde_json::json!({"x":"y"})),
            ("cap_add",serde_json::json!(["NET_BIND_SERVICE"])),
            ("volumes",serde_json::json!(["data:/tmp"])),
            ("privileged",serde_json::json!(true)),
            ("memory_mib",serde_json::json!(256)),
            ("vcpus",serde_json::json!(2)),
            ("ports",serde_json::json!([{"host_port":23011,"container_port":80}])),
            ("ports",serde_json::json!([{"host_port":23011,"container_port":8080,"protocol":"udp"}])),
            ("ports",serde_json::json!([{"host_port":23011,"container_port":8080},{"host_port":23012,"container_port":8080}])),
        ] {
            let mut bad=base.clone();bad[field]=val.clone();
            assert!(validate_deploy_request(&serde_json::from_value(bad).unwrap(),&cfg,9443,9444).is_err(),"{field}");
            let mut bad=guest.clone();bad[field]=val;
            assert!(validate_guest_request(&serde_json::from_value(bad).unwrap(),9444).is_err(),"{field}");
        }
        for (field,val) in [("placement",serde_json::json!("auto")),("stack",serde_json::json!("stack")),("host_network",serde_json::json!(true)),("devices",serde_json::json!(["device"]))]{
            let mut bad=base.clone();bad[field]=val;
            assert!(validate_deploy_request(&serde_json::from_value(bad).unwrap(),&cfg,9443,9444).is_err(),"{field}");
        }
        let spec=crate::RuntimeProfile::CyberchefReadonlyV1.spec();
        assert_eq!(spec.config_digest,crate::CYBERCHEF_READONLY_CONFIG_DIGEST);
        assert!(spec.command.is_empty());
        assert_eq!(serde_json::to_value(crate::RuntimeProfile::CyberchefReadonlyV1).unwrap(),"cyberchef_readonly_v1");
    }

    #[test]
    fn rejects_unsupported_workload_fields_before_mutation() {
        let cfg = PlacementConfig::default();
        for field in ["privileged", "host_network", "devices", "volumes"] {
            let mut req = workload();
            match field {
                "privileged" => req.privileged = true,
                "host_network" => req.host_network = true,
                "devices" => req.devices.push("example".into()),
                "volumes" => req.volumes.push("example".into()),
                _ => unreachable!(),
            }
            assert!(validate_deploy_request(&req, &cfg, 9443, 9444).is_err(), "{field}");
        }
        let mut req = workload();
        req.memory_mib = Some(0);
        assert!(validate_deploy_request(&req, &cfg, 9443, 9444).is_err());
        req.memory_mib = Some(128);
        req.vcpus = Some(0);
        assert!(validate_deploy_request(&req, &cfg, 9443, 9444).is_err());
    }

    #[test]
    fn named_volumes_require_explicit_isolated_placement_and_guest_revalidates() {
        let cfg = PlacementConfig::default();
        let mut req = workload();
        req.volumes = vec!["data:/var/lib/postgresql/data".into()];
        for placement in [PlacementMode::Auto, PlacementMode::Shared, PlacementMode::Named("other".into())] {
            req.placement = placement;
            assert!(validate_deploy_request(&req, &cfg, 9443, 9444).is_err());
        }
        req.placement = PlacementMode::Isolated;
        assert!(validate_deploy_request(&req, &cfg, 9443, 9444).is_ok());
        let mut guest: GuestRunRequest = toml::from_str("name = \"example\"\nimage = \"alpine\"").unwrap();
        guest.volumes = req.volumes.clone();
        assert!(validate_guest_request(&guest, 9444).is_ok());
        guest.volumes = vec!["/tmp:/data".into()];
        assert!(validate_guest_request(&guest, 9444).is_err());
    }

    #[test]
    fn policy_precedes_explicit_colocation_and_validates_names() {
        let cfg = PlacementConfig::default();
        let mut req = workload();
        req.sensitive = true;
        for placement in [PlacementMode::Shared, PlacementMode::Named("cell".into())] {
            req.placement = placement;
            assert!(validate_deploy_request(&req, &cfg, 9443, 9444).is_err());
        }
        req.placement = PlacementMode::Isolated;
        assert!(validate_deploy_request(&req, &cfg, 9443, 9444).is_ok());
        req.sensitive = false;
        req.placement = PlacementMode::Named("../bad".into());
        assert!(validate_deploy_request(&req, &cfg, 9443, 9444).is_err());
        req.placement = PlacementMode::Auto;
        req.stack = Some("../bad".into());
        assert!(validate_deploy_request(&req, &cfg, 9443, 9444).is_err());
    }

    #[test]
    fn guest_and_host_reject_duplicate_and_control_ports() {
        let cfg = PlacementConfig::default();
        let mut req = workload();
        req.ports = vec![PortMapping { host_port: 8080, container_port: 9444, protocol: "tcp".into() }];
        assert!(validate_deploy_request(&req, &cfg, 9443, 9444).is_err());
        req.ports[0].container_port = 80;
        req.ports.push(req.ports[0].clone());
        assert!(validate_deploy_request(&req, &cfg, 9443, 9444).is_err());
        let mut guest: GuestRunRequest = toml::from_str(r#"name = "example"
image = "alpine""#).unwrap();
        guest.ports = req.ports;
        assert!(validate_guest_request(&guest, 9444).is_err());
        guest.ports.clear();
        guest.privileged = true;
        assert!(validate_guest_request(&guest, 9444).is_err());
        guest.privileged = false;
        assert!(validate_guest_request(&guest, 9444).is_ok());
    }

    #[test]
    fn rejects_unrepresentable_environment_values_at_host_and_guest() {
        let cfg = PlacementConfig::default();
        let mut req = workload();
        let mut guest: GuestRunRequest = toml::from_str("name = \"example\"\nimage = \"alpine\"").unwrap();
        for value in ["secret\nINJECT=true".to_string(), "secret\r".into(), "secret\0".into(), "s".repeat(32 * 1024)] {
            req.env.insert("SECRET".into(), value.clone());
            guest.env.insert("SECRET".into(), value.clone());
            let host = validate_deploy_request(&req, &cfg, 9443, 9444).unwrap_err().to_string();
            let inner = validate_guest_request(&guest, 9444).unwrap_err().to_string();
            assert_eq!(host, inner);
            assert!(!host.contains(&value));
        }
        for value in ["", "  value=with=equals  ", "#not-a-comment", "ü字"] {
            req.env.insert("SECRET".into(), value.into());
            guest.env.insert("SECRET".into(), value.into());
            assert!(validate_deploy_request(&req, &cfg, 9443, 9444).is_ok());
            assert!(validate_guest_request(&guest, 9444).is_ok());
        }
    }

    #[test]
    fn rejects_traversal_and_shell_chars() {
        assert!(validate_cell_name("../etc").is_err());
        assert!(validate_cell_name("cell;id").is_err());
        assert!(validate_cell_name("-flag").is_err());
        assert!(validate_cell_name("shared-1").is_ok());

        assert!(validate_container_image("--privileged").is_err());
        assert!(validate_container_image("nginx:alpine;rm -rf /").is_err());
        assert!(validate_container_image("docker.io/library/nginx:alpine").is_ok());

        assert!(validate_env_key("GOOD_KEY_1").is_ok());
        assert!(validate_env_key("BAD-KEY").is_err());

        let reserved = PortMapping {
            host_port: DEFAULT_API_PORT,
            container_port: 80,
            protocol: "tcp".to_string(),
        };
        assert!(validate_port_mapping(&reserved, DEFAULT_API_PORT).is_err());
    }
}

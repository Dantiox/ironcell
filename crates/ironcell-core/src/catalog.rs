// SPDX-License-Identifier: AGPL-3.0-only
//! Fixed, tested stateful preset; callers can only select a name and optional host port.
use crate::{DeployContainerRequest, PlacementMode, PortMapping};
use crate::validate::{ValidationError, validate_container_name, validate_port_mapping};
use serde::{Deserialize, Serialize};

pub const KUMA_IMAGE: &str = "docker.io/louislam/uptime-kuma:2.5.13-slim-rootless@sha256:095cd15bbd8cb5dee65bdfa52456eabbe0e6b8985341250d6632769b08ba30b2";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KumaCatalogRequest {
    pub name: String,
    #[serde(default)]
    pub host_port: Option<u16>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KumaCatalogApply {
    pub name: String,
    #[serde(default)]
    pub host_port: Option<u16>,
    pub plan_digest: String,
}

impl KumaCatalogRequest {
    pub fn workload(&self) -> Result<DeployContainerRequest, ValidationError> {
        validate_container_name(&self.name)?;
        let ports = if let Some(host_port) = self.host_port {
            let port = PortMapping { host_port, container_port: 3001, protocol: "tcp".into() };
            validate_port_mapping(&port, crate::DEFAULT_API_PORT)?;
            vec![port]
        } else { vec![] };
        Ok(DeployContainerRequest { publication_scope:None,
            identity_policy: None,
            runtime_profile: None,
            name: self.name.clone(), image: KUMA_IMAGE.into(), placement: PlacementMode::Isolated,
            memory_mib: Some(1024), vcpus: Some(1), user: Some("1000:1000".into()),
            sensitive: true, volumes: vec!["data:/app/data".into()], ports,
            command: vec![], env: Default::default(), stack: None, privileged: false,
            cap_add: vec![], host_network: false, devices: vec![],
        })
    }
}

/// Advanced private first-install preset. An acknowledgement attests that
/// the administrator already has separately authorized access to the trusted
/// host; neither the catalog nor this request establishes a setup transport.
pub const MEMOS_IMAGE: &str = "docker.io/neosmemo/memos@sha256:5466b9cc0b652b7f93bba3a3e5f4d77fd8552420c6e98ea07508a04d4bcef86a";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemosCatalogRequest {
    pub name: String,
    pub trusted_host_access_acknowledged: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemosCatalogApply {
    pub name: String,
    pub trusted_host_access_acknowledged: bool,
    pub plan_digest: String,
}

impl MemosCatalogRequest {
    pub fn workload(&self) -> Result<DeployContainerRequest, ValidationError> {
        validate_container_name(&self.name)?;
        if !self.trusted_host_access_acknowledged {
            return Err(ValidationError::InvalidWorkload("Memos requires existing authorized trusted-host access acknowledgement"));
        }
        Ok(DeployContainerRequest {
            publication_scope: Some(crate::PublicationScope::GuestOnly),
            identity_policy: Some(crate::IdentityPolicy::NonRootNumeric),
            runtime_profile: None,
            name: self.name.clone(), image: MEMOS_IMAGE.into(), placement: PlacementMode::Isolated,
            memory_mib: Some(512), vcpus: Some(1), user: Some("10001:10001".into()),
            sensitive: true, volumes: vec!["data:/var/opt/memos".into()],
            ports: vec![PortMapping { host_port: 5230, container_port: 5230, protocol: "tcp".into() }],
            command: ["--data=/var/opt/memos", "--driver=sqlite", "--port=5230",
                "--trusted-proxies=none", "--config-apply=off"].map(String::from).to_vec(),
            env: Default::default(), stack: None, privileged: false, cap_add: vec![],
            host_network: false, devices: vec![],
        })
    }
}

/// Fixed private first-user setup. Never exposes a host port or creates
/// accounts. Registration is initially enabled on the private guest only.
pub const VIKUNJA_IMAGE: &str = "ghcr.io/go-vikunja/vikunja@sha256:9b267e4fa1c8545c95cdd1431168b6eaff8e5227298e4a6d3213b29808136f70";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VikunjaCatalogRequest {
    pub name: String,
    pub trusted_host_access_acknowledged: bool,
    pub private_registration_setup_acknowledged: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VikunjaCatalogApply {
    pub name: String,
    pub trusted_host_access_acknowledged: bool,
    pub private_registration_setup_acknowledged: bool,
    pub plan_digest: String,
}

impl VikunjaCatalogRequest {
    pub fn workload(&self) -> Result<DeployContainerRequest, ValidationError> {
        validate_container_name(&self.name)?;
        if !self.trusted_host_access_acknowledged || !self.private_registration_setup_acknowledged {
            return Err(ValidationError::InvalidWorkload("Vikunja requires trusted-host access and private registration acknowledgements"));
        }
        Ok(DeployContainerRequest {
            publication_scope: Some(crate::PublicationScope::GuestOnly),
            identity_policy: Some(crate::IdentityPolicy::NonRootNumeric),
            runtime_profile: None,
            name: self.name.clone(), image: VIKUNJA_IMAGE.into(), placement: PlacementMode::Isolated,
            memory_mib: Some(512), vcpus: Some(1), user: Some("1000:1000".into()),
            sensitive: true, volumes: vec!["db:/db".into(), "files:/app/vikunja/files".into()],
            ports: vec![PortMapping { host_port: 3456, container_port: 3456, protocol: "tcp".into() }],
            command: vec![],
            env: [
                ("VIKUNJA_SERVICE_PUBLICURL", "http://127.0.0.1:3456/"),
                ("VIKUNJA_SERVICE_ENABLEREGISTRATION", "true"),
                ("VIKUNJA_DATABASE_TYPE", "sqlite"),
                ("VIKUNJA_DATABASE_PATH", "/db/vikunja.db"),
                ("VIKUNJA_FILES_BASEPATH", "/app/vikunja/files"),
                ("VIKUNJA_FILES_TYPE", "local"),
                ("VIKUNJA_SERVICE_ENABLELINKSHARING", "false"),
                ("VIKUNJA_SERVICE_ENABLECALDAV", "false"),
                ("VIKUNJA_SERVICE_ENABLEPUBLICTEAMS", "false"),
                ("VIKUNJA_MAILER_ENABLED", "false"),
            ].into_iter().map(|(key,value)| (key.into(),value.into())).collect(),
            stack: None, privileged: false, cap_add: vec![], host_network: false, devices: vec![],
        })
    }
}

/// A public registry receipt is evidence of reported metadata, not trusted
/// image authenticity. The opaque ticket is verified by the node, never
/// interpreted by a client or included in a workload request.
#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicUserMode {
    #[default]
    NonRootDefault,
    ImageUserAcknowledged,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PublicPortProtocol { Tcp }

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicCatalogPort {
    pub host_port: u16,
    pub container_port: u16,
    pub protocol: PublicPortProtocol,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicCatalogRequest {
    pub repository: String,
    pub tag: String,
    pub manifest_digest: String,
    pub resolution_ticket: String,
    pub name: String,
    #[serde(default)]
    pub user_mode: PublicUserMode,
    #[serde(default)]
    pub port: Option<PublicCatalogPort>,
    #[serde(default)]
    pub publish_acknowledged: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PublicCatalogApply {
    pub repository: String,
    pub tag: String,
    pub manifest_digest: String,
    pub resolution_ticket: String,
    pub name: String,
    #[serde(default)]
    pub user_mode: PublicUserMode,
    #[serde(default)]
    pub port: Option<PublicCatalogPort>,
    #[serde(default)]
    pub publish_acknowledged: bool,
    pub plan_digest: String,
}

impl PublicCatalogApply {
    pub fn into_request(self) -> (PublicCatalogRequest, String) {
        (PublicCatalogRequest {
            repository: self.repository, tag: self.tag, manifest_digest: self.manifest_digest,
            resolution_ticket: self.resolution_ticket, name: self.name, user_mode: self.user_mode,
            port: self.port, publish_acknowledged: self.publish_acknowledged,
        }, self.plan_digest)
    }
}

impl PublicCatalogRequest {
    pub fn workload(&self) -> Result<DeployContainerRequest, ValidationError> {
        fn segment(value: &str, max: usize) -> bool {
            if value.is_empty() || value.len() > max { return false; }
            let mut previous_alnum = false;
            for b in value.bytes() {
                let alnum = b.is_ascii_lowercase() || b.is_ascii_digit();
                if !alnum && !(previous_alnum && matches!(b, b'.' | b'_' | b'-')) { return false; }
                previous_alnum = alnum;
            }
            previous_alnum
        }
        let repo_valid = self.repository.split_once('/').is_some_and(|(namespace, repo)| segment(namespace, 64) && segment(repo, 128));
        let tag_valid = (1..=128).contains(&self.tag.len())
            && self.tag.as_bytes().first().is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            && self.tag.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        let digest_valid = self.manifest_digest.strip_prefix("sha256:").is_some_and(|hex| hex.len() == 64 &&
            hex.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')));
        if !repo_valid || !tag_valid || !digest_valid {
            return Err(ValidationError::InvalidWorkload("invalid canonical public image descriptor"));
        }
        validate_container_name(&self.name)?;
        if self.publish_acknowledged != self.port.is_some() {
            return Err(ValidationError::InvalidWorkload("public catalog port requires explicit publication acknowledgement"));
        }
        let ports = if let Some(port) = &self.port {
            let port = PortMapping { host_port: port.host_port, container_port: port.container_port, protocol: "tcp".into() };
            validate_port_mapping(&port, crate::DEFAULT_API_PORT)?;
            vec![port]
        } else { vec![] };
        Ok(DeployContainerRequest { publication_scope:None,
            identity_policy: match self.user_mode {
                PublicUserMode::NonRootDefault => None,
                PublicUserMode::ImageUserAcknowledged => Some(crate::IdentityPolicy::ImageUserAcknowledged),
            },
            runtime_profile: None,
            name: self.name.clone(), image: format!("docker.io/{}@{}", self.repository, self.manifest_digest),
            command: vec![], env: Default::default(), ports, volumes: vec![], stack: None,
            placement: PlacementMode::Isolated, memory_mib: Some(512), vcpus: Some(1), privileged: false,
            cap_add: vec![], user: match self.user_mode {
                PublicUserMode::NonRootDefault => Some("1000:1000".into()),
                PublicUserMode::ImageUserAcknowledged => None,
            }, host_network: false, sensitive: true, devices: vec![],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn public_catalog_is_fixed_minimal_fresh_workload_descriptor() {
        let request = PublicCatalogRequest {
            repository: "library/busybox".into(), tag: "1.36.1".into(),
            manifest_digest: format!("sha256:{}", "a".repeat(64)), resolution_ticket: "opaque".into(),
            name: "test".into(), user_mode: PublicUserMode::NonRootDefault, port: None, publish_acknowledged: false,
        };
        let body = request.workload().unwrap();
        assert_eq!(body.image, format!("docker.io/library/busybox@sha256:{}", "a".repeat(64)));
        assert_eq!(body.user.as_deref(), Some("1000:1000"));
        assert!(body.sensitive && !body.privileged && !body.host_network && body.ports.is_empty());
        assert_eq!(body.vcpus, Some(1));
        assert_eq!(body.memory_mib, Some(512));
        assert!(body.command.is_empty() && body.env.is_empty() && body.cap_add.is_empty() && body.devices.is_empty() && body.volumes.is_empty());
        assert!(matches!(body.placement, PlacementMode::Isolated));
        let mut changed = request.clone();
        changed.user_mode = PublicUserMode::ImageUserAcknowledged;
        assert!(changed.workload().unwrap().user.is_none());
        changed.port = Some(PublicCatalogPort {host_port: 18080, container_port: 8080, protocol: PublicPortProtocol::Tcp});
        assert!(changed.workload().is_err());
        changed.publish_acknowledged = true;
        assert_eq!(changed.workload().unwrap().ports[0].container_port, 8080);
        for bad in ["quay.io/library/busybox", "library/../busybox", "library/busybox:latest", "Library/busybox", "library/busybox@sha256:abc"] {
            let mut changed = request.clone();
            changed.repository = bad.into();
            assert!(changed.workload().is_err());
        }
        let mut changed = request;
        changed.manifest_digest = "sha256:short".into();
        assert!(changed.workload().is_err());
    }

    #[test]
    fn vikunja_catalog_exact_fixture_descriptor_and_acknowledgements() {
        let request: VikunjaCatalogRequest = serde_json::from_str(r#"{"name":"vikunja-test","trusted_host_access_acknowledged":true,"private_registration_setup_acknowledged":true}"#).unwrap();
        let body = request.workload().unwrap();
        assert_eq!(serde_json::to_value(&body).unwrap(), serde_json::json!({
            "name":"vikunja-test","image":VIKUNJA_IMAGE,"publication_scope":"guest_only",
            "identity_policy":"non_root_numeric","placement":"isolated","sensitive":true,
            "user":"1000:1000","memory_mib":512,"vcpus":1,
            "volumes":["db:/db","files:/app/vikunja/files"],
            "ports":[{"host_port":3456,"container_port":3456,"protocol":"tcp"}],"command":[],
            "env":{"VIKUNJA_SERVICE_PUBLICURL":"http://127.0.0.1:3456/","VIKUNJA_SERVICE_ENABLEREGISTRATION":"true",
                "VIKUNJA_DATABASE_TYPE":"sqlite","VIKUNJA_DATABASE_PATH":"/db/vikunja.db",
                "VIKUNJA_FILES_BASEPATH":"/app/vikunja/files","VIKUNJA_FILES_TYPE":"local",
                "VIKUNJA_SERVICE_ENABLELINKSHARING":"false","VIKUNJA_SERVICE_ENABLECALDAV":"false",
                "VIKUNJA_SERVICE_ENABLEPUBLICTEAMS":"false","VIKUNJA_MAILER_ENABLED":"false"},
            "stack":null,"privileged":false,"cap_add":[],"host_network":false,"devices":[]
        }));
        assert!(crate::validate::validate_deploy_request(&body, &crate::config::PlacementConfig::default(),9443,9444).is_ok());
        assert!(crate::validate::validate_new_workload_identity(&body).is_ok());
        for (trusted,registration) in [(false,true),(true,false),(false,false)] {
            assert!(VikunjaCatalogRequest{name:request.name.clone(),trusted_host_access_acknowledged:trusted,private_registration_setup_acknowledged:registration}.workload().is_err());
        }
        for bad in [
            r#"{"name":"vikunja-test","trusted_host_access_acknowledged":true}"#,
            r#"{"name":"vikunja-test","trusted_host_access_acknowledged":true,"private_registration_setup_acknowledged":"true"}"#,
            r#"{"name":"vikunja-test","trusted_host_access_acknowledged":true,"private_registration_setup_acknowledged":true,"private_registration_setup_acknowledged":false}"#,
            r#"{"name":"vikunja-test","trusted_host_access_acknowledged":true,"private_registration_setup_acknowledged":true,"host_port":3456}"#,
        ] {
            assert!(serde_json::from_str::<VikunjaCatalogRequest>(bad).is_err());
        }
    }

    #[test]
    fn memos_catalog_exact_private_nonroot_payload_and_required_acknowledgement() {
        let request: MemosCatalogRequest = serde_json::from_str(r#"{"name":"memos-test","trusted_host_access_acknowledged":true}"#).unwrap();
        let body = request.workload().unwrap();
        assert_eq!(serde_json::to_value(&body).unwrap(), serde_json::json!({
            "name":"memos-test","image":MEMOS_IMAGE,"publication_scope":"guest_only",
            "identity_policy":"non_root_numeric","placement":"isolated","sensitive":true,
            "user":"10001:10001","memory_mib":512,"vcpus":1,
            "volumes":["data:/var/opt/memos"],
            "ports":[{"host_port":5230,"container_port":5230,"protocol":"tcp"}],
            "command":["--data=/var/opt/memos","--driver=sqlite","--port=5230","--trusted-proxies=none","--config-apply=off"],
            "env":{},"stack":null,"privileged":false,"cap_add":[],"host_network":false,"devices":[]
        }));
        assert!(crate::validate::validate_deploy_request(&body, &crate::config::PlacementConfig::default(),9443,9444).is_ok());
        assert!(crate::validate::validate_new_workload_identity(&body).is_ok());
        assert!((MemosCatalogRequest { name: request.name.clone(), trusted_host_access_acknowledged:false }).workload().is_err());
        for body in [
            r#"{"name":"memos-test"}"#,
            r#"{"name":"memos-test","trusted_host_access_acknowledged":"true"}"#,
            r#"{"name":"memos-test","trusted_host_access_acknowledged":true,"host_port":1234}"#,
            r#"{"name":"memos-test","trusted_host_access_acknowledged":true,"publication_scope":null}"#,
            r#"{"name":"memos-test","trusted_host_access_acknowledged":true,"trusted_host_access_acknowledged":false}"#,
        ] {
            assert!(serde_json::from_str::<MemosCatalogRequest>(body).is_err());
        }
    }

    #[test]
    fn exact_preset_and_explicit_publication() {
        let request = KumaCatalogRequest { name: "uptime-kuma".into(), host_port: None };
        let body = request.workload().unwrap();
        assert_eq!(body.image, KUMA_IMAGE);
        assert_eq!(body.user.as_deref(), Some("1000:1000"));
        assert_eq!(body.volumes, ["data:/app/data"]);
        assert!(body.sensitive && !body.privileged && !body.host_network && body.ports.is_empty());
        assert_eq!(body.vcpus, Some(1));
        assert_eq!(body.memory_mib, Some(1024));
        assert!(body.command.is_empty() && body.env.is_empty() && body.cap_add.is_empty() && body.devices.is_empty());
        assert!(matches!(body.placement, PlacementMode::Isolated));
        let published = KumaCatalogRequest { name: request.name.clone(), host_port: Some(23001) }.workload().unwrap();
        assert_eq!(published.ports[0].host_port, 23001);
        assert_eq!(published.ports[0].container_port, 3001);
        assert_eq!(published.ports[0].protocol, "tcp");
        assert!(KumaCatalogRequest { name: request.name, host_port: Some(0) }.workload().is_err());
    }
}

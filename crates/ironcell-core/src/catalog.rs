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
        Ok(DeployContainerRequest {
            name: self.name.clone(), image: KUMA_IMAGE.into(), placement: PlacementMode::Isolated,
            memory_mib: Some(1024), vcpus: Some(1), user: Some("1000:1000".into()),
            sensitive: true, volumes: vec!["data:/app/data".into()], ports,
            command: vec![], env: Default::default(), stack: None, privileged: false,
            cap_add: vec![], host_network: false, devices: vec![],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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

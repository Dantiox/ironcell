// SPDX-License-Identifier: AGPL-3.0-only
//! Offline stack preflight. It does not acquire credentials or contact a daemon.
use anyhow::{bail, Context, Result};
use ironcell_core::{
    placement::compute_risk_score, validate::validate_deploy_request, BatchDeployRequest,
    Config, PlacementMode, DEFAULT_API_PORT,
};
use serde_json::{json, Value};
use std::{collections::BTreeSet, path::Path};

const CONTAINER_KEYS: &[&str] = &[
    "name", "image", "command", "env", "ports", "volumes", "stack", "placement",
    "memory_mib", "vcpus", "privileged", "cap_add", "user", "host_network", "sensitive",
    "devices",
];

/// Strict structure validation prevents typos in security-sensitive fields from
/// being silently ignored by serde. Keep diagnostics free of manifest values.
pub fn parse(content: &str) -> Result<BatchDeployRequest> {
    let value: toml::Value = toml::from_str(content).map_err(|e: toml::de::Error| {
        let offset = e.span().map(|s| s.start).unwrap_or(0);
        let line = 1 + content.as_bytes()[..offset.min(content.len())]
            .iter().filter(|&&b| b == b'\n').count();
        anyhow::anyhow!("invalid stack TOML near line {line}")
    })?;
    let table = value.as_table().context("stack must be a TOML table")?;
    if table.keys().any(|k| k != "containers") {
        bail!("unknown top-level stack field");
    }
    let entries = table.get("containers").and_then(toml::Value::as_array)
        .context("stack requires a [[containers]] list")?;
    if entries.is_empty() {
        bail!("stack must contain at least one container");
    }
    for (i, entry) in entries.iter().enumerate() {
        let fields = entry.as_table().with_context(|| format!("entry {} must be a table", i + 1))?;
        if fields.keys().any(|k| !CONTAINER_KEYS.contains(&k.as_str())) {
            bail!("entry {} contains an unknown container field", i + 1);
        }
        if let Some(ports) = fields.get("ports") {
            let ports = ports.as_array().with_context(|| format!("entry {} ports must be a list", i + 1))?;
            for port in ports {
                let port = port.as_table().with_context(|| format!("entry {} port must be a table", i + 1))?;
                if port.keys().any(|k| !["host_port", "container_port", "protocol"].contains(&k.as_str())) {
                    bail!("entry {} contains an unknown port field", i + 1);
                }
            }
        }
    }
    let request: BatchDeployRequest = value.try_into().map_err(|_| {
        anyhow::anyhow!("stack contains missing fields or invalid field types; manifest values omitted")
    })?;
    // Duplicates are unambiguous irrespective of node policy and inventory.
    let mut names = BTreeSet::new();
    let mut ports = BTreeSet::new();
    for (i, entry) in request.containers.iter().enumerate() {
        if !names.insert(&entry.name) {
            bail!("entry {} repeats a container name", i + 1);
        }
        for port in &entry.ports {
            if !ports.insert((port.host_port, &port.protocol)) {
                bail!("entry {} repeats a published host port/protocol", i + 1);
            }
        }
    }
    Ok(request)
}

pub fn read(path: &Path) -> Result<BatchDeployRequest> {
    let content = std::fs::read_to_string(path).context("could not read stack file")?;
    parse(&content)
}

/// This is a static preview, not a reservation or live placement guarantee.
pub fn preflight(request: &BatchDeployRequest, config: &Config, policy: &str) -> Result<Value> {
    let api_port = config.api.tcp_addr.rsplit(':').next()
        .and_then(|p| p.parse::<u16>().ok()).unwrap_or(DEFAULT_API_PORT);
    let mut entries = Vec::new();
    for (i, entry) in request.containers.iter().enumerate() {
        validate_deploy_request(entry, &config.placement, api_port, config.runtime.guest_agent_port)
            .map_err(|e| {
                use ironcell_core::validate::ValidationError::*;
                let reason = match e {
                    InvalidName(_) => "invalid identifier".to_owned(),
                    InvalidImage(_) => "invalid image reference".to_owned(),
                    InvalidEnvKey(_) => "invalid environment key".to_owned(),
                    InvalidPort(_) => "invalid or reserved port mapping".to_owned(),
                    InvalidWorkload(reason) => reason.to_owned(),
                };
                anyhow::anyhow!("entry {}: {reason}", i + 1)
            })?;
        let (risk_score, factors) = compute_risk_score(entry);
        let memory = entry.memory_mib.unwrap_or(128);
        let isolated = entry.sensitive || risk_score >= config.placement.isolate_risk_threshold ||
            memory >= config.placement.isolate_memory_threshold_mib ||
            matches!(entry.placement, PlacementMode::Isolated);
        entries.push(json!({
            "name": entry.name,
            "requested_placement": entry.placement.to_string(),
            "isolation_required_or_requested": isolated,
            "risk_score": risk_score,
            "risk_factors": factors,
            "memory_mib": memory,
            "vcpus": entry.vcpus.unwrap_or(1),
            "published_ports": entry.ports,
        }));
    }
    Ok(json!({
        "valid": true,
        "mode": "offline_preflight",
        "policy": policy,
        "live_inventory_checked": false,
        "note": "No deployment or reservation performed; live admission, capacity and conflicts are checked by the daemon.",
        "containers": entries,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_unknown_fields_and_duplicate_resources() {
        for input in [
            "[[containers]]\nname='one'\nimage='alpine'\npriviledged=true",
            "[[containers]]\nname='one'\nimage='alpine'\n[[containers]]\nname='one'\nimage='alpine'",
            "[[containers]]\nname='one'\nimage='alpine'\nports=[{host_port=8080,container_port=80}]\n[[containers]]\nname='two'\nimage='alpine'\nports=[{host_port=8080,container_port=81}]",
            "[[containers]]\nname='one'\nimage='alpine'\nports=[{host_port=8080,container_port=80,protcol='udp'}]",
        ] {
            assert!(parse(input).is_err());
        }
    }
    #[test]
    fn offline_plan_redacts_env_and_command_values() {
        let request = parse("[[containers]]\nname='db'\nimage='postgres'\nsensitive=true\ncommand=['private-command']\n[containers.env]\nPASSWORD='private-secret'").unwrap();
        let result = preflight(&request, &Config::default(), "defaults").unwrap();
        assert_eq!(result["containers"][0]["isolation_required_or_requested"], true);
        let output = result.to_string();
        assert!(!output.contains("private-secret"));
        assert!(!output.contains("private-command"));
        assert!(!output.contains("PASSWORD"));
        assert_eq!(result["live_inventory_checked"], false);
    }
    #[test]
    fn unsafe_and_invalid_requests_are_rejected_without_values() {
        let request = parse("[[containers]]\nname='db'\nimage='postgres'\nprivileged=true").unwrap();
        assert!(preflight(&request, &Config::default(), "defaults").is_err());
        let error = parse("[[containers]]\nname='one'\nimage='alpine'\nprivileged='secret-value'").unwrap_err();
        assert!(!error.to_string().contains("secret-value"));
    }
}

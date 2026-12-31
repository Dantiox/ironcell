// SPDX-License-Identifier: AGPL-3.0-only
//! Offline stack preflight. It does not acquire credentials or contact a daemon.
use anyhow::{bail, Context, Result};
use ironcell_core::{
    placement::compute_risk_score, validate::validate_deploy_request, BatchDeployRequest,
    Config, PlacementMode, DEFAULT_API_PORT,
};
use serde_json::{json, Value};
use std::{collections::BTreeSet, io::Read, os::unix::fs::OpenOptionsExt, path::Path};

const CONTAINER_KEYS: &[&str] = &[
    "name", "image", "command", "env", "ports", "volumes", "stack", "placement", "publication_scope",
    "memory_mib", "vcpus", "privileged", "cap_add", "user", "host_network", "sensitive",
    "devices", "identity_policy",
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
            if entry.publication_scope.is_none() && !ports.insert((port.host_port, &port.protocol)) {
                bail!("entry {} repeats a published host port/protocol", i + 1);
            }
        }
    }
    Ok(request)
}

pub fn read(path: &Path) -> Result<BatchDeployRequest> {
    const LIMIT: u64 = 2 * 1024 * 1024;
    let file = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK)
        .open(path).map_err(|_| anyhow::anyhow!("could not read stack file"))?;
    let metadata = file.metadata().map_err(|_| anyhow::anyhow!("could not inspect stack file"))?;
    anyhow::ensure!(metadata.is_file() && metadata.len() <= LIMIT, "stack file must be regular and at most 2 MiB");
    let mut content = String::new();
    file.take(LIMIT + 1).read_to_string(&mut content).map_err(|_| anyhow::anyhow!("could not read UTF-8 stack file"))?;
    anyhow::ensure!(content.len() as u64 <= LIMIT, "stack file exceeds 2 MiB");
    parse(&content)
}

pub fn valid_plan_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

/// Never print server-provided error text or manifest values.
pub fn checked_apply_error(error: anyhow::Error) -> anyhow::Error {
    let code = error.downcast_ref::<ironcell_client::ApiHttpError>().map(|e| e.status);
    match code {
        Some(409) => anyhow::anyhow!("checked plan is stale or not applicable; no entry attempted; obtain a fresh plan"),
        Some(400 | 413 | 422) => anyhow::anyhow!("checked apply request rejected; no entry attempted"),
        Some(401 | 403) => anyhow::anyhow!("checked apply not authorized; no entry attempted"),
        Some(404 | 405) => anyhow::anyhow!("daemon does not support checked apply; no unguarded fallback attempted"),
        // A 5xx or transport/parse error could follow effects. Do not retry.
        _ => anyhow::anyhow!("checked apply outcome unknown; inspect inventory and obtain a fresh plan before retrying"),
    }
}

pub fn validate_apply_report(
    request: &ironcell_core::stack_plan::CheckedStackApplyRequest,
    report: &ironcell_core::stack_plan::CheckedStackApply,
) -> Result<()> {
    use ironcell_core::stack_plan::ApplyAction;
    let invalid = || anyhow::anyhow!("checked apply response invalid; outcome unknown; inspect inventory and obtain a fresh plan");
    if report.mode != "checked_registered_apply" || report.live_guest_checked || report.entries.len() != request.containers.len() {
        return Err(invalid());
    }
    let valid_slug = |s: &str| ironcell_core::validate_cell_name(s).is_ok();
    let mut halted = false;
    for (index, (entry, expected)) in report.entries.iter().zip(&request.containers).enumerate() {
        if entry.entry != index + 1 || entry.name != expected.name || !valid_slug(&entry.name)
            || entry.registered_cell.as_deref().is_some_and(|s| !valid_slug(s))
            || entry.pending_cell.as_deref().is_some_and(|s| !valid_slug(s))
            || entry.registered_state.as_deref().is_some_and(|s| !matches!(s, "running" | "stopped" | "configured" | "exited" | "created" | "degraded" | "unknown"))
            || halted != (entry.action == ApplyAction::Skipped)
        {
            return Err(invalid());
        }
        let valid = match entry.action {
            ApplyAction::Created => entry.reason == "registered_deployment_created" && entry.registered_cell.is_some()
                && entry.registered_state.as_deref() == Some("running") && entry.pending_cell.is_none() && entry.failure_status.is_none(),
            ApplyAction::Matched => entry.reason == "registered_spec_matches_noop" && entry.registered_cell.is_some()
                && entry.pending_cell.is_none() && entry.failure_status.is_none(),
            ApplyAction::Failed => entry.reason == "deployment_failed_or_uncertain" && entry.failure_status.is_some_and(|s| (400..=599).contains(&s)),
            ApplyAction::Drift => matches!(entry.reason.as_str(), "registered_plan_changed" | "deployment_differed_from_plan") && entry.failure_status.is_none(),
            ApplyAction::Skipped => entry.reason == "earlier_entry_not_completed" && entry.failure_status.is_none(),
        };
        if !valid { return Err(invalid()); }
        if matches!(entry.action, ApplyAction::Failed | ApplyAction::Drift) { halted = true; }
    }
    if report.complete == halted { return Err(invalid()); }
    Ok(())
}

/// This is a static preview, not a reservation or live placement guarantee.
pub fn preflight(request: &BatchDeployRequest, config: &Config, policy: &str) -> Result<Value> {
    let api_port = config.api.tcp_addr.rsplit(':').next()
        .and_then(|p| p.parse::<u16>().ok()).unwrap_or(DEFAULT_API_PORT);
    let mut entries = Vec::new();
    for (i, entry) in request.containers.iter().enumerate() {
        validate_deploy_request(entry, &config.placement, api_port, config.runtime.guest_agent_port)
            .and_then(|_|ironcell_core::validate::validate_new_placement(entry,&config.placement))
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
            matches!(entry.placement, PlacementMode::Isolated) || (entry.placement==PlacementMode::Auto
                && (entry.stack.is_none() || !ironcell_core::placement::colocation_eligible(entry,&config.placement)));
        // Offline cannot distinguish an exact historical match from new
        // admission. Retain structural validity but expose the prospective
        // identity policy separately, without echoing user-supplied values.
        let identity_ready = ironcell_core::validate::validate_new_workload_identity(entry).is_ok();
        let mut row=json!({
            "name": entry.name,
            "identity_ready_for_new_admission": identity_ready,
            "identity_policy_note": if identity_ready { None } else {
                Some("New admission requires explicit nonzero numeric UID:GID or acknowledged USER compatibility in an isolated cell. Use live --plan to distinguish a legacy match.")
            },
            "requested_placement": entry.placement.to_string(),
            "isolation_required_or_requested": isolated,
            "risk_score": risk_score,
            "risk_factors": factors,
            "memory_mib": memory,
            "vcpus": entry.vcpus.unwrap_or(1),
            "published_ports": if entry.publication_scope.is_some(){Vec::new()}else{entry.ports.clone()},
        });
        if entry.publication_scope.is_some(){row["guest_only_ports"]=json!(entry.ports);}
        entries.push(row);
    }
    Ok(json!({
        "valid": true,
        "mode": "offline_preflight",
        "policy": policy,
        "live_inventory_checked": false,
        "note": "No deployment or reservation performed. Structural preflight is not admission; live --plan is authoritative for registered matches, capacity, identity and conflicts.",
        "containers": entries,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn identity_policy_toml_and_json_remain_strict_and_legacy_compatible() {
        let config=Config::default();
        for policy in ["image_user_acknowledged","explicit_user_acknowledged","non_root_numeric"] {
            let suffix=match policy {
                "image_user_acknowledged"=>"",
                "explicit_user_acknowledged"=>"\nuser='postgres'",
                _=>"\nuser='101:101'",
            };
            let toml=format!("[[containers]]\nname='app'\nimage='alpine'\nplacement='isolated'\nidentity_policy='{policy}'{suffix}");
            let typed=parse(&toml).unwrap();
            let wire=serde_json::to_value(&typed).unwrap();
            assert_eq!(wire["containers"][0]["identity_policy"],policy);
            let roundtrip:BatchDeployRequest=serde_json::from_value(wire).unwrap();
            assert_eq!(preflight(&roundtrip,&config,"defaults").unwrap()["containers"][0]["identity_ready_for_new_admission"],true);
        }
        let legacy=parse("[[containers]]\nname='app'\nimage='alpine'").unwrap();
        assert!(serde_json::to_value(&legacy).unwrap()["containers"][0].get("identity_policy").is_none());
        for extra in ["identity_policy='unknown'","identity_policy=true","identity_polciy='image_user_acknowledged'"] {
            assert!(parse(&format!("[[containers]]\nname='app'\nimage='alpine'\n{extra}")).is_err());
        }
        for item in [json!({"name":"app","image":"alpine","identity_policy":"unknown"}),
                     json!({"name":"app","image":"alpine","identity_polciy":"image_user_acknowledged"})] {
            assert!(serde_json::from_value::<BatchDeployRequest>(json!({"containers":[item]})).is_err());
        }
    }

    #[test]
    fn offline_identity_readiness_distinguishes_legacy_from_new_admission() {
        let request:BatchDeployRequest=serde_json::from_value(json!({"containers":[
            {"name":"legacy","image":"alpine"},
            {"name":"numeric","image":"alpine","user":"101:101"},
            {"name":"compat","image":"alpine","placement":"isolated","identity_policy":"image_user_acknowledged"},
            {"name":"unsafe","image":"alpine","user":"0:0"},
            {"name":"caps","image":"alpine","user":"101:101","cap_add":["SETUID"]}
        ]})).unwrap();
        let reply=preflight(&request,&Config::default(),"defaults").unwrap();
        assert_eq!(reply["valid"],true);
        assert_eq!(reply["live_inventory_checked"],false);
        for (i,ready) in [false,true,true,false,false].into_iter().enumerate() {
            assert_eq!(reply["containers"][i]["identity_ready_for_new_admission"],ready);
            if ready {assert!(reply["containers"][i]["identity_policy_note"].is_null());}
            else {assert!(reply["containers"][i]["identity_policy_note"].as_str().unwrap().contains("live --plan"));}
        }
        assert!(reply["note"].as_str().unwrap().contains("not admission"));
    }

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

#[cfg(test)]
mod guest_only_tests{
    use super::*;
    #[test]
    fn guest_only_toml_and_public_same_port_are_distinct(){
        let text=r#"[[containers]]
name='private'
image='alpine'
placement='isolated'
publication_scope='guest_only'
ports=[{host_port=18080,container_port=8080}]
[[containers]]
name='public'
image='alpine'
ports=[{host_port=18080,container_port=80}]
"#;
        let req=parse(text).unwrap();
        assert_eq!(req.containers[0].publication_scope,Some(ironcell_core::PublicationScope::GuestOnly));
        let out=preflight(&req,&Config::default(),"default").unwrap();
        assert_eq!(out["containers"][0]["published_ports"],json!([]));
        assert_eq!(out["containers"][0]["guest_only_ports"][0]["host_port"],18080);
        assert!(out["containers"][1].get("guest_only_ports").is_none());
        assert!(parse(&text.replace("guest_only","invalid")).is_err());
    }
}

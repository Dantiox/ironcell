// SPDX-License-Identifier: AGPL-3.0-only
//! Automatic microVM placement engine.
//!
//! When a user deploys one or more Podman containers with `placement = "auto"`,
//! IronCell decides whether to pack them into an existing shared Cloud Hypervisor
//! microVM, group a stack into its own cell, or isolate a workload in a dedicated
//! microVM based on risk, resource footprint, and affinity.

use crate::config::PlacementConfig;
use crate::types::{CellInfo, CellKind, CellState, DeployContainerRequest};
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PlacementMode {
    #[default]
    Auto,
    Shared,
    Isolated,
    Named(String),
}

impl fmt::Display for PlacementMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Shared => f.write_str("shared"),
            Self::Isolated => f.write_str("isolated"),
            Self::Named(name) => write!(f, "named:{name}"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PlacementReason {
    ExplicitIsolated,
    ExplicitShared,
    ExplicitNamed,
    HighRiskIsolated,
    HighMemoryIsolated,
    DefaultIsolated,
    StackGrouped,
    SharedPacked,
    NewSharedPool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlacementDecision {
    pub cell_name: String,
    pub create_new_cell: bool,
    pub cell_kind: CellKind,
    pub vcpus: u32,
    pub memory_mib: u64,
    pub reason: PlacementReason,
    pub risk_score: u32,
    pub explanation: String,
}

/// Computes a transparent risk score for a container workload.
/// Higher score = stronger reason to isolate in a dedicated microVM (NIST SP 800-190).
#[must_use]
pub fn compute_risk_score(req: &DeployContainerRequest) -> (u32, Vec<&'static str>) {
    let mut score = 0u32;
    let mut factors = Vec::new();

    if req.sensitive {
        score += 50;
        factors.push("marked sensitive");
    }
    if req.privileged {
        score += 60;
        factors.push("privileged mode");
    }
    if req.host_network {
        score += 45;
        factors.push("host_network requested");
    }
    if !req.devices.is_empty() {
        score += 45;
        factors.push("device passthrough requested");
    }
    if req.ports.iter().any(|p| p.container_port < 1024) {
        score += 15;
        factors.push("exposes low port (<1024)");
    }
    if !req.volumes.is_empty() {
        score += 40;
        factors.push("persistent guest volume requested");
    }
    if !req.ports.is_empty() {
        score += 10;
        factors.push("publishes network port");
    }
    let img_lower = req.image.to_ascii_lowercase();
    if img_lower.contains("db")
        || img_lower.contains("postgres")
        || img_lower.contains("mariadb")
        || img_lower.contains("mysql")
        || img_lower.contains("vault")
        || img_lower.contains("redis")
    {
        score += 30;
        factors.push("stateful/database/secret image heuristic");
    }

    (score, factors)
}

/// Conservative request-level eligibility, not proof of image trust or
/// process identity. Require both explicit nonzero numeric UID and GID.
#[must_use]
pub fn colocation_eligible(req:&DeployContainerRequest,cfg:&PlacementConfig)->bool{
    let nonzero=|part:&str|!part.is_empty() && part.bytes().all(|b|b.is_ascii_digit())
        && part.parse::<u32>().is_ok_and(|id| id!=0 && id!=u32::MAX);
    req.user.as_deref().and_then(|u|u.split_once(':')).is_some_and(|(uid,gid)|nonzero(uid)&&nonzero(gid))
        && req.cap_add.is_empty() && req.env.is_empty() && req.volumes.is_empty()
        && !req.sensitive && !req.privileged && !req.host_network && req.devices.is_empty()
        && req.runtime_profile.is_none()
        && compute_risk_score(req).0 < cfg.isolate_risk_threshold
        && req.memory_mib.unwrap_or(128) < cfg.isolate_memory_threshold_mib
}

/// Chooses (or plans creation of) a Cloud Hypervisor microVM for `req`.
#[must_use]
pub fn decide_placement(
    req: &DeployContainerRequest,
    existing_cells: &[CellInfo],
    cfg: &PlacementConfig,
) -> PlacementDecision {
    decide_placement_with_reuse_filter(req, existing_cells, cfg, |_| true)
}

/// Runtime admission can exclude shared candidates with unavailable
/// reservations without removing their names from the inventory. Offline
/// planning retains the original estimate, with the daemon authoritative.
#[must_use]
pub fn decide_placement_with_reuse_filter(
    req: &DeployContainerRequest,
    existing_cells: &[CellInfo],
    cfg: &PlacementConfig,
    reuse_allowed: impl Fn(&CellInfo) -> bool,
) -> PlacementDecision {
    decide_placement_with_context(req,existing_cells,cfg,false,reuse_allowed)
}
/// Only a reviewed checked stack may opt into grouping via its explicit
/// stack name; direct/default Auto requests never co-locate implicitly.
#[must_use]
pub fn decide_placement_with_context(req:&DeployContainerRequest, existing_cells:&[CellInfo], cfg:&PlacementConfig,
    reviewed_stack:bool,reuse_allowed:impl Fn(&CellInfo)->bool)->PlacementDecision {
    let (risk_score, risk_factors) = compute_risk_score(req);
    let requested_mem = req.memory_mib.unwrap_or(128);
    let requested_vcpus = req.vcpus.unwrap_or(1);

    match &req.placement {
        PlacementMode::Named(name) => {
            let existing = existing_cells.iter().find(|c| c.name == *name);
            return PlacementDecision {
                cell_name: name.clone(),
                create_new_cell: existing.is_none(),
                cell_kind: existing.map_or(CellKind::Isolated, |c| c.kind),
                vcpus: existing.map_or(requested_vcpus.max(cfg.isolated_vcpus), |c| c.vcpus),
                memory_mib: existing.map_or(requested_mem.max(cfg.isolated_memory_mib), |c| c.memory_mib),
                reason: PlacementReason::ExplicitNamed,
                risk_score,
                explanation: if existing.is_some() {
                    format!("explicitly pinned to existing cell '{name}'")
                } else {
                    format!("explicitly pinned to new cell '{name}'")
                },
            };
        }
        PlacementMode::Isolated => {
            let name = isolated_cell_name(&req.name);
            let exists = existing_cells.iter().any(|c| c.name == name);
            return PlacementDecision {
                cell_name: name,
                create_new_cell: !exists,
                cell_kind: CellKind::Isolated,
                vcpus: requested_vcpus.max(cfg.isolated_vcpus),
                memory_mib: requested_mem.max(cfg.isolated_memory_mib),
                reason: PlacementReason::ExplicitIsolated,
                risk_score,
                explanation: "explicitly requested dedicated isolated microVM".to_string(),
            };
        }
        PlacementMode::Shared => {
            return pick_or_create_shared(
                existing_cells,
                cfg,
                requested_mem,
                requested_vcpus,
                risk_score,
                (PlacementReason::ExplicitShared, "explicitly requested shared microVM pool"),
                &reuse_allowed,
            );
        }
        PlacementMode::Auto => {}
    }

    // Auto mode step 1: isolate high-risk workloads in their own microVM.
    if req.sensitive || risk_score >= cfg.isolate_risk_threshold {
        let name = isolated_cell_name(&req.name);
        let exists = existing_cells.iter().any(|c| c.name == name);
        let why = if risk_factors.is_empty() {
            "policy threshold exceeded".to_string()
        } else {
            risk_factors.join(", ")
        };
        return PlacementDecision {
            cell_name: name,
            create_new_cell: !exists,
            cell_kind: CellKind::Isolated,
            vcpus: requested_vcpus.max(cfg.isolated_vcpus),
            memory_mib: requested_mem.max(cfg.isolated_memory_mib),
            reason: PlacementReason::HighRiskIsolated,
            risk_score,
            explanation: format!(
                "auto-isolated: required policy (risk_score={risk_score}, threshold={}, {why})",
                cfg.isolate_risk_threshold
            ),
        };
    }

    // Auto mode step 2: isolate memory-heavy containers so they do not starve shared cells.
    if requested_mem >= cfg.isolate_memory_threshold_mib {
        let name = isolated_cell_name(&req.name);
        let exists = existing_cells.iter().any(|c| c.name == name);
        return PlacementDecision {
            cell_name: name,
            create_new_cell: !exists,
            cell_kind: CellKind::Isolated,
            vcpus: requested_vcpus.max(cfg.isolated_vcpus),
            memory_mib: requested_mem.max(cfg.isolated_memory_mib),
            reason: PlacementReason::HighMemoryIsolated,
            risk_score,
            explanation: format!(
                "auto-isolated: memory {requested_mem} MiB >= {} MiB threshold",
                cfg.isolate_memory_threshold_mib
            ),
        };
    }

    // Auto mode step 3: group containers declaring the same stack into a dedicated stack microVM.
    if let Some(stack) = req.stack.as_deref().filter(|s| reviewed_stack && colocation_eligible(req,cfg) && !s.trim().is_empty()) {
        let name = sanitize_cell_slug(&format!("stack-{stack}"));
        let exists = existing_cells.iter().any(|c| c.name == name);
        return PlacementDecision {
            cell_name: name,
            create_new_cell: !exists,
            cell_kind: CellKind::Stack,
            vcpus: cfg.shared_vcpus.max(requested_vcpus),
            memory_mib: cfg.shared_memory_mib.max(requested_mem.saturating_mul(2)),
            reason: PlacementReason::StackGrouped,
            risk_score,
            explanation: format!(
                "auto-grouped containers in stack '{stack}' into dedicated microVM (risk_score={risk_score})"
            ),
        };
    }

    // Default, including ad-hoc stack metadata, is a dedicated cell.
    let name=isolated_cell_name(&req.name);
    PlacementDecision{
        create_new_cell:!existing_cells.iter().any(|c|c.name==name),
        cell_name:name, cell_kind:CellKind::Isolated,
        vcpus:requested_vcpus.max(cfg.isolated_vcpus),
        memory_mib:requested_mem.max(cfg.isolated_memory_mib),
        reason:PlacementReason::DefaultIsolated,risk_score,
        explanation:"auto-isolated: dedicated cell is the default for new workloads".into(),
    }
}

fn pick_or_create_shared(
    existing_cells: &[CellInfo],
    cfg: &PlacementConfig,
    requested_mem: u64,
    requested_vcpus: u32,
    risk_score: u32,
    reuse: (PlacementReason, &str),
    reuse_allowed: &impl Fn(&CellInfo) -> bool,
) -> PlacementDecision {
    let (reuse_reason, reuse_msg) = reuse;
    let candidate = existing_cells.iter().find(|c| {
        c.kind == CellKind::Shared
            && c.state == CellState::Running
            && c.vcpus >= requested_vcpus
            && c.container_count < cfg.shared_max_containers
            && c.memory_mib.saturating_sub(c.reserved_memory_mib) >= requested_mem
            && reuse_allowed(c)
    });

    if let Some(cell) = candidate {
        PlacementDecision {
            cell_name: cell.name.clone(),
            create_new_cell: false,
            cell_kind: CellKind::Shared,
            vcpus: cell.vcpus,
            memory_mib: cell.memory_mib,
            reason: reuse_reason,
            risk_score,
            explanation: format!(
                "{reuse_msg} '{}' ({}/{} containers, {} MiB free)",
                cell.name,
                cell.container_count,
                cfg.shared_max_containers,
                cell.memory_mib.saturating_sub(cell.reserved_memory_mib)
            ),
        }
    } else {
        let mut idx = 1usize;
        let name = loop {
            let candidate_name = format!("shared-{idx}");
            if !existing_cells.iter().any(|c| c.name == candidate_name) {
                break candidate_name;
            }
            idx += 1;
        };
        PlacementDecision {
            cell_name: name.clone(),
            create_new_cell: true,
            cell_kind: CellKind::Shared,
            vcpus: cfg.shared_vcpus.max(requested_vcpus),
            memory_mib: cfg.shared_memory_mib.max(requested_mem.saturating_mul(2)),
            reason: PlacementReason::NewSharedPool,
            risk_score,
            explanation: format!(
                "no shared cell with enough capacity; creating new shared microVM '{name}' ({} vCPU, {} MiB)",
                cfg.shared_vcpus,
                cfg.shared_memory_mib.max(requested_mem.saturating_mul(2))
            ),
        }
    }
}

/// Canonical dedicated cell identity used by both placement and durable owner validation.
pub fn isolated_cell_name(owner:&str)->String{
    sanitize_cell_slug(&format!("iso-{owner}"))
}

fn sanitize_cell_slug(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    while out.contains("--") {
        out = out.replace("--", "-");
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "cell-auto".to_string()
    } else if trimmed.len() > 48 {
        use sha2::{Digest, Sha256};
        let suffix = hex::encode(&Sha256::digest(raw.as_bytes())[..6]);
        format!("{}-{suffix}", &trimmed[..35])
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::PortMapping;
    use chrono::Utc;

    fn sample_req(name: &str, image: &str) -> DeployContainerRequest {
        DeployContainerRequest { publication_scope:None,
            identity_policy: None,
            runtime_profile: None,
            name: name.to_string(),
            image: image.to_string(),
            command: vec![],
            env: Default::default(),
            ports: vec![],
            volumes: vec![],
            stack: None,
            placement: PlacementMode::Auto,
            memory_mib: Some(128),
            vcpus: Some(1),
            user: None,
            cap_add: vec![],
            privileged: false,
            host_network: false,
            sensitive: false,
            devices: vec![],
        }
    }

    fn sample_shared_cell(name: &str, containers: usize, reserved: u64) -> CellInfo {
        CellInfo {
            guest_variant: Default::default(), guest_bundle_pin: None, remap_owner: None,
            name: name.to_string(),
            kind: CellKind::Shared,
            state: CellState::Running,
            vcpus: 2,
            memory_mib: 1024,
            reserved_memory_mib: reserved,
            disk_gib: 8,
            ip_address: Some("10.77.0.10".to_string()),
            socket_path: "/run/ironcell/vms/shared-1.sock".to_string(),
            pid: Some(1234),
            process_identity: None,
            container_count: containers,
            pending_deployments: Vec::new(),
            volume_owner: None,
            created_at: Utc::now(),
            last_error: None,
        }
    }

    #[test]
    fn named_cell_reports_existing_kind_and_capacity() {
        let mut req = sample_req("test", "redis");
        req.placement = PlacementMode::Named("shared-1".into());
        let mut cell = sample_shared_cell("shared-1", 1, 128);
        cell.vcpus = 4;
        cell.memory_mib = 2048;
        let result = decide_placement(&req, &[cell], &PlacementConfig::default());
        assert!(!result.create_new_cell);
        assert_eq!(result.cell_kind, CellKind::Shared);
        assert_eq!((result.vcpus, result.memory_mib), (4, 2048));
    }

    #[test]
    fn auto_defaults_isolated_even_with_available_shared_cells() {
        let cfg=PlacementConfig::default();
        let mut req=sample_req("hello","docker.io/library/nginx:alpine");
        req.user=Some("1000:1000".into());
        let existing=vec![sample_shared_cell("shared-1",1,256)];
        for cells in [&[][..],&existing[..]]{
            let result=decide_placement(&req,cells,&cfg);
            assert!(result.create_new_cell);
            assert_eq!(result.cell_name,"iso-hello");
            assert_eq!(result.reason,PlacementReason::DefaultIsolated);
        }
        req.placement=PlacementMode::Shared;
        let result=decide_placement(&req,&existing,&cfg);
        assert!(!result.create_new_cell);
        assert_eq!(result.cell_name,"shared-1");
    }

    #[test]
    fn runtime_reuse_filter_skips_cells_but_preserves_all_existing_names() {
        let cfg = PlacementConfig::default();
        let mut req = sample_req("next", "alpine");
        req.placement=PlacementMode::Shared; req.user=Some("1000:1000".into());
        let cells = [sample_shared_cell("shared-1", 1, 128), sample_shared_cell("shared-2", 0, 0)];
        let reused = decide_placement_with_reuse_filter(&req, &cells, &cfg, |cell| cell.name == "shared-2");
        assert!(!reused.create_new_cell);
        assert_eq!(reused.cell_name, "shared-2");
        let new = decide_placement_with_reuse_filter(&req, &cells, &cfg, |_| false);
        assert!(new.create_new_cell);
        assert_eq!(new.cell_name, "shared-3");
    }

    #[test]
    fn auto_isolates_db_with_exposed_port() {
        let cfg = PlacementConfig::default();
        let mut req = sample_req("pg", "docker.io/library/postgres:17-alpine");
        req.ports.push(PortMapping {
            host_port: 5432,
            container_port: 5432,
            protocol: "tcp".to_string(),
        });
        let d = decide_placement(&req, &[], &cfg);
        assert_eq!(d.cell_kind, CellKind::Isolated);
        assert_eq!(d.reason, PlacementReason::HighRiskIsolated);
        assert!(d.risk_score >= cfg.isolate_risk_threshold);
    }

    #[test]
    fn auto_groups_stack_containers() {
        let cfg = PlacementConfig::default();
        let mut req = sample_req("api", "ghcr.io/example/api:1");
        req.stack = Some("webapp".to_string());
        req.user=Some("1000:1000".into());
        assert_eq!(decide_placement(&req,&[],&cfg).cell_kind,CellKind::Isolated);
        let d = decide_placement_with_context(&req,&[],&cfg,true,|_|true);
        assert_eq!(d.cell_kind, CellKind::Stack);
        assert_eq!(d.cell_name, "stack-webapp");
        assert_eq!(d.reason, PlacementReason::StackGrouped);
    }

    #[test]
    fn explicit_shared_rolls_over_when_shared_is_full() {
        let cfg = PlacementConfig::default();
        let mut req = sample_req("worker", "docker.io/library/alpine:latest");
        req.placement=PlacementMode::Shared;req.user=Some("1000:1000".into());
        let existing = vec![sample_shared_cell("shared-1", cfg.shared_max_containers, 512)];
        let d = decide_placement(&req, &existing, &cfg);
        assert!(d.create_new_cell);
        assert_eq!(d.cell_name, "shared-2");
    }
}

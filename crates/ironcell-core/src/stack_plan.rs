// SPDX-License-Identifier: AGPL-3.0-only
//! Redacted stack preview and checked apply wire contract.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanAction {
    Create,
    Match,
    Conflict,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanEntry {
    /// One-based manifest position. Invalid identifiers are not reflected.
    pub entry: usize,
    pub name: Option<String>,
    pub action: PlanAction,
    pub reason: String,
    pub registered_cell: Option<String>,
    pub registered_state: Option<String>,
    pub pending_cell: Option<String>,
    pub proposed_cell: Option<String>,
    pub creates_cell: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StackPlan {
    pub mode: String,
    pub maintenance_enabled: bool,
    pub persistence_healthy: bool,
    pub live_guest_checked: bool,
    pub note: String,
    /// Opaque per-process keyed fingerprint. Absent on older daemons or when a bounded fingerprint is unavailable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_digest: Option<String>,
    pub entries: Vec<PlanEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckedStackApplyRequest {
    pub plan_digest: String,
    pub containers: Vec<crate::DeployContainerRequest>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplyAction {
    Created,
    Matched,
    Failed,
    Drift,
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyEntry {
    pub entry: usize,
    pub name: String,
    pub action: ApplyAction,
    /// Fixed code, not a raw guest/daemon error.
    pub reason: String,
    pub registered_cell: Option<String>,
    pub registered_state: Option<String>,
    pub pending_cell: Option<String>,
    /// HTTP status of the underlying deploy failure when available.
    pub failure_status: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckedStackApply {
    pub mode: String,
    /// True only when every entry was created or matched in the registry.
    pub complete: bool,
    pub live_guest_checked: bool,
    pub entries: Vec<ApplyEntry>,
}

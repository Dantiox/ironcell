// SPDX-License-Identifier: AGPL-3.0-only
//! Redacted read-only stack preview wire contract.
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
    pub entries: Vec<PlanEntry>,
}

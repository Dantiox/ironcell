// SPDX-License-Identifier: AGPL-3.0-only
//! Registered project view. Stack labels are logical grouping, never tenants,
//! and resource requests are not measured use or physical cell allocations.
use crate::{CellKind, CellState};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProjectInventory {
    pub version: u8,
    pub groups: Vec<ProjectGroup>,
    pub pending: Vec<ProjectOwner>,
    pub retained_volume_owners: Vec<ProjectOwner>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProjectGroup {
    pub stack: Option<String>,
    pub workloads: Vec<ProjectWorkload>,
    pub cells: Vec<ProjectCell>,
    pub logical_vcpus: Option<u64>,
    pub logical_memory_mib: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RegisteredWorkloadState {
    Running,
    Stopped,
    Starting,
    Degraded,
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RegisteredPublication {
    None,
    HostIntent,
    GuestOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProjectWorkload {
    pub name: String,
    pub image: String,
    pub cell_name: String,
    pub state: RegisteredWorkloadState,
    pub vcpus: Option<u32>,
    pub memory_mib: u64,
    pub volume_claim_count: usize,
    pub publication: RegisteredPublication,
    pub port_count: usize,
    pub has_error: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProjectCell {
    pub name: String,
    pub kind: CellKind,
    pub state: CellState,
    pub other_registered_workloads: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProjectOwner {
    pub name: String,
    pub cell_name: String,
}

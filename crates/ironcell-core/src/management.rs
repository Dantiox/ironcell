// SPDX-License-Identifier: AGPL-3.0-only
//! Wire types for maintenance and same-cell offline snapshots.
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MaintenanceStatus {
    pub enabled: bool,
    pub changed_at: Option<DateTime<Utc>>,
    pub changed_by: Option<String>,
    pub recovery_deferred: bool,
    pub persistence_healthy: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MaintenanceRequest {
    pub enabled: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SnapshotWorkload {
    pub name: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SnapshotMetadata {
    pub schema_version: u32,
    pub cell_name: String,
    pub snapshot_id: String,
    pub cell_created_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub disk_bytes: u64,
    pub sha256: String,
    pub cell_config_sha256: String,
    pub workloads: Vec<SnapshotWorkload>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SnapshotRestore {
    pub cell_name: String,
    pub snapshot_id: String,
    pub restored_sha256: String,
    pub recovery_id: String,
}
// SPDX-License-Identifier: AGPL-3.0-only
/// Host OS upgrade/rollback status. Digests identify observed deployments;
/// the optional human version is not a trust or provenance assertion.
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize, PartialEq, Eq)]
pub struct HostUpdateDeployment {
    pub digest: Option<String>,
    pub version: Option<String>,
}

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize, PartialEq, Eq)]
pub struct HostUpdateStatus {
    pub state: String,
    pub reason: String,
    pub booted: Option<HostUpdateDeployment>,
    pub staged: Option<HostUpdateDeployment>,
    pub rollback: Option<HostUpdateDeployment>,
    pub update_candidate: Option<HostUpdateDeployment>,
    pub boot_order: Option<String>,
    pub can_check: bool,
    pub can_stage: bool,
    pub can_rollback: bool,
    pub maintenance_enabled: bool,
    pub reboot_required: Option<bool>,
}

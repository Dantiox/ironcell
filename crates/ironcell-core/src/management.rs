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

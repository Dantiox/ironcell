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

/// Only locally observed, allowlisted bootc tracking channels.
#[derive(Clone, Copy, Debug, serde::Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum HostUpdateChannel {
    HomeBeta,
    Latest,
}

/// Whether a local slot is locked, or selected for a future boot.
#[derive(Clone, Copy, Debug, serde::Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HostNextBootState {
    None,
    DownloadOnly,
    QueuedUpdate,
    QueuedRollback,
}

/// A candidate observed in bootc's local metadata, not a verified release.
#[derive(Clone, Copy, Debug, serde::Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HostUpdateCandidateEvidence {
    AdvisoryLocalCache,
    NotObserved,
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
    #[serde(default)]
    pub tracked_channel: Option<HostUpdateChannel>,
    #[serde(default)]
    pub next_boot_state: Option<HostNextBootState>,
    #[serde(default)]
    pub candidate_evidence: Option<HostUpdateCandidateEvidence>,
    #[serde(default)]
    pub release_signature_verified_here: bool,
}

impl HostUpdateStatus {
    /// Optional observations tolerate older helpers/API; provided assertions
    /// must agree with local deployment fields and cannot claim signature verification.
    pub fn local_observation_consistent(&self) -> bool {
        if self.release_signature_verified_here
            || (self.tracked_channel.is_some()
                || self.next_boot_state.is_some()
                || self.candidate_evidence.is_some())
                && self.booted.is_none()
            || self
                .next_boot_state
                .is_some_and(|state| state != HostNextBootState::None)
                && (self.can_stage || self.can_rollback)
            || self.candidate_evidence.is_some_and(|evidence| {
                (evidence == HostUpdateCandidateEvidence::AdvisoryLocalCache)
                    != self.update_candidate.is_some()
            })
        {
            return false;
        }
        let default_order = self.boot_order.as_deref() == Some("default");
        match self.next_boot_state {
            None => true,
            Some(HostNextBootState::None) => {
                default_order && self.staged.is_none() && self.reboot_required == Some(false)
            }
            Some(HostNextBootState::DownloadOnly) => {
                default_order && self.staged.is_some() && self.reboot_required == Some(false)
            }
            Some(HostNextBootState::QueuedUpdate) => {
                default_order && self.staged.is_some() && self.reboot_required == Some(true)
            }
            Some(HostNextBootState::QueuedRollback) => {
                self.boot_order.as_deref() == Some("rollback")
                    && self.staged.is_none()
                    && self.rollback.is_some()
                    && self.reboot_required == Some(true)
            }
        }
    }
}

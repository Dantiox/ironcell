// SPDX-License-Identifier: AGPL-3.0-only
//! Fixed, authenticated host OS update endpoints. No arbitrary bootc
//! arguments, local helper access, automatic retry or reboot.

use anyhow::{Result, anyhow, ensure};
use clap::Subcommand;
use ironcell_client::ApiClient;
use ironcell_core::management::{
    HostNextBootState, HostUpdateCandidateEvidence, HostUpdateChannel, HostUpdateDeployment,
    HostUpdateStatus,
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use std::time::Duration;

const RESPONSE_BYTES: usize = 32 * 1024;
const STATUS_TIMEOUT: Duration = Duration::from_secs(75);
const OPERATION_TIMEOUT: Duration = Duration::from_secs(3600);

#[derive(Subcommand, Debug)]
pub(super) enum OsUpdateCmd {
    /// Read current host update state and deployment metadata; administrator only.
    Status,
    /// Check for an update from the configured signed tracked source; no staging.
    Check,
    /// Stage the tracked system image for a separate, planned reboot.
    Stage {
        /// Confirm preparation after backing up application data and configuration.
        #[arg(long, required = true)]
        yes: bool,
    },
    /// Select the previous system deployment; /etc rolls back, /var and workload data do not.
    Rollback {
        /// Confirm rollback selection after backing up application data and configuration.
        #[arg(long, required = true)]
        yes: bool,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum UpdateState {
    Ready,
    Unavailable,
    Busy,
    RecoveryRequired,
}

#[derive(Deserialize, Serialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum BootOrder {
    Default,
    Rollback,
}

fn required_nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::deserialize(deserializer)
}

#[derive(Clone, Deserialize, Serialize)]
struct Deployment {
    #[serde(deserialize_with = "required_nullable")]
    digest: Option<String>,
    #[serde(default)]
    version: Option<String>,
}

#[derive(Deserialize, Serialize)]
struct Status {
    state: UpdateState,
    reason: String,
    #[serde(deserialize_with = "required_nullable")]
    booted: Option<Deployment>,
    #[serde(deserialize_with = "required_nullable")]
    staged: Option<Deployment>,
    #[serde(deserialize_with = "required_nullable")]
    rollback: Option<Deployment>,
    #[serde(deserialize_with = "required_nullable")]
    update_candidate: Option<Deployment>,
    #[serde(deserialize_with = "required_nullable")]
    boot_order: Option<BootOrder>,
    can_check: bool,
    can_stage: bool,
    can_rollback: bool,
    maintenance_enabled: bool,
    #[serde(deserialize_with = "required_nullable")]
    reboot_required: Option<bool>,
    #[serde(default)]
    tracked_channel: Option<HostUpdateChannel>,
    #[serde(default)]
    next_boot_state: Option<HostNextBootState>,
    #[serde(default)]
    candidate_evidence: Option<HostUpdateCandidateEvidence>,
    #[serde(default)]
    release_signature_verified_here: bool,
}

const REASONS: &[&str] = &[
    "ok",
    "disabled",
    "helper_unavailable",
    "not_bootc",
    "unsupported_status",
    "unsupported_source",
    "untrusted_policy",
    "native_updates_enabled",
    "operation_busy",
    "recovery_required",
    "maintenance_required",
    "workloads_not_stopped",
    "persistence_unhealthy",
    "schema_compatibility_unverified",
    "staged_or_rollback_queued",
    "no_rollback",
    "operation_failed",
    "outcome_unconfirmed",
    "no_update",
];

impl Status {
    fn sanitize(mut self) -> Result<Self> {
        // Never echo free-form daemon reasons, process output, paths or
        // arbitrary version labels. Do not silently accept malformed digests.
        if !REASONS.contains(&self.reason.as_str()) {
            self.reason = "unknown".into();
        }
        if self.reason == "schema_compatibility_unverified" {
            self.can_stage = false;
            self.can_rollback = false;
        }
        for item in [
            &mut self.booted,
            &mut self.staged,
            &mut self.rollback,
            &mut self.update_candidate,
        ]
        .into_iter()
        .flatten()
        {
            if let Some(digest) = &item.digest {
                ensure!(
                    digest.strip_prefix("sha256:").is_some_and(|s| s.len() == 64
                        && s.bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))),
                    "host update returned invalid deployment digest; values omitted"
                );
            }
            if item.version.as_ref().is_some_and(|version| {
                version.is_empty()
                    || version.len() > 80
                    || !version.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b':' | b'-')
                    })
            }) {
                item.version = None;
            }
        }
        let project = |value: &Option<Deployment>| {
            value.as_ref().map(|slot| HostUpdateDeployment {
                digest: slot.digest.clone(),
                version: slot.version.clone(),
            })
        };
        let observed = HostUpdateStatus {
            state: String::new(),
            reason: String::new(),
            booted: project(&self.booted),
            staged: project(&self.staged),
            rollback: project(&self.rollback),
            update_candidate: project(&self.update_candidate),
            boot_order: self.boot_order.map(|order| match order {
                BootOrder::Default => "default".into(),
                BootOrder::Rollback => "rollback".into(),
            }),
            can_check: self.can_check,
            can_stage: self.can_stage,
            can_rollback: self.can_rollback,
            maintenance_enabled: self.maintenance_enabled,
            reboot_required: self.reboot_required,
            tracked_channel: self.tracked_channel,
            next_boot_state: self.next_boot_state,
            candidate_evidence: self.candidate_evidence,
            release_signature_verified_here: self.release_signature_verified_here,
        };
        ensure!(
            observed.local_observation_consistent(),
            "host update returned inconsistent local observation"
        );
        Ok(self)
    }
}

pub(super) async fn execute(client: &ApiClient, action: OsUpdateCmd) -> Result<()> {
    let (method, path, body, timeout, state_change) = match action {
        OsUpdateCmd::Status => ("GET", "/v1/os-update", None, STATUS_TIMEOUT, false),
        OsUpdateCmd::Check => (
            "POST",
            "/v1/os-update/check",
            Some(json!({})),
            OPERATION_TIMEOUT,
            false,
        ),
        OsUpdateCmd::Stage { yes } => {
            ensure!(
                yes,
                "stage requires --yes after backing up applications and configuration"
            );
            (
                "POST",
                "/v1/os-update/stage",
                Some(json!({"confirm":true})),
                OPERATION_TIMEOUT,
                true,
            )
        }
        OsUpdateCmd::Rollback { yes } => {
            ensure!(
                yes,
                "rollback requires --yes; /etc reverts, /var and workload data do not"
            );
            (
                "POST",
                "/v1/os-update/rollback",
                Some(json!({"confirm":true})),
                OPERATION_TIMEOUT,
                true,
            )
        }
    };
    if state_change {
        eprintln!(
            "Requesting next-boot configuration change. Back up application data and configuration. Rollback reverts /etc, not /var or workload data. No automatic reboot. If interrupted, check current status and reconcile the node before any retry."
        );
    }
    let failure = || {
        if state_change {
            anyhow!(
                "host update outcome unconfirmed; do not retry automatically. Read os-update status and verify locally if uncertain; administrator permission and safe stopped-workload maintenance are required"
            )
        } else {
            anyhow!(
                "host update status or check unavailable; verify administrator permission, node configuration and connectivity"
            )
        }
    };
    let reply = tokio::time::timeout(
        timeout,
        client.request_with_response_limit::<Value, Status>(
            method,
            path,
            body.as_ref(),
            RESPONSE_BYTES,
        ),
    )
    .await
    .map_err(|_| failure())?
    .map_err(|_| failure())?;
    let status = reply.sanitize().map_err(|_| failure())?;
    println!("{}", serde_json::to_string_pretty(&status)?);
    Ok(())
}

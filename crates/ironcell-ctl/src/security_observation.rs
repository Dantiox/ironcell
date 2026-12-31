// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit one-shot, strict and redacted projection of ordinary init facts.
use anyhow::{anyhow, ensure, Result};
use ironcell_client::{ApiClient, ApiHttpError};
use ironcell_core::security_observation::{
    ConfiguredNumericIdentity, InitSecurityObservation, INIT_SECURITY_OBSERVATION_CAPABILITY,
};
use serde::{Deserialize, Deserializer, Serialize};
use std::time::Duration;

const RESPONSE_BYTES: usize = 4096;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status { Observed, Unknown }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Reason {
    InitProcessObserved, NodeBusy, PersistenceUnhealthy, PendingDeployment,
    InvalidRegistry, UnsupportedGuestVariant, WorkloadNotRunning,
    VmmUnverified, GuestUnavailable, GuestCapabilityUnavailable, ObservationUnverified,
}

fn required_nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where D: Deserializer<'de>, T: Deserialize<'de> {
    Option::deserialize(deserializer)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    name: String,
    status: Status,
    reason: Reason,
    #[serde(deserialize_with = "required_nullable")]
    observation: Option<InitSecurityObservation>,
}

impl Receipt {
    fn validate(&self, name: &str) -> Result<()> {
        ensure!(self.name == name, "security observation receipt does not match the requested workload; values omitted");
        match (&self.status, &self.reason, &self.observation) {
            (Status::Observed, Reason::InitProcessObserved, Some(value))
                if value.version == INIT_SECURITY_OBSERVATION_CAPABILITY => Ok(()),
            (Status::Unknown, reason, None) if *reason != Reason::InitProcessObserved => Ok(()),
            _ => Err(anyhow!("security observation receipt is inconsistent or unsupported; values omitted")),
        }
    }

    fn print_text(&self) {
        println!("Workload: {}", self.name);
        match &self.observation {
            Some(facts) => {
                println!("Selected init-process observation: observed");
                let configured = match facts.configured_numeric_identity {
                    ConfiguredNumericIdentity::Matches => "matches",
                    ConfiguredNumericIdentity::Differs => "differs",
                    ConfiguredNumericIdentity::NotNumeric => "not numeric",
                };
                println!("  Current Podman configured numeric identity: {configured}");
                println!("  All four guest UID values nonzero: {}", facts.guest_uid_nonzero);
                println!("  All four guest GID values nonzero: {}", facts.guest_gid_nonzero);
                println!("  Root supplementary group present: {}", facts.root_supplementary_group);
                println!("  All five process capability sets zero: {}", facts.all_capability_sets_zero);
                println!("  No new privileges: {}", facts.no_new_privileges);
                println!("  Seccomp filter present: {}", facts.seccomp_filter);
                println!("  Selected init's own cgroup pids.max equals 512: {}", facts.pids_limit_512);
            }
            None => {
                println!("Selected init-process observation: unknown");
                // The enum contains only closed reason literals, never raw
                // daemon text. Use its serialized wire spelling for clarity.
                let code = serde_json::to_value(self.reason).expect("fixed observation reason");
                println!("  Reason: {}", code.as_str().expect("fixed observation reason string"));
            }
        }
        println!("Point-in-time selected init facts only: not a policy pass, original request, rootless Podman, or all-descendant proof.");
    }
}

pub(super) async fn execute(client: &ApiClient, name: &str, json: bool) -> Result<()> {
    ironcell_core::validate_container_name(name).map_err(|_| anyhow!("invalid workload name"))?;
    let path = format!("/v1/containers/{name}/security");
    let receipt: Receipt = tokio::time::timeout(
        REQUEST_TIMEOUT,
        client.request_with_response_limit::<(), Receipt>("GET", &path, None, RESPONSE_BYTES),
    ).await.map_err(|_| anyhow!("security observation timed out; no automatic retry"))?
        .map_err(|error| {
            let status = error.downcast_ref::<ApiHttpError>().map(|error| error.status);
            anyhow!(match status {
                Some(401 | 403) => "security observation not authorized",
                Some(404 | 405) => "workload not found or security observation unsupported by this node",
                Some(400 | 422) => "security observation request rejected",
                Some(429) => "security observation rate limited; no automatic retry",
                _ => "security observation unavailable or invalid; values omitted; no automatic retry",
            })
        })?;
    receipt.validate(name)?;
    if json { println!("{}", serde_json::to_string_pretty(&receipt)?); }
    else { receipt.print_text(); }
    // A valid negative observation is successful observation, not policy
    // compliance. Unknown is explicitly incomplete for automation.
    ensure!(receipt.status == Status::Observed, "selected init-process security observation unknown");
    Ok(())
}

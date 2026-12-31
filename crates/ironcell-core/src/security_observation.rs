// SPDX-License-Identifier: AGPL-3.0-only
//! Sanitized observation of one ordinary container's selected init process.
//! No request-policy claim, raw UID/GID, PID, path, namespace ID, capability
//! mask or guest token crosses the observation boundary.
use serde::{Deserialize, Serialize};

pub const INIT_SECURITY_OBSERVATION_CAPABILITY: u64 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfiguredNumericIdentity {
    Matches,
    Differs,
    NotNumeric,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InitSecurityObservation {
    pub version: u64,
    /// All four UID/GID values compared to current Podman Config.User,
    /// not the original deployment request. Noncanonical/non-numeric
    /// configured identities are explicitly not compared.
    pub configured_numeric_identity: ConfiguredNumericIdentity,
    /// True only when every real/effective/saved/filesystem UID is nonzero
    /// as observed in the ordinary guest.
    pub guest_uid_nonzero: bool,
    /// True only when every real/effective/saved/filesystem GID is nonzero.
    pub guest_gid_nonzero: bool,
    /// Whether the selected init has supplementary GID zero.
    pub root_supplementary_group: bool,
    /// True only for zero observed inheritable, permitted, effective,
    /// bounding and ambient process capability sets.
    pub all_capability_sets_zero: bool,
    pub no_new_privileges: bool,
    pub seccomp_filter: bool,
    /// This process's own cgroup-v2 pids.max equals 512. Not an
    /// ancestor-effective or all-descendants resource guarantee.
    pub pids_limit_512: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_observation_wire_refuses_missing_extra_and_unknown_enum() {
        let receipt = InitSecurityObservation {
            version: INIT_SECURITY_OBSERVATION_CAPABILITY,
            configured_numeric_identity: ConfiguredNumericIdentity::Matches,
            guest_uid_nonzero: true, guest_gid_nonzero: true, root_supplementary_group: false,
            all_capability_sets_zero: true, no_new_privileges: true, seccomp_filter: true, pids_limit_512: true,
        };
        let value=serde_json::to_value(&receipt).unwrap();
        assert_eq!(value, serde_json::json!({"version":1,"configured_numeric_identity":"matches",
            "guest_uid_nonzero":true,"guest_gid_nonzero":true,"root_supplementary_group":false,
            "all_capability_sets_zero":true,"no_new_privileges":true,"seccomp_filter":true,"pids_limit_512":true}));
        assert_eq!(serde_json::from_value::<InitSecurityObservation>(value.clone()).unwrap(),receipt);
        for key in ["version","configured_numeric_identity","guest_uid_nonzero","guest_gid_nonzero",
            "root_supplementary_group","all_capability_sets_zero","no_new_privileges","seccomp_filter","pids_limit_512"] {
            let mut bad=value.clone();
            bad.as_object_mut().unwrap().remove(key);
            assert!(serde_json::from_value::<InitSecurityObservation>(bad).is_err());
        }
        let mut bad=value.clone();bad["pid"]=serde_json::json!(42);
        assert!(serde_json::from_value::<InitSecurityObservation>(bad).is_err());
        let mut bad=value.clone();bad["configured_numeric_identity"]=serde_json::json!("pass");
        assert!(serde_json::from_value::<InitSecurityObservation>(bad).is_err());
    }
}

// SPDX-License-Identifier: AGPL-3.0-only
//! A portable bundle can prove byte integrity, not authority to replace
//! a disk or enough metadata to recreate a cell on an independent node.
use super::*;

pub(in super::super) struct PlanTarget<'a> {
    pub cell: &'a str,
    pub disk_bytes: u64,
    pub created_at: Option<DateTime<Utc>>,
    pub config_sha256: Option<&'a str>,
    pub workloads: &'a [String],
    pub empty_workloads: bool,
}

#[derive(Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Match {
    Matches,
    Mismatch,
    Unknown,
}
impl Match {
    fn compare<T: PartialEq>(actual: &T, declared: Option<&T>) -> Self {
        declared.map_or(Self::Unknown, |value| {
            if actual == value {
                Self::Matches
            } else {
                Self::Mismatch
            }
        })
    }
}

#[derive(Serialize)]
struct IdentityChecks {
    cell_name: Match,
    disk_bytes: Match,
    cell_created_at: Match,
    cell_config_sha256: Match,
    workload_inventory: Match,
}

#[derive(Serialize)]
pub(in super::super) struct ImportPlan {
    source_verified: bool,
    source_disk_digest_matched_independent_value: bool,
    source_manifest_digest_matched_independent_value: bool,
    source_disk_sha256: String,
    source_manifest_sha256: String,
    source_cell: String,
    source_snapshot: String,
    source_disk_bytes: u64,
    target_cell: String,
    target_disk_bytes: u64,
    target_identity_origin: &'static str,
    target_identity_checks: IdentityChecks,
    all_identity_checks_match: bool,
    import_supported: bool,
    restore_authorized: bool,
    blockers: Vec<&'static str>,
}

fn declared_workloads(target: &PlanTarget<'_>) -> Result<Option<Vec<WorkloadIdentity>>> {
    ensure!(
        !(target.empty_workloads && !target.workloads.is_empty()),
        "empty workload inventory cannot include declared workload entries"
    );
    if target.workloads.is_empty() && !target.empty_workloads {
        return Ok(None);
    }
    // Same manifest size bound and identity validation; target declaration
    // has no credential/spec fields and is not read from a live node.
    let mut total = 0usize;
    let mut workloads = Vec::new();
    for value in target.workloads {
        total = total
            .checked_add(value.len())
            .context("target workload declaration overflow")?;
        ensure!(
            total as u64 <= MAX_MANIFEST_BYTES,
            "target workload declaration too large"
        );
        let (name, created_at) = value
            .split_once('=')
            .context("target-workload must be NAME=RFC3339")?;
        validate_cell_name(name).map_err(|_| anyhow!("invalid target workload name"))?;
        let created_at = created_at
            .parse()
            .map_err(|_| anyhow!("invalid target workload timestamp"))?;
        workloads.push(WorkloadIdentity {
            name: name.into(),
            created_at,
        });
    }
    workloads.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    ensure!(
        workloads.windows(2).all(|pair| pair[0].name < pair[1].name),
        "duplicate target workload name"
    );
    Ok(Some(workloads))
}

pub(in super::super) fn plan_import(
    bundle: &Path,
    max_bytes: u64,
    expected_sha256: &str,
    expected_manifest_sha256: Option<&str>,
    target: PlanTarget<'_>,
) -> Result<ImportPlan> {
    validate_cell_name(target.cell).map_err(|_| anyhow!("invalid target cell name"))?;
    check_max(target.disk_bytes)?;
    let target_config_sha256 = target.config_sha256.map(str::to_ascii_lowercase);
    if let Some(digest) = &target_config_sha256 {
        ensure!(
            lowercase_sha256(digest),
            "target-config-sha256 must contain exactly 64 hexadecimal characters"
        );
    }
    let expected_manifest = expected_manifest_sha256.map(str::to_ascii_lowercase);
    if let Some(digest) = &expected_manifest {
        ensure!(
            lowercase_sha256(digest),
            "expected-manifest-sha256 must contain exactly 64 hexadecimal characters"
        );
    }
    let workloads = declared_workloads(&target)?;
    let files = verified_files(bundle, max_bytes, Some(expected_sha256))?;
    let manifest_digest = hex::encode(Sha256::digest(&files.manifest_bytes));
    if let Some(expected) = &expected_manifest {
        ensure!(
            expected == &manifest_digest,
            "snapshot manifest SHA-256 does not match independently supplied digest"
        );
    }
    let source = &files.manifest;
    // The local daemon's existing restore requires exact equality, including
    // disk length (not merely sufficient storage capacity). These comparisons
    // only check supplied claims, never observe target state or infer authority.
    let checks = IdentityChecks {
        cell_name: Match::compare(&source.cell_name.as_str(), Some(&target.cell)),
        disk_bytes: Match::compare(&source.disk_bytes, Some(&target.disk_bytes)),
        cell_created_at: Match::compare(&source.cell_created_at, target.created_at.as_ref()),
        cell_config_sha256: Match::compare(
            &source.cell_config_sha256,
            target_config_sha256.as_ref(),
        ),
        workload_inventory: Match::compare(&source.workloads, workloads.as_ref()),
    };
    let mut blockers = vec![
        "portable_import_not_implemented",
        "target_live_identity_not_observed",
        "target_quiescence_and_vmm_socket_tap_disk_handles_not_checked",
        "target_filesystem_free_space_disk_ownership_and_recovery_state_not_checked",
        "bundle_lacks_reconstructable_cell_allocation_and_network_configuration",
        "bundle_lacks_workload_deployment_specs_and_credential_reprovisioning",
        "guest_disk_format_filesystem_consistency_and_target_runtime_compatibility_not_checked",
    ];
    if expected_manifest.is_none() {
        blockers.push("source_manifest_digest_not_independently_supplied");
    }
    let all_match = [
        (
            checks.cell_name,
            "target_cell_name_mismatch",
            "target_cell_name_unknown",
        ),
        (
            checks.disk_bytes,
            "target_disk_length_mismatch",
            "target_disk_length_unknown",
        ),
        (
            checks.cell_created_at,
            "target_cell_incarnation_mismatch",
            "target_cell_incarnation_unknown",
        ),
        (
            checks.cell_config_sha256,
            "target_allocation_fingerprint_mismatch",
            "target_allocation_fingerprint_unknown",
        ),
        (
            checks.workload_inventory,
            "target_workload_inventory_mismatch",
            "target_workload_inventory_unknown",
        ),
    ];
    for (status, mismatch, unknown) in all_match {
        match status {
            Match::Mismatch => blockers.push(mismatch),
            Match::Unknown => blockers.push(unknown),
            Match::Matches => (),
        }
    }
    Ok(ImportPlan {
        source_verified: true,
        source_disk_digest_matched_independent_value: true,
        source_manifest_digest_matched_independent_value: expected_manifest.is_some(),
        source_disk_sha256: source.sha256.clone(),
        source_manifest_sha256: manifest_digest,
        source_cell: source.cell_name.clone(),
        source_snapshot: source.snapshot_id.clone(),
        source_disk_bytes: source.disk_bytes,
        target_cell: target.cell.into(),
        target_disk_bytes: target.disk_bytes,
        target_identity_origin: "operator_declared_not_observed",
        target_identity_checks: checks,
        all_identity_checks_match: all_match
            .iter()
            .all(|(status, _, _)| *status == Match::Matches),
        import_supported: false,
        restore_authorized: false,
        blockers,
    })
}

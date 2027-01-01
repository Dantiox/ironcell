// SPDX-License-Identifier: AGPL-3.0-only
//! One bounded projection of registered state, without guest/host observations.
use super::{AppState, PersistedState, json_err, meta_of};
use axum::{
    extract::{Request, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use ironcell_core::{
    PublicationScope,
    projects::{
        ProjectCell, ProjectGroup, ProjectInventory, ProjectOwner, ProjectWorkload,
        RegisteredPublication, RegisteredWorkloadState,
    },
    validate_cell_name, validate_container_image, validate_container_name,
};
use std::collections::BTreeMap;

// Bound work and JSON size independently of configurable admission limits.
// Reject rather than returning a misleading partial inventory.
const MAX_ROWS: usize = 1024;
const MAX_CELL_ROWS: usize = 512;
const MAX_SAFE_INT: u64 = 9_007_199_254_740_991;
const MAX_RESPONSE: usize = 1024 * 1024;

// Existing image validation is intentionally broad; never project an
// ambiguous legacy userinfo-looking reference as an image name.
fn display_image(value: &str) -> bool {
    if validate_container_image(value).is_err() {
        return false;
    }
    match value.split_once('@') {
        None => true,
        Some((repo, digest)) if !repo.is_empty() => {
            let Some((algorithm, hex)) = digest.split_once(':') else {
                return false;
            };
            let length = match algorithm {
                "sha256" => 64,
                "sha512" => 128,
                _ => return false,
            };
            hex.len() == length
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }
        _ => false,
    }
}

fn project(store: &PersistedState) -> Option<ProjectInventory> {
    if store.cells.len() > MAX_CELL_ROWS
        || store
            .containers
            .len()
            .checked_add(store.pending_deployments.len())?
            > MAX_ROWS
    {
        return None;
    }
    let mut groups = BTreeMap::<Option<&str>, Vec<ProjectWorkload>>::new();
    let mut all_cell_counts = BTreeMap::<&str, usize>::new();
    for (name, cell) in &store.cells {
        if cell.name != *name || validate_cell_name(name).is_err() {
            return None;
        }
    }
    for (name, item) in &store.containers {
        if item.name != *name
            || validate_container_name(name).is_err()
            || !display_image(&item.image)
            || item
                .stack
                .as_deref()
                .is_some_and(|s| validate_container_name(s).is_err())
            || !store.cells.contains_key(&item.cell_name)
            || item.memory_mib == 0
            || item.memory_mib > MAX_SAFE_INT
            || item.vcpus == Some(0)
            || item.volumes.len() > 8
            || item.ports.len() > 128
        {
            return None;
        }
        let state = match item.state.as_str() {
            "running" => RegisteredWorkloadState::Running,
            "stopped" | "exited" => RegisteredWorkloadState::Stopped,
            "starting" => RegisteredWorkloadState::Starting,
            "degraded" => RegisteredWorkloadState::Degraded,
            _ => RegisteredWorkloadState::Unknown,
        };
        let publication = if item.ports.is_empty() {
            RegisteredPublication::None
        } else if item.publication_scope == Some(PublicationScope::GuestOnly) {
            RegisteredPublication::GuestOnly
        } else {
            RegisteredPublication::HostIntent
        };
        *all_cell_counts.entry(&item.cell_name).or_default() += 1;
        groups
            .entry(item.stack.as_deref())
            .or_default()
            .push(ProjectWorkload {
                name: name.clone(),
                image: item.image.clone(),
                cell_name: item.cell_name.clone(),
                state,
                vcpus: item.vcpus,
                memory_mib: item.memory_mib,
                volume_claim_count: item.volumes.len(),
                publication,
                port_count: item.ports.len(),
                has_error: item.last_error.is_some(),
            });
    }
    let mut projected = Vec::with_capacity(groups.len());
    for (stack, workloads) in groups {
        let mut logical_memory_mib = 0u64;
        let mut logical_vcpus = Some(0u64);
        let mut counts = BTreeMap::<&str, usize>::new();
        for w in &workloads {
            logical_memory_mib = logical_memory_mib.checked_add(w.memory_mib)?;
            if logical_memory_mib > MAX_SAFE_INT {
                return None;
            }
            logical_vcpus = match (logical_vcpus, w.vcpus) {
                (Some(sum), Some(cpu)) => Some(sum.checked_add(u64::from(cpu))?),
                _ => None,
            };
            *counts.entry(&w.cell_name).or_default() += 1;
        }
        let cells = counts
            .into_iter()
            .map(|(name, count)| {
                let cell = store.cells.get(name)?;
                Some(ProjectCell {
                    name: name.into(),
                    kind: cell.kind,
                    state: cell.state,
                    other_registered_workloads: all_cell_counts.get(name)?.checked_sub(count)?,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        projected.push(ProjectGroup {
            stack: stack.map(str::to_owned),
            workloads,
            cells,
            logical_vcpus,
            logical_memory_mib,
        });
    }
    // Named groups first; null is a display bucket, not a project/placement.
    projected.sort_by(|a, b| {
        a.stack
            .is_none()
            .cmp(&b.stack.is_none())
            .then_with(|| a.stack.cmp(&b.stack))
    });
    let mut pending = Vec::with_capacity(store.pending_deployments.len());
    for (name, item) in &store.pending_deployments {
        if validate_container_name(name).is_err()
            || !store.cells.contains_key(&item.cell_name)
            || store.containers.contains_key(name)
        {
            return None;
        }
        pending.push(ProjectOwner {
            name: name.clone(),
            cell_name: item.cell_name.clone(),
        });
    }
    let mut retained_volume_owners = Vec::new();
    let mut owners = std::collections::BTreeSet::new();
    for (name, cell) in &store.cells {
        if let Some(owner) = &cell.volume_owner {
            if validate_container_name(owner).is_err() || !owners.insert(owner) {
                return None;
            }
            if let Some(item) = store.containers.get(owner) {
                if item.cell_name != *name {
                    return None;
                }
            } else {
                retained_volume_owners.push(ProjectOwner {
                    name: owner.clone(),
                    cell_name: name.clone(),
                });
            }
        }
    }
    Some(ProjectInventory {
        version: 1,
        groups: projected,
        pending,
        retained_volume_owners,
    })
}

pub(super) async fn get(State(state): State<AppState>, req: Request) -> Response {
    let store = state.store.read().await;
    let projection = project(&store);
    drop(store);
    match projection
        .and_then(|view| serde_json::to_vec(&view).ok())
        .filter(|bytes| bytes.len() <= MAX_RESPONSE)
    {
        Some(bytes) => ([(header::CONTENT_TYPE, "application/json")], bytes).into_response(),
        None => json_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "registered project inventory unavailable",
            &meta_of(req.extensions()).request_id,
        ),
    }
}

/// All outcomes, including authentication and rate-limit errors, are private.
pub(super) async fn no_store(req: Request, next: axum::middleware::Next) -> Response {
    let own = req.uri().path() == "/v1/projects";
    let mut response = next.run(req).await;
    if own {
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-store"),
        );
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use ironcell_core::{
        CellInfo, Config, ContainerInfo, DeployContainerRequest, decide_placement,
    };

    fn cell(name: &str, owner: Option<&str>) -> CellInfo {
        CellInfo {
            guest_variant: Default::default(),
            guest_bundle_pin: None,
            remap_owner: None,
            name: name.into(),
            kind: ironcell_core::CellKind::Shared,
            state: ironcell_core::CellState::Running,
            vcpus: 4,
            memory_mib: 1024,
            reserved_memory_mib: 128,
            disk_gib: 8,
            ip_address: Some("192.0.2.1".into()),
            socket_path: "SECRET-path".into(),
            pid: Some(999),
            process_identity: None,
            container_count: 7,
            pending_deployments: vec!["stale".into()],
            volume_owner: owner.map(str::to_owned),
            created_at: Utc::now(),
            last_error: Some("SECRET-cell".into()),
        }
    }

    fn workload(
        name: &str,
        stack: Option<&str>,
        cell_name: &str,
        vcpus: Option<u32>,
    ) -> ContainerInfo {
        let req: DeployContainerRequest =
            serde_json::from_value(serde_json::json!({"name":name,"image":"alpine"})).unwrap();
        ContainerInfo {
            publication_scope: None,
            colocation_verified: false,
            runtime_profile: None,
            name: name.into(),
            image: req.image.clone(),
            cell_name: cell_name.into(),
            state: "running".into(),
            ports: vec![],
            volumes: vec![],
            stack: stack.map(str::to_owned),
            memory_mib: 128,
            vcpus,
            placement: decide_placement(&req, &[], &Config::default().placement),
            created_at: Utc::now(),
            last_error: None,
        }
    }

    #[test]
    fn exact_grouping_and_declared_intent_no_secrets_or_physical_totals() {
        let mut store = PersistedState::default();
        for (c, o) in [
            ("pool", None),
            ("retained", Some("old-data")),
            ("pending", None),
        ] {
            store.cells.insert(c.into(), cell(c, o));
        }
        let mut a = workload("a", Some("home"), "pool", Some(1));
        a.publication_scope = Some(PublicationScope::GuestOnly);
        a.ports = vec![
            serde_json::from_value(
                serde_json::json!({"host_port":1234,"container_port":1234,"protocol":"tcp"}),
            )
            .unwrap(),
        ];
        a.volumes = vec!["claim:/SECRET-private".into()];
        a.last_error = Some("SECRET-error".into());
        let mut b = workload("b", Some("home"), "pool", None);
        b.state = "stopped".into();
        b.ports = a.ports.clone();
        let mut c = workload("c", None, "pool", Some(2));
        c.state = "SECRET-unknown-state".into();
        store
            .containers
            .extend([("a".into(), a), ("b".into(), b), ("c".into(), c)]);
        store.pending_deployments.insert(
            "uncertain".into(),
            serde_json::from_value(serde_json::json!({"cell_name":"pending","vmm_identity":null}))
                .unwrap(),
        );
        store
            .guest_tokens
            .insert("pool".into(), "SECRET-token".into());
        let result = project(&store).unwrap();
        assert_eq!(result.groups.len(), 2);
        let home = &result.groups[0];
        assert_eq!(home.stack.as_deref(), Some("home"));
        assert_eq!(home.logical_memory_mib, 256);
        assert_eq!(home.logical_vcpus, None);
        assert_eq!(home.cells[0].other_registered_workloads, 1);
        assert_eq!(
            home.workloads[0].publication,
            RegisteredPublication::GuestOnly
        );
        assert_eq!(home.workloads[0].volume_claim_count, 1);
        assert!(home.workloads[0].has_error);
        assert_eq!(
            home.workloads[1].publication,
            RegisteredPublication::HostIntent
        );
        assert_eq!(home.workloads[1].state, RegisteredWorkloadState::Stopped);
        assert_eq!(result.groups[1].stack, None);
        assert_eq!(result.groups[1].logical_vcpus, Some(2));
        assert_eq!(result.groups[1].cells[0].other_registered_workloads, 2);
        assert_eq!(
            result.groups[1].workloads[0].state,
            RegisteredWorkloadState::Unknown
        );
        assert_eq!(result.pending[0].name, "uncertain");
        assert_eq!(result.retained_volume_owners[0].name, "old-data");
        let text = serde_json::to_string(&result).unwrap();
        assert!(!text.contains("SECRET") && !text.contains("192.0.2") && !text.contains("stale"));
        assert_eq!(
            serde_json::from_str::<ProjectInventory>(&text).unwrap(),
            result
        );
    }

    #[test]
    fn malformed_identity_or_orphan_is_not_partial_or_inferred() {
        let mut s = PersistedState::default();
        s.cells.insert("pool".into(), cell("pool", None));
        let item = workload("a", None, "pool", Some(1));
        s.containers.insert("wrong".into(), item.clone());
        assert!(project(&s).is_none());
        s.containers.clear();
        s.containers.insert("a".into(), item);
        s.containers.get_mut("a").unwrap().stack = Some("SECRET".into());
        assert!(project(&s).is_none());
        s.containers.get_mut("a").unwrap().stack = None;
        s.containers.get_mut("a").unwrap().image = "user:SECRET@registry/repo".into();
        assert!(project(&s).is_none());
        s.containers.get_mut("a").unwrap().image = "alpine".into();
        s.containers.get_mut("a").unwrap().memory_mib = MAX_SAFE_INT + 1;
        assert!(project(&s).is_none());
        s.containers.get_mut("a").unwrap().memory_mib = 128;
        s.cells.clear();
        assert!(project(&s).is_none());
        s.cells.insert("pool".into(), cell("pool", None));
        s.pending_deployments.insert(
            "b".into(),
            serde_json::from_value(serde_json::json!({"cell_name":"missing","vmm_identity":null}))
                .unwrap(),
        );
        assert!(project(&s).is_none());
        s.pending_deployments.clear();
        s.cells
            .insert("owner-a".into(), cell("owner-a", Some("old")));
        s.cells
            .insert("owner-b".into(), cell("owner-b", Some("old")));
        assert!(project(&s).is_none());
    }
}

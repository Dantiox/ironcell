// SPDX-License-Identifier: AGPL-3.0-only
//! Read-only simulation over a bounded snapshot of the registered inventory.
use super::{checked_node_usage, json_err, meta_of, workload_admission, AppState, PersistedState};
use axum::{
    extract::{Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use chrono::Utc;
use ironcell_core::{
    capacity::CellAllocation,
    placement::decide_placement_with_reuse_filter,
    stack_plan::{PlanAction, PlanEntry, StackPlan},
    validate::{
        validate_cell_name, validate_container_name, validate_deploy_request, ValidationError,
    },
    workload_capacity::WorkloadUsage,
    BatchDeployRequest, CellInfo, CellState, Config, ContainerInfo, DeployContainerRequest,
    PortForwardRule,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::atomic::Ordering,
    time::Duration,
};

const MAX_ENTRIES: usize = 128;
const MAX_INVENTORY: usize = 4096;
const MAX_BODY: usize = 2 * 1024 * 1024;

pub(super) async fn preview(State(state): State<AppState>, req: Request) -> Response {
    let meta = meta_of(req.extensions());
    // Never echo a deserialize error or the supplied manifest.
    let bytes = match tokio::time::timeout(
        Duration::from_secs(10),
        axum::body::to_bytes(req.into_body(), state.cfg.api.max_body_bytes.min(MAX_BODY)),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        _ => {
            return json_err(
                StatusCode::BAD_REQUEST,
                "could not read bounded stack plan request",
                &meta.request_id,
            )
        }
    };
    let Ok(body) = serde_json::from_slice::<BatchDeployRequest>(&bytes) else {
        return json_err(
            StatusCode::BAD_REQUEST,
            "invalid stack plan request; values omitted",
            &meta.request_id,
        );
    };
    if body.containers.is_empty() || body.containers.len() > MAX_ENTRIES {
        return json_err(
            StatusCode::BAD_REQUEST,
            "stack plan requires 1 to 128 entries",
            &meta.request_id,
        );
    }
    let mut names = BTreeSet::new();
    let mut ports = BTreeSet::new();
    for req in &body.containers {
        if !names.insert(&req.name)
            || req
                .ports
                .iter()
                .any(|p| !ports.insert((p.host_port, &p.protocol)))
        {
            return json_err(
                StatusCode::BAD_REQUEST,
                "duplicate workload name or published port/protocol in manifest",
                &meta.request_id,
            );
        }
    }
    let maintenance_enabled = state.maintenance.read().await.enabled();
    let persistence_healthy = !state.persistence_failed.load(Ordering::Acquire);
    let Some(mut projected) = ({
        let store = state.store.read().await;
        snapshot(&store)
    }) else {
        return json_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "registered inventory exceeds bounded stack preview",
            &meta.request_id,
        );
    };
    let entries = body
        .containers
        .iter()
        .enumerate()
        .map(|(i, req)| {
            let mut entry = entry_for(i + 1, req, &projected);
            classify(&state.cfg, &mut projected, req, &mut entry);
            entry
        })
        .collect();
    let mut response = Json(StackPlan {
        mode: "live_registered_preview".into(),
        maintenance_enabled,
        persistence_healthy,
        live_guest_checked: false,
        note: "Advisory registered-spec and logical-capacity projection in manifest order; no guest, VMM, host firewall or physical resource probe, reservation, or deployment. Earlier creates are assumed successful. Match compares the saved request digest, not live runtime state; actual admission may differ.".into(),
        entries,
    }).into_response();
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

/// Copy only planner-relevant records, not guest tokens or desired intent.
/// Bound even pending port claims before allocating a snapshot.
fn snapshot(store: &PersistedState) -> Option<PersistedState> {
    let count = store
        .cells
        .len()
        .checked_add(store.containers.len())?
        .checked_add(store.port_forwards.len())?
        .checked_add(store.spec_hashes.len())?
        .checked_add(store.pending_deployments.len())?;
    if count > MAX_INVENTORY {
        return None;
    }
    let count = store
        .pending_deployments
        .values()
        .try_fold(count, |n, p| n.checked_add(p.port_intents.len()))?;
    if count > MAX_INVENTORY {
        return None;
    }
    Some(PersistedState {
        cells: store.cells.clone(),
        containers: store.containers.clone(),
        port_forwards: store.port_forwards.clone(),
        spec_hashes: store.spec_hashes.clone(),
        pending_deployments: store.pending_deployments.clone(),
        ..Default::default()
    })
}

fn entry_for(index: usize, req: &DeployContainerRequest, store: &PersistedState) -> PlanEntry {
    let registered = store.containers.get(&req.name);
    PlanEntry {
        entry: index,
        name: validate_container_name(&req.name)
            .is_ok()
            .then(|| req.name.clone()),
        action: PlanAction::Unknown,
        reason: String::new(),
        registered_cell: registered
            .map(|r| r.cell_name.clone())
            .filter(|n| validate_cell_name(n).is_ok()),
        registered_state: registered.map(|r| match r.state.as_str() {
            "running" | "stopped" | "configured" | "exited" | "created" | "degraded" => {
                r.state.clone()
            }
            _ => "unknown".into(),
        }),
        pending_cell: store
            .pending_deployments
            .get(&req.name)
            .map(|p| p.cell_name.clone())
            .filter(|n| validate_cell_name(n).is_ok()),
        proposed_cell: None,
        creates_cell: None,
    }
}

fn classify(
    cfg: &Config,
    store: &mut PersistedState,
    req: &DeployContainerRequest,
    entry: &mut PlanEntry,
) {
    match classify_checked(cfg, store, req, entry) {
        Ok((action, reason)) | Err((action, reason)) => {
            entry.action = action;
            entry.reason = reason;
        }
    }
}

type Decision = (PlanAction, String);
fn conflict(reason: impl Into<String>) -> Decision {
    (PlanAction::Conflict, reason.into())
}
fn unknown(reason: impl Into<String>) -> Decision {
    (PlanAction::Unknown, reason.into())
}

fn classify_checked(
    cfg: &Config,
    store: &mut PersistedState,
    req: &DeployContainerRequest,
    entry: &mut PlanEntry,
) -> Result<Decision, Decision> {
    let api_port = cfg
        .api
        .tcp_addr
        .rsplit(':')
        .next()
        .and_then(|p| p.parse().ok())
        .unwrap_or(9443);
    validate_deploy_request(req, &cfg.placement, api_port, cfg.runtime.guest_agent_port).map_err(
        |e| {
            conflict(match e {
                ValidationError::InvalidName(_) => "invalid identifier".into(),
                ValidationError::InvalidImage(_) => "invalid image reference".into(),
                ValidationError::InvalidEnvKey(_) => "invalid environment key".into(),
                ValidationError::InvalidPort(_) => "invalid or reserved port mapping".into(),
                ValidationError::InvalidWorkload(reason) => reason.to_owned(),
            })
        },
    )?;
    let node_usage = checked_node_usage(cfg, store).map_err(|(status, reason)| {
        if status == StatusCode::CONFLICT {
            conflict(reason)
        } else {
            unknown(reason)
        }
    })?;
    if store.pending_deployments.contains_key(&req.name) {
        return Err(conflict(
            "unfinished deployment reserves this name; explicit reconciliation required",
        ));
    }
    let mut ports = BTreeSet::new();
    for p in &req.ports {
        if !ports.insert((p.host_port, &p.protocol))
            || (p.host_port == cfg.runtime.guest_agent_port && p.protocol == "tcp")
        {
            return Err(conflict("duplicate or reserved guest port"));
        }
        if store
            .pending_deployments
            .values()
            .flat_map(|pending| &pending.port_intents)
            .any(|rule| rule.host_port == p.host_port && rule.protocol == p.protocol)
        {
            return Err(conflict(format!(
                "host port {}/{} held by unfinished deployment",
                p.host_port, p.protocol
            )));
        }
        if store.port_forwards.iter().any(|r| {
            r.host_port == p.host_port && r.protocol == p.protocol && r.container_name != req.name
        }) {
            return Err(conflict(format!(
                "host port {}/{} already reserved",
                p.host_port, p.protocol
            )));
        }
    }
    if let Some(record) = store.containers.get(&req.name) {
        let digest = super::recovery::spec_hash(req)
            .map_err(|_| unknown("could not compare recorded request"))?;
        return match store.spec_hashes.get(&req.name) {
            Some(saved) if saved == &digest && store.cells.contains_key(&record.cell_name) => Ok((
                PlanAction::Match,
                "recorded request digest matches; runtime not checked".into(),
            )),
            Some(saved) if saved == &digest => {
                Err(unknown("recorded request matches but its cell is missing"))
            }
            Some(_) => Err(conflict(
                "recorded request differs; existing data is preserved",
            )),
            None => Err(unknown(
                "legacy workload lacks recorded request digest; existing data is preserved",
            )),
        };
    }
    if cfg.network.auto_port_forward
        && req.ports.len() > workload_admission::MAX_PENDING_PORT_INTENTS
    {
        return Err(conflict("too many port publication intents"));
    }
    let memory = req.memory_mib.unwrap_or(128);
    let vcpus = req.vcpus.unwrap_or(1);
    // Pre-group workloads to avoid scanning all records once per candidate.
    let mut by_cell = BTreeMap::<&str, Vec<&ContainerInfo>>::new();
    for r in store.containers.values() {
        by_cell.entry(&r.cell_name).or_default().push(r);
    }
    let pending_cells: BTreeSet<&str> = store
        .pending_deployments
        .values()
        .map(|p| p.cell_name.as_str())
        .collect();
    let existing: Vec<CellInfo> = store.cells.values().cloned().collect();
    let decision = decide_placement_with_reuse_filter(req, &existing, &cfg.placement, |cell| {
        !pending_cells.contains(cell.name.as_str())
            && WorkloadUsage::from_records(
                by_cell
                    .get(cell.name.as_str())
                    .into_iter()
                    .flatten()
                    .copied(),
            )
            .and_then(|u| {
                u.admit_existing(cell, memory, vcpus, cfg.placement.shared_max_containers)
            })
            .is_ok()
    });
    validate_cell_name(&decision.cell_name)
        .map_err(|_| conflict("invalid selected cell identifier"))?;
    entry.proposed_cell = Some(decision.cell_name.clone());
    entry.creates_cell = Some(decision.create_new_cell);
    let usage = if let Some(cell) = store.cells.get(&decision.cell_name) {
        workload_admission::check_volume_owner(cell, &req.name).map_err(|(_, reason)| conflict(reason))?;
        if cell.kind != decision.cell_kind
            || !matches!(cell.state, CellState::Running | CellState::Stopped)
        {
            return Err(conflict(
                "selected cell has incompatible type or is not ready",
            ));
        }
        workload_admission::check_existing(
            store,
            cell,
            memory,
            vcpus,
            cfg.placement.shared_max_containers,
        )
        .map_err(|(_, reason)| conflict(reason))?
    } else {
        let usage = WorkloadUsage::admit_new(
            decision.cell_kind,
            decision.memory_mib,
            decision.vcpus,
            memory,
            vcpus,
            cfg.placement.shared_max_containers,
        )
        .map_err(|e| conflict(e.to_string()))?;
        let allocation = CellAllocation::new(
            decision.vcpus,
            decision.memory_mib,
            cfg.placement.default_disk_gib,
        )
        .map_err(|e| conflict(e.to_string()))?;
        node_usage
            .with_cell(allocation)
            .and_then(|u| u.check(&cfg.capacity))
            .map_err(|e| conflict(e.to_string()))?;
        let used_ips = store
            .cells
            .values()
            .filter_map(|c| c.ip_address.clone())
            .collect();
        let ip = super::allocate_guest_ip(&cfg.network, &used_ips)
            .map_err(|_| conflict("no guest IP available under configured network"))?;
        store.cells.insert(
            decision.cell_name.clone(),
            CellInfo {
                name: decision.cell_name.clone(),
                kind: decision.cell_kind,
                state: CellState::Running,
                vcpus: allocation.vcpus,
                memory_mib: allocation.memory_mib,
                reserved_memory_mib: 0,
                disk_gib: allocation.disk_gib,
                ip_address: Some(ip),
                socket_path: String::new(),
                pid: None,
                process_identity: None,
                container_count: 0,
                pending_deployments: Vec::new(),
                volume_owner: None,
                created_at: Utc::now(),
                last_error: None,
            },
        );
        usage
    };
    let cell = store
        .cells
        .get_mut(&decision.cell_name)
        .expect("projection selected existing or inserted cell");
    cell.reserved_memory_mib = usage.memory_mib;
    cell.container_count = usage.count;
    if !req.volumes.is_empty() { cell.volume_owner = Some(req.name.clone()); }
    // Projection assumes admission/boot succeeded and never writes it.
    cell.state = CellState::Running;
    if cfg.network.auto_port_forward {
        for p in &req.ports {
            store.port_forwards.push(PortForwardRule {
                host_port: p.host_port,
                container_port: p.container_port,
                protocol: p.protocol.clone(),
                cell_name: decision.cell_name.clone(),
                target_ip: String::new(),
                container_name: req.name.clone(),
                active: false,
            });
        }
    }
    store.containers.insert(
        req.name.clone(),
        ContainerInfo {
            name: req.name.clone(),
            image: String::new(),
            cell_name: decision.cell_name.clone(),
            state: "running".into(),
            ports: Vec::new(),
            volumes: req.volumes.clone(),
            stack: None,
            memory_mib: memory,
            vcpus: Some(vcpus),
            placement: decision,
            created_at: Utc::now(),
            last_error: None,
        },
    );
    Ok((PlanAction::Create, "new workload fits projected registered logical capacity; guest and host readiness not checked".into()))
}

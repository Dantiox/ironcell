// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded registered-state preview and serialized, checked stack apply.
use super::{
    AppState, PersistedState, RequestMeta, checked_node_usage, deploy_checked, json_err, meta_of,
    workload_admission,
};
use ironcell_client::public_quay::PublicRegistry;
use axum::{
    Json,
    extract::{Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use chrono::Utc;
use ironcell_core::{
    AuditEvent, AuditOutcome, BatchDeployRequest, CellInfo, CellState, Config, ContainerInfo,
    DeployContainerRequest, PortForwardRule,
    capacity::CellAllocation,
    catalog::{KumaCatalogApply, KumaCatalogRequest, MemosCatalogApply, MemosCatalogRequest, VikunjaCatalogApply, VikunjaCatalogRequest, PublicCatalogApply, PublicCatalogRequest},
    placement::decide_placement_with_context,
    stack_plan::{
        ApplyAction, ApplyEntry, CheckedStackApply, CheckedStackApplyRequest, PlanAction,
        PlanEntry, StackPlan,
    },
    validate::{
        ValidationError, validate_cell_name, validate_container_name, validate_deploy_request,
    },
    workload_capacity::WorkloadUsage,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

const MAX_ENTRIES: usize = 128;
const MAX_INVENTORY: usize = 4096;
const MAX_BODY: usize = 2 * 1024 * 1024;

const MAX_FINGERPRINT: usize = 16 * 1024 * 1024;
static APPLY_EPOCH: AtomicU64 = AtomicU64::new(0);
static PLAN_KEY: OnceLock<Option<ring::hmac::Key>> = OnceLock::new();

// Consuming a checked plan invalidates all previous previews even if
// no registry change was observed. Drop also invalidates previews made
// during a canceled or failed attempt. No replay of a failed plan.
struct ApplyEpochGuard;
impl ApplyEpochGuard {
    fn begin() -> Option<Self> {
        APPLY_EPOCH
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_add(1))
            .ok()?;
        Some(Self)
    }
}
impl Drop for ApplyEpochGuard {
    fn drop(&mut self) {
        let _ = APPLY_EPOCH.try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_add(1));
    }
}

fn plan_key() -> Option<&'static ring::hmac::Key> {
    use ring::rand::{SecureRandom, SystemRandom};
    PLAN_KEY
        .get_or_init(|| {
            let mut bytes = [0u8; 32];
            SystemRandom::new().fill(&mut bytes).ok()?;
            Some(ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &bytes))
        })
        .as_ref()
}

struct BoundedMac {
    ctx: ring::hmac::Context,
    written: usize,
}
impl Write for BoundedMac {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.written = self
            .written
            .checked_add(data.len())
            .filter(|n| *n <= MAX_FINGERPRINT)
            .ok_or_else(|| io::Error::other("bounded plan fingerprint exceeded"))?;
        self.ctx.update(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum PlanPurpose<'a> {
    Stack,
    Kuma,
    Memos,
    Vikunja,
    Public(&'a PublicCatalogRequest),
    Provider(PublicRegistry, &'a PublicCatalogRequest),
}
impl PlanPurpose<'_> {
    fn is_catalog(self) -> bool { !matches!(self, Self::Stack) }
}

fn fingerprint(
    key: &ring::hmac::Key,
    actor: &str,
    body: &[DeployContainerRequest],
    cfg: &Config,
    store: &PersistedState,
    conditions: (bool, bool, u64),
    purpose: PlanPurpose<'_>,
) -> Option<String> {
    let mut mac = BoundedMac {
        ctx: ring::hmac::Context::with_key(key),
        written: 0,
    };
    // Structured, bounded canonical typed input. Guest tokens are never
    // copied into the planner snapshot. The HMAC prevents a public digest
    // from becoming an offline oracle for environment or command values.
    serde_json::to_writer(
        &mut mac,
        &(
            match purpose {
                PlanPurpose::Stack => "ironcell.checked-stack.v1",
                PlanPurpose::Kuma => "ironcell.catalog.uptime-kuma.v1",
                PlanPurpose::Memos => "ironcell.catalog.memos.private.v1",
                PlanPurpose::Vikunja => "ironcell.catalog.vikunja.private.v1",
                PlanPurpose::Public(_) => "ironcell.catalog.public.v1",
                PlanPurpose::Provider(PublicRegistry::Quay,_) => "ironcell.catalog.quay.v1",
                PlanPurpose::Provider(PublicRegistry::Ghcr,_) => "ironcell.catalog.ghcr.v1",
            },
            match purpose { PlanPurpose::Public(descriptor) | PlanPurpose::Provider(_,descriptor) => Some(descriptor), _ => None },
            actor,
            body,
            cfg,
            store,
            conditions,
        ),
    )
    .ok()?;
    Some(hex::encode(mac.ctx.sign().as_ref()))
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn equal_digest(a: &str, b: &str) -> bool {
    valid_digest(a)
        && valid_digest(b)
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |diff, (x, y)| diff | (x ^ y))
            == 0
}

fn valid_manifest(items: &[DeployContainerRequest]) -> bool {
    if items.is_empty() || items.len() > MAX_ENTRIES {
        return false;
    }
    let mut names = BTreeSet::new();
    let mut ports = BTreeSet::new();
    items.iter().all(|req| {
        names.insert(&req.name)
            && (req.publication_scope.is_some() || req
                .ports
                .iter()
                .all(|p| ports.insert((p.host_port, &p.protocol))))
    })
}

/// Reject unknown fields that typed serde would otherwise discard. Defaults
/// may be omitted. This keeps preview/apply strict without changing legacy
/// single-container or unguarded batch request compatibility.
fn known_fields(raw: &serde_json::Value, typed: &serde_json::Value) -> bool {
    match (raw, typed) {
        (serde_json::Value::Object(a), serde_json::Value::Object(b)) => a
            .iter()
            .all(|(k, v)| b.get(k).is_some_and(|expected| known_fields(v, expected))),
        (serde_json::Value::Array(a), serde_json::Value::Array(b)) => {
            a.len() == b.len()
                && a.iter()
                    .zip(b)
                    .all(|(v, expected)| known_fields(v, expected))
        }
        (serde_json::Value::Array(_), _) | (serde_json::Value::Object(_), _) => false,
        _ => true,
    }
}

// serde's typed struct parsing rejects duplicate struct fields, but a
// BTreeMap normally silently keeps the last value for duplicate JSON keys.
// Reject duplicates at every depth to remove ambiguous manifest semantics.
struct UniqueJson;
impl<'de> serde::Deserialize<'de> for UniqueJson {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = UniqueJson;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("JSON without duplicate keys")
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(UniqueJson)
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(UniqueJson)
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(UniqueJson)
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(UniqueJson)
            }
            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(UniqueJson)
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(UniqueJson)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                while seq.next_element::<UniqueJson>()?.is_some() {}
                Ok(UniqueJson)
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut keys = BTreeSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !keys.insert(key) {
                        return Err(serde::de::Error::custom("duplicate JSON key"));
                    }
                    map.next_value::<UniqueJson>()?;
                }
                Ok(UniqueJson)
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

fn parse_strict<T: serde::de::DeserializeOwned + serde::Serialize>(bytes: &[u8]) -> Option<T> {
    serde_json::from_slice::<UniqueJson>(bytes).ok()?;
    let value = serde_json::from_slice::<T>(bytes).ok()?;
    let raw = serde_json::from_slice(bytes).ok()?;
    let canonical = serde_json::to_value(&value).ok()?;
    known_fields(&raw, &canonical).then_some(value)
}

async fn read_body(state: &AppState, req: Request) -> Option<axum::body::Bytes> {
    tokio::time::timeout(
        Duration::from_secs(10),
        axum::body::to_bytes(req.into_body(), state.cfg.api.max_body_bytes.min(MAX_BODY)),
    )
    .await
    .ok()?
    .ok()
}

fn projected_entries(
    cfg: &Config,
    projected: &mut PersistedState,
    items: &[DeployContainerRequest],
) -> Vec<PlanEntry> {
    items
        .iter()
        .enumerate()
        .map(|(i, req)| {
            let mut entry = entry_for(i + 1, req, projected);
            classify(cfg, projected, req, &mut entry);
            entry
        })
        .collect()
}

async fn current_plan(
    state: &AppState,
    actor: &str,
    items: &[DeployContainerRequest],
    purpose: PlanPurpose<'_>,
) -> Option<StackPlan> {
    let maintenance_enabled = state.maintenance.read().await.enabled();
    let persistence_healthy = !state.persistence_failed.load(Ordering::Acquire);
    let mut projected = {
        let store = state.store.read().await;
        snapshot(&store)?
    };
    let plan_digest = plan_key().and_then(|key| {
        fingerprint(
            key,
            actor,
            items,
            &state.cfg,
            &projected,
            (
                maintenance_enabled,
                persistence_healthy,
                APPLY_EPOCH.load(Ordering::Acquire),
            ),
            purpose,
        )
    });
    let entries = projected_entries(&state.cfg, &mut projected, items);
    Some(StackPlan {
        mode: "live_registered_preview".into(),
        maintenance_enabled,
        persistence_healthy,
        live_guest_checked: false,
        note: "Advisory registered-spec and logical-capacity projection in manifest order; no guest, VMM, host firewall or physical resource probe, reservation, or deployment. Earlier creates are assumed successful. Match compares the saved request digest, not live runtime state; actual admission may differ.".into(),
        plan_digest,
        entries,
    })
}

fn private_json<T: serde::Serialize>(value: T) -> Response {
    let mut response = Json(value).into_response();
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

pub(super) async fn preview(State(state): State<AppState>, req: Request) -> Response {
    let meta = meta_of(req.extensions());
    let Some(bytes) = read_body(&state, req).await else {
        return json_err(
            StatusCode::BAD_REQUEST,
            "could not read bounded stack plan request",
            &meta.request_id,
        );
    };
    let Some(body) = parse_strict::<BatchDeployRequest>(&bytes) else {
        return json_err(
            StatusCode::BAD_REQUEST,
            "invalid stack plan request; values omitted",
            &meta.request_id,
        );
    };
    if !valid_manifest(&body.containers) {
        return json_err(
            StatusCode::BAD_REQUEST,
            "stack requires 1 to 128 entries with unique names and port/protocol pairs",
            &meta.request_id,
        );
    }
    let Some(plan) = current_plan(&state, &meta.actor, &body.containers, PlanPurpose::Stack).await else {
        return json_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "registered inventory exceeds bounded stack preview",
            &meta.request_id,
        );
    };
    private_json(plan)
}

fn catalog_fresh(state: &AppState, plan: &StackPlan, name: &str) -> bool {
    if plan.entries.len() != 1 {
        return false;
    }
    let entry = &plan.entries[0];
    if entry.action != PlanAction::Create || entry.name.as_deref() != Some(name)
        || entry.registered_cell.is_some() || entry.registered_state.is_some()
        || entry.pending_cell.is_some() || entry.creates_cell != Some(true) {
        return false;
    }
    let Some(cell) = entry.proposed_cell.as_deref().filter(|n| validate_cell_name(n).is_ok()) else { return false; };
    fresh_cell_paths(&state.cfg, cell)
}

pub(super) fn fresh_cell_paths(cfg: &Config, cell: &str) -> bool {
    if validate_cell_name(cell).is_err() { return false; }
    // A missing registry entry alone cannot prove that physical data is
    // absent. A catalog create never claims a retained or uninspectable path.
    [
        cfg.state_dir.join("vms").join(cell),
        cfg.state_dir.join("snapshots").join(cell),
        cfg.runtime.run_dir.join(format!("{cell}.sock")),
    ].iter().all(|path| {
        let Some(parent) = path.parent() else { return false; };
        match std::fs::symlink_metadata(parent) {
            Ok(meta) if !meta.is_dir() => return false,
            Err(error) if error.kind() != io::ErrorKind::NotFound => return false,
            _ => {}
        }
        matches!(std::fs::symlink_metadata(path), Err(ref error) if error.kind() == io::ErrorKind::NotFound)
    })
}

async fn read_catalog_body(state: &AppState, req: Request) -> Option<axum::body::Bytes> {
    tokio::time::timeout(
        Duration::from_secs(10),
        axum::body::to_bytes(req.into_body(), state.cfg.api.max_body_bytes.min(4096)),
    ).await.ok()?.ok()
}

fn catalog_plan_response(state: &AppState, mut plan: StackPlan, name: &str) -> Response {
    if !catalog_fresh(state, &plan, name) {
        plan.plan_digest = None;
        if let Some(entry) = plan.entries.first_mut().filter(|e| matches!(e.action, PlanAction::Create | PlanAction::Match)) {
            entry.action = PlanAction::Conflict;
            entry.reason = "catalog requires a fresh isolated cell; retained data recovery is manual".into();
        }
    }
    if plan.maintenance_enabled || !plan.persistence_healthy {
        plan.plan_digest = None;
    }
    private_json(plan)
}

pub(super) async fn catalog_preview(State(state): State<AppState>, req: Request) -> Response {
    let meta = meta_of(req.extensions());
    let Some(body) = read_catalog_body(&state, req).await
        .and_then(|b| parse_strict::<KumaCatalogRequest>(&b)) else {
        return json_err(StatusCode::BAD_REQUEST, "invalid catalog request; values omitted", &meta.request_id);
    };
    let Ok(workload) = body.workload() else {
        return json_err(StatusCode::BAD_REQUEST, "invalid catalog name or host port", &meta.request_id);
    };
    let Some(plan) = current_plan(&state, &meta.actor, &[workload], PlanPurpose::Kuma).await else {
        return json_err(StatusCode::SERVICE_UNAVAILABLE, "registered inventory exceeds bounded catalog preview", &meta.request_id);
    };
    catalog_plan_response(&state, plan, &body.name)
}

pub(super) async fn memos_no_store(req: Request, next: axum::middleware::Next) -> Response {
    let own = matches!(req.uri().path(), "/v1/catalog/memos/plan" | "/v1/catalog/memos/apply" | "/v1/catalog/vikunja/plan" | "/v1/catalog/vikunja/apply");
    let mut response = next.run(req).await;
    if own {
        response.headers_mut().insert(axum::http::header::CACHE_CONTROL, axum::http::HeaderValue::from_static("no-store"));
    }
    response
}

pub(super) async fn memos_preview(State(state): State<AppState>, req: Request) -> Response {
    let meta = meta_of(req.extensions());
    let Some(body) = read_catalog_body(&state, req).await
        .and_then(|b| parse_strict::<MemosCatalogRequest>(&b)) else {
        return json_err(StatusCode::BAD_REQUEST, "invalid private Memos catalog request; values omitted", &meta.request_id);
    };
    let Ok(workload) = body.workload() else {
        return json_err(StatusCode::BAD_REQUEST, "invalid catalog name or missing trusted-host access acknowledgement", &meta.request_id);
    };
    let Some(plan) = current_plan(&state, &meta.actor, &[workload], PlanPurpose::Memos).await else {
        return json_err(StatusCode::SERVICE_UNAVAILABLE, "registered inventory exceeds bounded catalog preview", &meta.request_id);
    };
    catalog_plan_response(&state, plan, &body.name)
}

pub(super) async fn vikunja_preview(State(state): State<AppState>, req: Request) -> Response {
    let meta = meta_of(req.extensions());
    let Some(body) = read_catalog_body(&state, req).await
        .and_then(|b| parse_strict::<VikunjaCatalogRequest>(&b)) else {
        return json_err(StatusCode::BAD_REQUEST, "invalid private Vikunja catalog request; values omitted", &meta.request_id);
    };
    let Ok(workload) = body.workload() else {
        return json_err(StatusCode::BAD_REQUEST, "invalid catalog name or missing private setup acknowledgements", &meta.request_id);
    };
    if state.cfg.network.egress_policy != ironcell_core::config::EgressPolicy::InternetOnly {
        return json_err(StatusCode::CONFLICT, "private Vikunja requires configured internet_only network policy", &meta.request_id);
    }
    let Some(plan) = current_plan(&state, &meta.actor, &[workload], PlanPurpose::Vikunja).await else {
        return json_err(StatusCode::SERVICE_UNAVAILABLE, "registered inventory exceeds bounded catalog preview", &meta.request_id);
    };
    catalog_plan_response(&state, plan, &body.name)
}

fn public_ticket_valid(actor: &str, body: &PublicCatalogRequest) -> bool {
    super::public_hub::verify_install_ticket(actor, &body.repository, &body.tag, &body.manifest_digest, &body.resolution_ticket)
}

fn provider_purpose(provider:Option<PublicRegistry>, body:&PublicCatalogRequest)->PlanPurpose<'_>{
    match provider{Some(registry)=>PlanPurpose::Provider(registry,body),None=>PlanPurpose::Public(body)}
}
fn provider_ticket_valid(provider:Option<PublicRegistry>,actor:&str,body:&PublicCatalogRequest)->bool{
    match provider{Some(registry)=>super::public_quay::verify_install(registry,actor,body),None=>public_ticket_valid(actor,body)}
}
fn provider_workload(provider:Option<PublicRegistry>,body:&PublicCatalogRequest)->Result<DeployContainerRequest,ironcell_core::validate::ValidationError>{
    // Construct the exact same least-privilege descriptor as Docker. Only
    // the closed route-selected registry host changes; never accept an image
    // reference, registry string, tag fallback, or alternate privileges.
    let mut workload=body.workload()?;
    if let Some(registry)=provider {
        workload.image=format!("{}/{}@{}",registry.host(),body.repository,body.manifest_digest);
    }
    Ok(workload)
}
pub(super) async fn public_preview(State(state):State<AppState>,req:Request)->Response{public_preview_for(None,state,req).await}
pub(super) async fn quay_preview(State(state):State<AppState>,req:Request)->Response{public_preview_for(Some(PublicRegistry::Quay),state,req).await}
pub(super) async fn ghcr_preview(State(state):State<AppState>,req:Request)->Response{public_preview_for(Some(PublicRegistry::Ghcr),state,req).await}
async fn public_preview_for(provider:Option<PublicRegistry>,state:AppState,req:Request)->Response {
    let meta = meta_of(req.extensions());
    let Some(body) = read_catalog_body(&state, req).await
        .and_then(|b| parse_strict::<PublicCatalogRequest>(&b)) else {
        return json_err(StatusCode::BAD_REQUEST, "invalid public catalog request; values omitted", &meta.request_id);
    };
    let Ok(workload) = provider_workload(provider,&body) else {
        return json_err(StatusCode::BAD_REQUEST, "invalid public image or workload descriptor", &meta.request_id);
    };
    if !provider_ticket_valid(provider,&meta.actor, &body) {
        return json_err(StatusCode::CONFLICT, "public image inspection expired or mismatched; resolve and inspect again", &meta.request_id);
    }
    let Some(plan) = current_plan(&state, &meta.actor, &[workload], provider_purpose(provider,&body)).await else {
        return json_err(StatusCode::SERVICE_UNAVAILABLE, "registered inventory exceeds bounded catalog preview", &meta.request_id);
    };
    catalog_plan_response(&state, plan, &body.name)
}

fn same_decision(expected: &PlanEntry, actual: &PlanEntry) -> bool {
    expected.action == actual.action
        && expected.name == actual.name
        && expected.registered_cell == actual.registered_cell
        && expected.registered_state == actual.registered_state
        && expected.pending_cell == actual.pending_cell
        && expected.proposed_cell == actual.proposed_cell
        && expected.creates_cell == actual.creates_cell
}

async fn outcome(
    state: &AppState,
    index: usize,
    name: String,
    action: ApplyAction,
    reason: &str,
    failure_status: Option<u16>,
) -> ApplyEntry {
    let store = state.store.read().await;
    let registered = store.containers.get(&name);
    ApplyEntry {
        entry: index + 1,
        name: name.clone(),
        action,
        reason: reason.into(),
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
            .get(&name)
            .map(|p| p.cell_name.clone())
            .filter(|n| validate_cell_name(n).is_ok()),
        failure_status,
    }
}

async fn execute_checked(
    state: &AppState,
    body: CheckedStackApplyRequest,
    plan: StackPlan,
    meta: &RequestMeta,
) -> CheckedStackApply {
    let mut entries = Vec::with_capacity(body.containers.len());
    let mut halted = false;
    for (index, (req, expected)) in body.containers.into_iter().zip(plan.entries).enumerate() {
        let name = req.name.clone();
        let (action, reason, status) = if halted {
            (ApplyAction::Skipped, "earlier_entry_not_completed", None)
        } else {
            // Previous successful real creation may have changed registered
            // allocations differently from the simulated projection. Check
            // the next decision before any further side effect.
            let actual = {
                let store = state.store.read().await;
                snapshot(&store).map(|mut projected| {
                    let mut entry = entry_for(index + 1, &req, &projected);
                    classify(&state.cfg, &mut projected, &req, &mut entry);
                    entry
                })
            };
            if state.persistence_failed.load(Ordering::Acquire)
                || actual.as_ref().is_none_or(|a| !same_decision(&expected, a))
            {
                halted = true;
                (ApplyAction::Drift, "registered_plan_changed", None)
            } else if expected.action == PlanAction::Match {
                // A match is deliberately a registry no-op, not the normal
                // single-deploy reapply path, which can boot/resume a guest.
                (ApplyAction::Matched, "registered_spec_matches_noop", None)
            } else {
                match deploy_checked(state, req, meta,true).await {
                    Ok(info)
                        if info.name == name
                            && expected.proposed_cell.as_deref()
                                == Some(info.cell_name.as_str())
                            && info.state == "running"
                            && info.last_error.is_none() =>
                    {
                        (ApplyAction::Created, "registered_deployment_created", None)
                    }
                    Ok(_) => {
                        halted = true;
                        (ApplyAction::Drift, "deployment_differed_from_plan", None)
                    }
                    Err((status, _)) => {
                        // This may follow a durable reservation, started VM,
                        // guest operation or failed publication. No rollback
                        // or automatic retry is attempted.
                        halted = true;
                        (
                            ApplyAction::Failed,
                            "deployment_failed_or_uncertain",
                            Some(status.as_u16()),
                        )
                    }
                }
            }
        };
        state
            .audit
            .record(&AuditEvent::new(
                &meta.request_id,
                &meta.actor,
                &meta.source,
                "stack.checked_apply.entry",
                &name,
                if matches!(action, ApplyAction::Created | ApplyAction::Matched) {
                    AuditOutcome::Success
                } else {
                    AuditOutcome::Failure
                },
                Some(reason.into()),
            ))
            .await;
        entries.push(outcome(state, index, name, action, reason, status).await);
    }
    let complete = !halted;
    state
        .audit
        .record(&AuditEvent::new(
            &meta.request_id,
            &meta.actor,
            &meta.source,
            "stack.checked_apply",
            "node",
            if complete {
                AuditOutcome::Success
            } else {
                AuditOutcome::Failure
            },
            Some(format!("entries={} complete={complete}", entries.len())),
        ))
        .await;
    CheckedStackApply {
        mode: "checked_registered_apply".into(),
        complete,
        live_guest_checked: false,
        entries,
    }
}

pub(super) async fn apply(State(state): State<AppState>, req: Request) -> Response {
    // This is a mutating matched route. Middleware already holds the
    // node-wide mutation lock and revalidated the queued credential.
    let meta = meta_of(req.extensions());
    let Some(bytes) = read_body(&state, req).await else {
        return json_err(
            StatusCode::BAD_REQUEST,
            "could not read bounded checked apply request",
            &meta.request_id,
        );
    };
    let Some(body) = parse_strict::<CheckedStackApplyRequest>(&bytes) else {
        return json_err(
            StatusCode::BAD_REQUEST,
            "invalid checked apply request; values omitted",
            &meta.request_id,
        );
    };
    apply_checked_request(&state, &meta, body, PlanPurpose::Stack).await
}

pub(super) async fn catalog_apply(State(state): State<AppState>, req: Request) -> Response {
    let meta = meta_of(req.extensions());
    let Some(body) = read_catalog_body(&state, req).await
        .and_then(|b| parse_strict::<KumaCatalogApply>(&b)) else {
        return json_err(StatusCode::BAD_REQUEST, "invalid catalog apply request; values omitted", &meta.request_id);
    };
    let Ok(workload) = (KumaCatalogRequest { name: body.name, host_port: body.host_port }).workload() else {
        return json_err(StatusCode::BAD_REQUEST, "invalid catalog name or host port", &meta.request_id);
    };
    apply_checked_request(&state, &meta, CheckedStackApplyRequest {
        plan_digest: body.plan_digest, containers: vec![workload],
    }, PlanPurpose::Kuma).await
}

pub(super) async fn memos_apply(State(state): State<AppState>, req: Request) -> Response {
    let meta = meta_of(req.extensions());
    let Some(body) = read_catalog_body(&state, req).await
        .and_then(|b| parse_strict::<MemosCatalogApply>(&b)) else {
        return json_err(StatusCode::BAD_REQUEST, "invalid private Memos catalog apply; values omitted", &meta.request_id);
    };
    let Ok(workload) = (MemosCatalogRequest {
        name: body.name, trusted_host_access_acknowledged: body.trusted_host_access_acknowledged,
    }).workload() else {
        return json_err(StatusCode::BAD_REQUEST, "invalid catalog name or missing trusted-host access acknowledgement", &meta.request_id);
    };
    apply_checked_request(&state, &meta, CheckedStackApplyRequest {
        plan_digest: body.plan_digest, containers: vec![workload],
    }, PlanPurpose::Memos).await
}

pub(super) async fn vikunja_apply(State(state): State<AppState>, req: Request) -> Response {
    let meta = meta_of(req.extensions());
    let Some(body) = read_catalog_body(&state, req).await
        .and_then(|b| parse_strict::<VikunjaCatalogApply>(&b)) else {
        return json_err(StatusCode::BAD_REQUEST, "invalid private Vikunja catalog apply; values omitted", &meta.request_id);
    };
    let Ok(workload) = (VikunjaCatalogRequest {
        name: body.name, trusted_host_access_acknowledged: body.trusted_host_access_acknowledged,
        private_registration_setup_acknowledged: body.private_registration_setup_acknowledged,
    }).workload() else {
        return json_err(StatusCode::BAD_REQUEST, "invalid catalog name or missing private setup acknowledgements", &meta.request_id);
    };
    if state.cfg.network.egress_policy != ironcell_core::config::EgressPolicy::InternetOnly {
        return json_err(StatusCode::CONFLICT, "private Vikunja requires configured internet_only network policy", &meta.request_id);
    }
    apply_checked_request(&state, &meta, CheckedStackApplyRequest {
        plan_digest: body.plan_digest, containers: vec![workload],
    }, PlanPurpose::Vikunja).await
}

pub(super) async fn public_apply(State(state):State<AppState>,req:Request)->Response{public_apply_for(None,state,req).await}
pub(super) async fn quay_apply(State(state):State<AppState>,req:Request)->Response{public_apply_for(Some(PublicRegistry::Quay),state,req).await}
pub(super) async fn ghcr_apply(State(state):State<AppState>,req:Request)->Response{public_apply_for(Some(PublicRegistry::Ghcr),state,req).await}
async fn public_apply_for(provider:Option<PublicRegistry>,state:AppState,req:Request)->Response {
    let meta = meta_of(req.extensions());
    let Some(body) = read_catalog_body(&state, req).await
        .and_then(|b| parse_strict::<PublicCatalogApply>(&b)) else {
        return json_err(StatusCode::BAD_REQUEST, "invalid public catalog apply request; values omitted", &meta.request_id);
    };
    let (body, plan_digest) = body.into_request();
    let Ok(workload) = provider_workload(provider,&body) else {
        return json_err(StatusCode::BAD_REQUEST, "invalid public image or workload descriptor", &meta.request_id);
    };
    if !provider_ticket_valid(provider,&meta.actor, &body) {
        return json_err(StatusCode::CONFLICT, "public image inspection expired or mismatched; resolve and inspect again", &meta.request_id);
    }
    apply_checked_request(&state, &meta, CheckedStackApplyRequest {
        plan_digest, containers: vec![workload],
    }, provider_purpose(provider,&body)).await
}

async fn apply_checked_request(state: &AppState, meta: &RequestMeta, body: CheckedStackApplyRequest, purpose: PlanPurpose<'_>) -> Response {
    if !valid_digest(&body.plan_digest) || !valid_manifest(&body.containers) {
        return json_err(
            StatusCode::BAD_REQUEST,
            "invalid plan digest or checked stack manifest",
            &meta.request_id,
        );
    }
    let Some(plan) = current_plan(state, &meta.actor, &body.containers, purpose).await else {
        return json_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "registered inventory exceeds bounded checked apply",
            &meta.request_id,
        );
    };
    let Some(digest) = plan.plan_digest.as_ref() else {
        return json_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "checked plan fingerprint unavailable",
            &meta.request_id,
        );
    };
    if !equal_digest(digest, &body.plan_digest)
        || matches!(purpose, PlanPurpose::Public(descriptor) if !public_ticket_valid(&meta.actor, descriptor))
        || matches!(purpose, PlanPurpose::Provider(registry,descriptor) if !provider_ticket_valid(Some(registry),&meta.actor,descriptor))
        || plan.maintenance_enabled
        || !plan.persistence_healthy
        || purpose.is_catalog() && !catalog_fresh(state, &plan, &body.containers[0].name)
        || plan
            .entries
            .iter()
            .any(|entry| !matches!(entry.action, PlanAction::Create | PlanAction::Match))
    {
        state
            .audit
            .record(&AuditEvent::new(
                &meta.request_id,
                &meta.actor,
                &meta.source,
                "stack.checked_apply",
                "node",
                AuditOutcome::Denied,
                Some("plan stale or not applicable".into()),
            ))
            .await;
        return json_err(
            StatusCode::CONFLICT,
            "plan stale or not applicable; obtain a new preview; no entry attempted",
            &meta.request_id,
        );
    }
    let Some(_epoch) = ApplyEpochGuard::begin() else {
        return json_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "checked plan epoch exhausted",
            &meta.request_id,
        );
    };
    private_json(execute_checked(state, body, plan, meta).await)
}

/// Copy only planner-relevant records and desired intent, never guest tokens.
/// Bound even pending port claims before allocating a snapshot.
fn snapshot(store: &PersistedState) -> Option<PersistedState> {
    store.validate_startup_numeric_inert().ok()?;
    let count = store
        .cells
        .len()
        .checked_add(store.containers.len())?
        .checked_add(store.port_forwards.len())?
        .checked_add(store.guest_only_owners.len())?
        .checked_add(store.spec_hashes.len())?
        .checked_add(store.remap_container_ids.len())?
        .checked_add(store.pending_deployments.len())?
        .checked_add(store.desired_cells.len())?
        .checked_add(store.desired_containers.len())?;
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
        schema_version: store.schema_version,
        numeric_remap_ledger: store.numeric_remap_ledger.clone(),
        sealed_numeric_echo_ledger:store.sealed_numeric_echo_ledger.clone(),
        cells: store.cells.clone(),
        containers: store.containers.clone(),
        port_forwards: store.port_forwards.clone(),
        guest_only_owners:store.guest_only_owners.clone(),
        spec_hashes: store.spec_hashes.clone(),
        remap_container_ids: store.remap_container_ids.clone(),
        pending_deployments: store.pending_deployments.clone(),
        desired_cells: store.desired_cells.clone(),
        desired_containers: store.desired_containers.clone(),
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
    super::check_guest_only_selection(store,&req.name,req.publication_scope,None).map_err(|(_,reason)|conflict(reason))?;
    let mut ports = BTreeSet::new();
    for p in &req.ports {
        if !ports.insert((p.host_port, &p.protocol))
            || (p.host_port == cfg.runtime.guest_agent_port && p.protocol == "tcp")
        {
            return Err(conflict("duplicate or reserved guest port"));
        }
        if req.publication_scope.is_some(){continue;}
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
        if store.cells.get(&record.cell_name).is_some_and(|cell|cell.state==CellState::RecoveryRequired) {
            return Err(conflict("interrupted VM launch; operator reconciliation required"));
        }
        if let Some(profile)=req.runtime_profile {
            return Err(conflict(format!("{} requires a fresh workload; existing data is preserved",profile.spec().name)));
        }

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
    ironcell_core::validate::validate_new_placement(req,&cfg.placement).map_err(|e|conflict(e.to_string()))?;
    ironcell_core::validate::validate_new_workload_identity(req)
        .map_err(|e| conflict(e.to_string()))?;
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
    let decision = decide_placement_with_context(req, &existing, &cfg.placement,true, |cell| {
        !pending_cells.contains(cell.name.as_str())
            && by_cell.get(cell.name.as_str()).is_none_or(|records|records.iter().all(|item|item.colocation_verified))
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
    ironcell_core::validate::validate_selected_placement(req,&cfg.placement,decision.cell_kind).map_err(|e|conflict(e.to_string()))?;
    super::check_guest_only_selection(store,&req.name,req.publication_scope,Some(&decision.cell_name)).map_err(|(_,reason)|conflict(reason))?;
    entry.proposed_cell = Some(decision.cell_name.clone());
    entry.creates_cell = Some(decision.create_new_cell);
    if let Some(profile)=req.runtime_profile.filter(|_|!decision.create_new_cell || !fresh_cell_paths(cfg,&decision.cell_name)) {
        return Err(conflict(format!("{} requires a fresh isolated cell; retained data recovery is manual",profile.spec().name)));
    }

    let usage = if let Some(cell) = store.cells.get(&decision.cell_name) {
        workload_admission::check_volume_owner(cell, &req.name).map_err(|(_, reason)| conflict(reason))?;
        super::check_guest_only_owner(store,cell,&req.name,req.publication_scope).map_err(|(_,reason)|conflict(reason))?;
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
        super::check_guest_only_new_ip(store,req.publication_scope,&ip).map_err(|(_,reason)|conflict(reason))?;
        store.cells.insert(
            decision.cell_name.clone(),
            CellInfo {
                guest_variant: Default::default(), guest_bundle_pin: None, remap_owner: None,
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
    // This is a read-only synthetic projection. Never read or fabricate asset
    // pins in a plan, but fence subsequent entries from the remap cell.
    if req.runtime_profile==Some(ironcell_core::RuntimeProfile::HttpEchoRemapV1){
        cell.guest_variant=ironcell_core::GuestVariant::WorkloadRootRemapV1;
        cell.remap_owner=Some(req.name.clone());
    }
    // Projection assumes admission/boot succeeded and never writes it.
    cell.state = CellState::Running;
    if req.publication_scope.is_some(){
        store.guest_only_owners.insert(decision.cell_name.clone(),req.name.clone());
        store.schema_version=store.schema_version.max(super::GUEST_ONLY_STATE_SCHEMA_VERSION);
    }
    if cfg.network.auto_port_forward && req.publication_scope.is_none() {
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
        ContainerInfo { publication_scope:req.publication_scope,
            colocation_verified: decision.cell_kind!=ironcell_core::CellKind::Isolated,
            runtime_profile: req.runtime_profile,
            name: req.name.clone(),
            image: String::new(),
            cell_name: decision.cell_name.clone(),
            state: "running".into(),
            ports: if req.publication_scope.is_some(){req.ports.clone()}else{Vec::new()},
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

#[cfg(test)]
mod checked_tests {
    use super::*;
    #[test]
    fn provider_workload_preserves_fixed_policy_and_exact_host() {
        let body:PublicCatalogRequest=serde_json::from_value(serde_json::json!({"repository":"nginx/nginx-unprivileged","tag":"1.28.0-alpine","manifest_digest":format!("sha256:{}","a".repeat(64)),"resolution_ticket":"fixture","name":"provider-test","port":null,"publish_acknowledged":false})).unwrap();
        let docker=provider_workload(None,&body).unwrap();
        for registry in [PublicRegistry::Quay,PublicRegistry::Ghcr]{
            let mut actual=provider_workload(Some(registry),&body).unwrap();
            assert_eq!(actual.image,format!("{}/{}@{}",registry.host(),body.repository,body.manifest_digest));
            actual.image=docker.image.clone();
            assert_eq!(serde_json::to_value(actual).unwrap(),serde_json::to_value(&docker).unwrap());
        }
    }

    #[test]
    fn public_plan_domain_binds_ticket_tag_user_and_port() {
        use ironcell_core::catalog::{PublicUserMode, PublicCatalogPort, PublicPortProtocol};
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &[1; 32]);
        let cfg = Config::default();
        let store = PersistedState::default();
        let descriptor = PublicCatalogRequest {
            repository: "library/busybox".into(), tag: "1.36.1".into(),
            manifest_digest: format!("sha256:{}", "a".repeat(64)), resolution_ticket: "fixture".into(),
            name: "test".into(), user_mode: PublicUserMode::NonRootDefault, port: None, publish_acknowledged: false,
        };
        let request = descriptor.workload().unwrap();
        let fingerprint_for = |body: &PublicCatalogRequest| fingerprint(&key, "actor", &[body.workload().unwrap()], &cfg, &store, (false, true, 0), PlanPurpose::Public(body)).unwrap();
        let original = fingerprint_for(&descriptor);
        assert_ne!(original, fingerprint(&key, "actor", std::slice::from_ref(&request), &cfg, &store, (false, true, 0), PlanPurpose::Stack).unwrap());
        assert_ne!(original, fingerprint(&key, "actor", &[request], &cfg, &store, (false, true, 0), PlanPurpose::Kuma).unwrap());
        let mut changed = descriptor.clone();
        changed.resolution_ticket = "other".into();
        assert_ne!(original, fingerprint_for(&changed));
        changed = descriptor.clone();
        changed.tag = "stable".into();
        assert_ne!(original, fingerprint_for(&changed));
        changed = descriptor.clone();
        changed.user_mode = PublicUserMode::ImageUserAcknowledged;
        assert_ne!(original, fingerprint_for(&changed));
        changed = descriptor;
        changed.port = Some(PublicCatalogPort {host_port: 18080, container_port: 8080, protocol: PublicPortProtocol::Tcp});
        changed.publish_acknowledged = true;
        assert_ne!(original, fingerprint_for(&changed));
    }

    #[test]
    fn keyed_fingerprint_changes_with_actor_epoch_request_and_restart_key() {
        let first = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &[1; 32]);
        let second = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &[2; 32]);
        let cfg = Config::default();
        let store = PersistedState::default();
        let body: BatchDeployRequest = serde_json::from_str(r#"{"containers":[{"name":"app","image":"alpine","env":{"SECRET_KEY":"SECRET_VALUE"}}]}"#).unwrap();
        let conditions = (false, true, 0);
        let digest = fingerprint(
            &first,
            "operator",
            &body.containers,
            &cfg,
            &store,
            conditions,
            PlanPurpose::Stack,
        )
        .unwrap();
        assert_eq!(
            digest,
            fingerprint(
                &first,
                "operator",
                &body.containers,
                &cfg,
                &store,
                conditions,
                PlanPurpose::Stack,
            )
            .unwrap()
        );
        assert_ne!(
            digest,
            fingerprint(
                &second,
                "operator",
                &body.containers,
                &cfg,
                &store,
                conditions,
                PlanPurpose::Stack,
            )
            .unwrap()
        );
        assert_ne!(
            digest,
            fingerprint(
                &first,
                "other-operator",
                &body.containers,
                &cfg,
                &store,
                conditions,
                PlanPurpose::Stack,
            )
            .unwrap()
        );
        assert_ne!(
            digest,
            fingerprint(
                &first,
                "operator",
                &body.containers,
                &cfg,
                &store,
                (false, true, 1),
                PlanPurpose::Stack,
            )
            .unwrap()
        );
        let mut changed = body.clone();
        changed.containers[0]
            .env
            .insert("SECRET_KEY".into(), "OTHER_SECRET".into());
        assert_ne!(
            digest,
            fingerprint(
                &first,
                "operator",
                &changed.containers,
                &cfg,
                &store,
                conditions,
                PlanPurpose::Stack,
            )
            .unwrap()
        );
        assert!(valid_digest(&digest));
    }

    #[test]
    fn strict_manifests_reject_duplicate_and_unmodelled_fields() {
        for bad in [
            r#"{"containers":[{"name":"app","image":"alpine","env":{"SECRET":"a","SECRET":"b"}}]}"#,
            r#"{"containers":[{"name":"app","image":"alpine","typo":true}]}"#,
            r#"{"containers":[{"name":"app","image":"alpine","ports":[{"host_port":80,"container_port":80,"typo":true}]}]}"#,
        ] {
            assert!(parse_strict::<BatchDeployRequest>(bad.as_bytes()).is_none());
        }
        assert!(parse_strict::<BatchDeployRequest>(br#"{"containers":[{"name":"app","image":"alpine","env":{"SECRET":"a"},"ports":[{"host_port":80,"container_port":80}]}]}"#).is_some());
    }

    #[test]
    fn next_decision_refuses_changed_cell_even_when_create_still_fits() {
        let req: DeployContainerRequest =
            serde_json::from_str(r#"{"name":"app","image":"alpine","user":"101:101"}"#).unwrap();
        let mut store = PersistedState::default();
        let mut entry = entry_for(1, &req, &store);
        classify(&Config::default(), &mut store, &req, &mut entry);
        assert_eq!(entry.action, PlanAction::Create);
        let mut changed = entry.clone();
        changed.proposed_cell = Some("different-cell".into());
        assert!(!same_decision(&entry, &changed));
        changed = entry.clone();
        changed.creates_cell = Some(false);
        assert!(!same_decision(&entry, &changed));
        assert!(same_decision(&entry, &entry));
    }
}

// The preview copy must not discard the private inert schema fence before
// projecting existing ordinary/guest-only admissions.
#[cfg(test)]
#[test]
fn inert_schema10_snapshot_preserves_fence_without_promoting_legacy() {
    let legacy=PersistedState::default();
    let preview=snapshot(&legacy).unwrap();
    assert_eq!(preview.schema_version,super::STATE_SCHEMA_VERSION);
    assert!(preview.numeric_remap_ledger.is_none());
    let state=PersistedState{
        schema_version:super::NUMERIC_REMAP_STATE_SCHEMA_VERSION,
        numeric_remap_ledger:Some(super::numeric_ledger::Ledger::default()),
        ..Default::default()
    };
    let preview=snapshot(&state).unwrap();
    assert_eq!(preview.schema_version,super::NUMERIC_REMAP_STATE_SCHEMA_VERSION);
    assert!(preview.validate_schema_marker().is_ok());
    assert!(preview.numeric_remap_ledger.is_some());
    let mut invalid=state;
    invalid.numeric_remap_ledger=None;
    assert!(snapshot(&invalid).is_none());
    invalid.schema_version=11;
    assert!(snapshot(&invalid).is_none());
    let sealed=PersistedState{
        schema_version:super::SEALED_NUMERIC_STATE_SCHEMA_VERSION,
        numeric_remap_ledger:Some(super::numeric_ledger::Ledger::default()),
        sealed_numeric_echo_ledger:Some(super::sealed_ledger::Ledger::default()),
        ..Default::default()
    };
    let preview=snapshot(&sealed).unwrap();
    assert_eq!(preview.schema_version,11);
    assert!(preview.sealed_numeric_echo_ledger.is_some());
    assert!(preview.validate_schema_marker().is_ok());
    assert!(snapshot(&super::sealed_ledger::reserved_fixture()).is_none());
}

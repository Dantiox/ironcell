// SPDX-License-Identifier: AGPL-3.0-only
//! Known public Quay/GHCR resolution and immutable config inspection only.
//! Manifest byte integrity is not publisher authenticity or runtime safety.
use axum::{
    extract::{rejection::QueryRejection, Query, Request, State},
    http::{header, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use ironcell_client::public_quay::{
    self, ManifestBytes, PublicRegistry, RegistryHttpStatus, DOCKER_INDEX, DOCKER_MANIFEST,
    OCI_INDEX, OCI_MANIFEST,
};
use ironcell_client::{public_ghcr::GhcrResolution, public_hub::HubHttpStatus};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

mod tickets;

const MAX_MANIFEST_BYTES: usize = 128 * 1024;
const MAX_DESCRIPTORS: usize = 64;
const MAX_LAYERS: usize = 256;
const TIMEOUT: Duration = Duration::from_secs(8);
const WIN: Duration = Duration::from_secs(60);
const TTL: Duration = Duration::from_secs(60);
const MAX_LOOKUPS: usize = 15; // Quay: at most two outbound GETs each.
const GHCR_MAX_LOOKUPS: usize = 7; // at most four GETs including challenge and public token.
const GHCR_TIMEOUT: Duration = Duration::from_secs(12);
const MAX_CACHE: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    Invalid,
    RateLimited,
    Missing,
    Unavailable,
    TimedOut,
    TicketUnavailable,
}
impl Failure {
    fn response(self, registry: PublicRegistry, request_id: &str) -> Response {
        let (status, code, error) = match self {
            Self::Invalid => (
                StatusCode::BAD_REQUEST,
                "quay_registry_invalid",
                "invalid public Quay repository or tag",
            ),
            Self::RateLimited => (
                StatusCode::TOO_MANY_REQUESTS,
                "quay_registry_rate_limited",
                "public Quay lookup rate limit; retry later",
            ),
            Self::Missing => (
                StatusCode::NOT_FOUND,
                "quay_registry_missing",
                "public Quay manifest unavailable",
            ),
            Self::Unavailable => (
                StatusCode::BAD_GATEWAY,
                "quay_registry_unavailable",
                "public Quay manifest unavailable or unsupported",
            ),
            Self::TicketUnavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "quay_registry_ticket_unavailable",
                "public Quay ticket unavailable",
            ),
            Self::TimedOut => (
                StatusCode::GATEWAY_TIMEOUT,
                "quay_registry_timeout",
                "public Quay lookup timed out",
            ),
        };
        let (code, error) = if registry == PublicRegistry::Ghcr {
            match self {
                Self::Invalid => (
                    "ghcr_registry_invalid",
                    "invalid public GHCR repository or tag",
                ),
                Self::RateLimited => (
                    "ghcr_registry_rate_limited",
                    "public GHCR lookup rate limit; retry later",
                ),
                Self::Missing => ("ghcr_registry_missing", "public GHCR manifest unavailable"),
                Self::Unavailable => (
                    "ghcr_registry_unavailable",
                    "public GHCR manifest unavailable or unsupported",
                ),
                Self::TicketUnavailable => (
                    "ghcr_registry_ticket_unavailable",
                    "public GHCR ticket unavailable",
                ),
                Self::TimedOut => ("ghcr_registry_timeout", "public GHCR lookup timed out"),
            }
        } else {
            (code, error)
        };
        (
            status,
            [(header::CACHE_CONTROL, "no-store")],
            Json(serde_json::json!({"error":error,"code":code,"request_id":request_id})),
        )
            .into_response()
    }
    fn upstream(error: anyhow::Error) -> Self {
        match error
            .downcast_ref::<RegistryHttpStatus>()
            .map(|s| s.0)
            .or_else(|| error.downcast_ref::<HubHttpStatus>().map(|s| s.0))
        {
            Some(404) => Self::Missing,
            Some(429) => Self::RateLimited,
            _ => Self::Unavailable,
        }
    }
}

#[derive(Clone, Serialize)]
struct Receipt {
    registry: &'static str,
    source: &'static str,
    repository: String,
    tag: String,
    platform: &'static str,
    index_digest: String,
    manifest_digest: String,
    manifest_bytes: usize,
    manifest_media_type: String,
    image_reference: String,
    verification: &'static str,
    observed_at: String,
}
#[derive(Default)]
struct GateState {
    cache: VecDeque<(String, Instant, Receipt)>,
    requests: VecDeque<Instant>,
}
struct Gate {
    state: Mutex<GateState>,
    slots: Semaphore,
    max_lookups: usize,
}
impl Gate {
    fn new(max_lookups: usize) -> Self {
        Self {
            state: Mutex::new(GateState::default()),
            slots: Semaphore::new(2),
            max_lookups,
        }
    }
    fn cached(&self, key: &str, now: Instant) -> Option<Receipt> {
        let mut state = self.state.lock().ok()?;
        state
            .cache
            .retain(|(_, at, _)| now.saturating_duration_since(*at) < TTL);
        state
            .cache
            .iter()
            .find(|(k, _, _)| k == key)
            .map(|(_, _, r)| r.clone())
    }
    fn reserve(&self, now: Instant) -> bool {
        self.reserve_many(now, 1)
    }
    fn reserve_many(&self, now: Instant, count: usize) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        state
            .requests
            .retain(|at| now.saturating_duration_since(*at) < WIN);
        if count > self.max_lookups.saturating_sub(state.requests.len()) {
            return false;
        }
        state.requests.extend(std::iter::repeat_n(now, count));
        true
    }
    fn store(&self, key: String, now: Instant, receipt: Receipt) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        state
            .cache
            .retain(|(k, at, _)| k != &key && now.saturating_duration_since(*at) < TTL);
        while state.cache.len() >= MAX_CACHE {
            state.cache.pop_front();
        }
        state.cache.push_back((key, now, receipt));
    }
}
static GATE: LazyLock<Gate> = LazyLock::new(|| Gate::new(MAX_LOOKUPS));
static GHCR_GATE: LazyLock<Gate> = LazyLock::new(|| Gate::new(GHCR_MAX_LOOKUPS));

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ResolveQuery {
    repository: String,
    tag: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Index {
    schema_version: u8,
    media_type: String,
    manifests: Vec<Descriptor>,
    artifact_type: Option<String>,
    subject: Option<serde_json::Value>,
}
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Descriptor {
    media_type: String,
    digest: String,
    size: u64,
    platform: Option<Platform>,
    artifact_type: Option<String>,
    urls: Option<Vec<String>>,
    data: Option<String>,
}
#[derive(Clone, Deserialize)]
struct Platform {
    os: String,
    architecture: String,
    variant: Option<String>,
    #[serde(rename = "os.version")]
    os_version: Option<String>,
    #[serde(rename = "os.features")]
    os_features: Option<Vec<String>>,
    features: Option<Vec<String>>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImageManifest {
    schema_version: u8,
    media_type: String,
    config: Descriptor,
    layers: Vec<Descriptor>,
    artifact_type: Option<String>,
    subject: Option<serde_json::Value>,
}

fn body_verified(manifest: &ManifestBytes) -> bool {
    !manifest.body.is_empty()
        && manifest.body.len() <= MAX_MANIFEST_BYTES
        && public_quay::valid_digest(&manifest.digest)
        && manifest.digest == format!("sha256:{}", hex::encode(Sha256::digest(&manifest.body)))
}
fn image_descriptor(desc: &Descriptor) -> bool {
    public_quay::valid_digest(&desc.digest)
        && desc.size > 0
        && desc.artifact_type.is_none()
        && desc.data.is_none()
        && desc.urls.as_ref().is_none_or(Vec::is_empty)
}
fn selected_child(parent: &ManifestBytes) -> Option<Descriptor> {
    if !body_verified(parent) || !matches!(parent.media_type.as_str(), OCI_INDEX | DOCKER_INDEX) {
        return None;
    }
    let index: Index = serde_json::from_slice(&parent.body).ok()?;
    if index.schema_version != 2
        || index.media_type != parent.media_type
        || index.artifact_type.is_some()
        || index.subject.is_some()
        || index.manifests.is_empty()
        || index.manifests.len() > MAX_DESCRIPTORS
    {
        return None;
    }
    let mut candidates = index.manifests.into_iter().filter(|d| {
        d.platform
            .as_ref()
            .is_some_and(|p| p.os == "linux" && p.architecture == "amd64")
    });
    let desc = candidates.next()?;
    // Multiple amd64 entries, even if one claims a more capable variant,
    // are ambiguous on an arbitrary node. Never choose by order.
    if candidates.next().is_some()
        || !image_descriptor(&desc)
        || !matches!(desc.media_type.as_str(), OCI_MANIFEST | DOCKER_MANIFEST)
        || desc.size > MAX_MANIFEST_BYTES as u64
    {
        return None;
    }
    let platform = desc.platform.as_ref()?;
    if platform.variant.as_deref().is_some_and(|s| !s.is_empty())
        || platform
            .os_version
            .as_deref()
            .is_some_and(|s| !s.is_empty())
        || platform.os_features.as_ref().is_some_and(|v| !v.is_empty())
        || platform.features.as_ref().is_some_and(|v| !v.is_empty())
    {
        return None;
    }
    Some(desc)
}
fn child_verified(child: &ManifestBytes, desc: &Descriptor) -> bool {
    if !body_verified(child)
        || child.digest != desc.digest
        || child.body.len() as u64 != desc.size
        || child.media_type != desc.media_type
        || !matches!(child.media_type.as_str(), OCI_MANIFEST | DOCKER_MANIFEST)
    {
        return false;
    }
    let Ok(manifest) = serde_json::from_slice::<ImageManifest>(&child.body) else {
        return false;
    };
    if manifest.schema_version != 2
        || manifest.media_type != child.media_type
        || manifest.artifact_type.is_some()
        || manifest.subject.is_some()
        || manifest.layers.len() > MAX_LAYERS
        || !image_descriptor(&manifest.config)
        || manifest.config.platform.is_some()
    {
        return false;
    }
    let config_type = if child.media_type == OCI_MANIFEST {
        "application/vnd.oci.image.config.v1+json"
    } else {
        "application/vnd.docker.container.image.v1+json"
    };
    if manifest.config.media_type != config_type {
        return false;
    }
    manifest.layers.iter().all(|layer| {
        image_descriptor(layer)
            && layer.platform.is_none()
            && matches!(
                layer.media_type.as_str(),
                "application/vnd.oci.image.layer.v1.tar"
                    | "application/vnd.oci.image.layer.v1.tar+gzip"
                    | "application/vnd.oci.image.layer.v1.tar+zstd"
                    | "application/vnd.docker.image.rootfs.diff.tar"
                    | "application/vnd.docker.image.rootfs.diff.tar.gzip"
            )
    })
}
fn project(
    registry: PublicRegistry,
    repo: &str,
    tag: &str,
    parent: &ManifestBytes,
    child: &ManifestBytes,
) -> Option<Receipt> {
    let desc = selected_child(parent)?;
    if !public_quay::valid_repository(repo)
        || !public_quay::valid_tag(tag)
        || !child_verified(child, &desc)
    {
        return None;
    }
    Some(Receipt {
        registry: registry.host(),
        source: match registry {
            PublicRegistry::Quay => "quay_registry_manifest",
            PublicRegistry::Ghcr => "ghcr_registry_manifest",
        },
        repository: repo.to_owned(),
        tag: tag.to_owned(),
        platform: "linux/amd64",
        index_digest: parent.digest.clone(),
        manifest_digest: child.digest.clone(),
        manifest_bytes: child.body.len(),
        manifest_media_type: child.media_type.clone(),
        image_reference: format!("{}/{repo}@{}", registry.host(), child.digest),
        verification: "manifest_bytes_verified_publisher_unverified",
        observed_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    })
}
async fn lookup(registry: PublicRegistry, repo: &str, tag: &str) -> Result<Receipt, Failure> {
    let (parent, child) = match registry {
        PublicRegistry::Quay => {
            let parent = public_quay::get_manifest(repo, tag)
                .await
                .map_err(Failure::upstream)?;
            let desc = selected_child(&parent).ok_or(Failure::Unavailable)?;
            let child = public_quay::get_manifest(repo, &desc.digest)
                .await
                .map_err(Failure::upstream)?;
            (parent, child)
        }
        PublicRegistry::Ghcr => {
            let (session, parent) = GhcrResolution::parent(repo, tag)
                .await
                .map_err(Failure::upstream)?;
            let desc = selected_child(&parent).ok_or(Failure::Unavailable)?;
            let child = session
                .child(&desc.digest)
                .await
                .map_err(Failure::upstream)?;
            (parent, child)
        }
    };
    project(registry, repo, tag, &parent, &child).ok_or(Failure::Unavailable)
}
async fn cached_lookup(
    registry: PublicRegistry,
    repo: &str,
    tag: &str,
) -> Result<Receipt, Failure> {
    let (gate, timeout) = match registry {
        PublicRegistry::Quay => (&*GATE, TIMEOUT),
        PublicRegistry::Ghcr => (&*GHCR_GATE, GHCR_TIMEOUT),
    };
    let key = format!("{repo}:{tag}");
    if let Some(result) = gate.cached(&key, Instant::now()) {
        return Ok(result);
    }
    let _slot = gate.slots.try_acquire().map_err(|_| Failure::RateLimited)?;
    if let Some(result) = gate.cached(&key, Instant::now()) {
        return Ok(result);
    }
    if !gate.reserve(Instant::now()) {
        return Err(Failure::RateLimited);
    }
    let result = tokio::time::timeout(timeout, lookup(registry, repo, tag))
        .await
        .map_err(|_| Failure::TimedOut)??;
    gate.store(key, Instant::now(), result.clone());
    Ok(result)
}
pub(super) async fn no_store(req: Request, next: Next) -> Response {
    let own = matches!(
        req.uri().path(),
        "/v1/catalog/quay/resolve"
            | "/v1/catalog/quay/search"
            | "/v1/catalog/ghcr/resolve"
            | "/v1/catalog/quay/inspect"
            | "/v1/catalog/quay/plan"
            | "/v1/catalog/quay/apply"
            | "/v1/catalog/ghcr/inspect"
            | "/v1/catalog/ghcr/plan"
            | "/v1/catalog/ghcr/apply"
    );
    let mut response = next.run(req).await;
    if own {
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-store"),
        );
    }
    response
}
pub(super) async fn resolve(
    query: Result<Query<ResolveQuery>, QueryRejection>,
    req: Request,
) -> Response {
    resolve_for(PublicRegistry::Quay, query, req).await
}
pub(super) async fn resolve_ghcr(
    query: Result<Query<ResolveQuery>, QueryRejection>,
    req: Request,
) -> Response {
    resolve_for(PublicRegistry::Ghcr, query, req).await
}
async fn resolve_for(
    registry: PublicRegistry,
    query: Result<Query<ResolveQuery>, QueryRejection>,
    req: Request,
) -> Response {
    let meta = super::meta_of(req.extensions());
    let request_id = meta.request_id;
    let Ok(Query(query)) = query else {
        return Failure::Invalid.response(registry, &request_id);
    };
    if !public_quay::valid_repository(&query.repository) || !public_quay::valid_tag(&query.tag) {
        return Failure::Invalid.response(registry, &request_id);
    }
    match cached_lookup(registry, &query.repository, &query.tag).await {
        Ok(receipt) => {
            let identity = tickets::Identity {
                registry,
                actor: &meta.actor,
                repo: &receipt.repository,
                tag: &receipt.tag,
                manifest: &receipt.manifest_digest,
            };
            let Some(ticket) = tickets::issue_resolution(identity, &receipt.index_digest) else {
                return Failure::TicketUnavailable.response(registry, &request_id);
            };
            #[derive(Serialize)]
            struct TicketedReceipt {
                #[serde(flatten)]
                receipt: Receipt,
                resolution_ticket: String,
            }
            (
                [(header::CACHE_CONTROL, "no-store")],
                Json(TicketedReceipt {
                    receipt,
                    resolution_ticket: ticket,
                }),
            )
                .into_response()
        }
        Err(err) => err.response(registry, &request_id),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InspectRequest {
    repository: String,
    tag: String,
    manifest_digest: String,
    resolution_ticket: String,
}

fn inspection_identity<'a>(
    registry: PublicRegistry,
    actor: &'a str,
    body: &'a InspectRequest,
) -> tickets::Identity<'a> {
    tickets::Identity {
        registry,
        actor,
        repo: &body.repository,
        tag: &body.tag,
        manifest: &body.manifest_digest,
    }
}
fn inspection_receipt(
    registry: PublicRegistry,
    actor: &str,
    body: &InspectRequest,
    verified: public_quay::VerifiedConfig,
) -> Option<serde_json::Value> {
    let id = inspection_identity(registry, actor, body);
    let proof = tickets::verify_resolution(id, &body.resolution_ticket)?;
    if !public_quay::valid_digest(&verified.digest) {
        return None;
    }
    let (volumes, ticket) = if verified.declares_volumes {
        ("declared", None)
    } else {
        (
            "none_declared",
            Some(tickets::issue_install(
                id,
                &body.resolution_ticket,
                &verified.digest,
            )?),
        )
    };
    Some(
        serde_json::json!({"registry":registry.host(),"repository":body.repository,"tag":body.tag,
        "platform":"linux/amd64","index_digest":format!("sha256:{}",proof.index),"manifest_digest":body.manifest_digest,
        "config_digest":verified.digest,"verification":"metadata_digest_verified","volumes":volumes,"install_ticket":ticket}),
    )
}
pub(super) async fn inspect(State(state): State<super::AppState>, req: Request) -> Response {
    inspect_for(PublicRegistry::Quay, state, req).await
}
pub(super) async fn inspect_ghcr(State(state): State<super::AppState>, req: Request) -> Response {
    inspect_for(PublicRegistry::Ghcr, state, req).await
}
async fn inspect_for(registry: PublicRegistry, state: super::AppState, req: Request) -> Response {
    let meta = super::meta_of(req.extensions());
    let conflict = || {
        super::json_err(
            StatusCode::CONFLICT,
            "public image lookup expired or mismatched; resolve again",
            &meta.request_id,
        )
    };
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        axum::body::to_bytes(req.into_body(), state.cfg.api.max_body_bytes.min(4096)),
    )
    .await;
    let Ok(Ok(bytes)) = result else {
        return Failure::Invalid.response(registry, &meta.request_id);
    };
    let Ok(body) = serde_json::from_slice::<InspectRequest>(&bytes) else {
        return Failure::Invalid.response(registry, &meta.request_id);
    };
    if tickets::verify_resolution(
        inspection_identity(registry, &meta.actor, &body),
        &body.resolution_ticket,
    )
    .is_none()
    {
        return conflict();
    }
    let gate = match registry {
        PublicRegistry::Quay => &*GATE,
        PublicRegistry::Ghcr => &*GHCR_GATE,
    };
    let Ok(_slot) = gate.slots.try_acquire() else {
        return Failure::RateLimited.response(registry, &meta.request_id);
    };
    // Inspection may perform more fixed requests than tag resolution: charge
    // two lookup units against the existing per-provider sliding window.
    if !gate.reserve_many(Instant::now(), 2) {
        return Failure::RateLimited.response(registry, &meta.request_id);
    }
    let result = tokio::time::timeout(Duration::from_secs(15), async {
        match registry {
            PublicRegistry::Quay => {
                public_quay::inspect_exact(&body.repository, &body.manifest_digest).await
            }
            PublicRegistry::Ghcr => {
                ironcell_client::public_ghcr::inspect_exact(&body.repository, &body.manifest_digest)
                    .await
            }
        }
    })
    .await;
    let verified = match result {
        Ok(Ok(verified)) => verified,
        Ok(Err(err)) => return Failure::upstream(err).response(registry, &meta.request_id),
        Err(_) => return Failure::TimedOut.response(registry, &meta.request_id),
    };
    let Some(receipt) = inspection_receipt(registry, &meta.actor, &body, verified) else {
        return conflict();
    };
    ([(header::CACHE_CONTROL, "no-store")], Json(receipt)).into_response()
}

pub(super) fn verify_install(
    registry: PublicRegistry,
    actor: &str,
    body: &ironcell_core::catalog::PublicCatalogRequest,
) -> bool {
    tickets::verify_install(
        tickets::Identity {
            registry,
            actor,
            repo: &body.repository,
            tag: &body.tag,
            manifest: &body.manifest_digest,
        },
        &body.resolution_ticket,
    )
}
#[cfg(test)]
pub(super) fn fixture_install_ticket(
    registry: PublicRegistry,
    actor: &str,
    repo: &str,
    tag: &str,
    manifest: &str,
) -> String {
    let id = tickets::Identity {
        registry,
        actor,
        repo,
        tag,
        manifest,
    };
    let resolution = tickets::issue_resolution(id, &format!("sha256:{}", "b".repeat(64))).unwrap();
    tickets::issue_install(id, &resolution, &format!("sha256:{}", "c".repeat(64))).unwrap()
}

#[cfg(test)]
pub(super) fn seed_test_cache() {
    // Synthetic route wiring fixture only; actual parser and bytes tested
    // independently below. No metadata request from router tests.
    let digest = format!("sha256:{}", "a".repeat(64));
    let receipt = Receipt {
        registry: "quay.io",
        source: "quay_registry_manifest",
        repository: "fixture/ironcell-quay".into(),
        tag: "test".into(),
        platform: "linux/amd64",
        index_digest: format!("sha256:{}", "b".repeat(64)),
        manifest_digest: digest.clone(),
        manifest_bytes: 123,
        manifest_media_type: OCI_MANIFEST.into(),
        image_reference: format!("quay.io/fixture/ironcell-quay@{digest}"),
        verification: "manifest_bytes_verified_publisher_unverified",
        observed_at: "2026-01-01T00:00:00Z".into(),
    };
    GATE.store("fixture/ironcell-quay:test".into(), Instant::now(), receipt);
}

#[cfg(test)]
pub(super) fn seed_test_ghcr_cache() {
    let digest = format!("sha256:{}", "c".repeat(64));
    let receipt = Receipt {
        registry: "ghcr.io",
        source: "ghcr_registry_manifest",
        repository: "fixture/ironcell-quay".into(),
        tag: "test".into(),
        platform: "linux/amd64",
        index_digest: format!("sha256:{}", "d".repeat(64)),
        manifest_digest: digest.clone(),
        manifest_bytes: 123,
        manifest_media_type: OCI_MANIFEST.into(),
        image_reference: format!("ghcr.io/fixture/ironcell-quay@{digest}"),
        verification: "manifest_bytes_verified_publisher_unverified",
        observed_at: "2026-01-01T00:00:00Z".into(),
    };
    GHCR_GATE.store("fixture/ironcell-quay:test".into(), Instant::now(), receipt);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    fn bytes(doc: Value, media: &str) -> ManifestBytes {
        let body = serde_json::to_vec(&doc).unwrap();
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(&body)));
        ManifestBytes {
            body,
            media_type: media.into(),
            digest,
        }
    }
    fn child_doc() -> Value {
        json!({"schemaVersion":2,"mediaType":OCI_MANIFEST,
            "config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":format!("sha256:{}","a".repeat(64)),"size":150},
            "layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":format!("sha256:{}","b".repeat(64)),"size":4096}]})
    }
    fn index_doc(child: &ManifestBytes) -> Value {
        json!({"schemaVersion":2,"mediaType":OCI_INDEX,"manifests":[{"mediaType":child.media_type,
            "digest":child.digest,"size":child.body.len(),"platform":{"os":"linux","architecture":"amd64"}}]})
    }
    #[test]
    fn exact_parent_child_receipt_and_copy_only_projection() {
        let child = bytes(child_doc(), OCI_MANIFEST);
        let parent = bytes(index_doc(&child), OCI_INDEX);
        let receipt = project(
            PublicRegistry::Quay,
            "prometheus/prometheus",
            "v3.5.0",
            &parent,
            &child,
        )
        .unwrap();
        assert_eq!(receipt.index_digest, parent.digest);
        assert_eq!(receipt.manifest_digest, child.digest);
        assert_eq!(
            receipt.image_reference,
            format!("quay.io/prometheus/prometheus@{}", child.digest)
        );
        assert_eq!(receipt.manifest_bytes, child.body.len());
        let serialized = serde_json::to_value(receipt).unwrap();
        assert!(serialized.get("resolution_ticket").is_none());
        assert_eq!(
            serialized["verification"],
            "manifest_bytes_verified_publisher_unverified"
        );
    }
    #[test]
    fn refuses_ambiguous_platform_or_wrong_sizes_artifacts_and_schema() {
        let child = bytes(child_doc(), OCI_MANIFEST);
        let base = index_doc(&child);
        for bad in [
            {
                let mut b = base.clone();
                b["manifests"][0]["platform"]["variant"] = "v3".into();
                b
            },
            {
                let mut b = base.clone();
                let dup = b["manifests"][0].clone();
                b["manifests"].as_array_mut().unwrap().push(dup);
                b
            },
            {
                let mut b = base.clone();
                b["manifests"][0]["mediaType"] = OCI_INDEX.into();
                b
            },
            {
                let mut b = base.clone();
                b["manifests"][0]["urls"] = json!(["https://example.com"]);
                b
            },
            {
                let mut b = base.clone();
                b["artifactType"] = "x".into();
                b
            },
            {
                let mut b = base.clone();
                b["schemaVersion"] = 1.into();
                b
            },
        ] {
            assert!(selected_child(&bytes(bad, OCI_INDEX)).is_none());
        }
        assert!(selected_child(&child).is_none());
        let mut wrong_size = base.clone();
        wrong_size["manifests"][0]["size"] = 1.into();
        let parent = bytes(wrong_size, OCI_INDEX);
        let desc = selected_child(&parent).unwrap();
        assert!(!child_verified(&child, &desc));
        for bad in [
            {
                let mut b = child_doc();
                b["config"]["mediaType"] = "application/json".into();
                b
            },
            {
                let mut b = child_doc();
                b["layers"][0]["urls"] = json!(["https://example.com"]);
                b
            },
            {
                let mut b = child_doc();
                b["subject"] = json!({});
                b
            },
        ] {
            let child = bytes(bad, OCI_MANIFEST);
            let parent = bytes(index_doc(&child), OCI_INDEX);
            assert!(!child_verified(&child, &selected_child(&parent).unwrap()));
        }
        let parent = bytes(base, OCI_INDEX);
        let desc = selected_child(&parent).unwrap();
        let mut altered = child;
        altered.body.push(b' ');
        assert!(!child_verified(&altered, &desc));
    }
    #[test]
    fn inspection_receipt_declared_never_issues_install_ticket() {
        let repo = "nginx/nginx-unprivileged";
        let tag = "1.28.0-alpine";
        let digest = format!("sha256:{}", "a".repeat(64));
        let index = format!("sha256:{}", "b".repeat(64));
        let config = format!("sha256:{}", "c".repeat(64));
        for registry in [PublicRegistry::Quay, PublicRegistry::Ghcr] {
            let id = tickets::Identity {
                registry,
                actor: "fixture",
                repo,
                tag,
                manifest: &digest,
            };
            let body = InspectRequest {
                repository: repo.into(),
                tag: tag.into(),
                manifest_digest: digest.clone(),
                resolution_ticket: tickets::issue_resolution(id, &index).unwrap(),
            };
            let receipt = |declares_volumes| {
                inspection_receipt(
                    registry,
                    "fixture",
                    &body,
                    public_quay::VerifiedConfig {
                        digest: config.clone(),
                        bytes: 123,
                        declares_volumes,
                    },
                )
                .unwrap()
            };
            let denied = receipt(true);
            assert_eq!(denied["volumes"], "declared");
            assert!(denied["install_ticket"].is_null());
            let accepted = receipt(false);
            assert_eq!(accepted["volumes"], "none_declared");
            assert_eq!(accepted["index_digest"], index);
            let ticket = accepted["install_ticket"].as_str().unwrap();
            assert!(tickets::verify_install(id, ticket));
            assert!(!tickets::verify_install(
                tickets::Identity {
                    actor: "other",
                    ..id
                },
                ticket
            ));
            assert!(!tickets::verify_install(
                tickets::Identity {
                    registry: if registry == PublicRegistry::Quay {
                        PublicRegistry::Ghcr
                    } else {
                        PublicRegistry::Quay
                    },
                    ..id
                },
                ticket
            ));
        }
    }

    #[test]
    fn cache_and_rate_are_bounded() {
        let child = bytes(child_doc(), OCI_MANIFEST);
        let parent = bytes(index_doc(&child), OCI_INDEX);
        let receipt = project(
            PublicRegistry::Quay,
            "prometheus/prometheus",
            "test",
            &parent,
            &child,
        )
        .unwrap();
        let gate = Gate::new(MAX_LOOKUPS);
        let now = Instant::now();
        for n in 0..MAX_CACHE + 2 {
            gate.store(n.to_string(), now, receipt.clone());
        }
        assert!(gate.cached("0", now).is_none());
        assert!(gate.cached(&(MAX_CACHE + 1).to_string(), now).is_some());
        assert!(gate
            .cached(&(MAX_CACHE + 1).to_string(), now + TTL)
            .is_none());
        for _ in 0..MAX_LOOKUPS {
            assert!(gate.reserve(now));
        }
        assert!(!gate.reserve(now));
        assert!(gate.reserve(now + WIN));
        let _one = gate.slots.try_acquire().unwrap();
        let _two = gate.slots.try_acquire().unwrap();
        assert!(gate.slots.try_acquire().is_err());
    }
    #[test]
    fn ghcr_projection_and_rate_bounded_separately() {
        let child = bytes(child_doc(), OCI_MANIFEST);
        let parent = bytes(index_doc(&child), OCI_INDEX);
        let quay = project(
            PublicRegistry::Quay,
            "fixture/same",
            "test",
            &parent,
            &child,
        )
        .unwrap();
        let ghcr = project(
            PublicRegistry::Ghcr,
            "fixture/same",
            "test",
            &parent,
            &child,
        )
        .unwrap();
        assert_ne!(quay.image_reference, ghcr.image_reference);
        assert_eq!(ghcr.registry, "ghcr.io");
        assert_eq!(ghcr.source, "ghcr_registry_manifest");
        assert!(serde_json::to_value(ghcr)
            .unwrap()
            .get("resolution_ticket")
            .is_none());
        let gate = Gate::new(GHCR_MAX_LOOKUPS);
        let now = Instant::now();
        for _ in 0..GHCR_MAX_LOOKUPS {
            assert!(gate.reserve(now));
        }
        assert!(!gate.reserve(now));
        assert!(gate.reserve(now + WIN));
    }

    #[tokio::test]
    #[ignore = "explicit anonymous GHCR public metadata-only network probe"]
    async fn live_anonymous_ghcr_manifest_metadata() {
        let result = tokio::time::timeout(
            GHCR_TIMEOUT,
            lookup(
                PublicRegistry::Ghcr,
                "home-assistant/home-assistant",
                "stable",
            ),
        )
        .await;
        let Ok(Ok(receipt)) = result else {
            panic!("anonymous GHCR manifest metadata probe unavailable");
        };
        assert_eq!(receipt.registry, "ghcr.io");
        assert_eq!(receipt.platform, "linux/amd64");
        assert!(public_quay::valid_digest(&receipt.manifest_digest));
        assert_eq!(
            receipt.image_reference,
            format!(
                "ghcr.io/home-assistant/home-assistant@{}",
                receipt.manifest_digest
            )
        );
        assert_eq!(
            receipt.verification,
            "manifest_bytes_verified_publisher_unverified"
        );
    }

    #[tokio::test]
    #[ignore = "explicit anonymous Quay metadata-only network probe"]
    async fn live_anonymous_quay_manifest_metadata() {
        let result = tokio::time::timeout(
            TIMEOUT,
            lookup(PublicRegistry::Quay, "prometheus/prometheus", "v3.5.0"),
        )
        .await;
        let Ok(Ok(receipt)) = result else {
            panic!("anonymous Quay manifest metadata probe unavailable");
        };
        assert_eq!(receipt.platform, "linux/amd64");
        assert!(public_quay::valid_digest(&receipt.manifest_digest));
        assert_eq!(
            receipt.image_reference,
            format!("quay.io/prometheus/prometheus@{}", receipt.manifest_digest)
        );
        assert_eq!(
            receipt.verification,
            "manifest_bytes_verified_publisher_unverified"
        );
    }
}

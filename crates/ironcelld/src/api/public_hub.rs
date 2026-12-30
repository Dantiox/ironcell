// SPDX-License-Identifier: AGPL-3.0-only
//! Best-effort, anonymous Docker Hub discovery. Discovery never pulls,
//! deploys, reserves resources or authenticates the publisher.
use axum::{
    extract::{rejection::QueryRejection, Query, Request, State},
    http::{header, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use ironcell_client::public_hub::{get_json, HubHttpStatus};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::VecDeque,
    sync::{LazyLock, Mutex, OnceLock},
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

const SEARCH_PAGE_SIZE: usize = 20;
const MAX_PAGE: u8 = 5;
const MAX_CACHE: usize = 32;
const CACHE_TTL: Duration = Duration::from_secs(60);
const WINDOW: Duration = Duration::from_secs(60);
const MAX_UPSTREAM_PER_WINDOW: usize = 30;
const TIMEOUT: Duration = Duration::from_secs(8);
const MAX_SAFE_INT: u64 = 9_007_199_254_740_991;
const TICKET_TTL: i64 = 300;
const TICKET_MAX: usize = 87;
static TICKET_KEY: OnceLock<Option<hmac::Key>> = OnceLock::new();

struct HubGate {
    state: Mutex<GateState>,
    slots: Semaphore,
}
#[derive(Default)]
struct GateState {
    cache: VecDeque<(String, Instant, Value)>,
    requests: VecDeque<Instant>,
}
impl HubGate {
    fn new() -> Self {
        Self {
            state: Mutex::new(GateState::default()),
            slots: Semaphore::new(2),
        }
    }
    fn cached(&self, key: &str, now: Instant) -> Option<Value> {
        let mut state = self.state.lock().ok()?;
        state
            .cache
            .retain(|(_, at, _)| now.saturating_duration_since(*at) < CACHE_TTL);
        state
            .cache
            .iter()
            .find(|(k, _, _)| k == key)
            .map(|(_, _, v)| v.clone())
    }
    fn reserve(&self, now: Instant) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        state
            .requests
            .retain(|at| now.saturating_duration_since(*at) < WINDOW);
        if state.requests.len() >= MAX_UPSTREAM_PER_WINDOW {
            return false;
        }
        state.requests.push_back(now);
        true
    }
    fn store(&self, key: String, now: Instant, value: Value) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        state
            .cache
            .retain(|(k, at, _)| k != &key && now.saturating_duration_since(*at) < CACHE_TTL);
        while state.cache.len() >= MAX_CACHE {
            state.cache.pop_front();
        }
        state.cache.push_back((key, now, value));
    }
}
static GATE: LazyLock<HubGate> = LazyLock::new(HubGate::new);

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
    fn parts(self) -> (StatusCode, &'static str, &'static str) {
        match self {
            Self::Invalid => (
                StatusCode::BAD_REQUEST,
                "public_registry_invalid",
                "invalid public image lookup",
            ),
            Self::RateLimited => (
                StatusCode::TOO_MANY_REQUESTS,
                "public_registry_rate_limited",
                "public registry lookup rate limit; retry later",
            ),
            Self::Missing => (
                StatusCode::NOT_FOUND,
                "public_registry_tag_missing",
                "public registry tag unavailable",
            ),
            Self::Unavailable => (
                StatusCode::BAD_GATEWAY,
                "public_registry_unavailable",
                "public registry metadata unavailable or unsupported",
            ),
            Self::TimedOut => (
                StatusCode::GATEWAY_TIMEOUT,
                "public_registry_timeout",
                "public registry lookup timed out",
            ),
            Self::TicketUnavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "public_registry_ticket_unavailable",
                "public registry resolution ticket unavailable",
            ),
        }
    }
    fn response(self, request_id: &str) -> Response {
        let (status, code, error) = self.parts();
        (
            status,
            [(header::CACHE_CONTROL, "no-store")],
            Json(serde_json::json!({"error":error,"code":code,"request_id":request_id})),
        )
            .into_response()
    }
}

// Also covers authentication/rate rejection before endpoint extraction.
pub(super) async fn no_store(req: Request, next: Next) -> Response {
    let own = matches!(
        req.uri().path(),
        "/v1/catalog/public/search"
            | "/v1/catalog/public/resolve"
            | "/v1/catalog/public/inspect"
            | "/v1/catalog/public/plan"
            | "/v1/catalog/public/apply"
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SearchQuery {
    q: String,
    page: Option<u8>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ResolveQuery {
    repository: String,
    tag: String,
}

#[derive(Deserialize)]
struct HubSearch {
    results: Vec<HubResult>,
    next: Option<String>,
}
#[derive(Deserialize)]
struct HubResult {
    repo_name: String,
    repo_owner: Option<String>,
    short_description: Option<String>,
    is_official: bool,
    star_count: u64,
    pull_count: u64,
}
#[derive(Serialize)]
struct SearchResult {
    repository: String,
    description: String,
    official: bool,
    stars: u64,
    pulls: u64,
}
#[derive(Serialize)]
struct SearchReceipt {
    registry: &'static str,
    source: &'static str,
    query: String,
    page: u8,
    has_more: bool,
    results: Vec<SearchResult>,
    observed_at: String,
}
#[derive(Deserialize)]
struct HubTag {
    name: String,
    content_type: String,
    media_type: String,
    tag_status: String,
    images: Vec<HubImage>,
}
#[derive(Deserialize)]
struct HubImage {
    architecture: String,
    os: String,
    variant: Option<String>,
    status: String,
    digest: String,
}
#[derive(Serialize)]
struct ResolveReceipt {
    registry: &'static str,
    source: &'static str,
    repository: String,
    tag: String,
    platform: &'static str,
    manifest_digest: String,
    image_reference: String,
    verification: &'static str,
    observed_at: String,
}

fn observed_at() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}
fn normalize_query(q: &str) -> Option<String> {
    if q.len() > 64
        || !q
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b'_' | b'-' | b'/'))
    {
        return None;
    }
    let normalized = q
        .split(' ')
        .filter(|x| !x.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    (normalized.len() >= 2
        && normalized.as_bytes().first()?.is_ascii_alphanumeric()
        && normalized.as_bytes().last()?.is_ascii_alphanumeric())
    .then_some(normalized)
}
fn query_encoded(q: &str) -> String {
    q.replace(' ', "%20").replace('/', "%2F")
}
fn segment(value: &str, max: usize) -> bool {
    if value.is_empty() || value.len() > max {
        return false;
    }
    let mut previous_alnum = false;
    for b in value.bytes() {
        let alnum = b.is_ascii_lowercase() || b.is_ascii_digit();
        if !alnum && !(previous_alnum && matches!(b, b'.' | b'_' | b'-')) {
            return false;
        }
        previous_alnum = alnum;
    }
    previous_alnum
}
fn repository(value: &str) -> Option<(&str, &str)> {
    let (namespace, repo) = value.split_once('/')?;
    (segment(namespace, 64) && segment(repo, 128)).then_some((namespace, repo))
}
fn valid_tag(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}
fn valid_digest(digest: &str) -> bool {
    digest.strip_prefix("sha256:").is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}
fn ticket_key() -> Option<&'static hmac::Key> {
    TICKET_KEY
        .get_or_init(|| {
            let mut bytes = [0u8; 32];
            SystemRandom::new().fill(&mut bytes).ok()?;
            Some(hmac::Key::new(hmac::HMAC_SHA256, &bytes))
        })
        .as_ref()
}
fn ticket_payload(
    actor: &str,
    repo: &str,
    tag: &str,
    digest: &str,
    expiry: i64,
) -> Option<Vec<u8>> {
    if actor.is_empty()
        || actor.len() > 128
        || actor.bytes().any(|b| !(0x21..=0x7e).contains(&b))
        || repository(repo).is_none()
        || !valid_tag(tag)
        || !valid_digest(digest)
        || expiry <= 0
    {
        return None;
    }
    serde_json::to_vec(&(
        "ironcell.public-catalog.resolution.v1",
        actor,
        repo,
        tag,
        digest,
        expiry,
    ))
    .ok()
}
fn issue_ticket(
    key: &hmac::Key,
    now: i64,
    actor: &str,
    repo: &str,
    tag: &str,
    digest: &str,
) -> Option<String> {
    let expiry = now.checked_add(TICKET_TTL)?;
    let payload = ticket_payload(actor, repo, tag, digest, expiry)?;
    let mac = hmac::sign(key, &payload);
    Some(format!("v1.{expiry}.{}", hex::encode(mac.as_ref())))
}
fn verify_at(
    key: &hmac::Key,
    now: i64,
    actor: &str,
    repo: &str,
    tag: &str,
    digest: &str,
    ticket: &str,
) -> bool {
    if ticket.len() > TICKET_MAX {
        return false;
    }
    let mut parts = ticket.split('.');
    let (Some("v1"), Some(expiry), Some(mac), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let Ok(timestamp) = expiry.parse::<i64>() else {
        return false;
    };
    let Some(maximum) = now.checked_add(TICKET_TTL) else {
        return false;
    };
    if timestamp.to_string() != expiry
        || timestamp <= now
        || timestamp > maximum
        || mac.len() != 64
        || !mac
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return false;
    }
    let Some(body) = ticket_payload(actor, repo, tag, digest, timestamp) else {
        return false;
    };
    let Ok(bytes) = hex::decode(mac) else {
        return false;
    };
    hmac::verify(key, &body, &bytes).is_ok()
}
/// Local actor-bound proof of a prior node-reported lookup. Not a publisher
/// signature, transport credential, reservation or proof of image bytes.
/// Plan/apply never needs an upstream request to validate this ticket.
pub(super) fn verify_resolution_ticket(
    actor: &str,
    repository: &str,
    tag: &str,
    digest: &str,
    ticket: &str,
) -> bool {
    ticket_key().is_some_and(|key| {
        verify_at(
            key,
            chrono::Utc::now().timestamp(),
            actor,
            repository,
            tag,
            digest,
            ticket,
        )
    })
}
fn install_payload(actor: &str, repo: &str, tag: &str, digest: &str, config: &str, expiry: i64) -> Option<Vec<u8>> {
    ticket_payload(actor, repo, tag, digest, expiry)?;
    if !valid_digest(config) { return None; }
    serde_json::to_vec(&("ironcell.public-catalog.install.v2", actor, repo, tag, digest, "linux/amd64", config, "none_declared", expiry)).ok()
}
fn issue_install(key: &hmac::Key, actor: &str, repo: &str, tag: &str, digest: &str, config: &str, expiry: i64) -> Option<String> {
    let payload = install_payload(actor, repo, tag, digest, config, expiry)?;
    let mac = hmac::sign(key, &payload);
    Some(format!("v2.{expiry}.{}.{}", config.strip_prefix("sha256:")?, hex::encode(mac.as_ref())))
}
fn verify_install_at(key: &hmac::Key, now: i64, actor: &str, repo: &str, tag: &str, digest: &str, ticket: &str) -> bool {
    if ticket.len() > 152 { return false; }
    let mut parts = ticket.split('.');
    let (Some("v2"),Some(expiry),Some(config),Some(mac),None)=(parts.next(),parts.next(),parts.next(),parts.next(),parts.next()) else {return false;};
    let Ok(timestamp)=expiry.parse::<i64>() else {return false;};
    let Some(maximum)=now.checked_add(TICKET_TTL) else {return false;};
    if timestamp.to_string()!=expiry || timestamp<=now || timestamp>maximum || mac.len()!=64 || !mac.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)) {return false;}
    let Some(payload)=install_payload(actor,repo,tag,digest,&format!("sha256:{config}"),timestamp) else {return false;};
    let Ok(mac)=hex::decode(mac) else {return false;};
    hmac::verify(key,&payload,&mac).is_ok()
}
pub(super) fn verify_install_ticket(actor: &str,repo:&str,tag:&str,digest:&str,ticket:&str)->bool {
    ticket_key().is_some_and(|key|verify_install_at(key,chrono::Utc::now().timestamp(),actor,repo,tag,digest,ticket))
}
#[cfg(test)]
pub(super) fn fixture_install_ticket(actor: &str,repo:&str,tag:&str,digest:&str)->String {
    issue_install(ticket_key().expect("test random key"),actor,repo,tag,digest,&format!("sha256:{}", "c".repeat(64)),chrono::Utc::now().timestamp()+TICKET_TTL).expect("fixture metadata")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InspectRequest { repository:String, tag:String, manifest_digest:String, resolution_ticket:String }

pub(super) async fn inspect(State(state): State<super::AppState>, req: Request) -> Response {
    use ironcell_client::public_hub::inspection::{inspect, VolumePolicy};
    let meta=super::meta_of(req.extensions());
    let invalid=||Failure::Invalid.response(&meta.request_id);
    let expired=||super::json_err(StatusCode::CONFLICT,"public image lookup expired or mismatched; resolve again",&meta.request_id);
    let body=tokio::time::timeout(Duration::from_secs(10),axum::body::to_bytes(req.into_body(),state.cfg.api.max_body_bytes.min(4096))).await;
    let Ok(Ok(bytes))=body else{return invalid();};
    let Ok(body)=serde_json::from_slice::<InspectRequest>(&bytes) else{return invalid();};
    if !verify_resolution_ticket(&meta.actor,&body.repository,&body.tag,&body.manifest_digest,&body.resolution_ticket) {return expired();}
    let Some(expiry)=body.resolution_ticket.split('.').nth(1).and_then(|x|x.parse::<i64>().ok()) else{return expired();};
    let Ok(_slot)=GATE.slots.try_acquire() else{return Failure::RateLimited.response(&meta.request_id);};
    if !GATE.reserve(Instant::now()) {return Failure::RateLimited.response(&meta.request_id);}
    let verified=match tokio::time::timeout(Duration::from_secs(15),inspect(&body.repository,&body.manifest_digest)).await {
        Ok(Ok(value))=>value,
        Ok(Err(err))=>return if err.downcast_ref::<HubHttpStatus>().is_some_and(|x|x.0==429){Failure::RateLimited.response(&meta.request_id)}else{Failure::Unavailable.response(&meta.request_id)},
        Err(_)=>return Failure::TimedOut.response(&meta.request_id),
    };
    if !verify_resolution_ticket(&meta.actor,&body.repository,&body.tag,&body.manifest_digest,&body.resolution_ticket) {return expired();}
    let (volumes,ticket)=match verified.volumes {
        VolumePolicy::Declared=>("declared",None),
        VolumePolicy::NoneDeclared=>{
            let Some(ticket)=ticket_key().and_then(|key|issue_install(key,&meta.actor,&body.repository,&body.tag,&body.manifest_digest,&verified.config_digest,expiry)) else{return Failure::TicketUnavailable.response(&meta.request_id);};
            ("none_declared",Some(ticket))
        }
    };
    ([(header::CACHE_CONTROL,"no-store")],Json(serde_json::json!({"registry":"docker.io","repository":body.repository,"tag":body.tag,"platform":"linux/amd64","manifest_digest":body.manifest_digest,"config_digest":verified.config_digest,"verification":"metadata_digest_verified","volumes":volumes,"install_ticket":ticket}))).into_response()
}
#[cfg(test)]
pub(super) fn fixture_resolution_ticket(
    actor: &str,
    repository: &str,
    tag: &str,
    digest: &str,
) -> String {
    issue_ticket(
        ticket_key().expect("test random key"),
        chrono::Utc::now().timestamp(),
        actor,
        repository,
        tag,
        digest,
    )
    .expect("valid synthetic resolution tuple")
}
#[cfg(test)]
pub(super) fn seed_test_cache(path: &str, value: Value) {
    GATE.store(path.to_owned(), Instant::now(), value);
}
fn safe_description(value: &str) -> String {
    // All values are plain text, never HTML or links. Restrict to printable
    // ASCII and ordinary spaces so controls/bidi cannot disguise identity.
    value
        .chars()
        .map(|c| if c.is_ascii_graphic() { c } else { ' ' })
        .collect::<String>()
        .split_ascii_whitespace()
        .filter(|word| !word.contains("://") && !word.to_ascii_lowercase().starts_with("www."))
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(256)
        .collect()
}
fn search_receipt(result: HubSearch, query: String, page: u8) -> Option<SearchReceipt> {
    if result.results.len() > SEARCH_PAGE_SIZE {
        return None;
    }
    let mut results = Vec::new();
    for row in result.results {
        if row.star_count > MAX_SAFE_INT || row.pull_count > MAX_SAFE_INT {
            return None;
        }
        let owner = row.repo_owner.as_deref().unwrap_or("");
        let candidate = if let Some((namespace, _)) = row.repo_name.split_once('/') {
            if !owner.is_empty() && owner != namespace {
                continue;
            }
            row.repo_name.clone()
        } else if row.is_official && (owner.is_empty() || owner == "library") {
            format!("library/{}", row.repo_name)
        } else if !owner.is_empty() {
            format!("{owner}/{}", row.repo_name)
        } else {
            continue;
        };
        if repository(&candidate).is_none() {
            continue;
        }
        // Ambiguous duplicated upstream rows are not shown.
        if results
            .iter()
            .any(|r: &SearchResult| r.repository == candidate)
        {
            return None;
        }
        results.push(SearchResult {
            repository: candidate,
            description: safe_description(row.short_description.as_deref().unwrap_or("")),
            official: row.is_official,
            stars: row.star_count,
            pulls: row.pull_count,
        });
    }
    Some(SearchReceipt {
        registry: "docker.io",
        source: "docker_hub_search",
        query,
        page,
        has_more: page < MAX_PAGE && result.next.is_some(),
        results,
        observed_at: observed_at(),
    })
}
fn resolve_receipt(result: HubTag, repo: String, tag: String) -> Option<ResolveReceipt> {
    if result.name != tag
        || result.content_type != "image"
        || result.tag_status != "active"
        || !matches!(
            result.media_type.as_str(),
            "application/vnd.oci.image.index.v1+json"
                | "application/vnd.oci.image.manifest.v1+json"
                | "application/vnd.docker.distribution.manifest.list.v2+json"
                | "application/vnd.docker.distribution.manifest.v2+json"
        )
        || result.images.len() > 64
    {
        return None;
    }
    let mut images = result
        .images
        .into_iter()
        .filter(|i| i.os == "linux" && i.architecture == "amd64");
    let image = images.next()?;
    if images.next().is_some()
        || image.status != "active"
        || image.variant.as_deref().is_some_and(|v| !v.is_empty())
        || !valid_digest(&image.digest)
    {
        return None;
    }
    let reference = format!("docker.io/{repo}@{}", image.digest);
    Some(ResolveReceipt {
        registry: "docker.io",
        source: "docker_hub_tag_metadata",
        repository: repo,
        tag,
        platform: "linux/amd64",
        manifest_digest: image.digest,
        image_reference: reference,
        verification: "registry_reported_unverified",
        observed_at: observed_at(),
    })
}

async fn get_cached<T: DeserializeOwned, R: Serialize>(
    path: String,
    resolve: bool,
    transform: impl FnOnce(T) -> Option<R>,
) -> Result<Value, Failure> {
    if let Some(value) = GATE.cached(&path, Instant::now()) {
        return Ok(value);
    }
    let _slot = GATE.slots.try_acquire().map_err(|_| Failure::RateLimited)?;
    if let Some(value) = GATE.cached(&path, Instant::now()) {
        return Ok(value);
    }
    if !GATE.reserve(Instant::now()) {
        return Err(Failure::RateLimited);
    }
    let result = tokio::time::timeout(TIMEOUT, get_json::<T>(&path))
        .await
        .map_err(|_| Failure::TimedOut)?;
    let raw = result.map_err(|error| {
        // Never log, reflect, route to or follow anything from upstream.
        match error.downcast_ref::<HubHttpStatus>().map(|s| s.0) {
            Some(429) => Failure::RateLimited,
            Some(404) if resolve => Failure::Missing,
            _ => Failure::Unavailable,
        }
    })?;
    let typed = transform(raw).ok_or(Failure::Unavailable)?;
    let value = serde_json::to_value(typed).map_err(|_| Failure::Unavailable)?;
    GATE.store(path, Instant::now(), value.clone());
    Ok(value)
}
fn reply(result: Result<Value, Failure>, req: &Request) -> Response {
    match result {
        Ok(value) => ([(header::CACHE_CONTROL, "no-store")], Json(value)).into_response(),
        Err(err) => err.response(&super::meta_of(req.extensions()).request_id),
    }
}
pub(super) async fn search(
    query: Result<Query<SearchQuery>, QueryRejection>,
    req: Request,
) -> Response {
    let Ok(Query(query)) = query else {
        return reply(Err(Failure::Invalid), &req);
    };
    let Some(q) = normalize_query(&query.q) else {
        return reply(Err(Failure::Invalid), &req);
    };
    let page = query.page.unwrap_or(1);
    if !(1..=MAX_PAGE).contains(&page) {
        return reply(Err(Failure::Invalid), &req);
    }
    let path = format!(
        "/v2/search/repositories/?query={}&page={page}&page_size={SEARCH_PAGE_SIZE}",
        query_encoded(&q)
    );
    reply(
        get_cached(path, false, |raw| search_receipt(raw, q, page)).await,
        &req,
    )
}
pub(super) async fn resolve(
    query: Result<Query<ResolveQuery>, QueryRejection>,
    req: Request,
) -> Response {
    let Ok(Query(query)) = query else {
        return reply(Err(Failure::Invalid), &req);
    };
    let Some((namespace, repo)) = repository(&query.repository) else {
        return reply(Err(Failure::Invalid), &req);
    };
    if !valid_tag(&query.tag) {
        return reply(Err(Failure::Invalid), &req);
    }
    let path = format!(
        "/v2/namespaces/{namespace}/repositories/{repo}/tags/{}",
        query.tag
    );
    // Shared cache contains only public metadata; issue a fresh private
    // actor-bound receipt after the cache/read succeeds, never cache it.
    let result = get_cached(path, true, |raw| {
        resolve_receipt(raw, query.repository, query.tag)
    })
    .await
    .and_then(|mut value| {
        let actor = req
            .extensions()
            .get::<super::RequestMeta>()
            .map(|meta| meta.actor.as_str())
            .ok_or(Failure::TicketUnavailable)?;
        let fields = (
            value["repository"].as_str(),
            value["tag"].as_str(),
            value["manifest_digest"].as_str(),
        );
        let (Some(repository), Some(tag), Some(digest)) = fields else {
            return Err(Failure::Unavailable);
        };
        let ticket = ticket_key()
            .and_then(|key| {
                issue_ticket(
                    key,
                    chrono::Utc::now().timestamp(),
                    actor,
                    repository,
                    tag,
                    digest,
                )
            })
            .ok_or(Failure::TicketUnavailable)?;
        if !verify_resolution_ticket(actor, repository, tag, digest, &ticket) {
            return Err(Failure::TicketUnavailable);
        }
        value
            .as_object_mut()
            .ok_or(Failure::Unavailable)?
            .insert("resolution_ticket".into(), Value::String(ticket));
        Ok(value)
    });
    reply(result, &req)
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Optional public metadata transport probe. Normal cargo test never
    /// makes an upstream request; this test is explicitly ignored.
    #[tokio::test]
    #[ignore = "explicit anonymous Docker Hub metadata-only network probe"]
    async fn live_anonymous_public_hub_metadata() {
        let search = tokio::time::timeout(
            TIMEOUT,
            get_json::<HubSearch>("/v2/search/repositories/?query=nginx&page=1&page_size=20"),
        )
        .await;
        let Ok(Ok(search)) = search else {
            panic!("anonymous public search transport unavailable");
        };
        let Some(search) = search_receipt(search, "nginx".into(), 1) else {
            panic!("anonymous public search response unsupported");
        };
        assert!(
            search
                .results
                .iter()
                .any(|row| row.repository == "library/nginx"),
            "known public result not observed"
        );
        let tag = tokio::time::timeout(
            TIMEOUT,
            get_json::<HubTag>("/v2/namespaces/library/repositories/nginx/tags/alpine"),
        )
        .await;
        let Ok(Ok(tag)) = tag else {
            panic!("anonymous public tag transport unavailable");
        };
        let Some(tag) = resolve_receipt(tag, "library/nginx".into(), "alpine".into()) else {
            panic!("public registry did not report a unique supported active amd64 child");
        };
        assert!(valid_digest(&tag.manifest_digest));
        assert_eq!(
            tag.image_reference,
            format!("docker.io/library/nginx@{}", tag.manifest_digest)
        );
        assert_eq!(tag.verification, "registry_reported_unverified");
    }

    #[test]
    fn search_is_bounded_and_normalized_without_provider_links() {
        assert_eq!(normalize_query("  Next  CLOUD "), Some("next cloud".into()));
        for invalid in [
            "x",
            "https://evil",
            "x&tag=y",
            "x#z",
            "x\r\nz",
            "/foo",
            "a%20b",
        ] {
            assert_eq!(normalize_query(invalid), None);
        }
        let raw: HubSearch = serde_json::from_value(serde_json::json!({"next":"https://evil", "results":[
            {"repo_name":"nginx","repo_owner":"","is_official":true,"star_count":100,"pull_count":200,
             "short_description":"hello\u{202e}\nworld","provider_url":"https://evil"},
            {"repo_name":"foo/bar","repo_owner":"","is_official":false,"star_count":1,"pull_count":2},
            {"repo_name":"../bad","repo_owner":"","is_official":false,"star_count":0,"pull_count":0}
        ]})).unwrap();
        let reply = serde_json::to_value(search_receipt(raw, "nginx".into(), 1).unwrap()).unwrap();
        assert_eq!(reply["results"][0]["repository"], "library/nginx");
        assert_eq!(reply["results"][0]["description"], "hello world");
        assert_eq!(reply["results"][1]["repository"], "foo/bar");
        assert_eq!(reply["results"].as_array().unwrap().len(), 2);
        assert!(reply["has_more"].as_bool().unwrap());
        assert!(!reply.to_string().contains("https://evil"));
    }
    #[test]
    fn resolve_uses_exact_single_amd64_child_and_never_parent() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let base = serde_json::json!({"name":"alpine","content_type":"image","tag_status":"active",
            "media_type":"application/vnd.oci.image.index.v1+json","digest":format!("sha256:{}", "b".repeat(64)),
            "images":[{"os":"linux","architecture":"amd64","variant":null,"status":"active","digest":digest}]});
        let resolve = |data: Value| {
            resolve_receipt(
                serde_json::from_value(data).unwrap(),
                "library/nginx".into(),
                "alpine".into(),
            )
        };
        let reply = resolve(base.clone()).unwrap();
        assert_eq!(
            reply.image_reference,
            format!("docker.io/library/nginx@{digest}")
        );
        assert_eq!(reply.verification, "registry_reported_unverified");
        let mut duplicate = base.clone();
        let dup = duplicate["images"][0].clone();
        duplicate["images"].as_array_mut().unwrap().push(dup);
        assert!(resolve(duplicate).is_none());
        for (field, value) in [
            ("architecture", "arm64"),
            ("variant", "v3"),
            ("status", "inactive"),
            ("digest", "sha256:bad"),
        ] {
            let mut bad = base.clone();
            bad["images"][0][field] = value.into();
            assert!(resolve(bad).is_none());
        }
        assert!(repository("library/../nginx").is_none());
        assert!(repository("https://anything").is_none());
        assert!(repository("library/nginx").is_some());
        assert!(!valid_tag("../bad"));
        assert!(valid_tag("V1.2-alpine"));
    }
    #[test]
    fn ticket_exact_actor_tuple_expiry_and_constant_time_mac() {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &[7; 32]);
        let now = 1_800_000_000;
        let digest = format!("sha256:{}", "a".repeat(64));
        let ticket =
            issue_ticket(&key, now, "viewer-a", "library/nginx", "alpine", &digest).unwrap();
        assert_eq!(ticket.len(), 78);
        let actual = fixture_resolution_ticket("fixture", "library/nginx", "alpine", &digest);
        assert!(verify_resolution_ticket(
            "fixture",
            "library/nginx",
            "alpine",
            &digest,
            &actual
        ));
        let verify = |at, actor: &str, repo: &str, tag: &str, digest: &str, ticket: &str| {
            verify_at(&key, at, actor, repo, tag, digest, ticket)
        };
        assert!(verify(
            now,
            "viewer-a",
            "library/nginx",
            "alpine",
            &digest,
            &ticket
        ));
        assert!(verify(
            now + 299,
            "viewer-a",
            "library/nginx",
            "alpine",
            &digest,
            &ticket
        ));
        assert!(!verify(
            now + 300,
            "viewer-a",
            "library/nginx",
            "alpine",
            &digest,
            &ticket
        ));
        assert!(!verify(
            now - 1,
            "viewer-a",
            "library/nginx",
            "alpine",
            &digest,
            &ticket
        ));
        assert!(!verify(
            now,
            "viewer-b",
            "library/nginx",
            "alpine",
            &digest,
            &ticket
        ));
        assert!(!verify(
            now,
            "viewer-a",
            "library/redis",
            "alpine",
            &digest,
            &ticket
        ));
        assert!(!verify(
            now,
            "viewer-a",
            "library/nginx",
            "latest",
            &digest,
            &ticket
        ));
        assert!(!verify(
            now,
            "viewer-a",
            "library/nginx",
            "alpine",
            &format!("sha256:{}", "b".repeat(64)),
            &ticket
        ));
        for bad in [
            "v2.1800000300.bad".into(),
            format!("{ticket}.extra"),
            ticket.to_uppercase(),
            "x".repeat(1000),
        ] {
            assert!(!verify(
                now,
                "viewer-a",
                "library/nginx",
                "alpine",
                &digest,
                &bad
            ));
        }
    }

    #[test]
    fn install_ticket_exact_domain_actor_config_and_expiry() {
        let key=hmac::Key::new(hmac::HMAC_SHA256,&[9;32]);
        let now=1_800_000_000;
        let digest=format!("sha256:{}","a".repeat(64));
        let config=format!("sha256:{}","b".repeat(64));
        let ticket=issue_install(&key,"viewer-a","library/nginx","alpine",&digest,&config,now+120).unwrap();
        let check=|at,actor,ticket:&str|verify_install_at(&key,at,actor,"library/nginx","alpine",&digest,ticket);
        assert!(check(now,"viewer-a",&ticket));
        assert!(!check(now+120,"viewer-a",&ticket));
        assert!(!check(now,"viewer-b",&ticket));
        assert!(!check(now,"viewer-a",&ticket.replace(&"b".repeat(64),&"c".repeat(64))));
        let old=issue_ticket(&key,now,"viewer-a","library/nginx","alpine",&digest).unwrap();
        assert!(!check(now,"viewer-a",&old));
        assert!(!verify_at(&key,now,"viewer-a","library/nginx","alpine",&digest,&ticket));
    }

    #[test]
    fn cache_window_and_rate_are_bounded() {
        let gate = HubGate::new();
        let now = Instant::now();
        for n in 0..MAX_CACHE + 2 {
            gate.store(n.to_string(), now, n.into());
        }
        assert!(gate.cached("0", now).is_none());
        assert!(gate.cached(&(MAX_CACHE + 1).to_string(), now).is_some());
        assert!(gate
            .cached(&(MAX_CACHE + 1).to_string(), now + CACHE_TTL)
            .is_none());
        for _ in 0..MAX_UPSTREAM_PER_WINDOW {
            assert!(gate.reserve(now));
        }
        assert!(!gate.reserve(now));
        assert!(gate.reserve(now + WINDOW));
        let _one = gate.slots.try_acquire().unwrap();
        let _two = gate.slots.try_acquire().unwrap();
        assert!(gate.slots.try_acquire().is_err());
    }
}

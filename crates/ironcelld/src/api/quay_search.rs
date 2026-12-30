// SPDX-License-Identifier: AGPL-3.0-only
//! Provider-specific anonymous search of public Quay repository candidates.
//! Search metadata is not evidence that a repository/tag is an image.
use axum::{
    extract::{rejection::QueryRejection, Query, Request},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use ironcell_client::{public_hub::HubHttpStatus, public_quay};
use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

const PAGE_MAX: u8 = 5;
const PAGE_SIZE_MAX: usize = 10;
const MAX_REQUESTS: usize = 10;
const MAX_CACHE: usize = 16;
const TTL: Duration = Duration::from_secs(60);
const WINDOW: Duration = Duration::from_secs(60);
const TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Failure {
    Invalid,
    RateLimited,
    Unavailable,
    TimedOut,
}
impl Failure {
    fn response(self, request_id: &str) -> Response {
        let (status, code, error) = match self {
            Self::Invalid => (
                StatusCode::BAD_REQUEST,
                "quay_registry_invalid",
                "invalid public Quay search",
            ),
            Self::RateLimited => (
                StatusCode::TOO_MANY_REQUESTS,
                "quay_registry_rate_limited",
                "public Quay search rate limit; retry later",
            ),
            Self::Unavailable => (
                StatusCode::BAD_GATEWAY,
                "quay_registry_unavailable",
                "public Quay repository search unavailable",
            ),
            Self::TimedOut => (
                StatusCode::GATEWAY_TIMEOUT,
                "quay_registry_timeout",
                "public Quay search timed out",
            ),
        };
        (
            status,
            [(header::CACHE_CONTROL, "no-store")],
            Json(serde_json::json!({"error":error,"code":code,"request_id":request_id})),
        )
            .into_response()
    }
    fn upstream(error: anyhow::Error) -> Self {
        if error
            .downcast_ref::<HubHttpStatus>()
            .is_some_and(|s| s.0 == 429)
        {
            Self::RateLimited
        } else {
            Self::Unavailable
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SearchQuery {
    q: String,
    page: Option<u8>,
}
#[derive(Deserialize)]
struct SearchPage {
    page: u8,
    page_size: usize,
    start_index: usize,
    has_additional: bool,
    results: Vec<RepositoryRow>,
}
#[derive(Deserialize)]
struct RepositoryRow {
    kind: String,
    is_public: bool,
    name: String,
    namespace: Namespace,
    description: Option<String>,
}
#[derive(Deserialize)]
struct Namespace {
    kind: String,
    name: String,
}
#[derive(Clone, Serialize)]
struct Candidate {
    repository: String,
    kind: &'static str,
    is_public: bool,
    description: String,
}
#[derive(Clone, Serialize)]
struct Receipt {
    registry: &'static str,
    source: &'static str,
    query: String,
    page: u8,
    has_more: bool,
    results: Vec<Candidate>,
    verification: &'static str,
    observed_at: String,
}

fn safe_description(value: &str) -> String {
    // Drop tag syntax and URL-like tokens; use only bounded plain ASCII
    // text, never rich descriptions, avatars, provider hrefs or status tokens.
    let mut plain = String::new();
    let mut in_markup = false;
    for ch in value.chars() {
        match ch {
            '<' => {
                in_markup = true;
                plain.push(' ');
            }
            '>' if in_markup => {
                in_markup = false;
                plain.push(' ');
            }
            _ if in_markup => {}
            c if c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    '.' | ',' | ':' | ';' | '-' | '_' | '/' | '+' | '?' | '!' | '='
                ) =>
            {
                plain.push(c)
            }
            _ => plain.push(' '),
        }
    }
    plain
        .split_ascii_whitespace()
        .filter(|word| {
            let lower = word.to_ascii_lowercase();
            !lower.contains("://") && !lower.starts_with("www.") && !lower.contains("token=")
        })
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(256)
        .collect()
}
fn project(response: SearchPage, query: String, page: u8) -> Option<Receipt> {
    // The documented Quay endpoint controls page size, rather than a
    // caller-selected limit. Reject a changed/oversized/ambiguous page.
    if !(1..=PAGE_MAX).contains(&page)
        || response.page != page
        || !(1..=PAGE_SIZE_MAX).contains(&response.page_size)
        || response.start_index != usize::from(page - 1) * response.page_size
        || response.results.len() > response.page_size
        || response.results.is_empty() && response.has_additional
    {
        return None;
    }
    let mut results = Vec::new();
    for row in response.results {
        // Actual provider search rows are kind=repository (not image).
        // A public repo can contain an image, artifact or unsupported tag.
        // Do not infer image type or publisher trust or query row details.
        if row.kind != "repository"
            || !row.is_public
            || !matches!(row.namespace.kind.as_str(), "user" | "organization")
        {
            continue;
        }
        let repo = format!("{}/{}", row.namespace.name, row.name);
        if !public_quay::valid_repository(&repo) {
            continue;
        }
        if results.iter().any(|r: &Candidate| r.repository == repo) {
            return None;
        }
        results.push(Candidate {
            repository: repo,
            kind: "repository",
            is_public: true,
            description: safe_description(row.description.as_deref().unwrap_or("")),
        });
    }
    Some(Receipt {
        registry: "quay.io",
        source: "quay_repository_search",
        query,
        page,
        has_more: page < PAGE_MAX && response.has_additional,
        results,
        verification: "public_repository_candidates_unverified",
        observed_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    })
}

#[derive(Default)]
struct GateState {
    cache: VecDeque<(String, Instant, Receipt)>,
    requests: VecDeque<Instant>,
}
struct Gate {
    state: Mutex<GateState>,
    slots: Semaphore,
}
impl Gate {
    fn new() -> Self {
        Self {
            state: Mutex::new(GateState::default()),
            slots: Semaphore::new(1),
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
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        state
            .requests
            .retain(|at| now.saturating_duration_since(*at) < WINDOW);
        if state.requests.len() >= MAX_REQUESTS {
            return false;
        }
        state.requests.push_back(now);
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
static GATE: LazyLock<Gate> = LazyLock::new(Gate::new);
async fn lookup(query: &str, page: u8) -> Result<Receipt, Failure> {
    let raw = tokio::time::timeout(
        TIMEOUT,
        public_quay::search_repositories::<SearchPage>(query, page),
    )
    .await
    .map_err(|_| Failure::TimedOut)?
    .map_err(Failure::upstream)?;
    project(raw, query.to_owned(), page).ok_or(Failure::Unavailable)
}
async fn cached_lookup(query: &str, page: u8) -> Result<Receipt, Failure> {
    // The key combines the canonical query with a bounded page. Search
    // and exact tag resolution use different gates/cache types.
    let key = format!("{page}:{query}");
    if let Some(result) = GATE.cached(&key, Instant::now()) {
        return Ok(result);
    }
    let _slot = GATE.slots.try_acquire().map_err(|_| Failure::RateLimited)?;
    if let Some(result) = GATE.cached(&key, Instant::now()) {
        return Ok(result);
    }
    if !GATE.reserve(Instant::now()) {
        return Err(Failure::RateLimited);
    }
    let result = lookup(query, page).await?;
    GATE.store(key, Instant::now(), result.clone());
    Ok(result)
}
pub(super) async fn search(
    query: Result<Query<SearchQuery>, QueryRejection>,
    req: Request,
) -> Response {
    let request_id = super::meta_of(req.extensions()).request_id;
    let Ok(Query(query)) = query else {
        return Failure::Invalid.response(&request_id);
    };
    let Some(q) = public_quay::normalize_search_query(&query.q) else {
        return Failure::Invalid.response(&request_id);
    };
    let page = query.page.unwrap_or(1);
    if !(1..=PAGE_MAX).contains(&page) {
        return Failure::Invalid.response(&request_id);
    }
    match cached_lookup(&q, page).await {
        Ok(receipt) => ([(header::CACHE_CONTROL, "no-store")], Json(receipt)).into_response(),
        Err(err) => err.response(&request_id),
    }
}

#[cfg(test)]
pub(super) fn seed_test_cache() {
    GATE.store(
        "1:ironcell fixture".into(),
        Instant::now(),
        Receipt {
            registry: "quay.io",
            source: "quay_repository_search",
            query: "ironcell fixture".into(),
            page: 1,
            has_more: false,
            results: vec![Candidate {
                repository: "fixture/ironcell-quay".into(),
                kind: "repository",
                is_public: true,
                description: "synthetic public candidate".into(),
            }],
            verification: "public_repository_candidates_unverified",
            observed_at: "2026-01-01T00:00:00Z".into(),
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn fixture() -> Value {
        json!({"page":1,"page_size":10,"start_index":0,"has_additional":true,"results":[
            {"kind":"repository","is_public":true,"namespace":{"kind":"organization","name":"prometheus","href":"private-url"},
                "name":"prometheus","description":"<b>Public monitor</b> [website](https://bad.example) token=secret", "href":"private-url","status_token":"RAW_TOKEN"},
            {"kind":"repository","is_public":false,"namespace":{"kind":"user","name":"someone"},"name":"private"},
            {"kind":"image","is_public":true,"namespace":{"kind":"user","name":"someone"},"name":"unsupported-kind"},
            {"kind":"repository","is_public":true,"namespace":{"kind":"organization","name":"../bad"},"name":"unsafe"},
        ]})
    }
    fn parse(value: Value, page: u8) -> Option<Receipt> {
        project(
            serde_json::from_value(value).unwrap(),
            "prometheus".into(),
            page,
        )
    }
    #[test]
    fn only_canonical_public_repositories_without_provider_links_or_claims() {
        let receipt = parse(fixture(), 1).unwrap();
        assert_eq!(receipt.results.len(), 1);
        assert_eq!(receipt.results[0].repository, "prometheus/prometheus");
        assert_eq!(receipt.results[0].kind, "repository");
        assert_eq!(receipt.results[0].description, "Public monitor website");
        let value = serde_json::to_value(receipt).unwrap();
        assert_eq!(
            value["verification"],
            "public_repository_candidates_unverified"
        );
        assert!(value["results"][0]["is_public"].as_bool().unwrap());
        assert!(
            !value.to_string().contains("RAW_TOKEN") && !value.to_string().contains("private-url")
        );
        assert!(!value.to_string().contains("https://") && !value.to_string().contains("token="));
        assert!(value.get("resolution_ticket").is_none());
    }
    #[test]
    fn rejects_changed_pagination_bounds_and_duplicate_candidates() {
        for (field, val) in [
            ("page", json!(2)),
            ("page_size", json!(11)),
            ("page_size", json!(3)),
            ("start_index", json!(10)),
        ] {
            let mut bad = fixture();
            bad[field] = val;
            assert!(parse(bad, 1).is_none());
        }
        let mut dup = fixture();
        let record = dup["results"][0].clone();
        dup["results"].as_array_mut().unwrap().push(record);
        assert!(parse(dup, 1).is_none());
        let mut last = fixture();
        last["page"] = 5.into();
        last["start_index"] = 40.into();
        assert!(!parse(last, 5).unwrap().has_more);
        assert_eq!(safe_description(&"x".repeat(1024)).len(), 256);
    }
    #[test]
    fn independent_cache_concurrency_and_rate_are_bounded() {
        let gate = Gate::new();
        let now = Instant::now();
        let receipt = parse(fixture(), 1).unwrap();
        for n in 0..MAX_CACHE + 2 {
            gate.store(n.to_string(), now, receipt.clone());
        }
        assert!(gate.cached("0", now).is_none());
        assert!(gate.cached(&(MAX_CACHE + 1).to_string(), now).is_some());
        assert!(gate
            .cached(&(MAX_CACHE + 1).to_string(), now + TTL)
            .is_none());
        for _ in 0..MAX_REQUESTS {
            assert!(gate.reserve(now));
        }
        assert!(!gate.reserve(now));
        assert!(gate.reserve(now + WINDOW));
        let _slot = gate.slots.try_acquire().unwrap();
        assert!(gate.slots.try_acquire().is_err());
    }
    #[tokio::test]
    #[ignore = "explicit anonymous Quay provider-search metadata-only network probe"]
    async fn live_anonymous_quay_repository_search() {
        let Ok(receipt) = lookup("prometheus", 1).await else {
            panic!("anonymous Quay repository search unavailable");
        };
        assert_eq!(receipt.registry, "quay.io");
        assert_eq!(
            receipt.results.len().min(PAGE_SIZE_MAX),
            receipt.results.len()
        );
        assert!(receipt
            .results
            .iter()
            .any(|r| r.repository == "prometheus/prometheus"));
        assert!(receipt
            .results
            .iter()
            .all(|r| r.kind == "repository" && r.is_public));
        assert_eq!(
            receipt.verification,
            "public_repository_candidates_unverified"
        );
    }
}

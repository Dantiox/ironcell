// SPDX-License-Identifier: AGPL-3.0-only
//! Scoped management identities. Only the legacy administrator hash and
//! generated credential digests are durable; a fresh secret is returned once.

use super::{json_err, meta_of, write_private_file, AppState};
use axum::{
    extract::{Path, Request, State},
    http::{header, Method, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::{DateTime, Duration, Utc};
use ironcell_core::{
    auth::{generate_token, hash_token, verify_token_hash},
    AuditEvent, AuditOutcome, Config,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::Ordering;
use uuid::Uuid;

const CREDENTIAL_SCHEMA_VERSION: u32 = 1;
const MAX_CREDENTIALS: usize = 256;
const MAX_TTL_SECONDS: u64 = 30 * 24 * 60 * 60;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Role {
    Viewer,
    Operator,
    Admin,
}

pub(super) struct Identity {
    pub actor: String,
    pub role: Role,
    pub kind: IdentityKind,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum IdentityKind {
    Scoped,
    Bootstrap,
    LocalUnix,
}

/// A self-only projection of authentication context, never a credential
/// lookup or a record containing a token, hash, actor ID or label.
#[derive(Clone, Serialize)]
pub(super) struct WhoAmI {
    pub role: Role,
    pub kind: IdentityKind,
    pub expires_at: Option<DateTime<Utc>>,
}

pub(super) async fn whoami(req: Request) -> Response {
    let Some(identity) = req.extensions().get::<WhoAmI>() else {
        return json_err(
            StatusCode::UNAUTHORIZED,
            "authenticated identity unavailable",
            &meta_of(req.extensions()).request_id,
        );
    };
    ([(header::CACHE_CONTROL, "no-store")], Json(identity.clone())).into_response()
}

/// Enumerate every protected route and method. A new endpoint has no
/// permissions until explicitly added to this matrix; never infer privilege
/// solely from whether a method happens to be GET.
pub(super) fn required_role(method: &Method, matched_path: &str) -> Option<Role> {
    use Role::*;
    match (method, matched_path) {
        (
            &Method::GET | &Method::HEAD,
            "/v1/status" | "/v1/cells" | "/v1/containers" | "/v1/ports" | "/v1/maintenance"
                | "/v1/projects" | "/v1/metrics" | "/v1/metrics/prometheus" | "/v1/cell-metrics" | "/v1/diagnostics" | "/v1/auth/whoami",
        ) => Some(Viewer),
        (&Method::GET, "/v1/catalog/public/search" | "/v1/catalog/public/resolve" | "/v1/catalog/quay/resolve" | "/v1/catalog/quay/search" | "/v1/catalog/ghcr/resolve") => Some(Viewer),
        (&Method::POST, "/v1/catalog/public/inspect" | "/v1/catalog/quay/inspect" | "/v1/catalog/ghcr/inspect") => Some(Viewer),
        (&Method::GET, "/v1/containers/{name}/security") => Some(Viewer),
        (&Method::GET | &Method::HEAD, "/v1/containers/{name}/logs" | "/v1/containers/{name}/volumes") => Some(Operator),
        (
            &Method::POST,
            "/v1/cells"
            | "/v1/cells/{name}/start"
            | "/v1/cells/{name}/stop"
            | "/v1/containers"
            | "/v1/containers/batch"
            | "/v1/containers/plan"
            | "/v1/containers/apply"
            | "/v1/catalog/uptime-kuma/plan"
            | "/v1/catalog/uptime-kuma/apply"
            | "/v1/catalog/public/plan"
            | "/v1/catalog/public/apply"
            | "/v1/catalog/quay/plan"
            | "/v1/catalog/quay/apply"
            | "/v1/catalog/ghcr/plan"
            | "/v1/catalog/ghcr/apply"
            | "/v1/containers/{name}/stop"
            | "/v1/containers/{name}/start",
        ) => Some(Operator),
        (
            &Method::DELETE,
            "/v1/cells/{name}" | "/v1/containers/{name}" | "/v1/auth/credentials/{id}" | "/v1/cells/{name}/snapshots/{snapshot}",
        ) => Some(Admin),
        (&Method::GET | &Method::HEAD, "/v1/audit" | "/v1/audit/page" | "/v1/auth/credentials" | "/v1/cells/{name}/snapshots" | "/v1/snapshots/inventory" | "/v1/os-update") => Some(Admin),
        (&Method::POST, "/v1/catalog/memos/plan" | "/v1/catalog/memos/apply" | "/v1/catalog/vikunja/plan" | "/v1/catalog/vikunja/apply") => Some(Admin),
        (&Method::POST, "/v1/auth/rotate" | "/v1/auth/credentials" | "/v1/maintenance" | "/v1/os-update/check" | "/v1/os-update/stage" | "/v1/os-update/rollback" | "/v1/cells/{name}/snapshots/{snapshot}" | "/v1/cells/{name}/snapshots/{snapshot}/restore" | "/v1/cells/{name}/snapshots/{snapshot}/import") => Some(Admin),
        _ => None,
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    id: Uuid,
    label: String,
    role: Role,
    issued_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    metadata: Metadata,
    sha256: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialStore {
    version: u32,
    records: Vec<Record>,
    // A write may have failed after rename/fsync. Do not authenticate scoped
    // credentials against potentially stale in-memory state after this point.
    #[serde(skip)]
    disabled: bool,
}

impl Default for CredentialStore {
    fn default() -> Self {
        Self {
            version: CREDENTIAL_SCHEMA_VERSION,
            records: Vec::new(),
            disabled: false,
        }
    }
}

fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 64
        && label
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
}

impl CredentialStore {
    pub fn load(cfg: &Config) -> anyhow::Result<Self> {
        use anyhow::Context;
        let path = cfg.state_dir.join("credentials.json");
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e).context("inspect scoped credentials"),
        };
        anyhow::ensure!(
            meta.is_file() && meta.permissions().mode() & 0o077 == 0,
            "scoped credentials must be a private regular file"
        );
        anyhow::ensure!(
            meta.len() <= 512 * 1024,
            "scoped credential store is oversized"
        );
        let store: Self = serde_json::from_slice(&std::fs::read(path)?)
            .context("malformed scoped credential store; refusing startup")?;
        anyhow::ensure!(
            store.version == CREDENTIAL_SCHEMA_VERSION,
            "unsupported scoped credential schema"
        );
        anyhow::ensure!(
            store.records.len() <= MAX_CREDENTIALS,
            "too many stored scoped credentials"
        );
        let mut ids = BTreeSet::new();
        let mut hashes = BTreeSet::new();
        for record in &store.records {
            let metadata = &record.metadata;
            let ttl = metadata
                .expires_at
                .signed_duration_since(metadata.issued_at);
            anyhow::ensure!(
                valid_label(&metadata.label)
                    && ids.insert(metadata.id)
                    && record.sha256.len() == 64
                    && record
                        .sha256
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    && hashes.insert(&record.sha256)
                    && ttl >= Duration::seconds(1)
                    && ttl <= Duration::seconds(MAX_TTL_SECONDS as i64),
                "invalid or duplicate scoped credential record"
            );
        }
        Ok(store)
    }

    fn save(&self, cfg: &Config) -> anyhow::Result<()> {
        write_private_file(
            &cfg.state_dir.join("credentials.json"),
            &serde_json::to_vec_pretty(self)?,
        )
    }

    fn authenticate(&self, token: &str, now: DateTime<Utc>) -> Option<Identity> {
        if self.disabled || token.len() != 67 || !token.starts_with("ic_") {
            return None;
        }
        self.records
            .iter()
            .find(|r| {
                r.metadata.issued_at <= now
                    && now < r.metadata.expires_at
                    && verify_token_hash(token, &r.sha256)
            })
            .map(|record| Identity {
                actor: format!("credential:{}", record.metadata.id),
                role: record.metadata.role,
                kind: IdentityKind::Scoped,
                expires_at: Some(record.metadata.expires_at),
            })
    }

    fn publish(&mut self, candidate: Self, state: &AppState) -> Result<(), ()> {
        if let Err(e) = candidate.save(&state.cfg) {
            self.disabled = true;
            state.persistence_failed.store(true, Ordering::Release);
            tracing::error!(error = %e, "scoped credential persistence failed: scoped authentication and mutations disabled");
            return Err(());
        }
        *self = candidate;
        Ok(())
    }
}

pub(super) async fn authenticate_bearer(state: &AppState, token: &str) -> Option<Identity> {
    // The existing bootstrap/rotated token remains the compatibility
    // administrator and is independent of scoped credential revocation.
    if verify_token_hash(token, &state.token_hash.read().await) {
        return Some(Identity {
            actor: "bearer-admin".into(),
            role: Role::Admin,
            kind: IdentityKind::Bootstrap,
            expires_at: None,
        });
    }
    state
        .credentials
        .read()
        .await
        .authenticate(token, Utc::now())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueRequest {
    label: String,
    role: Role,
    /// Explicit finite lifetime, never a silently non-expiring credential.
    ttl_seconds: u64,
}

#[derive(Serialize)]
struct IssueResponse {
    credential: Metadata,
    token: String,
}

pub(super) async fn issue(State(state): State<AppState>, req: Request) -> Response {
    let meta = meta_of(req.extensions());
    let Ok(bytes) = axum::body::to_bytes(req.into_body(), state.cfg.api.max_body_bytes).await
    else {
        return json_err(
            StatusCode::BAD_REQUEST,
            "failed to read credential request",
            &meta.request_id,
        );
    };
    let request: IssueRequest = match serde_json::from_slice(&bytes) {
        Ok(request) => request,
        Err(_) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                "invalid credential request",
                &meta.request_id,
            )
        }
    };
    if !valid_label(&request.label) || !(1..=MAX_TTL_SECONDS).contains(&request.ttl_seconds) {
        return json_err(
            StatusCode::BAD_REQUEST,
            "label must be 1-64 letters, digits or ._-; ttl_seconds must be 1-2592000",
            &meta.request_id,
        );
    }
    let mut store = state.credentials.write().await;
    let mut candidate = store.clone();
    let now = Utc::now();
    candidate.records.retain(|r| r.metadata.expires_at > now);
    if candidate.records.len() >= MAX_CREDENTIALS {
        return json_err(
            StatusCode::CONFLICT,
            "scoped credential limit reached",
            &meta.request_id,
        );
    }
    let token = match generate_token() {
        Ok(token) => token,
        Err(_) => {
            return json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "credential generation failed",
                &meta.request_id,
            )
        }
    };
    let metadata = Metadata {
        id: Uuid::new_v4(),
        label: request.label,
        role: request.role,
        issued_at: now,
        expires_at: now + Duration::seconds(request.ttl_seconds as i64),
    };
    candidate.records.push(Record {
        metadata: metadata.clone(),
        sha256: hash_token(&token),
    });
    let persisted = store.publish(candidate, &state);
    drop(store);
    state
        .audit
        .record(&AuditEvent::new(
            &meta.request_id,
            &meta.actor,
            &meta.source,
            "auth.credential.issue",
            metadata.id.to_string(),
            if persisted.is_ok() {
                AuditOutcome::Success
            } else {
                AuditOutcome::Failure
            },
            None,
        ))
        .await;
    if persisted.is_err() {
        return json_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "credential store unavailable; operator recovery required",
            &meta.request_id,
        );
    }
    (
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, "no-store")],
        Json(IssueResponse {
            credential: metadata,
            token,
        }),
    )
        .into_response()
}

pub(super) async fn list(State(state): State<AppState>, req: Request) -> Response {
    let meta = meta_of(req.extensions());
    let store = state.credentials.read().await;
    if store.disabled {
        return json_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "credential store unavailable; operator recovery required",
            &meta.request_id,
        );
    }
    let records = store
        .records
        .iter()
        .map(|r| r.metadata.clone())
        .collect::<Vec<_>>();
    ([(header::CACHE_CONTROL, "no-store")], Json(records)).into_response()
}

pub(super) async fn revoke(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    req: Request,
) -> Response {
    let meta = meta_of(req.extensions());
    let mut store = state.credentials.write().await;
    let mut candidate = store.clone();
    let count = candidate.records.len();
    candidate.records.retain(|r| r.metadata.id != id);
    if candidate.records.len() == count {
        return json_err(
            StatusCode::NOT_FOUND,
            "credential not found",
            &meta.request_id,
        );
    }
    let persisted = store.publish(candidate, &state);
    drop(store);
    state
        .audit
        .record(&AuditEvent::new(
            &meta.request_id,
            &meta.actor,
            &meta.source,
            "auth.credential.revoke",
            id.to_string(),
            if persisted.is_ok() {
                AuditOutcome::Success
            } else {
                AuditOutcome::Failure
            },
            None,
        ))
        .await;
    if persisted.is_err() {
        return json_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "credential store unavailable; operator recovery required",
            &meta.request_id,
        );
    }
    StatusCode::NO_CONTENT.into_response()
}

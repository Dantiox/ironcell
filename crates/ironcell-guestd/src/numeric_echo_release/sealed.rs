// SPDX-License-Identifier: AGPL-3.0-only
//! Separate sealed numeric Echo acquisition. A guest cannot attest host
//! firewall revocation; caller must independently verify it before run.
use super::*;
use std::sync::OnceLock;

// A fresh secret for this exact guestd process, generated before listening.
// The durable journal only retains a domain-separated digest; a new agent
// or VMM can never resume an acquired-but-not-run permission.
static SESSION: OnceLock<String> = OnceLock::new();
pub(crate) fn initialize_session() -> Result<()> {
    let token = ironcell_core::auth::generate_token()
        .map_err(|_| anyhow::anyhow!("session randomness unavailable"))?;
    SESSION
        .set(token)
        .map_err(|_| anyhow::anyhow!("session already initialized"))
}
pub(super) fn session_ready() -> bool {
    SESSION.get().is_some()
}
fn session_hash(secret: &str) -> String {
    ironcell_core::auth::hash_token(&format!("ironcell-numeric-echo-sealed-session-v1:{secret}"))
}
fn cache_hash(secret: &str, name: &str) -> String {
    ironcell_core::auth::hash_token(&format!(
        "ironcell-numeric-echo-sealed-acquired-v1:{secret}:{name}:{MANIFEST}:{CONFIG}"
    ))
}
fn session() -> Result<&'static str> {
    SESSION
        .get()
        .map(String::as_str)
        .context("session unavailable")
}
pub(super) fn validate_owner(name: &str) -> Result<()> {
    ironcell_core::validate_container_name(name)?;
    // The static POST acquire route shadows DELETE /{name}.
    ensure!(name != "acquire", "reserved owner");
    Ok(())
}
fn current_acquired(
    phase: &Phase,
    name: &str,
    secret: &str,
    expected: Option<&str>,
) -> Result<String> {
    validate_owner(name)?;
    let Phase::Acquired {
        owner,
        session_sha256,
        cache_receipt_sha256,
    } = phase
    else {
        anyhow::bail!("acquisition state unavailable");
    };
    ensure!(
        owner == name
            && session_sha256 == &session_hash(secret)
            && cache_receipt_sha256 == &cache_hash(secret, name)
            && journal::valid_hash(cache_receipt_sha256)
            && expected.is_none_or(|value| value == cache_receipt_sha256),
        "acquisition identity mismatch"
    );
    Ok(cache_receipt_sha256.clone())
}
fn cache_receipt(name: &str, hash: &str) -> serde_json::Value {
    serde_json::json!({"name":name,"profile":PROFILE,"version":1,"manifest_digest":MANIFEST,"config_digest":CONFIG,
        "cache_receipt_sha256":hash,"containers_empty":true,"volumes_empty":true,"image_mounts_empty":true,"sole_pinned_image":true})
}
async fn verified_cache() -> Result<super::super::image_policy::SelectedImage> {
    empty_verified(ImageInventory::Pinned).await?;
    let selected = super::super::image_policy::select_numeric_sealed_cache().await?;
    selected.verify_exact(IMAGE, CONFIG)?;
    // Recheck emptiness and exact only image after metadata inspection.
    empty_verified(ImageInventory::Pinned).await?;
    Ok(selected)
}
// Closed authenticated diagnostic for the acquire attempt only. Never
// serialize anyhow errors, Podman output, paths, credentials or IDs.
#[derive(Clone, Copy)]
enum AcquireFailure {
    Readiness,
    Session,
    JournalRead,
    Owned,
    JournalBegin,
    FreshInventory,
    CredentialGuard,
    PullTimeout,
    PullSpawn,
    PullIo,
    PullOutputLimit,
    PullExitNonzero,
    PullSignaled,
    PullId,
    InspectCommand,
    InspectMetadata,
    PinnedIdentity,
    PostInventory,
    JournalPersist,
    Deadline,
}
impl From<super::super::image_policy::SealedAcquireImageFailure> for AcquireFailure {
    fn from(value: super::super::image_policy::SealedAcquireImageFailure) -> Self {
        use super::super::image_policy::SealedAcquireImageFailure as I;
        match value {
            I::PullTimeout => Self::PullTimeout,
            I::PullSpawn => Self::PullSpawn,
            I::PullIo => Self::PullIo,
            I::PullOutputLimit => Self::PullOutputLimit,
            I::PullExitNonzero => Self::PullExitNonzero,
            I::PullSignaled => Self::PullSignaled,
            I::PullId => Self::PullId,
            I::InspectCommand => Self::InspectCommand,
            I::InspectMetadata => Self::InspectMetadata,
            I::PinnedIdentity => Self::PinnedIdentity,
        }
    }
}
impl AcquireFailure {
    fn category(self) -> Option<&'static str> {
        Some(match self {
            Self::Readiness => "readiness",
            Self::Session => "session",
            Self::JournalRead => "journal_read",
            Self::Owned => return None,
            Self::JournalBegin => "journal_begin",
            Self::FreshInventory => "fresh_inventory",
            Self::CredentialGuard => "credential_guard",
            Self::PullTimeout => "pull_timeout",
            Self::PullSpawn => "pull_spawn",
            Self::PullIo => "pull_io",
            Self::PullOutputLimit => "pull_output_limit",
            Self::PullExitNonzero => "pull_exit_nonzero",
            Self::PullSignaled => "pull_signaled",
            Self::PullId => "pull_id",
            Self::InspectCommand => "inspect_command",
            Self::InspectMetadata => "inspect_metadata",
            Self::PinnedIdentity => "pinned_identity",
            Self::PostInventory => "post_inventory",
            Self::JournalPersist => "journal_persist",
            Self::Deadline => "deadline",
        })
    }
    fn response(self) -> Response {
        let Some(category) = self.category() else {
            return unavailable();
        };
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error":"numeric Echo owner or proof unavailable; no retry or fallback",
                "category":category,
            })),
        )
            .into_response()
    }
}
async fn acquire_inner(
    state: &AppState,
    name: &str,
) -> std::result::Result<serde_json::Value, AcquireFailure> {
    use AcquireFailure as F;
    ready(state).map_err(|_| F::Readiness)?;
    let secret = session().map_err(|_| F::Session)?;
    if Journal::load().map_err(|_| F::JournalRead)?.is_some() {
        return Err(F::Owned);
    }
    let mut journal =
        Journal::begin_acquire(name, &session_hash(secret)).map_err(|_| F::JournalBegin)?;
    empty_verified(ImageInventory::Fresh)
        .await
        .map_err(|_| F::FreshInventory)?;
    known_auth_absent().map_err(|_| F::CredentialGuard)?;
    let selected = super::super::image_policy::acquire_numeric_sealed().await?;
    selected
        .verify_exact(IMAGE, CONFIG)
        .map_err(|_| F::PinnedIdentity)?;
    // Post-pull no create, mount, volume or foreign image.
    empty_verified(ImageInventory::Pinned)
        .await
        .map_err(|_| F::PostInventory)?;
    let receipt = cache_hash(secret, name);
    journal
        .advance(Phase::Acquired {
            owner: name.into(),
            session_sha256: session_hash(secret),
            cache_receipt_sha256: receipt.clone(),
        })
        .map_err(|_| F::JournalPersist)?;
    Ok(cache_receipt(name, &receipt))
}
async fn cache_proof_inner(state: &AppState, name: &str) -> Result<serde_json::Value> {
    ready(state)?;
    let journal = Journal::load()?.context("acquisition unavailable")?;
    let receipt = current_acquired(&journal.phase, name, session()?, None)?;
    verified_cache().await?;
    Ok(cache_receipt(name, &receipt))
}
async fn run_inner(state: &AppState, name: &str, expected: &str) -> Result<serde_json::Value> {
    ready(state)?;
    let secret = session()?;
    let mut journal = Journal::load()?.context("acquisition unavailable")?;
    let receipt = current_acquired(&journal.phase, name, secret, Some(expected))?;
    // Consume this permission before any further check/run. A failure to
    // verify cache, launch, inspect or prove leaves RunPosted forever.
    journal.advance(Phase::RunPosted {
        owner: name.into(),
        session_sha256: session_hash(secret),
        cache_receipt_sha256: receipt,
    })?;
    let selected = verified_cache().await?;
    let args = run_args(name, selected.reference());
    let refs: Vec<_> = args.iter().map(String::as_str).collect();
    let raw = podman(&refs, 45, 256).await?;
    let id = std::str::from_utf8(&raw)?
        .strip_suffix('\n')
        .context("creation identity missing")?;
    ensure!(hex_id(id), "creation identity invalid");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let i = inspect(name, Some(true)).await?;
    ensure!(i.id == id, "created object mismatch");
    inventory_object(Some(&i.id)).await?;
    image_inventory(ImageInventory::Pinned).await?;
    prove(&i).await?;
    journal.advance(Phase::Registered {
        owner: name.into(),
        container_id_sha256: hash(&i),
    })?;
    Ok(super::receipt(&i))
}
// Acquiring is one-shot. The independent host lease has its own max120s;
// this total deadline includes inventory, pull, metadata, journal work. A
// slow acquisition fails, and must never renew/retry the lease.
pub(super) async fn acquire(
    headers: HeaderMap,
    State(state): State<AppState>,
    body: Bytes,
) -> Response {
    if let Err(r) = check_auth(&headers, &state) {
        return r;
    }
    let Ok(req) = serde_json::from_slice::<Admit>(&body) else {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "invalid fixed owner request".into(),
        );
    };
    if validate_owner(&req.name).is_err() {
        return err_resp(StatusCode::BAD_REQUEST, "invalid owner".into());
    }
    let Ok(_lock) = state.mutation_lock.try_lock() else {
        return busy();
    };
    match tokio::time::timeout(Duration::from_secs(105), acquire_inner(&state, &req.name)).await {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(failure)) => failure.response(),
        Err(_) => AcquireFailure::Deadline.response(),
    }
}
pub(super) async fn cache_proof(
    headers: HeaderMap,
    State(state): State<AppState>,
    ExtractPath(name): ExtractPath<String>,
    body: Bytes,
) -> Response {
    if let Err(r) = check_auth(&headers, &state) {
        return r;
    }
    if validate_owner(&name).is_err() {
        return err_resp(StatusCode::BAD_REQUEST, "invalid owner".into());
    }
    if !body.is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "empty input required".into());
    }
    let Ok(_lock) = state.mutation_lock.try_lock() else {
        return busy();
    };
    respond(cache_proof_inner(&state, &name)).await
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Run {
    cache_receipt_sha256: String,
}
pub(super) async fn run(
    headers: HeaderMap,
    State(state): State<AppState>,
    ExtractPath(name): ExtractPath<String>,
    body: Bytes,
) -> Response {
    if let Err(r) = check_auth(&headers, &state) {
        return r;
    }
    let Ok(req) = serde_json::from_slice::<Run>(&body) else {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "invalid fixed cache receipt".into(),
        );
    };
    if !journal::valid_hash(&req.cache_receipt_sha256) || validate_owner(&name).is_err() {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "invalid fixed cache receipt".into(),
        );
    }
    let Ok(_lock) = state.mutation_lock.try_lock() else {
        return busy();
    };
    // Inventory/cache and creation have separate bounded subprocesses; cap
    // aggregate to 120s. No external network or pull path here.
    match tokio::time::timeout(
        Duration::from_secs(120),
        run_inner(&state, &name, &req.cache_receipt_sha256),
    )
    .await
    {
        Ok(Ok(value)) => Json(value).into_response(),
        _ => unavailable(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn acquire_failure_categories_are_exact_and_owned_denial_is_unchanged() {
        use AcquireFailure as F;
        for (failure, category) in [
            (F::Readiness, "readiness"),
            (F::Session, "session"),
            (F::JournalRead, "journal_read"),
            (F::JournalBegin, "journal_begin"),
            (F::FreshInventory, "fresh_inventory"),
            (F::CredentialGuard, "credential_guard"),
            (F::PullTimeout, "pull_timeout"),
            (F::PullSpawn, "pull_spawn"),
            (F::PullIo, "pull_io"),
            (F::PullOutputLimit, "pull_output_limit"),
            (F::PullExitNonzero, "pull_exit_nonzero"),
            (F::PullSignaled, "pull_signaled"),
            (F::PullId, "pull_id"),
            (F::InspectCommand, "inspect_command"),
            (F::InspectMetadata, "inspect_metadata"),
            (F::PinnedIdentity, "pinned_identity"),
            (F::PostInventory, "post_inventory"),
            (F::JournalPersist, "journal_persist"),
            (F::Deadline, "deadline"),
        ] {
            let response = failure.response();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            let bytes = axum::body::to_bytes(response.into_body(), 512)
                .await
                .unwrap();
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
                serde_json::json!({
                    "error":"numeric Echo owner or proof unavailable; no retry or fallback",
                    "category":category,
                })
            );
        }
        let response = F::Owned.response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = axum::body::to_bytes(response.into_body(), 512)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            serde_json::json!({
                "error":"numeric Echo owner or proof unavailable; no retry or fallback",
            })
        );
        use super::super::super::image_policy::SealedAcquireImageFailure as I;
        for (image, category) in [
            (I::PullTimeout, "pull_timeout"),
            (I::PullSpawn, "pull_spawn"),
            (I::PullIo, "pull_io"),
            (I::PullOutputLimit, "pull_output_limit"),
            (I::PullExitNonzero, "pull_exit_nonzero"),
            (I::PullSignaled, "pull_signaled"),
            (I::PullId, "pull_id"),
            (I::InspectCommand, "inspect_command"),
            (I::InspectMetadata, "inspect_metadata"),
            (I::PinnedIdentity, "pinned_identity"),
        ] {
            assert_eq!(F::from(image).category(), Some(category));
        }
    }

    #[test]
    fn acquisition_is_owner_session_and_receipt_bound() {
        let session = "test secret";
        let phase = Phase::Acquired {
            owner: "echo".into(),
            session_sha256: session_hash(session),
            cache_receipt_sha256: cache_hash(session, "echo"),
        };
        let receipt = current_acquired(&phase, "echo", session, None).unwrap();
        assert_eq!(
            current_acquired(&phase, "echo", session, Some(&receipt)).unwrap(),
            receipt
        );
        assert!(current_acquired(&phase, "other", session, None).is_err());
        assert!(validate_owner("acquire").is_err());
        assert!(validate_owner("echo").is_ok());
        assert!(current_acquired(&phase, "echo", "new session", None).is_err());
        assert!(current_acquired(&phase, "echo", session, Some(&"a".repeat(64))).is_err());
        assert!(
            current_acquired(
                &Phase::RunPosted {
                    owner: "echo".into(),
                    session_sha256: session_hash(session),
                    cache_receipt_sha256: receipt.clone()
                },
                "echo",
                session,
                Some(&receipt)
            )
            .is_err()
        );
        assert!(
            current_acquired(
                &Phase::Acquiring {
                    owner: "echo".into(),
                    session_sha256: session_hash(session)
                },
                "echo",
                session,
                None
            )
            .is_err()
        );
        let value = cache_receipt("echo", &receipt);
        assert_eq!(value.as_object().unwrap().len(), 10);
        assert!(!value.to_string().contains(session));
    }
    #[test]
    fn run_request_has_no_firewall_assertion_or_overrides() {
        let hash = "a".repeat(64);
        assert!(
            serde_json::from_value::<Run>(serde_json::json!({"cache_receipt_sha256":hash})).is_ok()
        );
        assert!(
            serde_json::from_value::<Run>(
                serde_json::json!({"cache_receipt_sha256":hash,"lease_revoked":true})
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<Run>(
                serde_json::json!({"cache_receipt_sha256":hash,"image":"other"})
            )
            .is_err()
        );
        assert!(!journal::valid_hash(&"0".repeat(64)));
        assert_eq!(
            run_args("echo", CONFIG)
                .iter()
                .filter(|a| a.starts_with("--pull="))
                .collect::<Vec<_>>(),
            ["--pull=never"]
        );
    }
}

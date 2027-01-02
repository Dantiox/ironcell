// SPDX-License-Identifier: AGPL-3.0-only
//! Minimal guest agent running inside each Cloud Hypervisor microVM.
//! Accepts bearer-authenticated container lifecycle requests from host `ironcelld`
//! and executes `podman` strictly via argv (never via shell).

use anyhow::{Context, Result};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use clap::Parser;
use ironcell_core::auth::verify_token_hash;
use ironcell_core::validate::{
    validate_container_name, validate_guest_request,
};
use ironcell_core::volumes::{
    parse_volume_claims, GuestVolumeObservation, GuestVolumeObservationRequest,
    VOLUME_OBSERVATION_CAPABILITY,
};
use ironcell_core::{GuestContainerSummary, GuestLogsResponse, GuestRunRequest};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::process::Command;
use tower_http::limit::RequestBodyLimitLayer;
use tracing::{info, warn};

mod security;
// Dormant fixture only: the separate feature cannot expose ordinary
// lifecycle or a debug listener before host one-use guard integration.
#[cfg(all(feature="kvm-memos-object-binding", not(debug_assertions)))]
compile_error!("Memos object binding fixture must not be built for release");
#[cfg(all(feature="kvm-memos-object-binding", any(feature="guest-remap-v1",feature="guest-remap-numeric-v1",feature="guest-remap-numeric-echo-v1",feature="guest-remap-numeric-echo-sealed-v1",feature="kvm-readonly-observer",feature="kvm-remap-observer",feature="kvm-whoami-readonly-observer",feature="kvm-cyberchef-readonly-observer",feature="kvm-app-prefetch",feature="kvm-numeric-echo-proof")))]
compile_error!("Memos object binding fixture must be built independently");
#[cfg(any(test,feature="kvm-memos-object-binding"))]
// The fixture-private primitives are deliberately uncalled until the
// hosted launch-generation/journal guard is connected.
#[cfg_attr(not(test),allow(dead_code))]
mod memos_object_binding_model;
#[cfg(all(feature = "kvm-app-prefetch", not(debug_assertions)))]
compile_error!("the disposable KVM app prefetch cannot be built in a release profile");
#[cfg(all(feature = "kvm-app-prefetch", any(feature = "kvm-readonly-observer", feature = "kvm-remap-observer", feature = "kvm-whoami-readonly-observer", feature = "kvm-cyberchef-readonly-observer", feature = "guest-remap-v1")))]
compile_error!("the disposable KVM app prefetch must be built independently");
#[cfg(feature = "kvm-app-prefetch")]
mod kvm_app_prefetch;
#[cfg(all(feature = "kvm-readonly-observer", not(debug_assertions)))]
compile_error!("the disposable KVM readonly observer cannot be built in a release profile");
#[cfg(any(feature = "kvm-readonly-observer", feature = "kvm-cyberchef-readonly-observer"))]
mod kvm_readonly_observer;
#[cfg(any(feature = "kvm-readonly-observer", feature = "kvm-whoami-readonly-observer", feature = "kvm-cyberchef-readonly-observer"))]
mod kvm_readonly_devices;
#[cfg(all(feature = "kvm-cyberchef-readonly-observer", not(debug_assertions)))]
compile_error!("the disposable KVM CyberChef observer cannot be built in a release profile");
#[cfg(all(feature = "kvm-cyberchef-readonly-observer", any(feature = "kvm-readonly-observer", feature = "kvm-remap-observer", feature = "kvm-whoami-readonly-observer", feature = "guest-remap-v1")))]
compile_error!("the disposable KVM CyberChef observer must be built independently");
#[cfg(all(feature = "kvm-remap-observer", not(debug_assertions)))]
compile_error!("the disposable KVM remap observer cannot be built in a release profile");
#[cfg(feature = "kvm-remap-observer")]
mod kvm_remap_observer;
#[cfg(all(feature = "guest-remap-v1", any(feature = "kvm-readonly-observer", feature = "kvm-remap-observer")))]
compile_error!("production remap guest cannot contain disposable KVM observers");
#[cfg(all(feature = "kvm-whoami-readonly-observer", not(debug_assertions)))]
compile_error!("the disposable KVM whoami readonly observer cannot be built in a release profile");
#[cfg(all(feature = "kvm-whoami-readonly-observer", any(feature = "kvm-readonly-observer", feature = "kvm-remap-observer", feature = "guest-remap-v1")))]
compile_error!("the disposable KVM whoami observer must be built independently");
#[cfg(feature = "kvm-whoami-readonly-observer")]
mod kvm_whoami_readonly_observer;
#[cfg(feature = "guest-remap-v1")]
mod remap_variant;
#[cfg(all(feature = "guest-remap-numeric-v1", any(feature = "guest-remap-v1", feature = "kvm-readonly-observer", feature = "kvm-remap-observer", feature = "kvm-whoami-readonly-observer", feature = "kvm-cyberchef-readonly-observer", feature = "kvm-app-prefetch")))]
compile_error!("numeric remap guest must be built independently of every other variant and fixture");
#[cfg(feature = "guest-remap-numeric-v1")]
mod numeric_remap_variant;
#[cfg(all(feature="guest-remap-numeric-echo-v1",any(feature="guest-remap-v1",feature="guest-remap-numeric-v1",feature="kvm-app-prefetch",feature="kvm-readonly-observer",feature="kvm-remap-observer",feature="kvm-whoami-readonly-observer",feature="kvm-cyberchef-readonly-observer",feature="kvm-numeric-echo-proof")))]
compile_error!("numeric echo release guest must be built independently");
#[cfg(all(feature="guest-remap-numeric-echo-sealed-v1",any(feature="guest-remap-v1",feature="guest-remap-numeric-v1",feature="guest-remap-numeric-echo-v1",feature="kvm-app-prefetch",feature="kvm-readonly-observer",feature="kvm-remap-observer",feature="kvm-whoami-readonly-observer",feature="kvm-cyberchef-readonly-observer",feature="kvm-numeric-echo-proof")))]
compile_error!("sealed numeric echo release guest must be built independently");
#[cfg(any(feature="guest-remap-numeric-echo-v1",feature="guest-remap-numeric-echo-sealed-v1"))]
mod numeric_echo_release;
#[cfg(all(feature="kvm-numeric-echo-proof",not(debug_assertions)))]
compile_error!("numeric echo proof fixture cannot be built in a release profile");
#[cfg(all(feature="kvm-numeric-echo-proof",any(feature="guest-remap-v1",feature="guest-remap-numeric-v1",feature="kvm-app-prefetch",feature="kvm-readonly-observer",feature="kvm-remap-observer",feature="kvm-whoami-readonly-observer",feature="kvm-cyberchef-readonly-observer")))]
compile_error!("numeric echo proof fixture must be built independently");
#[cfg(feature="kvm-numeric-echo-proof")]
mod kvm_numeric_echo_proof;
mod volumes;
mod image_policy;
mod checked_start;
#[cfg(not(any(feature="guest-remap-v1",feature="guest-remap-numeric-v1",feature="guest-remap-numeric-echo-v1",feature="guest-remap-numeric-echo-sealed-v1",feature="kvm-numeric-echo-proof",feature="kvm-remap-observer",feature="kvm-app-prefetch")))]
mod init_security_observation;

#[derive(Parser, Debug)]
#[command(name = "ironcell-guestd", about = "IronCell microVM guest container agent")]
struct Args {
    /// Listen address on the private microVM bridge network.
    #[arg(long, default_value = "0.0.0.0:9444")]
    listen: String,
    /// Path to file containing the SHA-256 hex digest of the host-shared bearer token.
    #[arg(long, default_value = "/run/ironcell-guest/token.sha256")]
    token_hash_file: PathBuf,
    /// Kernel cmdline path to extract per-VM `ironcell.token_hash=<hex>` when present.
    #[arg(long, default_value = "/proc/cmdline")]
    cmdline_file: PathBuf,
}

#[derive(Clone)]
struct AppState {
    token_hash: Arc<Option<String>>,
    listen_port: u16,
    /// The guest init delegates cgroup v2 controllers before starting
    /// the agent. Without pids, keep existing lifecycle/recovery available
    /// but do not advertise or accept the new workload policy.
    pids_controller_ready: bool,
    /// The fixed vendor profile and guest kernel filter metadata passed
    /// preflight. Existing workload lifecycle remains available otherwise.
    vendor_seccomp_ready: bool,
    /// Serialize guest mutations with the inventory read used for admission
    /// and explicit reconciliation of uncertain host deployment requests.
    mutation_lock: Arc<tokio::sync::Mutex<()>>,
}

#[tokio::main]
async fn main() -> Result<()> {
    #[cfg(feature="kvm-memos-object-binding")]
    if cfg!(feature="kvm-memos-object-binding") {
        return memos_object_binding_model::serve().await;
    }
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    #[cfg(feature = "kvm-remap-observer")]
    kvm_remap_observer::outer_ready()?;
    #[cfg(feature = "kvm-app-prefetch")]
    kvm_app_prefetch::outer_ready()?;
    let args = Args::parse();
    #[cfg(feature = "guest-remap-v1")]
    remap_variant::outer_ready()?;
    #[cfg(feature = "guest-remap-numeric-v1")]
    numeric_remap_variant::outer_ready()?;
    #[cfg(any(feature="guest-remap-numeric-echo-v1",feature="guest-remap-numeric-echo-sealed-v1"))]
    numeric_echo_release::outer_ready()?;
    #[cfg(feature="guest-remap-numeric-echo-sealed-v1")]
    numeric_echo_release::initialize_session()?;
    #[cfg(feature="kvm-numeric-echo-proof")]
    kvm_numeric_echo_proof::outer_ready()?;
    let token_hash = load_token_hash(&args.token_hash_file, &args.cmdline_file);
    if token_hash.is_none() {
        warn!("no guest token hash configured; all mutating endpoints will reject requests");
    }

    let listen_port = args.listen.parse::<std::net::SocketAddr>()
        .context("invalid guest agent listen address")?.port();
    let state = AppState {
        token_hash: Arc::new(token_hash),
        listen_port,
        pids_controller_ready: pids_controller_ready(),
        vendor_seccomp_ready: security::available(),
        mutation_lock: Default::default(),
    };

    let app = guest_router(state);

    let listener = tokio::net::TcpListener::bind(&args.listen)
        .await
        .with_context(|| format!("bind guest agent on {}", args.listen))?;
    info!(listen = %args.listen, "ironcell-guestd ready");
    axum::serve(listener, app).await?;
    Ok(())
}

fn guest_router(state: AppState) -> Router {
    #[cfg(any(feature="guest-remap-numeric-echo-v1",feature="guest-remap-numeric-echo-sealed-v1"))]
    if cfg!(any(feature="guest-remap-numeric-echo-v1",feature="guest-remap-numeric-echo-sealed-v1")) {
        return numeric_echo_release::router(state);
    }
    #[cfg(feature="kvm-numeric-echo-proof")]
    if cfg!(feature="kvm-numeric-echo-proof") {
        return Router::new()
            .route("/guest/v1/health",get(kvm_numeric_echo_proof::health))
            .route("/guest/v1/kvm/numeric-echo-proof",post(kvm_numeric_echo_proof::run))
            .layer(RequestBodyLimitLayer::new(1))
            .layer(axum::middleware::map_response(kvm_numeric_echo_proof::no_store))
            .with_state(state);
    }
    // Build-only identity variant has no workload routes. It cannot fall
    // through to ordinary or root-remap handlers.
    #[cfg(feature = "guest-remap-numeric-v1")]
    if cfg!(feature = "guest-remap-numeric-v1") {
        return Router::new()
            .route("/guest/v1/health", get(numeric_remap_variant::health))
            .layer(RequestBodyLimitLayer::new(1))
            .with_state(state);
    }
    // The prefetch VM is not an ordinary guest: no workload lifecycle,
    // inventory or generic execution route is mounted.
    #[cfg(feature = "kvm-app-prefetch")]
    if cfg!(feature = "kvm-app-prefetch") {
        return Router::new()
            .route("/guest/v1/health", get(kvm_app_prefetch::health))
            .route("/guest/v1/kvm/app-prefetch", post(kvm_app_prefetch::prefetch))
            .route("/guest/v1/kvm/app-prefetch-halt", post(kvm_app_prefetch::halt))
            .layer(RequestBodyLimitLayer::new(1))
            .with_state(state);
    }
    // The dedicated release variant uses a separate closed lifecycle and
    // never mounts ordinary guest handlers or debug observers.
    #[cfg(feature = "guest-remap-v1")]
    if cfg!(feature = "guest-remap-v1") {
        return Router::new()
            .route("/guest/v1/health", get(remap_variant::health))
            .route("/guest/v1/containers", get(remap_variant::inventory).post(remap_variant::run))
            .route("/guest/v1/containers/{name}/start", post(remap_variant::start))
            .route("/guest/v1/containers/{name}/stop", post(remap_variant::stop))
            .route("/guest/v1/containers/{name}", delete(remap_variant::remove))
            .route("/guest/v1/containers/{name}/remap-proof", get(remap_variant::proof))
            .route("/guest/v1/quiesce", post(remap_variant::quiesce))
            .layer(RequestBodyLimitLayer::new(4096))
            .with_state(state);
    }
    let app = Router::new()
        .route("/guest/v1/quiesce", post(quiesce))
        .route("/guest/v1/health", get(health))
        .route("/guest/v1/containers", get(list_containers).post(run_container))
        .route("/guest/v1/containers/{name}/start", post(start_container))
        .route("/guest/v1/containers/{name}/start-checked", post(checked_start::start).layer(RequestBodyLimitLayer::new(4096)))
        .route("/guest/v1/containers/{name}/stop", post(stop_container))
        .route("/guest/v1/containers/{name}", delete(remove_container))
        .route("/guest/v1/containers/{name}/logs", get(container_logs))
        .route("/guest/v1/containers/{name}/volumes/observe", post(observe_volumes).layer(RequestBodyLimitLayer::new(4096)));
    #[cfg(not(any(feature="guest-remap-v1",feature="guest-remap-numeric-v1",feature="guest-remap-numeric-echo-v1",feature="guest-remap-numeric-echo-sealed-v1",feature="kvm-numeric-echo-proof",feature="kvm-remap-observer",feature="kvm-app-prefetch")))]
    let app=app.route("/guest/v1/containers/{name}/security/observe",get(init_security_observation::observe));
    #[cfg(feature = "kvm-readonly-observer")]
    let app = app.route(
        "/guest/v1/kvm/readonly-observe", get(kvm_readonly_observer::observe),
    );
    #[cfg(feature = "kvm-remap-observer")]
    let app = app.route("/guest/v1/kvm/remap-observe", get(kvm_remap_observer::observe));
    #[cfg(feature = "kvm-whoami-readonly-observer")]
    let app = app.route("/guest/v1/debug/whoami-readonly", get(kvm_whoami_readonly_observer::observe));
    #[cfg(feature = "kvm-cyberchef-readonly-observer")]
    let app = app.route("/guest/v1/debug/cyberchef-readonly", get(kvm_readonly_observer::observe));
    app.layer(RequestBodyLimitLayer::new(512 * 1024)).with_state(state)
}

fn load_token_hash(file: &PathBuf, cmdline_file: &PathBuf) -> Option<String> {
    if let Ok(contents) = std::fs::read_to_string(file) {
        let trimmed = contents.trim();
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(trimmed.to_ascii_lowercase());
        }
    }
    if let Ok(cmdline) = std::fs::read_to_string(cmdline_file) {
        for part in cmdline.split_whitespace() {
            if let Some(hash) = part.strip_prefix("ironcell.token_hash=") {
                if hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Some(hash.to_ascii_lowercase());
                }
            }
        }
    }
    None
}

fn check_auth(headers: &HeaderMap, state: &AppState) -> std::result::Result<(), Response> {
    let Some(expected) = state.token_hash.as_deref() else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "guest agent token not provisioned"})),
        )
            .into_response());
    };
    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));
    match bearer {
        Some(tok) if verify_token_hash(tok, expected) => Ok(()),
        _ => Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "invalid guest bearer token"})),
        )
            .into_response()),
    }
}

const MAX_CGROUP_CONTROL_BYTES: usize = 4096;

fn control_has_pids(bytes: &[u8]) -> bool {
    bytes.len() <= MAX_CGROUP_CONTROL_BYTES
        && bytes.is_ascii()
        && bytes.split(|byte| byte.is_ascii_whitespace()).any(|name| name == b"pids")
}

fn read_cgroup_control(path: &std::path::Path) -> io::Result<Vec<u8>> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(io::Error::other("unexpected cgroup control file type"));
    }
    let mut bytes = Vec::new();
    file.take((MAX_CGROUP_CONTROL_BYTES + 1) as u64).read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn pids_controller_ready_at(root: &std::path::Path) -> bool {
    // guest init mounts cgroup2 at this fixed root, moves PID 1 into
    // /init, and enables all available root subtree controllers. The agent
    // enters a private mount/user namespace, not a new cgroup namespace.
    ["cgroup.controllers", "cgroup.subtree_control"].iter().all(|name| {
        read_cgroup_control(&root.join(name)).is_ok_and(|bytes| control_has_pids(&bytes))
    })
}

fn pids_controller_ready() -> bool {
    pids_controller_ready_at(std::path::Path::new("/sys/fs/cgroup"))
}

async fn health(headers: HeaderMap, State(state): State<AppState>) -> Response {
    if let Err(response) = check_auth(&headers, &state) { return response; }
    let mut report = serde_json::json!({"status": "ok", "agent": "ironcell-guestd", "admission_inventory": 1, "minimal_capabilities": ironcell_core::MINIMAL_CAPABILITIES_VERSION, "named_volume_mounts": ironcell_core::volumes::NAMED_VOLUME_CAPABILITY, "volume_observation": VOLUME_OBSERVATION_CAPABILITY});
    #[cfg(not(any(feature="guest-remap-v1",feature="guest-remap-numeric-v1",feature="guest-remap-numeric-echo-v1",feature="guest-remap-numeric-echo-sealed-v1",feature="kvm-numeric-echo-proof",feature="kvm-remap-observer",feature="kvm-app-prefetch")))]
    {report["init_security_observation"]=serde_json::json!(ironcell_core::security_observation::INIT_SECURITY_OBSERVATION_CAPABILITY);}
    report["managed_image_volume_policy"] = serde_json::json!(1);
    report["explicit_identity_policy"] = serde_json::json!(ironcell_core::EXPLICIT_IDENTITY_POLICY_VERSION);
    // A code/initial-controller capability for prospective new runs, not
    // evidence about the kernel cgroup of an already-created container.
    if state.pids_controller_ready {
        report["fixed_pids_limit"] = serde_json::json!(ironcell_core::FIXED_WORKLOAD_PIDS_LIMIT);
    }
    if state.vendor_seccomp_ready {
        report["vendor_seccomp_policy"] = serde_json::json!(ironcell_core::VENDOR_SECCOMP_POLICY_VERSION);
    }
    // Versioned implementation capability, not proof of actual mount flags.
    if state.vendor_seccomp_ready && state.pids_controller_ready {
        report["nginx_readonly_profile"] = serde_json::json!(ironcell_core::NGINX_READONLY_PROFILE_VERSION);
        report["whoami_readonly_profile"] = serde_json::json!(ironcell_core::WHOAMI_READONLY_PROFILE_VERSION);
        report["cyberchef_readonly_profile"] = serde_json::json!(ironcell_core::CYBERCHEF_READONLY_PROFILE_VERSION);
        report["checked_profile_start"] = serde_json::json!(1);
    }

    Json(report).into_response()
}

async fn observe_volumes(
    headers: HeaderMap,
    State(state): State<AppState>,
    Path(name): Path<String>,
    request: std::result::Result<Json<GuestVolumeObservationRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if let Err(response) = check_auth(&headers, &state) { return response; }
    let Ok(Json(request)) = request else {
        return err_resp(StatusCode::BAD_REQUEST, "invalid volume observation request".into());
    };
    let Ok(mounts) = parse_volume_claims(&request.volumes) else {
        return err_resp(StatusCode::BAD_REQUEST, "invalid volume observation request".into());
    };
    if validate_container_name(&name).is_err() || mounts.is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "invalid volume observation request".into());
    }
    let Ok(_guard) = state.mutation_lock.try_lock() else {
        return err_resp(StatusCode::CONFLICT, "guest operation busy".into());
    };
    let verified = matches!(tokio::time::timeout(std::time::Duration::from_secs(8),
        volumes::observe(&name, &mounts)).await, Ok(Ok(())));
    Json(GuestVolumeObservation { verified_metadata: verified }).into_response()
}

async fn list_containers(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> std::result::Result<Json<Vec<GuestContainerSummary>>, Response> {
    check_auth(&headers, &state)?;
    let _guard = state.mutation_lock.lock().await;
    Ok(Json(guest_inventory().await?))
}

// Caller holds the guest mutation lock. For the typed profile, an empty
// inventory must still be true at the actual guest admission boundary.
// Keep the guest-side deadline below the host's 10 s inventory request
// timeout, and bound bytes to its existing 1 MiB response limit.
const GUEST_INVENTORY_LIMIT: usize = 1024 * 1024;
const GUEST_INVENTORY_DEADLINE: std::time::Duration = std::time::Duration::from_secs(8);

async fn guest_inventory() -> std::result::Result<Vec<GuestContainerSummary>, Response> {
    let mut command = Command::new("podman");
    command.args(["ps", "-a", "--format", "json"]);
    guest_inventory_command(command, GUEST_INVENTORY_DEADLINE).await
}

async fn guest_inventory_command(mut command: Command, deadline: std::time::Duration)
    -> std::result::Result<Vec<GuestContainerSummary>, Response>
{
    use std::process::Stdio;
    use tokio::io::AsyncReadExt;
    let bounded = async {
        let mut child = command.stdin(Stdio::null()).stderr(Stdio::null()).stdout(Stdio::piped())
            .kill_on_drop(true).spawn()
            .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "podman inventory unavailable".into()))?;
        let mut bytes = Vec::new();
        let stdout = child.stdout.take()
            .ok_or_else(|| err_resp(StatusCode::BAD_GATEWAY, "podman inventory output unavailable".into()))?;
        stdout.take((GUEST_INVENTORY_LIMIT + 1) as u64).read_to_end(&mut bytes).await
            .map_err(|_| err_resp(StatusCode::BAD_GATEWAY, "podman inventory read failed".into()))?;
        if bytes.len() > GUEST_INVENTORY_LIMIT {
            // Dropping the child guard kills the exact subprocess, not another PID.
            return Err(err_resp(StatusCode::BAD_GATEWAY, "podman inventory exceeds response limit".into()));
        }
        let status = child.wait().await
            .map_err(|_| err_resp(StatusCode::BAD_GATEWAY, "podman inventory wait failed".into()))?;
        if !status.success() {
            return Err(command_failed(StatusCode::INTERNAL_SERVER_ERROR, "podman ps", status));
        }
        parse_container_inventory(&bytes)
            .map_err(|_| err_resp(StatusCode::BAD_GATEWAY, "invalid guest container inventory".to_string()))
    };
    tokio::time::timeout(deadline, bounded).await
        .map_err(|_| err_resp(StatusCode::SERVICE_UNAVAILABLE, "podman inventory timed out".into()))?
}

async fn require_compatibility_empty<F, Fut>(policy: Option<ironcell_core::IdentityPolicy>, inspect: F)
    -> std::result::Result<(), Response>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = std::result::Result<Vec<GuestContainerSummary>, Response>>,
{
    if ironcell_core::validate::compatibility_identity(policy) && !inspect().await?.is_empty() {
        return Err(err_resp(StatusCode::CONFLICT, "acknowledged USER compatibility requires empty guest inventory".into()));
    }
    Ok(())
}

fn parse_container_inventory(bytes: &[u8]) -> std::result::Result<Vec<GuestContainerSummary>, ()> {
    let items: Vec<serde_json::Value> = serde_json::from_slice(bytes).map_err(|_| ())?;
    items.into_iter().map(|value| {
        let names = value.get("Names").and_then(|n| n.as_array()).ok_or(())?;
        if names.len() != 1 { return Err(()); }
        let name = names[0].as_str().filter(|s| !s.is_empty()).ok_or(())?.to_string();
        let image = value.get("Image").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let status = value.get("State").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).ok_or(())?.to_string();
        Ok(GuestContainerSummary { name, image, status })
    }).collect()
}

/// Transfer validated environment values without putting them in Podman's argv
/// or process environment. The anonymous file has no on-disk name and is
/// closed on every return path, including cancellation of the HTTP handler.
/// Podman reads it through the agent's procfd while the owner is alive.
struct EnvironmentFile(File);

impl EnvironmentFile {
    fn new(env: &BTreeMap<String, String>) -> io::Result<Self> {
        // MFD_CLOEXEC keeps the fd out of the child process. The child opens
        // a read handle through /proc, and no secret values become argv.
        let fd = unsafe {
            libc::memfd_create(
                c"ironcell-workload-env".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful memfd_create transfers ownership of a new fd.
        let mut file = unsafe { File::from_raw_fd(fd) };
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        for (key, value) in env {
            writeln!(file, "{key}={value}")?;
        }
        // No later writer can change the data under Podman while it parses.
        let seals = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(file))
    }

    fn path(&self) -> String {
        format!("/proc/{}/fd/{}", std::process::id(), self.0.as_raw_fd())
    }
}

/// Operational subprocess output may contain workload secrets. Keep errors
/// useful without returning raw stdout/stderr into API and durable audit logs.
fn command_failed(status: StatusCode, operation: &str, exit: std::process::ExitStatus) -> Response {
    err_resp(status, format!("{operation} failed: {exit}; subprocess output withheld"))
}

fn podman_run_command(
    req: &GuestRunRequest,
    selected: &image_policy::SelectedImage,
    env_file: Option<&EnvironmentFile>,
    mounts: &[volumes::ManagedMount],
) -> Command {
    let mut cmd = Command::new("podman");
    // No implicit replacement; preserve beta's pasta and log-driver.
    cmd.arg("run").arg("-d").arg("--log-driver=k8s-file").arg("--network=pasta");
    cmd.arg("--name").arg(&req.name);
    cmd.arg("--security-opt=no-new-privileges");
    cmd.arg(format!("--security-opt=seccomp={}", security::VENDOR_SECCOMP_PROFILE));
    // Podman auto-systemd mode can mount the cgroup-v2 hierarchy writable.
    // These are application containers, not privileged system containers.
    cmd.arg("--systemd=false");
    cmd.arg("--pull=never").arg("--image-volume=ignore");
    // Only future exact readonly profile creates get the production marker;
    // never relabel a historical or ordinary object during start/recovery.
    if let Some(profile)=req.runtime_profile.filter(|p|checked_start::supported(*p)) {
        cmd.arg(format!("--label=io.ironcell.runtime-profile={}",profile.spec().name));
    }
    if matches!(req.runtime_profile, Some(ironcell_core::RuntimeProfile::NginxReadonlyV1 | ironcell_core::RuntimeProfile::CyberchefReadonlyV1)) {
        cmd.arg("--read-only");
        cmd.arg("--read-only-tmpfs=false");
        cmd.arg("--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777,notmpcopyup");
        // The separately built disposable observer needs a persistent typed
        // identity across a cell reboot. The inert marker is absent from
        // ordinary builds and never changes the fixed production policy.
        #[cfg(feature = "kvm-readonly-observer")]
        if req.runtime_profile==Some(ironcell_core::RuntimeProfile::NginxReadonlyV1) && req.name == kvm_readonly_observer::NAME {
            cmd.arg(kvm_readonly_observer::LABEL_ARG);
        }
        #[cfg(feature = "kvm-cyberchef-readonly-observer")]
        if req.runtime_profile==Some(ironcell_core::RuntimeProfile::CyberchefReadonlyV1) && req.name == kvm_readonly_observer::NAME {
            cmd.arg(kvm_readonly_observer::LABEL_ARG);
        }
    }

    if req.runtime_profile == Some(ironcell_core::RuntimeProfile::WhoamiReadonlyV1) {
        cmd.arg("--read-only").arg("--read-only-tmpfs=false");
        #[cfg(feature = "kvm-whoami-readonly-observer")]
        if req.name == kvm_whoami_readonly_observer::NAME {
            cmd.arg(kvm_whoami_readonly_observer::LABEL_ARG);
        }
    }

    #[cfg(feature = "guest-remap-v1")]
    if req.runtime_profile == Some(ironcell_core::RuntimeProfile::HttpEchoRemapV1) {
        cmd.args(remap_variant::ARGS);
    }
    #[cfg(feature = "kvm-remap-observer")]
    if kvm_remap_observer::allowed(req) { cmd.args(kvm_remap_observer::ARGS); }
    cmd.arg("--cap-drop=ALL");
    // Fixed policy, not caller-configurable. Only podman run creates a new
    // container; stop/start/recovery of existing containers never recreate.
    cmd.arg(format!("--pids-limit={}", ironcell_core::FIXED_WORKLOAD_PIDS_LIMIT));
    for cap in &req.cap_add { cmd.arg(format!("--cap-add={}", cap.as_str())); }
    if let Some(user) = &req.user { cmd.arg(format!("--user={user}")); }
    cmd.arg(format!("--memory={}m", req.memory_mib.unwrap_or(128)));
    cmd.arg(format!("--cpus={}", req.vcpus.unwrap_or(1)));
    if let Some(file) = env_file {
        cmd.arg("--env-file").arg(file.path());
    }
    for p in &req.ports {
        // Two services in one VM may both listen on the same container port.
        cmd.arg("-p")
            .arg(format!("{}:{}/{}", p.host_port, p.container_port, p.protocol));
    }
    for mount in mounts { cmd.arg("--volume").arg(mount.arg()); }
    cmd.arg(selected.reference());
    for arg in &req.command {
        cmd.arg(arg);
    }

    cmd
}

async fn run_container(
    headers: HeaderMap,
    State(state): State<AppState>,
    request: std::result::Result<Json<GuestRunRequest>, axum::extract::rejection::JsonRejection>,
) -> std::result::Result<(StatusCode, Json<GuestContainerSummary>), Response> {
    check_auth(&headers, &state)?;
    let Ok(Json(req)) = request else {
        return Err(err_resp(StatusCode::BAD_REQUEST, "invalid workload JSON; values omitted".into()));
    };
    if req.runtime_profile == Some(ironcell_core::RuntimeProfile::HttpEchoRemapV1) {
        return Err(err_resp(StatusCode::BAD_REQUEST,"remap profile requires verified remap guest variant".into()));
    }
    validate_guest_request(&req, state.listen_port)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    ironcell_core::validate::validate_new_guest_identity(&req)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST,e.to_string()))?;
    let claims = ironcell_core::volumes::parse_volume_claims(&req.volumes)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let _guard = state.mutation_lock.lock().await;
    // Refuse new runs without a delegated pids controller. Existing
    // containers' start/stop/log/delete paths are deliberately unaffected.
    // Check both startup observations before either fixed-path recheck. This
    // keeps old/unsupported guest refusal independent of other local probes.
    if !state.vendor_seccomp_ready {
        return Err(err_resp(StatusCode::SERVICE_UNAVAILABLE, "guest vendor seccomp policy unavailable for new workload".into()));
    }
    if !state.pids_controller_ready {
        return Err(err_resp(StatusCode::SERVICE_UNAVAILABLE, "guest pids controller unavailable for new workload".into()));
    }
    if !security::available() {
        return Err(err_resp(StatusCode::SERVICE_UNAVAILABLE, "guest vendor seccomp policy unavailable for new workload".into()));
    }
    if !pids_controller_ready() {
        return Err(err_resp(StatusCode::SERVICE_UNAVAILABLE, "guest pids controller unavailable for new workload".into()));
    }
    if req.runtime_profile.is_some() && !guest_inventory().await?.is_empty() {
        return Err(err_resp(StatusCode::CONFLICT, "readonly runtime profile requires an empty fresh isolated guest".into()));
    }
    require_compatibility_empty(req.identity_policy, guest_inventory).await?;
    #[cfg(feature = "kvm-remap-observer")]
    {
        if !kvm_remap_observer::allowed(&req) || kvm_remap_observer::outer_ready().is_err() || !guest_inventory().await?.is_empty() {
            return Err(err_resp(StatusCode::CONFLICT, "remap fixture requires exact fresh isolated request and map".into()));
        }
    }
    let selected = image_policy::select(&req.image, &claims).await
        .map_err(|_| err_resp(StatusCode::BAD_GATEWAY, "image selection or declared volume policy not verified; no workload created".into()))?;
    if let Some(profile)=req.runtime_profile.filter(|profile|checked_start::supported(*profile)) {
        let spec=profile.spec();
        selected.verify_exact(spec.image,spec.config_digest)
            .map_err(|_| {
                #[cfg(debug_assertions)]
                let _=std::io::Write::write_all(&mut std::io::stderr(),b"IronCell guest admission failed at profile-identity\n");
                err_resp(StatusCode::BAD_GATEWAY, "fixed runtime profile image identity not verified; no workload created".into())
            })?;
    }
    let mounts = volumes::prepare(&req.name, &claims).await
        .map_err(|_| {
            #[cfg(debug_assertions)]
            let _=std::io::Write::write_all(&mut std::io::stderr(),b"IronCell guest admission failed at volume-prepare\n");
            err_resp(StatusCode::BAD_GATEWAY, "managed named volume preparation failed; local volume state requires reconciliation".into())
        })?;

    let env_file = if req.env.is_empty() {
        None
    } else {
        Some(EnvironmentFile::new(&req.env).map_err(|e| {
            #[cfg(debug_assertions)]
            let _=std::io::Write::write_all(&mut std::io::stderr(),b"IronCell guest admission failed at environment\n");
            err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("secure environment transport failed: {e}"))
        })?)
    };
    let mut cmd = podman_run_command(&req, &selected, env_file.as_ref(), &mounts);

    let output = cmd
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|e| {
            #[cfg(debug_assertions)]
            let _=std::io::Write::write_all(&mut std::io::stderr(),b"IronCell guest admission failed at run-spawn\n");
            err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("podman run failed: {e}"))
        })?;
    // Podman has already parsed the environment at this point.
    drop(env_file);
    if !output.status.success() {
        #[cfg(debug_assertions)]
        let _=std::io::Write::write_all(&mut std::io::stderr(),b"IronCell guest admission failed at run-nonzero\n");
        return Err(command_failed(StatusCode::INTERNAL_SERVER_ERROR, "podman run", output.status));
    }
    verify_running(&req.name).await.inspect_err(|_| {
        #[cfg(debug_assertions)]
        let _=std::io::Write::write_all(&mut std::io::stderr(),b"IronCell guest admission failed at running-proof\n");
    })?;
    image_policy::verify_container(&req.name, &selected).await
        .map_err(|_| {
            #[cfg(debug_assertions)]
            let _=std::io::Write::write_all(&mut std::io::stderr(),b"IronCell guest admission failed at image-proof\n");
            err_resp(StatusCode::BAD_GATEWAY, "guest did not confirm immutable image identity".into())
        })?;
    volumes::verify_container(&req.name, &mounts).await
        .map_err(|_| {
            #[cfg(debug_assertions)]
            let _=std::io::Write::write_all(&mut std::io::stderr(),b"IronCell guest admission failed at volume-proof\n");
            err_resp(StatusCode::BAD_GATEWAY, "guest did not confirm the requested named volume mounts".into())
        })?;
    Ok((
        StatusCode::CREATED,
        Json(GuestContainerSummary {
            name: req.name,
            image: req.image,
            status: "running".to_string(),
        }),
    ))
}

async fn verify_running(name: &str) -> std::result::Result<(), Response> {
    // A detached run can succeed even when the entrypoint immediately exits.
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let inspected = Command::new("podman")
        .args(["container", "inspect", "--format", "{{.State.Status}}", name])
        .output().await
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("inspect failed: {e}")))?;
    let status = String::from_utf8_lossy(&inspected.stdout);
    if !inspected.status.success() || status.trim() != "running" {
        let known_status = match status.trim() {
            "configured" | "created" | "paused" | "exited" | "stopped" | "stopping" | "removing" => status.trim(),
            _ => "unknown",
        };
        return Err(err_resp(StatusCode::BAD_GATEWAY,
            format!("container {name} failed startup (status: {known_status})")));
    }
    Ok(())
}

// Reuse the existing Podman container, including its writable layer and volumes.
// Podman start on a running container is a no-op. Never pull, run or replace here.
async fn start_container(
    headers: HeaderMap,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> std::result::Result<Json<serde_json::Value>, Response> {
    check_auth(&headers, &state)?;
    validate_container_name(&name)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let _guard = state.mutation_lock.lock().await;
    let output = Command::new("podman")
        .args(["start", &name])
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("podman start failed: {e}")))?;
    if !output.status.success() {
        return Err(command_failed(StatusCode::BAD_GATEWAY, "podman start", output.status));
    }
    verify_running(&name).await?;
    Ok(Json(serde_json::json!({"status": "running", "name": name})))
}

// Stop the workloads and flush the guest disk before the VMM powers off.
async fn quiesce(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> std::result::Result<Json<serde_json::Value>, Response> {
    check_auth(&headers, &state)?;
    let _guard = state.mutation_lock.lock().await;
    for (bin, args) in [("podman", &["stop", "--all", "--time", "12"][..]), ("sync", &[][..])] {
        let output = Command::new(bin).args(args).kill_on_drop(true).output().await
            .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        if !output.status.success() {
            return Err(command_failed(StatusCode::BAD_GATEWAY, bin, output.status));
        }
    }
    Ok(Json(serde_json::json!({"synced": true})))
}

async fn stop_container(
    headers: HeaderMap,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> std::result::Result<Json<serde_json::Value>, Response> {
    check_auth(&headers, &state)?;
    validate_container_name(&name)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let _guard = state.mutation_lock.lock().await;
    let output = Command::new("podman")
        .args(["stop", "-t", "10", &name])
        .output()
        .await
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("podman stop failed: {e}")))?;
    if !output.status.success() {
        return Err(command_failed(StatusCode::INTERNAL_SERVER_ERROR, "podman stop", output.status));
    }
    Ok(Json(serde_json::json!({"status": "stopped", "name": name})))
}

async fn remove_container(
    headers: HeaderMap,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> std::result::Result<Json<serde_json::Value>, Response> {
    check_auth(&headers, &state)?;
    validate_container_name(&name)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let _guard = state.mutation_lock.lock().await;
    let output = Command::new("podman")
        .args(["rm", "-f", &name])
        .output()
        .await
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("podman rm failed: {e}")))?;
    if !output.status.success() {
        return Err(command_failed(StatusCode::INTERNAL_SERVER_ERROR, "podman rm", output.status));
    }
    Ok(Json(serde_json::json!({"status": "deleted", "name": name})))
}

async fn container_logs(
    headers: HeaderMap,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> std::result::Result<Json<GuestLogsResponse>, Response> {
    check_auth(&headers, &state)?;
    validate_container_name(&name)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let output = Command::new("podman")
        .args(["logs", "--tail", "200", &name])
        .output()
        .await
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("podman logs failed: {e}")))?;
    if !output.status.success() {
        return Err(command_failed(StatusCode::BAD_GATEWAY, "podman logs", output.status));
    }
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(Json(GuestLogsResponse {
        name,
        logs: combined,
    }))
}

fn err_resp(status: StatusCode, msg: String) -> Response {
    (status, Json(serde_json::json!({"error": msg}))).into_response()
}


#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn kvm_observer_route_is_absent_by_default_and_requires_auth_when_built() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let state = AppState { token_hash: Arc::new(Some(hash_token("fixture"))), listen_port: 9444,
            pids_controller_ready: true, vendor_seccomp_ready: true, mutation_lock: Default::default() };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, guest_router(state)).await.unwrap() });
        for (method, path, enabled) in [
            ("GET", "/guest/v1/kvm/readonly-observe", cfg!(feature = "kvm-readonly-observer")),
            ("GET", "/guest/v1/kvm/remap-observe", cfg!(feature = "kvm-remap-observer")),
            ("GET", "/guest/v1/debug/whoami-readonly", cfg!(feature = "kvm-whoami-readonly-observer")),
            ("GET", "/guest/v1/debug/cyberchef-readonly", cfg!(feature = "kvm-cyberchef-readonly-observer")),
            ("GET", "/guest/v1/containers/remap-demo/remap-proof", cfg!(feature = "guest-remap-v1")),
            ("POST", "/guest/v1/kvm/app-prefetch", cfg!(feature = "kvm-app-prefetch")),
            ("POST", "/guest/v1/kvm/app-prefetch-halt", cfg!(feature = "kvm-app-prefetch")),
        ] {
            let mut connection = tokio::net::TcpStream::connect(addr).await.unwrap();
            let request = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            connection.write_all(request.as_bytes()).await.unwrap();
            let mut result = Vec::new();
            tokio::time::timeout(std::time::Duration::from_secs(5), connection.read_to_end(&mut result)).await.unwrap().unwrap();
            let expected = if enabled { "HTTP/1.1 401 " } else { "HTTP/1.1 404 " };
            assert!(String::from_utf8_lossy(&result).starts_with(expected));
        }
        server.abort();
    }

    #[tokio::test]
    async fn ordinary_handler_refuses_remap_before_runtime_or_podman() {
        let state=AppState{token_hash:Arc::new(Some(hash_token("fixture"))),listen_port:9444,
            pids_controller_ready:true,vendor_seccomp_ready:true,mutation_lock:Default::default()};
        let mut headers=HeaderMap::new();
        headers.insert(axum::http::header::AUTHORIZATION,"Bearer fixture".parse().unwrap());
        let request:GuestRunRequest=serde_json::from_value(serde_json::json!({
            "name":"remap-demo","image":ironcell_core::HTTP_ECHO_REMAP_IMAGE,
            "runtime_profile":"http_echo_remap_v1","identity_policy":"remapped_root_acknowledged",
            "user":"0:0","vcpus":1,"memory_mib":128
        })).unwrap();
        assert!(validate_guest_request(&request,9444).is_ok());
        let result=run_container(headers,State(state),Ok(Json(request))).await;
        assert!(matches!(result,Err(response) if response.status()==StatusCode::BAD_REQUEST));
    }

    #[test]
    fn guest_inventory_malformed_or_ambiguous_names_fail_closed() {
        let valid = parse_container_inventory(br#"[{"Names":["known"],"Image":"alpine","State":"running"}]"#).unwrap();
        assert_eq!(valid[0].name, "known");
        for bad in [b"invalid-json".as_slice(), br#"{}"#, br#"[{"Names":[],"State":"running"}]"#,
            br#"[{"Names":["a","b"],"State":"running"}]"#, br#"[{"Names":["a"]}]"#] {
            assert!(parse_container_inventory(bad).is_err());
        }
    }

    use super::*;
    use ironcell_core::auth::hash_token;

    #[test]
    fn pids_controller_probe_is_bounded_and_requires_root_subtree_delegation() {
        let root = std::env::temp_dir().join(format!("ironcell-pids-controls-{}", std::process::id()));
        // Unique directory owned by this test, never the running host's /sys.
        let root = root.with_extension(format!("{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir(&root).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
        }
        let _cleanup = Cleanup(root.clone());
        let controllers = root.join("cgroup.controllers");
        let delegated = root.join("cgroup.subtree_control");
        std::fs::write(&controllers, b"cpu memory pids io\n").unwrap();
        std::fs::write(&delegated, b"cpu memory pids\n").unwrap();
        assert!(pids_controller_ready_at(&root));
        for malformed in [b"cpu memory".as_slice(), b"cpu pids_extra", b"pids\xff"] {
            std::fs::write(&delegated, malformed).unwrap();
            assert!(!pids_controller_ready_at(&root));
        }
        std::fs::write(&delegated, [b'p'; MAX_CGROUP_CONTROL_BYTES + 1]).unwrap();
        assert!(!pids_controller_ready_at(&root));
        std::fs::remove_file(&delegated).unwrap();
        assert!(!pids_controller_ready_at(&root));
        std::os::unix::fs::symlink(&controllers, &delegated).unwrap();
        assert!(!pids_controller_ready_at(&root));
    }

    #[test]
    fn podman_new_workload_pid_limit_is_fixed_before_image_and_not_overridable() {
        let request: GuestRunRequest = serde_json::from_value(serde_json::json!({
            "name":"fixed-limit", "image":"alpine", "command":["echo", "--pids-limit=-1"],
            "cap_add":["NET_BIND_SERVICE"], "memory_mib":128, "vcpus":1
        })).unwrap();
        let cmd = podman_run_command(&request, &image_policy::SelectedImage::fixture(), None, &[]);
        let args: Vec<_> = cmd.as_std().get_args().map(|arg| arg.to_str().unwrap()).collect();
        let image = args.iter().position(|arg| *arg == image_policy::SelectedImage::fixture().reference()).unwrap();
        assert_eq!(args[..image].iter().filter(|arg| arg.starts_with("--pids-limit=")).count(), 1);
        assert!(args[..image].contains(&"--pids-limit=512"));
        assert_eq!(&args[image + 1..], &["echo", "--pids-limit=-1"]);
        assert!(serde_json::from_value::<GuestRunRequest>(serde_json::json!({
            "name":"fixed-limit", "image":"alpine", "pids_limit": -1
        })).is_err());
    }

    #[tokio::test]
    async fn pid_capability_requires_guest_controller_and_refuses_new_run_before_podman() {
        let mut state = AppState { token_hash: Arc::new(Some(hash_token("fixture"))), listen_port: 9444, pids_controller_ready: true, vendor_seccomp_ready: true, mutation_lock: Default::default() };
        let mut headers = HeaderMap::new();
        headers.insert(axum::http::header::AUTHORIZATION, "Bearer fixture".parse().unwrap());
        let response = health(headers.clone(), State(state.clone())).await;
        let bytes = axum::body::to_bytes(response.into_body(), 4096).await.unwrap();
        let report: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(report["fixed_pids_limit"], ironcell_core::FIXED_WORKLOAD_PIDS_LIMIT);
        assert_eq!(report["whoami_readonly_profile"], ironcell_core::WHOAMI_READONLY_PROFILE_VERSION);
        assert_eq!(report["cyberchef_readonly_profile"],ironcell_core::CYBERCHEF_READONLY_PROFILE_VERSION);
        assert_eq!(report["checked_profile_start"],1);
        state.pids_controller_ready = false;
        let response = health(headers.clone(), State(state.clone())).await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 4096).await.unwrap();
        let report: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(report.get("fixed_pids_limit").is_none());
        assert!(report.get("whoami_readonly_profile").is_none());
        assert!(report.get("cyberchef_readonly_profile").is_none());
        assert!(report.get("checked_profile_start").is_none());
        assert_eq!(report["admission_inventory"], 1); // existing recovery still available
        let request: GuestRunRequest = serde_json::from_value(serde_json::json!({
            "name":"fixed-limit", "image":"alpine", "user":"101:101"
        })).unwrap();
        let result = run_container(headers, State(state), Ok(Json(request))).await;
        assert!(matches!(result, Err(response) if response.status() == StatusCode::SERVICE_UNAVAILABLE));
    }

    #[test]
    fn nginx_readonly_profile_argv_is_fixed_and_not_applied_to_legacy() {
        let mut request: GuestRunRequest = serde_json::from_value(serde_json::json!({
            "name":"readonly-fixture","image":ironcell_core::NGINX_READONLY_IMAGE,"runtime_profile":"nginx_readonly_v1"
        })).unwrap();
        assert!(validate_guest_request(&request,9444).is_ok());
        let fixed = [
            "--read-only", "--read-only-tmpfs=false",
            "--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777,notmpcopyup",
            "--image-volume=ignore",
        ];
        let command=podman_run_command(&request, &image_policy::SelectedImage::fixture(), None, &[]);
        let args: Vec<_>=command.as_std().get_args().map(|arg| arg.to_str().unwrap()).collect();
        let image=args.iter().position(|arg| *arg==image_policy::SelectedImage::fixture().reference()).unwrap();
        assert!(fixed.iter().all(|flag| args[..image].iter().filter(|arg| *arg==flag).count()==1));
        assert_eq!(&args[image+1..],&[] as &[&str]);
        request.runtime_profile=None;
        let command=podman_run_command(&request, &image_policy::SelectedImage::fixture(), None, &[]);
        let args: Vec<_>=command.as_std().get_args().map(|arg|arg.to_str().unwrap()).collect();
        assert!(fixed[..3].iter().all(|flag|!args.contains(flag)));
        assert_eq!(args.iter().filter(|arg| **arg=="--image-volume=ignore").count(),1);
        assert!(args.contains(&"--pull=never"));
    }

    #[test]
    fn cyberchef_readonly_argv_and_marker_are_exact() {
        let request: GuestRunRequest = serde_json::from_value(serde_json::json!({
            "name":"cyberchef-ro", "image":ironcell_core::CYBERCHEF_READONLY_IMAGE,
            "runtime_profile":"cyberchef_readonly_v1", "user":"101:101",
            "identity_policy":"non_root_numeric"
        })).unwrap();
        assert!(validate_guest_request(&request,9444).is_ok());
        assert!(ironcell_core::validate::validate_new_guest_identity(&request).is_ok());
        let command=podman_run_command(&request,&image_policy::SelectedImage::fixture(),None,&[]);
        let args:Vec<_>=command.as_std().get_args().map(|arg|arg.to_str().unwrap()).collect();
        let image=args.iter().position(|arg| *arg==image_policy::SelectedImage::fixture().reference()).unwrap();
        let options=&args[..image];
        for flag in ["--read-only","--read-only-tmpfs=false","--image-volume=ignore","--pull=never",
            "--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777,notmpcopyup",
            "--user=101:101","--cap-drop=ALL","--security-opt=no-new-privileges"] {
            assert_eq!(options.iter().filter(|arg| **arg==flag).count(),1);
        }
        assert_eq!(options.iter().filter(|arg|arg.starts_with("--tmpfs")).count(),1);
        assert!(args[image+1..].is_empty());
        let marker="--label=io.ironcell.kvm.cyberchef-readonly=cyberchef_readonly_v1";
        assert_eq!(options.contains(&marker),cfg!(feature="kvm-cyberchef-readonly-observer"));
        assert!(options.contains(&"--label=io.ironcell.runtime-profile=cyberchef_readonly_v1"));
        let mut other=request.clone();
        other.name="other".into();
        assert!(!podman_run_command(&other,&image_policy::SelectedImage::fixture(),None,&[]).as_std().get_args().any(|arg|arg==marker));
        other.name=request.name;
        other.runtime_profile=None;
        assert!(!podman_run_command(&other,&image_policy::SelectedImage::fixture(),None,&[]).as_std().get_args().any(|arg|arg==marker || arg.to_string_lossy().starts_with("--label=io.ironcell.runtime-profile=")));
        other.runtime_profile=Some(ironcell_core::RuntimeProfile::NginxReadonlyV1);
        assert!(!podman_run_command(&other,&image_policy::SelectedImage::fixture(),None,&[]).as_std().get_args().any(|arg|arg==marker));
    }

    #[test]
    fn whoami_readonly_argv_and_marker_are_exact() {
        let request: GuestRunRequest = serde_json::from_value(serde_json::json!({
            "name":"whoami-ro", "image":ironcell_core::WHOAMI_READONLY_IMAGE,
            "runtime_profile":"whoami_readonly_v1", "user":"65534:65534",
            "identity_policy":"non_root_numeric", "command":["--port=8080"]
        })).unwrap();
        assert!(validate_guest_request(&request,9444).is_ok());
        assert!(ironcell_core::validate::validate_new_guest_identity(&request).is_ok());
        let command=podman_run_command(&request,&image_policy::SelectedImage::fixture(),None,&[]);
        let args:Vec<_>=command.as_std().get_args().map(|arg|arg.to_str().unwrap()).collect();
        let image=args.iter().position(|arg| *arg==image_policy::SelectedImage::fixture().reference()).unwrap();
        let options=&args[..image];
        for flag in ["--read-only","--read-only-tmpfs=false","--image-volume=ignore","--pull=never",
            "--user=65534:65534","--cap-drop=ALL","--security-opt=no-new-privileges"] {
            assert_eq!(options.iter().filter(|arg| **arg==flag).count(),1);
        }
        assert!(!options.iter().any(|arg|arg.starts_with("--tmpfs")||arg.starts_with("--cap-add")||*arg=="--volume"));
        assert_eq!(&args[image+1..], &["--port=8080"]);
        let marker="--label=io.ironcell.kvm.whoami-readonly=whoami_readonly_v1";
        assert_eq!(options.contains(&marker),cfg!(feature="kvm-whoami-readonly-observer"));
        let mut other=request.clone();
        other.name="other".into();
        assert!(!podman_run_command(&other,&image_policy::SelectedImage::fixture(),None,&[]).as_std().get_args().any(|arg|arg==marker));
        other.name=request.name;
        other.runtime_profile=None;
        assert!(!podman_run_command(&other,&image_policy::SelectedImage::fixture(),None,&[]).as_std().get_args().any(|arg|arg==marker));
    }

    #[test]
    fn observer_marker_only_exists_for_fixed_candidate_in_test_feature() {
        let mut request: GuestRunRequest = serde_json::from_value(serde_json::json!({
            "name":"readonly-demo","image":ironcell_core::NGINX_READONLY_IMAGE,
            "runtime_profile":"nginx_readonly_v1"
        })).unwrap();
        let marker = "--label=io.ironcell.kvm.readonly=nginx_readonly_v1";
        let command = podman_run_command(&request, &image_policy::SelectedImage::fixture(), None, &[]);
        assert_eq!(command.as_std().get_args().any(|arg| arg == marker),
            cfg!(feature = "kvm-readonly-observer"));
        request.name = "different".into();
        assert!(!podman_run_command(&request, &image_policy::SelectedImage::fixture(), None, &[]).as_std().get_args().any(|arg| arg == marker));
        request.name = "readonly-demo".into();
        request.runtime_profile = None;
        assert!(!podman_run_command(&request, &image_policy::SelectedImage::fixture(), None, &[]).as_std().get_args().any(|arg| arg == marker));
    }

    #[test]
    fn new_workload_vendor_seccomp_and_disabled_systemd_are_fixed_before_image() {
        let request: GuestRunRequest = serde_json::from_value(serde_json::json!({
            "name":"fixed-security", "image":"alpine", "user":"101:101",
            "command":["echo", "--security-opt=seccomp=unconfined", "--systemd=always"],
            "cap_add":[], "memory_mib":128, "vcpus":1
        })).unwrap();
        let cmd = podman_run_command(&request, &image_policy::SelectedImage::fixture(), None, &[]);
        let args: Vec<_> = cmd.as_std().get_args().map(|arg| arg.to_str().unwrap()).collect();
        let image = args.iter().position(|arg| *arg == image_policy::SelectedImage::fixture().reference()).unwrap();
        let options = &args[..image];
        assert_eq!(options.iter().filter(|arg| arg.starts_with("--security-opt=seccomp=")).count(), 1);
        assert!(options.contains(&"--security-opt=seccomp=/usr/share/containers/seccomp.json"));
        assert!(options.contains(&"--systemd=false"));
        assert!(options.contains(&"--security-opt=no-new-privileges"));
        assert!(!options.iter().any(|arg| arg.contains("unconfined") || arg.contains("unmask")));
        assert_eq!(&args[image + 1..], &["echo", "--security-opt=seccomp=unconfined", "--systemd=always"]);
        for request in [
            serde_json::json!({"name":"fixed-security", "image":"alpine", "security_opt":"seccomp=unconfined"}),
            serde_json::json!({"name":"fixed-security", "image":"alpine", "seccomp_profile":"/tmp/custom.json"}),
            serde_json::json!({"name":"fixed-security", "image":"alpine", "systemd":true}),
        ] {
            assert!(serde_json::from_value::<GuestRunRequest>(request).is_err());
        }
    }

    #[tokio::test]
    async fn seccomp_capability_refuses_unsupported_new_run_without_live_probes() {
        let mut state = AppState { token_hash: Arc::new(Some(hash_token("fixture"))), listen_port: 9444, pids_controller_ready: true, vendor_seccomp_ready: true, mutation_lock: Default::default() };
        let mut headers = HeaderMap::new();
        headers.insert(axum::http::header::AUTHORIZATION, "Bearer fixture".parse().unwrap());
        let reply = health(headers.clone(), State(state.clone())).await;
        let bytes = axum::body::to_bytes(reply.into_body(), 4096).await.unwrap();
        let report: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(report["vendor_seccomp_policy"], ironcell_core::VENDOR_SECCOMP_POLICY_VERSION);
        state.vendor_seccomp_ready = false;
        let reply = health(headers.clone(), State(state.clone())).await;
        assert_eq!(reply.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(reply.into_body(), 4096).await.unwrap();
        let report: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(report.get("vendor_seccomp_policy").is_none());
        assert_eq!(report["admission_inventory"], 1);
        let request: GuestRunRequest = serde_json::from_value(serde_json::json!({
            "name":"fixed-security", "image":"alpine", "user":"101:101"
        })).unwrap();
        // Startup capability absent: return before fixed-path probes or
        // volume creation/Podman. No real /proc, /sys or runtime access.
        let result = run_container(headers, State(state), Ok(Json(request))).await;
        assert!(matches!(result, Err(response) if response.status() == StatusCode::SERVICE_UNAVAILABLE));
    }

    #[tokio::test]
    async fn environment_file_is_private_sealed_and_readable_by_child() {
        let env = BTreeMap::from([
            ("EMPTY".into(), "".into()),
            ("LD_PRELOAD".into(), "#fixture".into()),
            ("PASSWORD".into(), "  a=b ü  ".into()),
        ]);
        let file = EnvironmentFile::new(&env).unwrap();
        let path = file.path();
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let seals = unsafe { libc::fcntl(file.0.as_raw_fd(), libc::F_GET_SEALS) };
        assert_eq!(seals & libc::F_SEAL_WRITE, libc::F_SEAL_WRITE);
        assert!(file.0.try_clone().unwrap().write_all(b"tamper").is_err());
        let child = Command::new("cat").arg(&path).output().await.unwrap();
        assert!(child.status.success());
        assert_eq!(child.stdout, "EMPTY=\nLD_PRELOAD=#fixture\nPASSWORD=  a=b ü  \n".as_bytes());
        // After dropping the owner's descriptor, this inode is no longer
        // reachable, even if a concurrent task reuses the numbered fd.
        use std::os::unix::fs::MetadataExt;
        drop(file);
        if let Ok(after) = std::fs::metadata(&path) {
            assert_ne!(after.ino(), meta.ino());
        }
    }

    #[tokio::test]
    async fn readiness_requires_provisioned_guest_identity() {
        let state = AppState { token_hash: Arc::new(Some(hash_token("fixture"))), listen_port: 9444, pids_controller_ready: true, vendor_seccomp_ready: true, mutation_lock: Default::default() };
        let mut headers = HeaderMap::new();
        assert_eq!(health(headers.clone(), State(state.clone())).await.status(), StatusCode::UNAUTHORIZED);
        headers.insert(axum::http::header::AUTHORIZATION, "Bearer fixture".parse().unwrap());
        assert_eq!(health(headers.clone(), State(state)).await.status(), StatusCode::OK);
        let missing = AppState { token_hash: Arc::new(None), listen_port: 9444, pids_controller_ready: true, vendor_seccomp_ready: true, mutation_lock: Default::default() };
        assert_eq!(health(headers, State(missing)).await.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn volume_observation_rejects_unauthorized_invalid_and_busy_before_podman() {
        let state = AppState { token_hash: Arc::new(Some(hash_token("fixture"))), listen_port: 9444, pids_controller_ready: true, vendor_seccomp_ready: true, mutation_lock: Default::default() };
        let mut headers = HeaderMap::new();
        let request = || Ok(Json(GuestVolumeObservationRequest { volumes: vec!["claim:/data".into()] }));
        let response = observe_volumes(headers.clone(), State(state.clone()), Path("owner".into()), request()).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        headers.insert(axum::http::header::AUTHORIZATION, "Bearer fixture".parse().unwrap());
        for (name, claims) in [("../owner", vec!["claim:/data".into()]), ("owner", vec!["claim:/etc".into()]), ("owner", vec![])] {
            let response = observe_volumes(headers.clone(), State(state.clone()), Path(name.into()),
                Ok(Json(GuestVolumeObservationRequest { volumes: claims }))).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
        let guard = state.mutation_lock.lock().await;
        let response = observe_volumes(headers, State(state.clone()), Path("owner".into()), request()).await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
        drop(guard);
    }

    #[tokio::test]
    async fn explicit_identity_gate_precedes_runtime_and_reports_version() {
        let state = AppState { token_hash: Arc::new(Some(hash_token("fixture"))), listen_port: 9444, pids_controller_ready: false, vendor_seccomp_ready: false, mutation_lock: Default::default() };
        let mut headers=HeaderMap::new();headers.insert(axum::http::header::AUTHORIZATION,"Bearer fixture".parse().unwrap());
        let reply=health(headers.clone(),State(state.clone())).await;
        let json:serde_json::Value=serde_json::from_slice(&axum::body::to_bytes(reply.into_body(),4096).await.unwrap()).unwrap();
        assert_eq!(json["explicit_identity_policy"],ironcell_core::EXPLICIT_IDENTITY_POLICY_VERSION);
        for (request,status) in [
            (serde_json::json!({"name":"fixture","image":"alpine"}),StatusCode::BAD_REQUEST),
            (serde_json::json!({"name":"fixture","image":"alpine","user":"0:0"}),StatusCode::BAD_REQUEST),
            (serde_json::json!({"name":"fixture","image":"alpine","user":"101:101","cap_add":["SETUID"]}),StatusCode::BAD_REQUEST),
            (serde_json::json!({"name":"fixture","image":"alpine","user":"101:101"}),StatusCode::SERVICE_UNAVAILABLE),
            (serde_json::json!({"name":"fixture","image":"alpine","identity_policy":"image_user_acknowledged"}),StatusCode::SERVICE_UNAVAILABLE),
        ] {
            let req:GuestRunRequest=serde_json::from_value(request).unwrap();
            let result=run_container(headers.clone(),State(state.clone()),Ok(Json(req))).await;
            assert!(matches!(result,Err(response) if response.status()==status));
        }
    }

    #[tokio::test]
    async fn privileged_workload_rejected_before_podman_invocation() {
        let state = AppState { token_hash: Arc::new(Some(hash_token("fixture"))), listen_port: 9444, pids_controller_ready: true, vendor_seccomp_ready: true, mutation_lock: Default::default() };
        let mut headers = HeaderMap::new();
        headers.insert(axum::http::header::AUTHORIZATION, "Bearer fixture".parse().unwrap());
        let request: GuestRunRequest = serde_json::from_value(serde_json::json!({
            "name":"test", "image":"alpine", "privileged": true
        })).unwrap();
        let result = run_container(headers, State(state), Ok(Json(request))).await;
        assert!(matches!(result, Err(response) if response.status() == StatusCode::BAD_REQUEST));
    }
    #[tokio::test]
    async fn bounded_inventory_subprocess_and_compatibility_orphan_gate() {
        use ironcell_core::IdentityPolicy;
        fn fake(script: &str) -> Command {
            let mut command=Command::new("/bin/sh");
            command.args(["-c",script]);command
        }
        // The helper being tested is the actual production compatibility
        // gate, called while the guest mutation lock is held, before
        // image selection/volume preparation/run. No Podman or PATH override.
        let compatibility=Some(IdentityPolicy::ImageUserAcknowledged);
        let orphan=r#"printf '%s' '[{"Names":["orphan"],"Image":"alpine","State":"exited","Command":"PRIVATE_FIXTURE"}]'"#;
        let result=require_compatibility_empty(compatibility,
            ||guest_inventory_command(fake(orphan),GUEST_INVENTORY_DEADLINE)).await;
        assert!(matches!(result,Err(response) if response.status()==StatusCode::CONFLICT));
        assert!(require_compatibility_empty(compatibility,
            ||guest_inventory_command(fake("printf '[]'"),GUEST_INVENTORY_DEADLINE)).await.is_ok());
        // Ordinary numeric mode does not unnecessarily query the gate.
        assert!(require_compatibility_empty(Some(IdentityPolicy::NonRootNumeric),||async {
            panic!("numeric mode must not run compatibility inventory");
            #[allow(unreachable_code)] Ok(Vec::new())
        }).await.is_ok());
        let malformed=guest_inventory_command(fake("printf PRIVATE_FIXTURE"),GUEST_INVENTORY_DEADLINE).await.unwrap_err();
        assert_eq!(malformed.status(),StatusCode::BAD_GATEWAY);
        let body=axum::body::to_bytes(malformed.into_body(),1024).await.unwrap();
        assert!(!String::from_utf8_lossy(&body).contains("PRIVATE_FIXTURE"));
        let oversized=guest_inventory_command(fake("exec head -c 1048577 /dev/zero"),GUEST_INVENTORY_DEADLINE).await.unwrap_err();
        assert_eq!(oversized.status(),StatusCode::BAD_GATEWAY);
        let timed=guest_inventory_command(fake("exec sleep 3"),std::time::Duration::from_millis(40)).await.unwrap_err();
        assert_eq!(timed.status(),StatusCode::SERVICE_UNAVAILABLE);
        let failed=guest_inventory_command(fake("printf PRIVATE_FIXTURE >&2; exit 42"),GUEST_INVENTORY_DEADLINE).await.unwrap_err();
        let body=axum::body::to_bytes(failed.into_body(),1024).await.unwrap();
        assert!(!String::from_utf8_lossy(&body).contains("PRIVATE_FIXTURE"));
    }

}

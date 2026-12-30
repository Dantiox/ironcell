// SPDX-License-Identifier: AGPL-3.0-only
//! Fixed, administrator-only host updater dispatch. The hardened daemon
//! never invokes bootc, alters trust policy or requests a reboot.
use super::{AppState, json_err, meta_of, write_private_file};
use axum::{
    Json,
    extract::{Request, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use ironcell_core::{
    AuditEvent, AuditOutcome, CellState,
    management::{HostUpdateDeployment, HostUpdateStatus},
};
use serde::Deserialize;
use std::{
    fs,
    io::{Read, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt},
        net::UnixStream,
    },
    path::{Path, PathBuf},
    sync::atomic::Ordering,
    time::Duration,
};

const SOCKET: &str = "/run/ironcell-host-updater.sock";
const HELPER_MARKER: &str = "/var/lib/ironcell-host-updater/operation.pending";
const MARKER: &str = "os-update-request.pending";
const RESPONSE_LIMIT: u64 = 16 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Status,
    Check,
    Stage,
    Rollback,
}
impl Action {
    fn name(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Check => "check",
            Self::Stage => "stage",
            Self::Rollback => "rollback",
        }
    }
    fn changes_boot(self) -> bool {
        matches!(self, Self::Stage | Self::Rollback)
    }
    fn timeout(self) -> Duration {
        Duration::from_secs(match self {
            Self::Status => 65,
            Self::Check | Self::Rollback => 185,
            Self::Stage => 1265,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HelperReply {
    state: String,
    reason: String,
    booted: Option<HostUpdateDeployment>,
    staged: Option<HostUpdateDeployment>,
    rollback: Option<HostUpdateDeployment>,
    update_candidate: Option<HostUpdateDeployment>,
    boot_order: Option<String>,
    can_check: bool,
    can_stage: bool,
    can_rollback: bool,
    reboot_required: Option<bool>,
    operation_performed: bool,
}

impl HelperReply {
    fn checked(self, action: Action) -> Option<(HostUpdateStatus, bool)> {
        if !matches!(
            self.state.as_str(),
            "ready" | "unavailable" | "busy" | "recovery_required"
        ) || !matches!(
            self.reason.as_str(),
            "ok" | "helper_unavailable"
                | "not_bootc"
                | "unsupported_status"
                | "unsupported_source"
                | "untrusted_policy"
                | "native_updates_enabled"
                | "operation_busy"
                | "recovery_required"
                | "staged_or_rollback_queued"
                | "no_rollback"
                | "operation_failed"
                | "outcome_unconfirmed"
                | "no_update"
        ) || self
            .boot_order
            .as_deref()
            .is_some_and(|order| !matches!(order, "default" | "rollback"))
            || self.state != "ready"
                && (self.can_check
                    || self.can_stage
                    || self.can_rollback
                    || self.operation_performed)
            || action == Action::Status && self.operation_performed
        {
            return None;
        }
        for item in [
            &self.booted,
            &self.staged,
            &self.rollback,
            &self.update_candidate,
        ]
        .into_iter()
        .flatten()
        {
            if item.digest.as_deref().is_none_or(|value| {
                value.len() != 71
                    || !value.starts_with("sha256:")
                    || !value.as_bytes()[7..]
                        .iter()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            }) || item.version.as_deref().is_some_and(|v| {
                v.is_empty()
                    || v.len() > 96
                    || !v.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b':' | b'-')
                    })
            }) {
                return None;
            }
        }
        if self.state == "ready"
            && (self.booted.is_none()
                || self.boot_order.is_none()
                || self.reboot_required.is_none())
            || (self.can_stage || self.can_rollback)
                && (self.staged.is_some() || self.boot_order.as_deref() != Some("default"))
            || self.can_rollback && self.rollback.is_none()
        {
            return None;
        }
        Some((
            HostUpdateStatus {
                state: self.state,
                reason: self.reason,
                booted: self.booted,
                staged: self.staged,
                rollback: self.rollback,
                update_candidate: self.update_candidate,
                boot_order: self.boot_order,
                can_check: self.can_check,
                can_stage: self.can_stage,
                can_rollback: self.can_rollback,
                maintenance_enabled: false,
                reboot_required: self.reboot_required,
            },
            self.operation_performed,
        ))
    }
}

fn unavailable(state: &str, reason: &str) -> HostUpdateStatus {
    HostUpdateStatus {
        state: state.into(),
        reason: reason.into(),
        booted: None,
        staged: None,
        rollback: None,
        update_candidate: None,
        boot_order: None,
        can_check: false,
        can_stage: false,
        can_rollback: false,
        maintenance_enabled: false,
        reboot_required: None,
    }
}

fn exchange(path: &Path, action: Action, owner: u32) -> Option<(HostUpdateStatus, bool)> {
    use std::os::fd::AsRawFd;
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_socket() || meta.uid() != owner || meta.mode() & 0o077 != 0 {
        return None;
    }
    let mut stream = UnixStream::connect(path).ok()?;
    // Verify the actual socket peer, not only the filesystem pathname.
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if result != 0 || len as usize != std::mem::size_of::<libc::ucred>() || cred.uid != owner {
        return None;
    }
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .ok()?;
    stream.set_read_timeout(Some(action.timeout())).ok()?;
    writeln!(stream, "{}", action.name()).ok()?;
    stream.shutdown(std::net::Shutdown::Write).ok()?;
    let mut bytes = Vec::new();
    stream
        .take(RESPONSE_LIMIT + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > RESPONSE_LIMIT
        || !bytes.ends_with(b"\n")
        || bytes[..bytes.len() - 1].contains(&b'\n')
    {
        return None;
    }
    serde_json::from_slice::<HelperReply>(&bytes)
        .ok()?
        .checked(action)
}

fn marker(state: &AppState) -> PathBuf {
    state.cfg.state_dir.join(MARKER)
}

fn path_absent(path: &Path) -> bool {
    fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

pub(super) fn recovery_blocked(state: &AppState) -> bool {
    !path_absent(&marker(state))
        || state.cfg.api.host_update_enabled && !path_absent(Path::new(HELPER_MARKER))
}

fn clear_marker(path: &Path) -> std::io::Result<()> {
    fs::remove_file(path)?;
    fs::File::open(
        path.parent()
            .ok_or_else(|| std::io::Error::other("no marker parent"))?,
    )?
    .sync_all()
}

async fn stopped(state: &AppState) -> bool {
    let store = state.store.read().await;
    store.desired_cells.is_empty()
        && store.pending_deployments.is_empty()
        && store
            .containers
            .values()
            .all(|item| item.state == "stopped")
        && store.port_forwards.iter().all(|rule| !rule.active)
        && store.cells.values().all(|cell| {
            cell.state == CellState::Stopped
                && cell.pid.is_none()
                && cell.process_identity.is_none()
                && path_absent(&crate::vmm::cell_socket_path(&state.cfg, &cell.name))
                && path_absent(
                    &Path::new("/sys/class/net")
                        .join(crate::network::tap_name_for_cell(&cell.name)),
                )
        })
}

fn disable_all(status: &mut HostUpdateStatus) {
    status.can_check = false;
    status.can_stage = false;
    status.can_rollback = false;
}

async fn constrain(state: &AppState, mut status: HostUpdateStatus) -> HostUpdateStatus {
    status.maintenance_enabled = state.maintenance.read().await.enabled();
    if recovery_blocked(state) {
        if status.state != "busy" {
            status.state = "recovery_required".into();
            status.reason = "recovery_required".into();
        }
        disable_all(&mut status);
    } else if state.persistence_failed.load(Ordering::Acquire) {
        status.reason = "persistence_unhealthy".into();
        disable_all(&mut status);
    } else if status.can_stage || status.can_rollback {
        if !status.maintenance_enabled {
            if status.reason == "ok" {
                status.reason = "maintenance_required".into();
            }
            status.can_stage = false;
            status.can_rollback = false;
        } else if !stopped(state).await {
            if status.reason == "ok" {
                status.reason = "workloads_not_stopped".into();
            }
            status.can_stage = false;
            status.can_rollback = false;
        }
    }
    status
}

async fn observed(state: &AppState) -> HostUpdateStatus {
    if !state.cfg.api.host_update_enabled {
        return constrain(state, unavailable("unavailable", "disabled")).await;
    }
    let reply = tokio::task::spawn_blocking(|| exchange(Path::new(SOCKET), Action::Status, 0))
        .await
        .ok()
        .flatten()
        .map(|(status, _)| status)
        .unwrap_or_else(|| unavailable("unavailable", "helper_unavailable"));
    constrain(state, reply).await
}

fn reply(status: HostUpdateStatus) -> Response {
    ([(header::CACHE_CONTROL, "no-store")], Json(status)).into_response()
}

pub(super) async fn status(State(state): State<AppState>) -> Response {
    reply(observed(&state).await)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirm {
    confirm: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

async fn run_action(state: AppState, req: Request, action: Action) -> Response {
    let meta = meta_of(req.extensions());
    let Ok(bytes) = axum::body::to_bytes(req.into_body(), 64).await else {
        return json_err(
            StatusCode::BAD_REQUEST,
            "invalid updater request",
            &meta.request_id,
        );
    };
    let valid = if action == Action::Check {
        bytes.is_empty() || serde_json::from_slice::<Empty>(&bytes).is_ok()
    } else {
        serde_json::from_slice::<Confirm>(&bytes).is_ok_and(|value| value.confirm)
    };
    if !valid {
        return json_err(
            StatusCode::BAD_REQUEST,
            "invalid updater confirmation",
            &meta.request_id,
        );
    }

    let result = perform(&state, action).await;
    let outcome = if result.is_ok() {
        AuditOutcome::Success
    } else {
        AuditOutcome::Failure
    };
    state
        .audit
        .record(&AuditEvent::new(
            &meta.request_id,
            &meta.actor,
            &meta.source,
            format!("host.os_update.{}", action.name()),
            "node",
            outcome,
            None,
        ))
        .await;
    match result {
        Ok(status) => reply(status),
        Err((code, message)) => json_err(code, message, &meta.request_id),
    }
}

async fn perform(
    state: &AppState,
    action: Action,
) -> Result<HostUpdateStatus, (StatusCode, &'static str)> {
    if !state.cfg.api.host_update_enabled {
        return Err((StatusCode::SERVICE_UNAVAILABLE, "host updater disabled"));
    }
    if recovery_blocked(state) {
        return Err((StatusCode::CONFLICT, "host update reconciliation required"));
    }
    if action.changes_boot() && (!state.maintenance.read().await.enabled() || !stopped(state).await)
    {
        return Err((
            StatusCode::CONFLICT,
            "host update requires maintenance with all managed workloads stopped",
        ));
    }
    let before = observed(state).await;
    let allowed = match action {
        Action::Check => before.can_check,
        Action::Stage => before.can_stage,
        Action::Rollback => before.can_rollback,
        Action::Status => false,
    };
    if !allowed {
        return Err((
            if before.state == "ready" {
                StatusCode::CONFLICT
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            },
            "host update preconditions not met",
        ));
    }
    let pending = marker(state);
    if action.changes_boot() && write_private_file(&pending, action.name().as_bytes()).is_err() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "host update request could not be durably recorded",
        ));
    }
    // Request middleware holds the global mutation lock throughout. Perform
    // this blocking handshake inline so HTTP cancellation cannot drop the
    // lock while the helper is still changing the boot order.
    let result = tokio::task::block_in_place(|| exchange(Path::new(SOCKET), action, 0));
    let Some((status, performed)) = result else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "host updater outcome not confirmed",
        ));
    };
    if action.changes_boot()
        && !matches!(status.state.as_str(), "recovery_required" | "busy")
        && clear_marker(&pending).is_err()
    {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "host update request reconciliation required",
        ));
    }
    if !performed || status.state != "ready" {
        return Err((
            if status.state == "ready" {
                StatusCode::CONFLICT
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            },
            "host updater did not confirm operation",
        ));
    }
    Ok(constrain(state, status).await)
}

pub(super) async fn check(State(state): State<AppState>, req: Request) -> Response {
    run_action(state, req, Action::Check).await
}
pub(super) async fn stage(State(state): State<AppState>, req: Request) -> Response {
    run_action(state, req, Action::Stage).await
}
pub(super) async fn rollback(State(state): State<AppState>, req: Request) -> Response {
    run_action(state, req, Action::Rollback).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::unix::fs::PermissionsExt, os::unix::net::UnixListener};

    fn fixture_reply() -> serde_json::Value {
        serde_json::json!({
            "state":"ready","reason":"ok",
            "booted":{"digest":format!("sha256:{}", "a".repeat(64)),"version":"2026.1"},
            "staged":null,"rollback":null,"update_candidate":null,"boot_order":"default",
            "can_check":true,"can_stage":true,"can_rollback":false,
            "reboot_required":false,"operation_performed":false,
        })
    }

    #[test]
    fn root_socket_exchange_is_exact_bounded_and_peer_checked() {
        let parent =
            std::env::temp_dir().join(format!("ironcell-update-socket-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&parent).unwrap();
        let path = parent.join("fixture.sock");
        let owner = unsafe { libc::geteuid() };
        let listener = UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = String::new();
            socket.read_to_string(&mut request).unwrap();
            assert_eq!(request, "status\n");
            writeln!(socket, "{}", fixture_reply()).unwrap();
        });
        let (status, performed) = exchange(&path, Action::Status, owner).unwrap();
        assert_eq!(status.booted.unwrap().version.as_deref(), Some("2026.1"));
        assert!(status.can_stage);
        assert!(!performed);
        server.join().unwrap();
        assert!(exchange(&path, Action::Status, owner.wrapping_add(1)).is_none());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(exchange(&path, Action::Status, owner).is_none());
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn helper_contract_rejects_untrusted_digest_and_inconsistent_capabilities() {
        let mut bad = fixture_reply();
        bad["booted"]["digest"] = serde_json::json!("SECRET_OR_MALFORMED");
        let reply: HelperReply = serde_json::from_value(bad).unwrap();
        assert!(reply.checked(Action::Status).is_none());
        let mut bad = fixture_reply();
        bad["state"] = serde_json::json!("busy");
        let reply: HelperReply = serde_json::from_value(bad).unwrap();
        assert!(reply.checked(Action::Status).is_none());
        let mut bad = fixture_reply();
        bad["operation_performed"] = serde_json::json!(true);
        let reply: HelperReply = serde_json::from_value(bad).unwrap();
        assert!(reply.checked(Action::Status).is_none());
    }
}

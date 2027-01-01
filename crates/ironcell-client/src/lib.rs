// SPDX-License-Identifier: AGPL-3.0-only
//! Minimal async HTTP/1.1 client for IronCell API supporting:
//! - Local Unix socket (`unix:///run/ironcell/api.sock`)
//! - Remote HTTPS with CA cert verification OR explicit SHA-256 certificate pinning
//! - Plain HTTP for isolated internal guest bridge communication (`http://10.77.0.x:9444`)

use anyhow::{bail, Context, Result};
use ironcell_core::auth::normalize_fingerprint;
use ironcell_core::credentials::{CredentialId, CredentialMetadata, IssueCredentialRequest, IssuedCredential};
use ironcell_core::management::{MaintenanceStatus, MaintenanceRequest, SnapshotMetadata, SnapshotRestore};
use ironcell_core::metrics::{CellVmmMetrics, NodeMetrics};
use ironcell_core::diagnostics::NodeDiagnostics;
use ironcell_core::{
    AuditEvent, AuditPage, BatchDeployRequest, BatchDeployResponse, CellInfo, ContainerInfo,
    CreateCellRequest, DeployContainerRequest, GuestContainerSummary, GuestLogsResponse,
    GuestRunRequest, HealthResponse, NodeStatus, PortForwardRule, TokenRotateResponse,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde::de::DeserializeOwned;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};
use tokio_rustls::TlsConnector;

pub mod tls_material;
pub mod public_hub;
pub mod public_quay;
pub mod public_ghcr;
pub mod numeric_echo;

/// HTTP status is available to callers without printing an untrusted
/// response body. Existing error formatting remains compatible.
#[derive(Debug)]
pub struct ApiHttpError {
    pub status: u16,
    body: String,
}
impl std::fmt::Display for ApiHttpError {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "API returned HTTP {}: {}", self.status, self.body)
    }
}
impl std::error::Error for ApiHttpError {}

#[derive(Debug, Clone)]
enum Endpoint {
    Unix { path: PathBuf },
    Tcp { host: String, port: u16, tls: bool },
}

#[derive(Clone)]
pub struct ApiClient {
    endpoint: Endpoint,
    token: Option<String>,
    tls_connector: Option<Arc<TlsConnector>>,
}

impl ApiClient {
    pub fn new(
        api_url: &str,
        token: Option<String>,
        ca_cert: Option<&std::path::Path>,
        pin_sha256: Option<&str>,
    ) -> Result<Self> {
        Self::new_with_client_identity(api_url, token, ca_cert, pin_sha256, None, None)
    }

    /// Build a management HTTPS client with optional mutual TLS identity.
    /// Both PEM paths and an explicit server certificate pin are required
    /// together. A client certificate authenticates the transport only;
    /// the normal bearer token remains independent.
    pub fn new_with_client_identity(
        api_url: &str,
        token: Option<String>,
        ca_cert: Option<&std::path::Path>,
        pin_sha256: Option<&str>,
        client_cert: Option<&std::path::Path>,
        client_key: Option<&std::path::Path>,
    ) -> Result<Self> {
        if token.as_ref().is_some_and(|token| token.is_empty() || token.bytes().any(|b| !(0x21..=0x7e).contains(&b))) {
            bail!("invalid bearer token format");
        }
        let endpoint = parse_endpoint(api_url)?;
        let identity_paths = match (client_cert, client_key) {
            (None, None) => None,
            (Some(cert), Some(key)) => {
                anyhow::ensure!(matches!(&endpoint, Endpoint::Tcp { tls: true, .. }),
                    "client certificate identity requires HTTPS");
                anyhow::ensure!(pin_sha256.is_some(), "client certificate identity requires an explicit --tls-pin");
                Some((cert, key))
            }
            _ => bail!("both --client-cert and --client-key are required"),
        };
        let tls_connector = match &endpoint {
            Endpoint::Tcp { tls: true, .. } => {
                let cfg = build_tls_config(ca_cert, pin_sha256, identity_paths)?;
                Some(Arc::new(TlsConnector::from(Arc::new(cfg))))
            }
            _ => None,
        };
        Ok(Self {
            endpoint,
            token,
            tls_connector,
        })
    }

    pub async fn health(&self) -> Result<HealthResponse> {
        self.request("GET", "/v1/health", Option::<&()>::None).await
    }

    pub async fn status(&self) -> Result<NodeStatus> {
        self.request("GET", "/v1/status", Option::<&()>::None).await
    }

    pub async fn list_cells(&self) -> Result<Vec<CellInfo>> {
        self.request("GET", "/v1/cells", Option::<&()>::None).await
    }

    pub async fn create_cell(&self, req: &CreateCellRequest) -> Result<CellInfo> {
        self.request("POST", "/v1/cells", Some(req)).await
    }

    pub async fn cell_action(&self, name: &str, action: &str) -> Result<CellInfo> {
        self.request("POST", &format!("/v1/cells/{name}/{action}"), Option::<&()>::None)
            .await
    }

    pub async fn delete_cell(&self, name: &str) -> Result<()> {
        let _: serde_json::Value = self
            .request("DELETE", &format!("/v1/cells/{name}"), Option::<&()>::None)
            .await?;
        Ok(())
    }

    pub async fn list_containers(&self) -> Result<Vec<ContainerInfo>> {
        self.request("GET", "/v1/containers", Option::<&()>::None)
            .await
    }

    pub async fn deploy_container(&self, req: &DeployContainerRequest) -> Result<ContainerInfo> {
        self.request("POST", "/v1/containers", Some(req)).await
    }

    pub async fn plan_stack(&self, req: &BatchDeployRequest) -> Result<ironcell_core::stack_plan::StackPlan> {
        self.request_with_response_limit("POST", "/v1/containers/plan", Some(req), 1024 * 1024).await
    }

    pub async fn apply_checked_stack(&self, req: &ironcell_core::stack_plan::CheckedStackApplyRequest) -> Result<ironcell_core::stack_plan::CheckedStackApply> {
        self.request_with_response_limit("POST", "/v1/containers/apply", Some(req), 1024 * 1024).await
    }

    pub async fn deploy_batch(&self, req: &BatchDeployRequest) -> Result<BatchDeployResponse> {
        self.request("POST", "/v1/containers/batch", Some(req)).await
    }

    /// Start an existing supported typed workload; never reapply or deploy.
    pub async fn start_container(&self, name: &str) -> Result<ContainerInfo> {
        ironcell_core::validate::validate_container_name(name)?;
        let result: ContainerInfo = tokio::time::timeout(
            std::time::Duration::from_secs(120),
            self.request_with_response_limit::<(), ContainerInfo>(
                "POST", &format!("/v1/containers/{name}/start"), None, 64 * 1024
            ),
        ).await.context("container start result unknown")??;
        let profile=result.runtime_profile.context("container start receipt lacks supported profile")?.spec();
        anyhow::ensure!(result.name==name && result.state=="running" && result.last_error.is_none()
            && result.image==profile.image && result.memory_mib==profile.memory_mib
            && result.vcpus==Some(profile.vcpus) && result.volumes.is_empty() && result.stack.is_none()
            && !result.colocation_verified && result.placement.cell_kind==ironcell_core::CellKind::Isolated
            && result.cell_name==result.placement.cell_name
            && ironcell_core::validate::validate_cell_name(&result.cell_name).is_ok()
            && result.ports.len()<=1 && result.ports.iter().all(|port|
                port.protocol=="tcp" && port.container_port==profile.container_port && port.host_port!=0),
            "container start receipt is not a verified running typed workload");
        Ok(result)
    }

    pub async fn stop_container(&self, name: &str) -> Result<ContainerInfo> {
        self.request(
            "POST",
            &format!("/v1/containers/{name}/stop"),
            Option::<&()>::None,
        )
        .await
    }

    pub async fn delete_container(&self, name: &str) -> Result<()> {
        let _: serde_json::Value = self
            .request(
                "DELETE",
                &format!("/v1/containers/{name}"),
                Option::<&()>::None,
            )
            .await?;
        Ok(())
    }

    pub async fn container_logs(&self, name: &str) -> Result<GuestLogsResponse> {
        self.request(
            "GET",
            &format!("/v1/containers/{name}/logs"),
            Option::<&()>::None,
        )
        .await
    }

    pub async fn list_ports(&self) -> Result<Vec<PortForwardRule>> {
        self.request("GET", "/v1/ports", Option::<&()>::None).await
    }

    pub async fn audit_events(&self, limit: usize) -> Result<Vec<AuditEvent>> {
        self.request(
            "GET",
            &format!("/v1/audit?limit={limit}"),
            Option::<&()>::None,
        )
        .await
    }

    /// One bounded, structured audit export page. The cursor is an opaque
    /// value returned by the daemon, never a path or arbitrary query string.
    pub async fn audit_page(&self, limit: usize, before: Option<&str>) -> Result<AuditPage> {
        if !(1..=200).contains(&limit) { bail!("audit page limit must be 1..=200"); }
        let mut path = format!("/v1/audit/page?limit={limit}");
        if let Some(cursor) = before {
            if cursor.is_empty() || cursor.len() > 256
                || !cursor.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            { bail!("invalid audit cursor"); }
            path.push_str("&before=");
            path.push_str(cursor);
        }
        self.request("GET", &path, Option::<&()>::None).await
    }

    pub async fn rotate_token(&self) -> Result<TokenRotateResponse> {
        self.request("POST", "/v1/auth/rotate", Option::<&()>::None)
            .await
    }

    pub async fn issue_credential(&self, request: &IssueCredentialRequest) -> Result<IssuedCredential> {
        self.request("POST", "/v1/auth/credentials", Some(request)).await
    }

    pub async fn list_credentials(&self) -> Result<Vec<CredentialMetadata>> {
        self.request("GET", "/v1/auth/credentials", Option::<&()>::None).await
    }

    pub async fn revoke_credential(&self, id: CredentialId) -> Result<()> {
        self.request("DELETE", &format!("/v1/auth/credentials/{id}"), Option::<&()>::None).await
    }

    pub async fn metrics(&self) -> Result<NodeMetrics> {
        self.request("GET", "/v1/metrics", Option::<&()>::None).await
    }

    pub async fn cell_metrics(&self) -> Result<Vec<CellVmmMetrics>> {
        self.request("GET", "/v1/cell-metrics", Option::<&()>::None).await
    }

    pub async fn diagnostics(&self) -> Result<NodeDiagnostics> {
        self.request("GET", "/v1/diagnostics", Option::<&()>::None).await
    }

    pub async fn maintenance_status(&self) -> Result<MaintenanceStatus> {
        self.request("GET", "/v1/maintenance", Option::<&()>::None).await
    }

    pub async fn set_maintenance(&self, enabled: bool) -> Result<MaintenanceStatus> {
        self.request("POST", "/v1/maintenance", Some(&MaintenanceRequest { enabled })).await
    }

    pub async fn list_snapshots(&self, cell: &str) -> Result<Vec<SnapshotMetadata>> {
        ironcell_core::validate_cell_name(cell)?;
        self.request("GET", &format!("/v1/cells/{cell}/snapshots"), Option::<&()>::None).await
    }

    pub async fn create_snapshot(&self, cell: &str, id: &str) -> Result<SnapshotMetadata> {
        ironcell_core::validate_cell_name(cell)?;
        ironcell_core::validate_cell_name(id)?;
        self.request("POST", &format!("/v1/cells/{cell}/snapshots/{id}"), Option::<&()>::None).await
    }

    pub async fn restore_snapshot(&self, cell: &str, id: &str) -> Result<SnapshotRestore> {
        ironcell_core::validate_cell_name(cell)?;
        ironcell_core::validate_cell_name(id)?;
        self.request("POST", &format!("/v1/cells/{cell}/snapshots/{id}/restore"), Option::<&()>::None).await
    }

    pub async fn delete_snapshot(&self, cell: &str, id: &str) -> Result<()> {
        ironcell_core::validate_cell_name(cell)?;
        ironcell_core::validate_cell_name(id)?;
        self.request("DELETE", &format!("/v1/cells/{cell}/snapshots/{id}"), Option::<&()>::None).await
    }

    // Internal helpers for host daemon -> guest agent calls.
    pub async fn guest_run(&self, req: &GuestRunRequest) -> Result<GuestContainerSummary> {
        self.request("POST", "/guest/v1/containers", Some(req)).await
    }

    pub async fn guest_stop(&self, name: &str) -> Result<()> {
        let _: serde_json::Value = self
            .request(
                "POST",
                &format!("/guest/v1/containers/{name}/stop"),
                Option::<&()>::None,
            )
            .await?;
        Ok(())
    }

    pub async fn guest_remove(&self, name: &str) -> Result<()> {
        let _: serde_json::Value = self
            .request(
                "DELETE",
                &format!("/guest/v1/containers/{name}"),
                Option::<&()>::None,
            )
            .await?;
        Ok(())
    }

    pub async fn guest_logs(&self, name: &str) -> Result<GuestLogsResponse> {
        self.request(
            "GET",
            &format!("/guest/v1/containers/{name}/logs"),
            Option::<&()>::None,
        )
        .await
    }

    pub async fn request<B: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        body: Option<&B>,
    ) -> Result<R> {
        self.request_inner(method, path, body, None, None).await
    }

    /// Bound a response from an untrusted guest before parsing HTTP or JSON.
    /// The limit includes response headers and any transfer framing.
    pub async fn request_with_response_limit<B: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        body: Option<&B>,
        max_response_bytes: usize,
    ) -> Result<R> {
        anyhow::ensure!(max_response_bytes > 0, "response limit must be positive");
        self.request_inner(method, path, body, Some(max_response_bytes), None).await
    }

    /// One bounded, exact HTTP/1.1 200 JSON GET. Explicitly opt in for
    /// observations that must not otherwise accept redirects, incomplete
    /// framing or ambiguous transfer coding. Existing request paths are
    /// deliberately unchanged. No upstream body or transport error is
    /// retained in the returned error; valid error HTTP status is preserved.
    pub async fn get_strict_json_200<R: DeserializeOwned>(
        &self, path: &str, max_response_bytes: usize,
    ) -> Result<R> {
        anyhow::ensure!(max_response_bytes > 0, "response limit must be positive");
        self.request_inner::<(),R>("GET", path, None, Some(max_response_bytes), Some(200)).await
            .map_err(|error| {
                if let Some(http) = error.downcast_ref::<ApiHttpError>() {
                    ApiHttpError { status: http.status, body: "values omitted".into() }.into()
                } else {
                    anyhow::anyhow!("strict JSON request unavailable or invalid; values omitted")
                }
            })
    }

    /// One bounded, exact HTTP/1.1 201 JSON POST. Used for explicitly
    /// confirmed snapshot import, never as a retry or restore operation.
    /// No upstream body or transport diagnostics are retained on error.
    pub async fn post_strict_json_201<B: Serialize, R: DeserializeOwned>(
        &self, path: &str, body: &B, max_response_bytes: usize,
    ) -> Result<R> {
        anyhow::ensure!(max_response_bytes > 0, "response limit must be positive");
        self.request_inner("POST", path, Some(body), Some(max_response_bytes), Some(201)).await
            .map_err(|error| {
                if let Some(http) = error.downcast_ref::<ApiHttpError>() {
                    ApiHttpError { status: http.status, body: "values omitted".into() }.into()
                } else {
                    anyhow::anyhow!("strict JSON request unavailable or invalid; values omitted")
                }
            })
    }

    async fn request_inner<B: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        body: Option<&B>,
        response_limit: Option<usize>,
        strict_status: Option<u16>,
    ) -> Result<R> {
        if !matches!(method, "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE")
            || !path.starts_with('/') || path.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
            bail!("invalid HTTP request target");
        }
        let payload = match body {
            Some(b) => serde_json::to_vec(b).context("serialize request body")?,
            None => Vec::new(),
        };
        let host_header = match &self.endpoint {
            Endpoint::Unix { .. } => "localhost".to_string(),
            Endpoint::Tcp { host, port, .. } => format!("{host}:{port}"),
        };

        let mut raw_req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nAccept: application/json\r\n"
        );
        if let Some(tok) = &self.token {
            raw_req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        if !payload.is_empty() {
            raw_req.push_str("Content-Type: application/json\r\n");
            raw_req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
        }
        raw_req.push_str("\r\n");

        let resp_bytes = match &self.endpoint {
            Endpoint::Unix { path } => {
                let mut stream = UnixStream::connect(path)
                    .await
                    .with_context(|| format!("connect unix socket {}", path.display()))?;
                exchange(&mut stream, raw_req.as_bytes(), &payload, response_limit).await?
            }
            Endpoint::Tcp {
                host,
                port,
                tls: false,
            } => {
                let mut stream = TcpStream::connect((host.as_str(), *port))
                    .await
                    .with_context(|| format!("connect tcp {host}:{port}"))?;
                exchange(&mut stream, raw_req.as_bytes(), &payload, response_limit).await?
            }
            Endpoint::Tcp {
                host,
                port,
                tls: true,
            } => {
                let tcp = TcpStream::connect((host.as_str(), *port))
                    .await
                    .with_context(|| format!("connect tls {host}:{port}"))?;
                let server_name = ServerName::try_from(host.clone())
                    .or_else(|_| ServerName::try_from("localhost".to_string()))
                    .context("invalid TLS server name")?;
                let connector = self
                    .tls_connector
                    .as_ref()
                    .context("missing TLS connector")?;
                let mut tls_stream = connector
                    .connect(server_name, tcp)
                    .await
                    .with_context(|| format!("TLS handshake failed with {host}:{port}"))?;
                exchange(&mut tls_stream, raw_req.as_bytes(), &payload, response_limit).await?
            }
        };

        if let Some(expected_status) = strict_status {
            let (status, resp_body) = parse_strict_http_response(&resp_bytes)?;
            if status != expected_status {
                return Err(ApiHttpError { status, body: "values omitted".into() }.into());
            }
            return serde_json::from_slice(&resp_body).context("invalid bounded JSON response");
        }
        let (status, resp_body) = parse_http_response(&resp_bytes)?;
        if status >= 400 {
            return Err(ApiHttpError { status, body: String::from_utf8_lossy(&resp_body).into_owned() }.into());
        }
        let body = if status == 204 && resp_body.is_empty() { b"null".as_slice() } else { &resp_body };
        serde_json::from_slice(body)
            .with_context(|| format!("invalid JSON from {method} {path} (HTTP {status})"))
    }
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    headers: &[u8],
    body: &[u8],
    response_limit: Option<usize>,
) -> Result<Vec<u8>> {
    stream.write_all(headers).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await?;

    let mut out = Vec::with_capacity(response_limit.unwrap_or(4096).min(4096));
    if let Some(limit) = response_limit {
        let read_limit = u64::try_from(limit)?.checked_add(1).context("response limit overflow")?;
        stream.take(read_limit).read_to_end(&mut out).await?;
        anyhow::ensure!(out.len() <= limit, "HTTP response exceeds configured byte limit");
    } else {
        stream.read_to_end(&mut out).await?;
    }
    Ok(out)
}

/// A deliberately narrow HTTP/1.1 response grammar for a request using
/// Connection: close. Require exactly one explicit framing mode. Reject
/// unsupported extensions/trailers/encodings rather than guessing or
/// treating EOF as a successful body delimiter.
fn parse_strict_http_response(raw: &[u8]) -> Result<(u16, Vec<u8>)> {
    parse_strict_http_response_with_cache(raw, false)
}

fn parse_strict_http_response_with_cache(raw: &[u8], require_no_store: bool) -> Result<(u16, Vec<u8>)> {
    let sep = raw.windows(4).position(|w| w == b"\r\n\r\n")
        .context("missing HTTP header terminator")?;
    let head = std::str::from_utf8(&raw[..sep]).context("invalid HTTP header bytes")?;
    let body = &raw[sep+4..];
    let mut lines = head.split("\r\n");
    let status_line = lines.next().context("missing HTTP status line")?;
    let status_tail = status_line.strip_prefix("HTTP/1.1 ").context("unsupported HTTP version")?;
    let (status, reason) = status_tail.split_once(' ').context("invalid HTTP status line")?;
    anyhow::ensure!(status.len() == 3 && status.bytes().all(|b| b.is_ascii_digit())
        && reason.bytes().all(|b| b == b'\t' || (0x20..=0x7e).contains(&b)), "invalid HTTP status line");
    let status: u16 = status.parse()?;
    anyhow::ensure!((100..=599).contains(&status), "invalid HTTP status");

    let mut length = None;
    let mut chunked = false;
    let mut content_type = None;
    let mut connection_close = false;
    let mut no_store = false;
    for line in lines {
        let (name,value) = line.split_once(':').context("malformed HTTP header")?;
        anyhow::ensure!(!name.is_empty() && name.bytes().all(|b|
            b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_\x60|~".contains(&b)),
            "invalid HTTP header name");
        anyhow::ensure!(value.bytes().all(|b| b == b'\t' || (0x20..=0x7e).contains(&b)),
            "invalid HTTP header value");
        let value = value.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("content-length") {
            anyhow::ensure!(length.is_none() && !value.is_empty()
                && value.bytes().all(|b| b.is_ascii_digit())
                && (value == "0" || !value.starts_with('0')), "ambiguous or invalid HTTP length");
            length = Some(value.parse::<usize>().context("invalid HTTP length")?);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            anyhow::ensure!(!chunked && value.eq_ignore_ascii_case("chunked"),
                "ambiguous or unsupported HTTP transfer coding");
            chunked = true;
        } else if name.eq_ignore_ascii_case("content-type") {
            anyhow::ensure!(content_type.replace(value).is_none(), "ambiguous HTTP content type");
        } else if require_no_store && name.eq_ignore_ascii_case("cache-control") {
            anyhow::ensure!(!no_store && value.eq_ignore_ascii_case("no-store"),
                "ambiguous or unsupported HTTP cache policy");
            no_store = true;
        } else if name.eq_ignore_ascii_case("connection") {
            anyhow::ensure!(!connection_close && value.eq_ignore_ascii_case("close"),
                "ambiguous or unsupported HTTP connection option");
            connection_close = true;
        } else if name.eq_ignore_ascii_case("trailer") || name.eq_ignore_ascii_case("content-encoding")
            || name.eq_ignore_ascii_case("upgrade") {
            bail!("unsupported HTTP trailers, content encoding or protocol upgrade");
        }
    }
    anyhow::ensure!(!require_no_store || no_store, "missing HTTP no-store policy");
    anyhow::ensure!(length.is_some() != chunked, "missing or ambiguous HTTP body framing");
    if matches!(status, 200 | 201) {
        anyhow::ensure!(content_type.is_some_and(|value| value.eq_ignore_ascii_case("application/json")),
            "unsupported HTTP content type");
    }
    let decoded = if let Some(length) = length {
        anyhow::ensure!(body.len() == length, "incomplete or trailing HTTP body");
        body.to_vec()
    } else {
        decode_strict_chunked(body)?
    };
    Ok((status, decoded))
}

fn decode_strict_chunked(mut data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let pos = data.windows(2).position(|w| w == b"\r\n").context("missing chunk size terminator")?;
        let size = &data[..pos];
        anyhow::ensure!(!size.is_empty() && size.iter().all(|b| b.is_ascii_hexdigit())
            && (size == b"0" || !size.starts_with(b"0")), "ambiguous or invalid chunk size");
        let size = usize::from_str_radix(std::str::from_utf8(size)?,16).context("invalid chunk size")?;
        data = &data[pos+2..];
        if size == 0 {
            anyhow::ensure!(data == b"\r\n", "nonempty trailers, truncated or trailing chunk framing");
            return Ok(out);
        }
        let end = size.checked_add(2).context("chunk size overflow")?;
        anyhow::ensure!(data.len() >= end && &data[size..end] == b"\r\n",
            "incomplete or invalid chunk terminator");
        out.extend_from_slice(&data[..size]);
        data = &data[end..];
    }
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, Vec<u8>)> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .context("malformed HTTP response: missing header terminator")?;
    let head = std::str::from_utf8(&raw[..sep]).context("non-UTF8 HTTP headers")?;
    let body_raw = &raw[sep + 4..];

    let mut lines = head.lines();
    let status_line = lines.next().context("empty HTTP response")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .context("missing HTTP status code")?
        .parse()
        .context("invalid HTTP status code")?;

    let is_chunked = lines.any(|l| {
        l.to_ascii_lowercase().starts_with("transfer-encoding:")
            && l.to_ascii_lowercase().contains("chunked")
    });
    let body = if is_chunked {
        decode_chunked(body_raw)?
    } else {
        body_raw.to_vec()
    };
    Ok((status, body))
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let pos = data
            .windows(2)
            .position(|w| w == b"\r\n")
            .context("malformed chunked body")?;
        let size_str = std::str::from_utf8(&data[..pos])
            .context("invalid chunk size encoding")?
            .split(';')
            .next()
            .unwrap_or("0")
            .trim();
        let size = usize::from_str_radix(size_str, 16).context("invalid hex chunk size")?;
        data = &data[pos + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size + 2 {
            bail!("truncated chunked body");
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    Ok(out)
}

fn parse_endpoint(url: &str) -> Result<Endpoint> {
    if let Some(path) = url.strip_prefix("unix://") {
        return Ok(Endpoint::Unix {
            path: PathBuf::from(path),
        });
    }
    if let Some(rest) = url.strip_prefix("https://") {
        return parse_host_port(rest, true, 9443);
    }
    if let Some(rest) = url.strip_prefix("http://") {
        return parse_host_port(rest, false, 80);
    }
    if url.starts_with('/') {
        return Ok(Endpoint::Unix {
            path: PathBuf::from(url),
        });
    }
    bail!("unsupported API URL '{url}'; expected unix:///..., https://host:port, or http://host:port")
}

fn parse_host_port(rest: &str, tls: bool, default_port: u16) -> Result<Endpoint> {
    let authority = rest.split('/').next().unwrap_or(rest);
    if authority.is_empty() {
        bail!("missing host in API URL");
    }
    if let Some(stripped) = authority.strip_prefix('[') {
        let (host, after) = stripped
            .split_once(']')
            .context("unterminated IPv6 host literal")?;
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse().context("invalid port")?
        } else {
            default_port
        };
        return Ok(Endpoint::Tcp {
            host: host.to_string(),
            port,
            tls,
        });
    }
    match authority.rsplit_once(':') {
        Some((h, p)) => Ok(Endpoint::Tcp {
            host: h.to_string(),
            port: p.parse().context("invalid port")?,
            tls,
        }),
        None => Ok(Endpoint::Tcp {
            host: authority.to_string(),
            port: default_port,
            tls,
        }),
    }
}

fn build_tls_config(
    ca_cert: Option<&std::path::Path>,
    pin_sha256: Option<&str>,
    identity_paths: Option<(&std::path::Path, &std::path::Path)>,
) -> Result<ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let builder = if let Some(pin) = pin_sha256 {
        let expected = normalize_fingerprint(pin);
        if expected.len() != 64 || !pin.bytes().all(|b| b.is_ascii_hexdigit() || b.is_ascii_whitespace() || matches!(b, b':' | b'-')) {
            bail!("--tls-pin must be a 64-hex-char SHA-256 certificate fingerprint");
        }
        let verifier = Arc::new(PinnedCertVerifier {
            expected_sha256_hex: expected,
            provider,
        });
        builder.dangerous().with_custom_certificate_verifier(verifier)
    } else {
        let mut roots = RootCertStore::empty();
        let default_cert = std::path::Path::new("/etc/ironcell/tls/cert.pem");
        let path = match ca_cert {
            Some(path) => path,
            None if default_cert.exists() => default_cert,
            None => bail!("no CA certificate found; pass --ca-cert <cert.pem> or --tls-pin <SHA256-FINGERPRINT>"),
        };
        for cert in tls_material::read_certificates_pem(path)? {
            roots.add(cert).context("invalid server CA certificate")?;
        }
        builder.with_root_certificates(roots)
    };
    match identity_paths {
        Some((cert_path, key_path)) => {
            let certs = tls_material::read_certificates_pem(cert_path)
                .context("load TLS client certificate chain")?;
            let key = tls_material::read_private_key_pem(key_path)
                .context("load TLS client private key")?;
            builder.with_client_auth_cert(certs, key).context("configure TLS client identity")
        }
        None => Ok(builder.with_no_client_auth()),
    }
}

#[derive(Debug)]
struct PinnedCertVerifier {
    expected_sha256_hex: String,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let actual = hex::encode(Sha256::digest(end_entity.as_ref()));
        if actual == self.expected_sha256_hex {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(format!(
                "certificate SHA-256 pin mismatch: expected {}, got {}",
                self.expected_sha256_hex, actual
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}


#[cfg(test)]
mod mutual_tls_tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn client_identity_requires_pair_https_and_pin_before_loading_files() {
        let cert = Path::new("/nonexistent/client.pem");
        let key = Path::new("/nonexistent/client-key.pem");
        let pin = "00".repeat(32);
        for (url, fingerprint, cert, key, expected) in [
            ("https://localhost:9443", Some(pin.as_str()), Some(cert), None, "both --client-cert"),
            ("https://localhost:9443", Some(pin.as_str()), None, Some(key), "both --client-cert"),
            ("https://localhost:9443", None, Some(cert), Some(key), "explicit --tls-pin"),
            ("unix:///run/ironcell/api.sock", Some(pin.as_str()), Some(cert), Some(key), "requires HTTPS"),
            ("http://localhost:9443", Some(pin.as_str()), Some(cert), Some(key), "requires HTTPS"),
        ] {
            let result = ApiClient::new_with_client_identity(url, None, None, fingerprint, cert, key);
            let error = result.err().expect("invalid client identity accepted");
            assert!(error.to_string().contains(expected), "{error}");
        }
        assert!(ApiClient::new("unix:///run/ironcell/api.sock", None, None, None).is_ok());
    }
}


#[cfg(test)]
mod response_limit_tests {
    use super::*;
    #[tokio::test]
    async fn bounded_exchange_accepts_exact_limit_and_rejects_oversize() {
        for (limit, expected) in [(5, true), (4, false)] {
            let (mut client, mut server) = tokio::io::duplex(128);
            let task = tokio::spawn(async move {
                let mut request = [0; 3];
                server.read_exact(&mut request).await.unwrap();
                assert_eq!(&request, b"GET");
                server.write_all(b"12345").await.unwrap();
                server.shutdown().await.unwrap();
            });
            let result = exchange(&mut client, b"GET", b"", Some(limit)).await;
            assert_eq!(result.is_ok(), expected);
            task.await.unwrap();
        }
    }
}

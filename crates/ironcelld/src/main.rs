// SPDX-License-Identifier: AGPL-3.0-only
//! IronCell host daemon (`ironcelld`).

mod api;
mod audit;
mod guest_assets;
mod network;
mod vmm;

use crate::api::{build_router, write_secret_file, AppState, CredentialStore, MaintenanceStore};
use crate::audit::AuditLog;
use crate::network::{ensure_bridge_and_nft, tap_name_for_cell};
use anyhow::{Context, Result};
use clap::Parser;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as HttpBuilder;
use hyper_util::service::TowerToHyperService;
use ironcell_core::auth::{cert_fingerprint_sha256, generate_token, hash_token};
use ironcell_core::{AuditEvent, AuditOutcome, Config};
use rcgen::{generate_simple_self_signed, CertifiedKey};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{RootCertStore, ServerConfig};
use rustls::server::WebPkiClientVerifier;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::RwLock;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use tracing::info;

#[derive(Parser, Debug)]
#[command(name = "ironcelld", about = "IronCell hardened Cloud Hypervisor orchestrator daemon")]
struct Args {
    #[arg(long, default_value = "/etc/ironcell/config.toml")]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let cfg = Config::load_or_default(&args.config).map_err(anyhow::Error::msg)?;
    info!(node = %cfg.node_name, config = %args.config.display(), "starting ironcelld");

    // Validate durable state before network or authentication side effects.
    let mut persisted = AppState::load_state(&cfg)?;
    let credentials = CredentialStore::load(&cfg)?;
    let maintenance = MaintenanceStore::load(&cfg)?;
    let audit = Arc::new(AuditLog::with_limits(
        cfg.audit_log_path.clone(), cfg.audit_max_file_bytes, cfg.audit_rotated_files,
    ).context("validate audit configuration")?);
    audit.prepare().await.context("prepare secure local audit log")?;

    // Do not admit workloads until enforcing network policy has been installed.
    let known_taps: std::collections::BTreeSet<_> = persisted.cells.values()
        .map(|cell| tap_name_for_cell(&cell.name)).collect();
    anyhow::ensure!(known_taps.len() == persisted.cells.len(), "registered TAP identities collide");
    ensure_bridge_and_nft(&cfg.network, &known_taps).await.context("configure IronCell network policy")?;
    // Never claim a prior port is active after a closed-baseline restart.
    for rule in &mut persisted.port_forwards { rule.active = false; }

    let token_hash = ensure_bootstrap_token(&cfg).await?;
    let (tls_acceptor, fingerprint) = if cfg.api.listen_tcp {
        let (acc, fp) = load_or_generate_tls(&cfg).await?;
        (Some(acc), Some(fp))
    } else {
        (None, None)
    };

    write_api_info(&cfg, fingerprint.as_deref()).await;

    audit
        .record(&AuditEvent::new(
            AuditEvent::fresh_request_id(),
            "system",
            "local",
            "daemon.start",
            &cfg.node_name,
            AuditOutcome::Success,
            Some(format!(
                "tcp={} unix={}",
                if cfg.api.listen_tcp {
                    cfg.api.tcp_addr.as_str()
                } else {
                    "disabled"
                },
                cfg.api.unix_socket.display()
            )),
        ))
        .await;

    persisted.prepare_recovery(&cfg, maintenance.enabled());
    let state = AppState {
        cfg: Arc::new(cfg.clone()),
        started_at: Instant::now(),
        tls_fingerprint: Arc::new(fingerprint.clone()),
        token_hash: Arc::new(RwLock::new(token_hash)),
        credentials: Arc::new(RwLock::new(credentials)),
        maintenance: Arc::new(RwLock::new(maintenance)),
        audit,
        store: Arc::new(RwLock::new(persisted)),
        rate_limiter: Arc::new(RwLock::new(Default::default())),
        request_metrics: Default::default(),
        mutation_lock: Arc::new(tokio::sync::Mutex::new(())),
        persistence_failed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
    };

    // Persist the typed interrupted-launch fence before listening or recovery.
    // Old readers reject its unknown enum; failed persistence must not serve
    // an apparently stopped reservation.
    if state.store.read().await.cells.values().any(|cell|cell.state==ironcell_core::CellState::RecoveryRequired) {
        state.save_state().await.map_err(|(_,message)|anyhow::anyhow!(message))?;
    }
    // Allow read-only status while restoring, but serialize all mutations.
    let recovery_guard = state.mutation_lock.clone().lock_owned().await;
    let recovery_state = state.clone();
    tokio::spawn(async move {
        let _guard = recovery_guard;
        if let Err(error) = api::restore_on_startup(&recovery_state).await {
            tracing::warn!(%error, "startup recovery incomplete");
        }
    });

    // Unix socket listener (always on).
    if let Some(parent) = cfg.api.unix_socket.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    if cfg.api.unix_socket.exists() {
        tokio::fs::remove_file(&cfg.api.unix_socket).await?;
    }
    let unix_listener = UnixListener::bind(&cfg.api.unix_socket)
        .with_context(|| format!("bind unix socket {}", cfg.api.unix_socket.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&cfg.api.unix_socket, std::fs::Permissions::from_mode(0o660));
    }
    info!(socket = %cfg.api.unix_socket.display(), "listening on unix socket");

    let unix_app = build_router(state.clone(), true);
    let unix_task = tokio::spawn(async move {
        let _ = axum::serve(unix_listener, unix_app).await;
    });

    let tcp_task = if let (true, Some(acceptor)) = (cfg.api.listen_tcp, tls_acceptor) {
        let addr: SocketAddr = cfg
            .api
            .tcp_addr
            .parse()
            .with_context(|| format!("invalid api.tcp_addr '{}'", cfg.api.tcp_addr))?;
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("bind HTTPS API on {addr}"))?;
        info!(
            addr = %addr,
            tls_fingerprint_sha256 = fingerprint.as_deref().unwrap_or("none"),
            "listening on HTTPS API"
        );
        let tcp_app = build_router(state.clone(), false);
        let connections = Arc::new(tokio::sync::Semaphore::new(cfg.api.max_tcp_connections.clamp(1, 4096)));
        Some(tokio::spawn(async move {
            loop {
                let Ok((stream, peer_addr)) = listener.accept().await else {
                    continue;
                };
                let Ok(permit) = connections.clone().try_acquire_owned() else { continue; };
                let acceptor = acceptor.clone();
                let app = tcp_app.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let Ok(Ok(tls_stream)) = tokio::time::timeout(std::time::Duration::from_secs(10), acceptor.accept(stream)).await else {
                        return;
                    };
                    let io = TokioIo::new(tls_stream);
                    let app_with_peer = app.map_request(move |mut req: axum::http::Request<hyper::body::Incoming>| {
                        req.extensions_mut().insert(axum::extract::ConnectInfo(peer_addr));
                        req
                    });
                    let service = TowerToHyperService::new(app_with_peer);
                    let _ = HttpBuilder::new(TokioExecutor::new())
                        .serve_connection(io, service)
                        .await;
                });
            }
        }))
    } else {
        None
    };

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        result = tokio::signal::ctrl_c() => result?,
        _ = term.recv() => {}
    }
    info!("shutting down ironcelld");
    unix_task.abort();
    if let Some(t) = tcp_task {
        t.abort();
    }
    api::shutdown(&state).await;
    Ok(())
}

async fn ensure_bootstrap_token(cfg: &Config) -> Result<String> {
    if cfg.auth.token_hash_file.exists() {
        let content = tokio::fs::read_to_string(&cfg.auth.token_hash_file).await?;
        let hash = content.trim().to_ascii_lowercase();
        if hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(hash);
        }
        anyhow::bail!("existing API token hash is malformed; refusing to replace credentials");
    }

    // If initialization was interrupted after the bootstrap file was published,
    // reuse it rather than creating a different credential. Existing corrupt
    // credentials must be dealt with explicitly by the operator.
    let token = match tokio::fs::read_to_string(&cfg.auth.bootstrap_token_file).await {
        Ok(value) => {
            let value = value.trim().to_owned();
            anyhow::ensure!(value.starts_with("ic_") && value.len() == 67 && value[3..].bytes().all(|b| b.is_ascii_hexdigit()),
                "existing bootstrap credential is malformed");
            value
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let token = generate_token().map_err(|e| anyhow::anyhow!("generate CSPRNG API token: {e}"))?;
            write_secret_file(&cfg.auth.bootstrap_token_file, &format!("{token}\n"))
                .await.map_err(anyhow::Error::msg)?;
            token
        }
        Err(e) => return Err(e).context("read bootstrap credential"),
    };
    let hash = hash_token(&token);
    write_secret_file(&cfg.auth.token_hash_file, &format!("{hash}\n"))
        .await.map_err(anyhow::Error::msg)?;
    info!(
        bootstrap_token_file = %cfg.auth.bootstrap_token_file.display(),
        "generated initial API token (stored as SHA-256 hash; plaintext written once with mode 0600)"
    );
    Ok(hash)
}

async fn load_or_generate_tls(cfg: &Config) -> Result<(TlsAcceptor, String)> {
    let cert_exists = cfg.api.tls_cert.exists();
    let key_exists = cfg.api.tls_key.exists();
    anyhow::ensure!(cert_exists == key_exists, "incomplete TLS identity; operator recovery required");
    if !cert_exists {
        let san = vec![
            "localhost".to_string(),
            cfg.node_name.clone(),
            "127.0.0.1".to_string(),
        ];
        let CertifiedKey { cert, key_pair } =
            generate_simple_self_signed(san).context("generate self-signed TLS cert")?;
        write_secret_file(&cfg.api.tls_cert, &cert.pem())
            .await
            .map_err(anyhow::Error::msg)?;
        write_secret_file(&cfg.api.tls_key, &key_pair.serialize_pem())
            .await
            .map_err(anyhow::Error::msg)?;
        info!(cert = %cfg.api.tls_cert.display(), "generated self-signed TLS certificate");
    }

    let cert_bytes = tokio::fs::read(&cfg.api.tls_cert).await?;
    let key_bytes = tokio::fs::read(&cfg.api.tls_key).await?;

    let mut cert_cursor = std::io::Cursor::new(cert_bytes);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_cursor)
        .collect::<std::result::Result<_, _>>()
        .context("parse TLS cert PEM")?;
    let first_der = certs.first().context("empty TLS certificate file")?.as_ref();
    let fingerprint = cert_fingerprint_sha256(first_der);

    let mut key_cursor = std::io::Cursor::new(key_bytes);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_cursor)
        .context("parse TLS private key PEM")?
        .context("missing private key in TLS key file")?;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let builder = if let Some(ca_path) = &cfg.api.client_ca_cert {
        let certificates = ironcell_client::tls_material::read_certificates_pem(ca_path)
            .context("load configured TLS client CA bundle")?;
        let mut roots = RootCertStore::empty();
        for certificate in certificates {
            roots.add(certificate).context("invalid TLS client CA certificate")?;
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build().context("configure mandatory TLS client certificate verification")?;
        info!("management HTTPS requires mutual TLS and bearer authentication");
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };
    let mut server_cfg = builder.with_single_cert(certs, key)
        .context("configure rustls ServerConfig")?;
    if cfg.api.client_ca_cert.is_some() {
        // Require a fresh certificate proof for new TLS connections rather
        // than resuming sessions authenticated under an older client cert.
        server_cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        server_cfg.send_tls13_tickets = 0;
    }

    Ok((TlsAcceptor::from(Arc::new(server_cfg)), fingerprint))
}

async fn write_api_info(cfg: &Config, fingerprint: Option<&str>) {
    let info = serde_json::json!({
        "node_name": cfg.node_name,
        "unix_socket": cfg.api.unix_socket,
        "tcp_addr": if cfg.api.listen_tcp { Some(&cfg.api.tcp_addr) } else { None },
        "tls_fingerprint_sha256": fingerprint,
        "tls_client_cert_required": cfg.api.listen_tcp && cfg.api.client_ca_cert.is_some(),
        "bootstrap_token_file": cfg.auth.bootstrap_token_file,
    });
    if let Some(parent) = cfg.api.info_file.parent() {
        let _ = tokio::fs::create_dir_all(parent).await;
    }
    if let Ok(bytes) = serde_json::to_vec_pretty(&info) {
        let _ = tokio::fs::write(&cfg.api.info_file, bytes).await;
    }
}

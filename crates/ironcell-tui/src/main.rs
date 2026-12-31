// SPDX-License-Identifier: AGPL-3.0-only
//! `ironcell-tui` — API-driven terminal admin panel built with ratatui.
//! Works identically over local Unix socket or remote HTTPS (`:9443`).

use anyhow::Result;
use clap::Parser;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen};
use crossterm::ExecutableCommand;
use ironcell_client::ApiClient;
use ironcell_core::diagnostics::NodeDiagnostics;
use ironcell_core::metrics::{ApiLatencyMetrics, NodeMetrics, API_LATENCY_BUCKETS_MS};
use ironcell_core::{
    AuditEvent, CellInfo, ContainerInfo, DeployContainerRequest, NodeStatus, PlacementMode,
    PortForwardRule,
};
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, Tabs};
use ratatui::Terminal;
use std::io::stdout;
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Parser, Debug)]
#[command(name = "ironcell-tui", about = "IronCell API-driven TUI administrator")]
struct Args {
    /// API endpoint URL (`unix:///run/ironcell/api.sock` or `https://host:9443`).
    #[arg(long, env = "IRONCELL_API_URL", default_value = "unix:///run/ironcell/api.sock")]
    api_url: String,
    /// Bearer token for authentication.
    #[arg(long, env = "IRONCELL_TOKEN")]
    token: Option<String>,
    /// CA certificate PEM path for remote HTTPS.
    #[arg(long, env = "IRONCELL_CA_CERT")]
    ca_cert: Option<PathBuf>,
    /// SHA-256 certificate fingerprint pin for self-signed HTTPS.
    #[arg(long, env = "IRONCELL_TLS_PIN")]
    tls_pin: Option<String>,
    /// Optional client certificate chain PEM (mTLS; requires client key and TLS pin).
    #[arg(long, env = "IRONCELL_CLIENT_CERT")]
    client_cert: Option<PathBuf>,
    /// Optional client private key PEM (mTLS; must pair with client certificate).
    #[arg(long, env = "IRONCELL_CLIENT_KEY")]
    client_key: Option<PathBuf>,
}

#[derive(Default)]
struct Snapshot {
    status: Option<NodeStatus>,
    cells: Vec<CellInfo>,
    containers: Vec<ContainerInfo>,
    ports: Vec<PortForwardRule>,
    audit: Vec<AuditEvent>,
    metrics: Option<NodeMetrics>,
    diagnostics: Option<NodeDiagnostics>,
    operations_error: Option<String>,
    error: Option<String>,
}

const TABS: [&str; 8] = ["Overview", "Cells", "Containers", "Ports", "Audit", "Metrics", "Preflight", "API"];
const METRICS_TAB: usize = 5;
const DIAGNOSTICS_TAB: usize = 6;
const API_TAB: usize = 7;
const CONTAINERS_TAB: usize = 2;
const CONTROLS: &str = "r: refresh | d: demo (Containers, confirmation) | Tab/Left/Right: switch | q: quit";

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    if args.api_url.starts_with("http://") {
        anyhow::bail!("remote administration requires HTTPS");
    }
    let token = args.token.or_else(|| {
        if args.api_url != "unix:///run/ironcell/api.sock" {
            return None;
        }
        std::fs::read_to_string("/etc/ironcell/auth/bootstrap-token")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    });
    let client = ApiClient::new_with_client_identity(
        &args.api_url,
        token,
        args.ca_cert.as_deref(),
        args.tls_pin.as_deref(),
        args.client_cert.as_deref(),
        args.client_key.as_deref(),
    )?;

    enable_raw_mode()?;
    stdout().execute(EnterAlternateScreen)?;
    let backend = ratatui::backend::CrosstermBackend::new(stdout());
    let mut terminal = Terminal::new(backend)?;

    let mut active_tab = 0usize;
    let mut snap = fetch_snapshot(&client, active_tab).await;
    let mut notice = String::from(CONTROLS);
    let mut confirm_demo = false;
    let mut last_refresh = Instant::now();

    loop {
        if last_refresh.elapsed() >= Duration::from_secs(5) {
            snap = fetch_snapshot(&client, active_tab).await;
            last_refresh = Instant::now();
        }

        terminal.draw(|f| {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(3),
                    Constraint::Min(8),
                    Constraint::Length(3),
                ])
                .split(f.area());

            let tab_titles: Vec<Line> = TABS
                .iter()
                .map(|t| Line::from(Span::styled(*t, Style::default().fg(Color::Cyan))))
                .collect();
            let tabs = Tabs::new(tab_titles)
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(format!(" IronCell TUI — {} ", args.api_url)),
                )
                .select(active_tab)
                .highlight_style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD));
            f.render_widget(tabs, chunks[0]);

            match active_tab {
                0 => render_overview(f, chunks[1], &snap),
                1 => render_cells(f, chunks[1], &snap),
                2 => render_containers(f, chunks[1], &snap),
                3 => render_ports(f, chunks[1], &snap),
                METRICS_TAB => render_metrics(f, chunks[1], &snap),
                DIAGNOSTICS_TAB => render_diagnostics(f, chunks[1], &snap),
                API_TAB => render_api_metrics(f, chunks[1], &snap),
                _ => render_audit(f, chunks[1], &snap),
            }

            let status_text = if confirm_demo {
                "Deploy nginx demo as UID:GID 101:101 into a dedicated isolated cell (no added capabilities; compatibility not guaranteed)? y: confirm | any other key: cancel".to_owned()
            } else if let Some(err) = &snap.error {
                format!("API ERROR: {err}  |  {notice}")
            } else {
                notice.clone()
            };
            let footer = Paragraph::new(status_text)
                .style(if snap.error.is_some() {
                    Style::default().fg(Color::Red)
                } else {
                    Style::default().fg(Color::Green)
                })
                .block(Block::default().borders(Borders::ALL).title(" Controls "));
            f.render_widget(footer, chunks[2]);
        })?;

        if event::poll(Duration::from_millis(200))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                let confirmed = confirm_demo && key.code == KeyCode::Char('y');
                if confirm_demo {
                    confirm_demo = false;
                    if !confirmed {
                        notice = "Demo deployment cancelled.".into();
                        continue;
                    }
                }
                match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => break,
                    KeyCode::Tab | KeyCode::Right | KeyCode::Char('l') => {
                        active_tab = (active_tab + 1) % TABS.len();
                        snap = fetch_snapshot(&client, active_tab).await;
                        last_refresh = Instant::now();
                    }
                    KeyCode::BackTab | KeyCode::Left | KeyCode::Char('h') => {
                        active_tab = if active_tab == 0 { TABS.len() - 1 } else { active_tab - 1 };
                        snap = fetch_snapshot(&client, active_tab).await;
                        last_refresh = Instant::now();
                    }
                    KeyCode::Char('r') => {
                        snap = fetch_snapshot(&client, active_tab).await;
                        last_refresh = Instant::now();
                        notice = "Refreshed via REST API.".to_string();
                    }
                    KeyCode::Char('d') if active_tab == CONTAINERS_TAB => {
                        confirm_demo = true;
                    }
                    KeyCode::Char('y') if confirmed && active_tab == CONTAINERS_TAB => {
                        let req = DeployContainerRequest { publication_scope:None,
                            identity_policy: None,
                            runtime_profile: None,
                            name: format!("demo-{}", chrono::Utc::now().timestamp() % 10000),
                            image: "docker.io/nginx/nginx-unprivileged:stable-alpine".to_string(),
                            command: vec![],
                            env: Default::default(),
                            ports: vec![],
                            volumes: vec![],
                            stack: None,
                            placement: PlacementMode::Isolated,
                            memory_mib: Some(128),
                            vcpus: Some(1),
                            user: Some("101:101".into()),
                            cap_add: vec![],
                            privileged: false,
                            host_network: false,
                            sensitive: false,
                            devices: vec![],
                        };
                        match client.deploy_container(&req).await {
                            Ok(info) => {
                                notice = format!("Deployed '{}' -> cell '{}'", info.name, info.cell_name);
                            }
                            Err(e) => {
                                notice = safe_api_error(&e, "Demo deployment");
                            }
                        }
                        snap = fetch_snapshot(&client, active_tab).await;
                    }
                    _ => {}
                }
            }
        }
    }

    disable_raw_mode()?;
    stdout().execute(LeaveAlternateScreen)?;
    Ok(())
}

fn safe_api_error(error: &anyhow::Error, action: &str) -> String {
    // The raw response/server error can include internal paths or workload
    // values. Only retain known HTTP status meaning, never the body.
    let text = error.to_string();
    let reason = if text.starts_with("API returned HTTP 401:") {
        "authentication required (401)"
    } else if text.starts_with("API returned HTTP 403:") {
        "credential lacks permission (403)"
    } else if text.starts_with("API returned HTTP 429:") {
        "rate limited (429); retry later"
    } else if text.starts_with("API returned HTTP 409:") {
        "request conflicts with current state (409)"
    } else {
        "unavailable; check API access and node state"
    };
    format!("{action}: {reason}.")
}

async fn fetch_snapshot(client: &ApiClient, active_tab: usize) -> Snapshot {
    let mut s = Snapshot::default();
    match client.status().await {
        Ok(st) => s.status = Some(st),
        Err(e) => {
            s.error = Some(safe_api_error(&e, "Node status"));
            return s;
        }
    }
    // Query only the active view. In particular a viewer does not hit the
    // administrator-only audit endpoint on every background refresh.
    let result = match active_tab {
        1 => client.list_cells().await.map(|value| s.cells = value),
        CONTAINERS_TAB => client.list_containers().await.map(|value| s.containers = value),
        3 => client.list_ports().await.map(|value| s.ports = value),
        4 => client.audit_events(40).await.map(|value| s.audit = value),
        METRICS_TAB | API_TAB => client.metrics().await.map(|value| s.metrics = Some(value)),
        DIAGNOSTICS_TAB => client.diagnostics().await.map(|value| s.diagnostics = Some(value)),
        _ => Ok(()),
    };
    if let Err(e) = result {
        s.operations_error = Some(safe_api_error(&e, TABS[active_tab]));
    }
    s
}

fn render_view_error(f: &mut ratatui::Frame<'_>, area: ratatui::layout::Rect, snap: &Snapshot, title: &str) -> bool {
    if let Some(error) = snap.error.as_ref().or(snap.operations_error.as_ref()) {
        f.render_widget(
            Paragraph::new(error.as_str()).style(Style::default().fg(Color::Yellow))
                .block(Block::default().borders(Borders::ALL).title(title))
                .wrap(ratatui::widgets::Wrap { trim: true }), area,
        );
        true
    } else {
        false
    }
}

fn render_overview(f: &mut ratatui::Frame<'_>, area: ratatui::layout::Rect, snap: &Snapshot) {
    let Some(st) = &snap.status else {
        f.render_widget(
            Paragraph::new("Waiting for IronCell API response...")
                .block(Block::default().borders(Borders::ALL).title(" Overview ")),
            area,
        );
        return;
    };
    let ok = |b: bool| if b { "OK" } else { "MISSING" };
    let lines = vec![
        Line::from(format!("Node:           {} (v{})", st.node_name, st.version)),
        Line::from(format!("Uptime:         {} s", st.uptime_secs)),
        Line::from(format!("Unix API:       {}", st.api_unix_socket)),
        Line::from(format!(
            "HTTPS API:      {}",
            st.api_tcp_addr.as_deref().unwrap_or("disabled")
        )),
        Line::from(format!(
            "TLS SHA-256:    {}",
            st.tls_fingerprint_sha256.as_deref().unwrap_or("n/a")
        )),
        Line::from(""),
        Line::from(format!(
            "Cells:          {} total / {} running",
            st.cells_total, st.cells_running
        )),
        Line::from(format!("Containers:     {}", st.containers_total)),
        Line::from(format!("Port Forwards:  {}", st.port_forwards_total)),
        Line::from(""),
        Line::from(Span::styled("Host Readiness Checks", Style::default().add_modifier(Modifier::BOLD))),
        Line::from(format!("  /dev/kvm:         {}", ok(st.checks.kvm_available))),
        Line::from(format!("  cloud-hypervisor: {}", ok(st.checks.cloud_hypervisor_present))),
        Line::from(format!("  guest kernel:     {}", ok(st.checks.guest_kernel_present))),
        Line::from(format!("  guest rootfs:     {}", ok(st.checks.guest_rootfs_present))),
        Line::from(format!("  firmware:         {}", ok(st.checks.firmware_present))),
        Line::from(format!("  nftables:         {}", ok(st.checks.nftables_present))),
        Line::from(format!("  QEMU absent:      {}", ok(st.checks.qemu_absent))),
    ];
    f.render_widget(
        Paragraph::new(lines).block(Block::default().borders(Borders::ALL).title(" Node Overview ")),
        area,
    );
}

fn render_cells(f: &mut ratatui::Frame<'_>, area: ratatui::layout::Rect, snap: &Snapshot) {
    if render_view_error(f, area, snap, " Cloud Hypervisor Cells ") { return; }
    let rows = snap.cells.iter().map(|c| {
        Row::new(vec![
            Cell::from(c.name.clone()),
            Cell::from(format!("{:?}", c.kind)),
            Cell::from(format!("{:?}", c.state)),
            Cell::from(c.ip_address.clone().unwrap_or_else(|| "-".to_string())),
            Cell::from(format!("{} / {}M", c.vcpus, c.memory_mib)),
            Cell::from(c.container_count.to_string()),
            Cell::from(c.last_error.clone().unwrap_or_default()),
        ])
    });
    let table = Table::new(
        rows,
        [
            Constraint::Length(16),
            Constraint::Length(10),
            Constraint::Length(16),
            Constraint::Length(13),
            Constraint::Length(12),
            Constraint::Length(6),
            Constraint::Min(10),
        ],
    )
    .header(Row::new(["CELL", "KIND", "STATE", "IP", "CPU/RAM", "CTRS", "NOTE"]).style(Style::default().add_modifier(Modifier::BOLD)))
    .block(Block::default().borders(Borders::ALL).title(" Cloud Hypervisor Cells "));
    f.render_widget(table, area);
}

fn render_containers(f: &mut ratatui::Frame<'_>, area: ratatui::layout::Rect, snap: &Snapshot) {
    if render_view_error(f, area, snap, " Podman Containers ") { return; }
    let rows = snap.containers.iter().map(|c| {
        Row::new(vec![
            Cell::from(c.name.clone()),
            Cell::from(c.cell_name.clone()),
            Cell::from(c.state.clone()),
            Cell::from(c.image.clone()),
            Cell::from(if c.publication_scope.is_some(){format!("{}; guest-only (no node DNAT)",c.placement.explanation)}else{c.placement.explanation.clone()}),
        ])
    });
    let table = Table::new(
        rows,
        [
            Constraint::Length(16),
            Constraint::Length(14),
            Constraint::Length(10),
            Constraint::Length(26),
            Constraint::Min(12),
        ],
    )
    .header(Row::new(["NAME", "CELL", "STATE", "IMAGE", "AUTO-PLACEMENT"]).style(Style::default().add_modifier(Modifier::BOLD)))
    .block(Block::default().borders(Borders::ALL).title(" Podman Containers "));
    f.render_widget(table, area);
}

fn render_ports(f: &mut ratatui::Frame<'_>, area: ratatui::layout::Rect, snap: &Snapshot) {
    if render_view_error(f, area, snap, " Auto Port Forwards (nftables) ") { return; }
    let rows = snap.ports.iter().map(|r| {
        Row::new(vec![
            Cell::from(r.protocol.clone()),
            Cell::from(r.host_port.to_string()),
            Cell::from(format!("{}:{}", r.target_ip, r.container_port)),
            Cell::from(r.cell_name.clone()),
            Cell::from(r.container_name.clone()),
            Cell::from(if r.active { "active" } else { "pending" }),
        ])
    });
    let table = Table::new(
        rows,
        [
            Constraint::Length(7),
            Constraint::Length(10),
            Constraint::Length(20),
            Constraint::Length(16),
            Constraint::Length(18),
            Constraint::Length(10),
        ],
    )
    .header(Row::new(["PROTO", "HOST PORT", "TARGET", "CELL", "CONTAINER", "STATUS"]).style(Style::default().add_modifier(Modifier::BOLD)))
    .block(Block::default().borders(Borders::ALL).title(" Auto Port Forwards (nftables) "));
    f.render_widget(table, area);
}

fn render_audit(f: &mut ratatui::Frame<'_>, area: ratatui::layout::Rect, snap: &Snapshot) {
    if render_view_error(f, area, snap, " NIST Audit Log (JSONL) ") { return; }
    let lines: Vec<Line> = snap
        .audit
        .iter()
        .map(|e| {
            Line::from(format!(
                "{} [{:?}] {} actor={} src={} target={} {}",
                e.ts.format("%H:%M:%S"),
                e.outcome,
                e.action,
                e.actor,
                e.source,
                e.target,
                e.detail.as_deref().unwrap_or("")
            ))
        })
        .collect();
    f.render_widget(
        Paragraph::new(lines).block(Block::default().borders(Borders::ALL).title(" NIST Audit Log (JSONL) ")),
        area,
    );
}


fn render_metrics(f: &mut ratatui::Frame<'_>, area: ratatui::layout::Rect, snap: &Snapshot) {
    let title = " Logical allocation reservations ";
    let Some(metrics) = &snap.metrics else {
        f.render_widget(
            Paragraph::new(snap.operations_error.as_deref().unwrap_or("Metrics unavailable"))
                .block(Block::default().borders(Borders::ALL).title(title)).wrap(ratatui::widgets::Wrap { trim: true }),
            area,
        );
        return;
    };
    let mut lines = vec![Line::from("Allocated resources (not measured physical utilization):")];
    for (name, resource) in [
        ("Cells", &metrics.allocation.cells),
        ("vCPU", &metrics.allocation.vcpus),
        ("RAM (MiB)", &metrics.allocation.memory_mib),
        ("Disk (GiB)", &metrics.allocation.disk_gib),
    ] {
        let over = resource.used > resource.limit;
        let text = format!("{name:<12} {:>12} / {:<12}{}", resource.used, resource.limit, if over { " OVER LIMIT" } else { "" });
        lines.push(Line::styled(text, Style::default().fg(if over { Color::Red } else { Color::White })));
    }
    let load = |value: Option<f64>| value.map(|v| format!("{v:.2}")).unwrap_or_else(|| "unknown".into());
    let gib = |value: Option<u64>| value.map(|v| format!("{:.2} GiB", v as f64 / (1_u64 << 30) as f64)).unwrap_or_else(|| "unknown".into());
    lines.extend([
        Line::from(""),
        Line::from("Measured Linux host (not per-cell usage):"),
        Line::from(format!("Load 1/5/15m: {} / {} / {}", load(metrics.host.load_1m), load(metrics.host.load_5m), load(metrics.host.load_15m))),
        Line::from(format!("Memory available / total: {} / {}", gib(metrics.host.memory_available_bytes), gib(metrics.host.memory_total_bytes))),
        Line::from(format!("State filesystem available / total: {} / {}", gib(metrics.host.state_filesystem_available_bytes), gib(metrics.host.state_filesystem_total_bytes))),
        Line::from(""),
        Line::from(format!("Cells: {} total, {} running, {} stopped, {} degraded/recovery-required, {} starting, {} other", metrics.cells.total, metrics.cells.running, metrics.cells.stopped, metrics.cells.degraded, metrics.cells.starting, metrics.cells.other)),
        Line::from(format!("Containers: {} running / {} total", metrics.containers.running, metrics.containers.total)),
        Line::from(format!("Ports: {} active / {} total", metrics.ports.active, metrics.ports.total)),
        Line::from(format!("Persistence healthy: {}  |  Maintenance enabled: {}", metrics.persistence_healthy, metrics.maintenance_enabled)),
    ]);
    f.render_widget(Paragraph::new(lines).block(Block::default().borders(Borders::ALL).title(title)).wrap(ratatui::widgets::Wrap { trim: true }), area);
}

/// A cumulative histogram yields a bound, not an observed exact percentile.
fn latency_summary(latency: &ApiLatencyMetrics) -> (String, String) {
    if !latency.sum_seconds.is_finite() || latency.sum_seconds < 0.0 {
        return ("unknown".into(), "unknown".into());
    }
    let mut previous = 0;
    for (bucket, limit) in latency.buckets.iter().zip(API_LATENCY_BUCKETS_MS) {
        if bucket.le_seconds != limit as f64 / 1000.0
            || bucket.count < previous || bucket.count > latency.count
        {
            return ("unknown".into(), "unknown".into());
        }
        previous = bucket.count;
    }
    if latency.count == 0 {
        return if latency.sum_seconds == 0.0 { ("—".into(), "—".into()) }
               else { ("unknown".into(), "unknown".into()) };
    }
    let mean = latency.sum_seconds / latency.count as f64 * 1000.0;
    let mean = if mean.is_finite() { format!("{mean:.2} ms") } else { "unknown".into() };
    let rank = (u128::from(latency.count) * 95).div_ceil(100) as u64;
    let p95 = latency.buckets.iter().zip(API_LATENCY_BUCKETS_MS)
        .find(|(bucket, _)| bucket.count >= rank)
        .map_or_else(|| "> 300000 ms".into(), |(_, limit)| format!("<= {limit} ms"));
    (mean, p95)
}

fn render_api_metrics(f: &mut ratatui::Frame<'_>, area: ratatui::layout::Rect, snap: &Snapshot) {
    let title = " Management API telemetry ";
    if render_view_error(f, area, snap, title) { return; }
    let Some(metrics) = snap.metrics.as_ref().and_then(|metrics| metrics.api_requests.as_ref()) else {
        f.render_widget(Paragraph::new("API request telemetry unavailable on this node.")
            .block(Block::default().borders(Borders::ALL).title(title)), area);
        return;
    };
    let (mean, p95) = latency_summary(&metrics.latency);
    let response = &metrics.responses;
    let selected = &metrics.selected_status;
    let lines = vec![
        Line::from("Protected management requests since daemon start (includes scrapes)."),
        Line::from(format!("Started: {}  Completed: {}  Aborted: {}  In flight: {}", metrics.started, metrics.completed, metrics.aborted, metrics.in_flight)),
        Line::from(""),
        Line::from(format!("Responses: 1xx {}  2xx {}  3xx {}  4xx {}  5xx {}  other {}", response.informational, response.success, response.redirection, response.client_error, response.server_error, response.other)),
        Line::from(format!("Selected 4xx: 401 {}  403 {}  429 {}", selected.unauthorized, selected.forbidden, selected.rate_limited)),
        Line::from(""),
        Line::from(format!("Completed latency samples: {}", metrics.latency.count)),
        Line::from(format!("Mean response latency: {mean}")),
        Line::from(format!("p95 bucket upper bound: {p95}")),
        Line::from(""),
        Line::from("Server middleware time, not client/network or VM startup latency."),
        Line::from("Counters reset on restart; aborted requests are not latency samples."),
    ];
    f.render_widget(Paragraph::new(lines).block(Block::default().borders(Borders::ALL).title(title))
        .wrap(ratatui::widgets::Wrap { trim: true }), area);
}

fn render_diagnostics(f: &mut ratatui::Frame<'_>, area: ratatui::layout::Rect, snap: &Snapshot) {
    use ironcell_core::diagnostics::DiagnosticStatus;
    let title = " Node preflight (read-only) ";
    let Some(diagnostics) = &snap.diagnostics else {
        f.render_widget(Paragraph::new(snap.operations_error.as_deref().unwrap_or("Diagnostics unavailable"))
            .block(Block::default().borders(Borders::ALL).title(title)).wrap(ratatui::widgets::Wrap { trim: true }), area);
        return;
    };
    let mut lines = vec![
        Line::from(format!("Workload preflight ready: {}", diagnostics.ready_for_workloads)),
        Line::from("Not proof of upgrade safety or successful workload startup."),
        Line::from(""),
    ];
    lines.extend(diagnostics.checks.iter().map(|check| {
        let color = match &check.status {
            DiagnosticStatus::Pass => Color::Green,
            DiagnosticStatus::Warn => Color::Yellow,
            DiagnosticStatus::Fail => Color::Red,
            DiagnosticStatus::Unknown => Color::Gray,
        };
        Line::from(vec![Span::styled(format!("{:<7?}", check.status), Style::default().fg(color)), Span::raw(format!(" {}: {}", check.id, check.summary))])
    }));
    f.render_widget(Paragraph::new(lines).block(Block::default().borders(Borders::ALL).title(title)).wrap(ratatui::widgets::Wrap { trim: true }), area);
}


#[cfg(test)]
mod operations_view_tests {
    use super::*;
    use ratatui::backend::TestBackend;

    fn render_text(render: impl FnOnce(&mut ratatui::Frame<'_>)) -> String {
        let backend = TestBackend::new(100, 24);
        let mut term = Terminal::new(backend).unwrap();
        term.draw(render).unwrap();
        term.backend().buffer().content().iter().map(|cell| cell.symbol()).collect()
    }

    #[test]
    fn metrics_view_distinguishes_logical_allocation_and_over_limit() {
        let metrics = serde_json::from_value(serde_json::json!({
            "allocation": {
                "cells":{"used":2,"limit":1}, "vcpus":{"used":2,"limit":4},
                "memory_mib":{"used":512,"limit":1024}, "disk_gib":{"used":4,"limit":16}
            },
            "cells":{"total":2,"running":1,"stopped":1,"degraded":0,"starting":0,"other":0},
            "containers":{"total":0,"running":0,"stopped":0,"other":0},
            "ports":{"total":0,"active":0}, "uptime_secs":10,
            "persistence_healthy":true, "maintenance_enabled":false
        })).unwrap();
        let snap = Snapshot { metrics: Some(metrics), ..Default::default() };
        let text = render_text(|frame| { let area = frame.area(); render_metrics(frame, area, &snap) });
        assert!(text.contains("OVER LIMIT"));
        assert!(text.contains("not measured physical utilization"));
        assert!(text.contains("Persistence healthy: true"));
        assert!(text.contains("Measured Linux host"));
        assert!(text.contains("Load 1/5/15m: unknown / unknown / unknown"));
        let mut measured = snap;
        let host = &mut measured.metrics.as_mut().unwrap().host;
        host.load_1m = Some(0.75);
        host.load_5m = Some(0.0);
        host.load_15m = Some(1.0);
        host.memory_available_bytes = Some(1_u64 << 30);
        host.memory_total_bytes = Some(4_u64 << 30);
        let text = render_text(|frame| { let area = frame.area(); render_metrics(frame, area, &measured) });
        assert!(text.contains("Load 1/5/15m: 0.75 / 0.00 / 1.00"));
        assert!(text.contains("Memory available / total: 1.00 GiB / 4.00 GiB"));
    }

    #[test]
    fn request_telemetry_renders_bounds_without_inventing_missing_data() {
        use ironcell_core::metrics::ApiRequestMetrics;
        let mut metrics: NodeMetrics = serde_json::from_value(serde_json::json!({
            "allocation": { "cells":{"used":0,"limit":1}, "vcpus":{"used":0,"limit":4},
              "memory_mib":{"used":0,"limit":1024}, "disk_gib":{"used":0,"limit":16} },
            "cells":{"total":0,"running":0,"stopped":0,"degraded":0,"starting":0,"other":0},
            "containers":{"total":0,"running":0,"stopped":0,"other":0},
            "ports":{"total":0,"active":0}, "uptime_secs":10,
            "persistence_healthy":true, "maintenance_enabled":false
        })).unwrap();
        let mut snapshot = Snapshot { metrics: Some(metrics), ..Default::default() };
        let draw = |snapshot: &Snapshot| render_text(|frame| render_api_metrics(frame, frame.area(), snapshot));
        assert!(draw(&snapshot).contains("telemetry unavailable"));
        let mut api = ApiRequestMetrics { completed: 100, started: 102, in_flight: 1, aborted: 1, ..Default::default() };
        api.responses.success = 90;
        api.responses.client_error = 8;
        api.responses.server_error = 2;
        api.selected_status.forbidden = 3;
        api.latency.count = 100;
        api.latency.sum_seconds = 8.0;
        for (bucket, limit) in api.latency.buckets.iter_mut().zip(API_LATENCY_BUCKETS_MS) {
            bucket.count = if limit < 100 { 90 } else if limit < 250 { 95 } else { 100 };
        }
        metrics.api_requests = Some(api);
        snapshot.metrics = Some(metrics);
        let text = draw(&snapshot);
        assert!(text.contains("Started: 102  Completed: 100  Aborted: 1  In flight: 1"));
        assert!(text.contains("4xx 8  5xx 2"));
        assert!(text.contains("Mean response latency: 80.00 ms"));
        assert!(text.contains("p95 bucket upper bound: <= 100 ms"));
        let mut malformed = api.latency;
        malformed.buckets[1].count = 1;
        assert_eq!(latency_summary(&malformed), ("unknown".into(), "unknown".into()));
        let mut slow = api.latency;
        for bucket in &mut slow.buckets { bucket.count = 90; }
        assert_eq!(latency_summary(&slow).1, "> 300000 ms");
        assert_eq!(latency_summary(&ApiLatencyMetrics::default()), ("—".into(), "—".into()));
    }

    #[tokio::test]
    async fn viewer_fetches_only_active_tab_and_audit_denial_is_visible_and_redacted() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;
        let unique = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("ironcell-tui-{}-{unique}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("s");
        let listener = UnixListener::bind(&path).unwrap();
        let status = serde_json::json!({"node_name":"fixture", "version":"test", "uptime_secs":1,
            "api_tcp_addr":null, "api_unix_socket":"/fixture", "tls_fingerprint_sha256":null,
            "cells_total":0,"cells_running":0,"containers_total":0,"port_forwards_total":0,
            "checks":{"kvm_available":false,"cloud_hypervisor_present":false,"guest_kernel_present":false,
                      "guest_rootfs_present":false,"firmware_present":false,"nftables_present":true,"qemu_absent":true}}).to_string();
        let fixture = tokio::spawn(async move {
            for (route, code, body) in [
                ("/v1/status", "200 OK", status.clone()),
                ("/v1/status", "200 OK", status),
                ("/v1/audit?limit=40", "403 Forbidden", r#"{"error":"SECRET_RAW_ERROR_PATH"}"#.into()),
            ] {
                let (stream, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept()).await.unwrap().unwrap();
                let mut stream = BufReader::new(stream);
                let mut request = String::new();
                stream.read_line(&mut request).await.unwrap();
                assert!(request.starts_with(&format!("GET {route} HTTP/1.1")));
                loop {
                    let mut line = String::new();
                    let n = stream.read_line(&mut line).await.unwrap();
                    assert_ne!(n, 0);
                    if line == "\r\n" { break; }
                }
                let response = format!("HTTP/1.1 {code}\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{body}", body.len());
                stream.get_mut().write_all(response.as_bytes()).await.unwrap();
                stream.get_mut().shutdown().await.unwrap();
            }
        });
        let client = ApiClient::new(&format!("unix://{}", path.display()), Some("fixture-viewer".into()), None, None).unwrap();
        let overview = tokio::time::timeout(Duration::from_secs(5), fetch_snapshot(&client, 0)).await.unwrap();
        assert!(overview.status.is_some() && overview.operations_error.is_none());
        let audit = tokio::time::timeout(Duration::from_secs(5), fetch_snapshot(&client, 4)).await.unwrap();
        fixture.await.unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let text = render_text(|frame| render_audit(frame, frame.area(), &audit));
        assert!(text.contains("credential lacks permission (403)"));
        assert!(!text.contains("SECRET_RAW_ERROR_PATH"));
    }

    #[test]
    fn ports_show_container_target_not_host_port() {
        let snapshot = Snapshot { ports: vec![PortForwardRule {
            host_port: 18080, container_port: 8080, protocol: "tcp".into(),
            cell_name: "cell".into(), target_ip: "192.0.2.1".into(),
            container_name: "app".into(), active: true,
        }], ..Default::default() };
        let text = render_text(|frame| render_ports(frame, frame.area(), &snapshot));
        assert!(text.contains("192.0.2.1:8080"));
        assert!(!text.contains("192.0.2.1:18080"));
    }

    #[test]
    fn preflight_view_reports_failure_and_unavailable_data() {
        let diagnostics = serde_json::from_value(serde_json::json!({
            "ready_for_workloads":false,
            "checks":[{"id":"kvm","status":"fail","summary":"KVM device unavailable"}]
        })).unwrap();
        let snap = Snapshot { diagnostics: Some(diagnostics), ..Default::default() };
        let text = render_text(|frame| { let area = frame.area(); render_diagnostics(frame, area, &snap) });
        assert!(text.contains("Workload preflight ready: false"));
        assert!(text.contains("KVM device unavailable"));
        let missing = Snapshot::default();
        let text = render_text(|frame| { let area = frame.area(); render_metrics(frame, area, &missing) });
        assert!(text.contains("Metrics unavailable"));
        assert!(!text.contains("Cells: 0"));
    }
}

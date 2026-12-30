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
use ironcell_core::metrics::NodeMetrics;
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

const TABS: [&str; 7] = ["Overview", "Cells", "Containers", "Ports", "Audit", "Metrics", "Preflight"];
const METRICS_TAB: usize = 5;
const DIAGNOSTICS_TAB: usize = 6;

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
    let mut notice = String::from("r: refresh | d: deploy demo nginx | Tab/Left/Right: switch | q: quit");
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
                _ => render_audit(f, chunks[1], &snap),
            }

            let status_text = if let Some(err) = &snap.error {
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
                match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => break,
                    KeyCode::Tab | KeyCode::Right | KeyCode::Char('l') => {
                        active_tab = (active_tab + 1) % TABS.len();
                        if matches!(active_tab, METRICS_TAB | DIAGNOSTICS_TAB) {
                            snap = fetch_snapshot(&client, active_tab).await;
                            last_refresh = Instant::now();
                        }
                    }
                    KeyCode::BackTab | KeyCode::Left | KeyCode::Char('h') => {
                        active_tab = if active_tab == 0 { TABS.len() - 1 } else { active_tab - 1 };
                        if matches!(active_tab, METRICS_TAB | DIAGNOSTICS_TAB) {
                            snap = fetch_snapshot(&client, active_tab).await;
                            last_refresh = Instant::now();
                        }
                    }
                    KeyCode::Char('r') => {
                        snap = fetch_snapshot(&client, active_tab).await;
                        last_refresh = Instant::now();
                        notice = "Refreshed via REST API.".to_string();
                    }
                    KeyCode::Char('d') => {
                        let req = DeployContainerRequest {
                            name: format!("demo-{}", chrono::Utc::now().timestamp() % 10000),
                            image: "docker.io/library/nginx:alpine".to_string(),
                            command: vec![],
                            env: Default::default(),
                            ports: vec![],
                            volumes: vec![],
                            stack: Some("demo".to_string()),
                            placement: PlacementMode::Auto,
                            memory_mib: Some(128),
                            vcpus: Some(1),
                            user: None,
                            cap_add: vec![
                                ironcell_core::ContainerCapability::Chown,
                                ironcell_core::ContainerCapability::Setuid,
                                ironcell_core::ContainerCapability::Setgid,
                                ironcell_core::ContainerCapability::Fowner,
                            ],
                            privileged: false,
                            host_network: false,
                            sensitive: false,
                            devices: vec![],
                        };
                        match client.deploy_container(&req).await {
                            Ok(info) => {
                                notice = format!(
                                    "Deployed '{}' -> cell '{}' ({})",
                                    info.name, info.cell_name, info.placement.explanation
                                );
                            }
                            Err(e) => {
                                notice = format!("Deploy failed: {e}");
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

async fn fetch_snapshot(client: &ApiClient, active_tab: usize) -> Snapshot {
    let mut s = Snapshot::default();
    match client.status().await {
        Ok(st) => s.status = Some(st),
        Err(e) => {
            s.error = Some(e.to_string());
            return s;
        }
    }
    s.cells = client.list_cells().await.unwrap_or_default();
    s.containers = client.list_containers().await.unwrap_or_default();
    s.ports = client.list_ports().await.unwrap_or_default();
    s.audit = client.audit_events(40).await.unwrap_or_default();
    match active_tab {
        METRICS_TAB => match client.metrics().await {
            Ok(metrics) => s.metrics = Some(metrics),
            Err(_) => s.operations_error = Some("Metrics unavailable; check API access and node state.".into()),
        },
        DIAGNOSTICS_TAB => match client.diagnostics().await {
            Ok(diagnostics) => s.diagnostics = Some(diagnostics),
            Err(_) => s.operations_error = Some("Diagnostics unavailable; check API access and node state.".into()),
        },
        _ => {}
    }
    s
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
            Constraint::Length(10),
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
    let rows = snap.containers.iter().map(|c| {
        Row::new(vec![
            Cell::from(c.name.clone()),
            Cell::from(c.cell_name.clone()),
            Cell::from(c.state.clone()),
            Cell::from(c.image.clone()),
            Cell::from(c.placement.explanation.clone()),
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
    let rows = snap.ports.iter().map(|r| {
        Row::new(vec![
            Cell::from(r.protocol.clone()),
            Cell::from(r.host_port.to_string()),
            Cell::from(format!("{}:{}", r.target_ip, r.host_port)),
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
        Line::from(format!("Cells: {} total, {} running, {} stopped, {} degraded, {} starting", metrics.cells.total, metrics.cells.running, metrics.cells.stopped, metrics.cells.degraded, metrics.cells.starting)),
        Line::from(format!("Containers: {} running / {} total", metrics.containers.running, metrics.containers.total)),
        Line::from(format!("Ports: {} active / {} total", metrics.ports.active, metrics.ports.total)),
        Line::from(format!("Persistence healthy: {}  |  Maintenance enabled: {}", metrics.persistence_healthy, metrics.maintenance_enabled)),
    ]);
    f.render_widget(Paragraph::new(lines).block(Block::default().borders(Borders::ALL).title(title)).wrap(ratatui::widgets::Wrap { trim: true }), area);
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

// SPDX-License-Identifier: AGPL-3.0-only
//! Append-only structured JSONL audit logger (NIST SP 800-53 AU-2 / AU-3 / AU-9 baseline).

use ironcell_core::AuditEvent;
use std::path::PathBuf;
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;

pub struct AuditLog {
    path: PathBuf,
    lock: Mutex<()>,
}

impl AuditLog {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            lock: Mutex::new(()),
        }
    }

    pub async fn record(&self, event: &AuditEvent) {
        let _guard = self.lock.lock().await;
        if let Some(parent) = self.path.parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        let Ok(mut line) = serde_json::to_string(event) else {
            return;
        };
        line.push('\n');

        let mut opts = tokio::fs::OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        opts.mode(0o600);
        if let Ok(mut file) = opts.open(&self.path).await {
            let _ = file.write_all(line.as_bytes()).await;
            let _ = file.flush().await;
        }
    }

    pub async fn tail(&self, limit: usize) -> Vec<AuditEvent> {
        let Ok(content) = tokio::fs::read_to_string(&self.path).await else {
            return Vec::new();
        };
        let cap = limit.clamp(1, 500);
        let mut events: Vec<AuditEvent> = content
            .lines()
            .filter_map(|l| serde_json::from_str::<AuditEvent>(l).ok())
            .collect();
        if events.len() > cap {
            events.drain(0..events.len() - cap);
        }
        events.reverse();
        events
    }
}

// SPDX-License-Identifier: AGPL-3.0-only
//! Structured JSONL audit event schema modeled after NIST SP 800-53 AU-2 / AU-3.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Success,
    Denied,
    Failure,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub ts: DateTime<Utc>,
    pub request_id: String,
    pub actor: String,
    pub source: String,
    pub action: String,
    pub target: String,
    pub outcome: AuditOutcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// A bounded, newest-first page of durable local audit history.
/// The opaque continuation cursor may expire when retention removes its anchor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditPage {
    pub events: Vec<AuditEvent>,
    pub next_cursor: Option<String>,
}

impl AuditEvent {
    #[must_use]
    pub fn new(
        request_id: impl Into<String>,
        actor: impl Into<String>,
        source: impl Into<String>,
        action: impl Into<String>,
        target: impl Into<String>,
        outcome: AuditOutcome,
        detail: Option<String>,
    ) -> Self {
        Self {
            ts: Utc::now(),
            request_id: request_id.into(),
            actor: actor.into(),
            source: source.into(),
            action: action.into(),
            target: target.into(),
            outcome,
            detail,
        }
    }

    #[must_use]
    pub fn fresh_request_id() -> String {
        Uuid::new_v4().to_string()
    }
}

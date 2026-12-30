// SPDX-License-Identifier: AGPL-3.0-only
//! Public client-side API types for node-scoped management credentials.
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;
pub type CredentialId = uuid::Uuid;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialRole {
    Viewer,
    Operator,
    Admin,
}

impl fmt::Display for CredentialRole {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Admin => "admin",
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CredentialMetadata {
    pub id: CredentialId,
    pub label: String,
    pub role: CredentialRole,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct IssueCredentialRequest {
    pub label: String,
    pub role: CredentialRole,
    pub ttl_seconds: u64,
}

/// The token is returned only at issuance. Deliberately do not implement Debug.
#[derive(Deserialize, Serialize)]
pub struct IssuedCredential {
    pub credential: CredentialMetadata,
    pub token: String,
}

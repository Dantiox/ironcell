// SPDX-License-Identifier: AGPL-3.0-only
//! Core domain types, NIST-aligned security primitives, configuration,
//! and automatic microVM placement engine for IronCell.

pub mod audit;
pub mod auth;
pub mod capacity;
pub mod catalog;
pub mod config;
pub mod credentials;
pub mod diagnostics;
pub mod management;
pub mod metrics;
pub mod placement;
pub mod projects;
pub mod security_observation;
pub mod stack_plan;
pub mod types;
pub mod validate;
pub mod volumes;
pub mod workload_capacity;

pub use audit::{AuditEvent, AuditOutcome, AuditPage};
pub use auth::{generate_token, hash_token, verify_token_hash};
pub use config::{ApiConfig, AuthConfig, CapacityConfig, Config, EgressPolicy, NetworkConfig, PlacementConfig, RuntimeConfig, DEFAULT_API_PORT};
pub use placement::{decide_placement, PlacementDecision, PlacementMode, PlacementReason};
pub use types::*;
pub use validate::{validate_cell_name, validate_container_image, validate_container_name, validate_env_key, validate_port_mapping};

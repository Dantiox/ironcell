// SPDX-License-Identifier: AGPL-3.0-only
//! Node-wide aggregate metrics wire types. These intentionally contain no
//! per-resource names, guest addresses, tokens, or host filesystem paths.
use crate::capacity::AllocationUsage;
use crate::config::CapacityConfig;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricLimit {
    pub used: u64,
    pub limit: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllocationMetrics {
    pub cells: MetricLimit,
    pub vcpus: MetricLimit,
    pub memory_mib: MetricLimit,
    pub disk_gib: MetricLimit,
}

impl AllocationMetrics {
    /// Report used and configured values verbatim, including zero limits or
    /// inventory above a newly lowered limit. This is observation, not an
    /// admission decision.
    pub fn from_usage(usage: AllocationUsage, caps: &CapacityConfig) -> Self {
        Self {
            cells: MetricLimit {
                used: usage.cells,
                limit: caps.max_cells,
            },
            vcpus: MetricLimit {
                used: usage.vcpus,
                limit: caps.max_vcpus,
            },
            memory_mib: MetricLimit {
                used: usage.memory_mib,
                limit: caps.max_memory_mib,
            },
            disk_gib: MetricLimit {
                used: usage.disk_gib,
                limit: caps.max_disk_gib,
            },
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CellMetrics {
    pub total: u64,
    pub running: u64,
    pub stopped: u64,
    pub degraded: u64,
    pub starting: u64,
    /// Reserved for additional observed cell states in future versions.
    pub other: u64,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerMetrics {
    pub total: u64,
    pub running: u64,
    pub stopped: u64,
    pub other: u64,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortMetrics {
    pub total: u64,
    pub active: u64,
}

/// Optional measured values from the daemon-visible Linux procfs and state
/// filesystem. Missing/inconsistent probes are unknown, not zero; these do
/// not measure individual cells, workload cgroups or CPU utilization percent.
#[derive(Debug, Default, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct HostTelemetry {
    pub load_1m: Option<f64>,
    pub load_5m: Option<f64>,
    pub load_15m: Option<f64>,
    pub memory_total_bytes: Option<u64>,
    pub memory_available_bytes: Option<u64>,
    pub state_filesystem_total_bytes: Option<u64>,
    pub state_filesystem_available_bytes: Option<u64>,
}

/// Authenticated, point-in-time aggregate inventory and node status. Logical
/// allocations include stopped/degraded/starting cells until deletion and do
/// not measure physical RAM/CPU utilization or actual disk blocks consumed.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct NodeMetrics {
    pub allocation: AllocationMetrics,
    pub cells: CellMetrics,
    pub containers: ContainerMetrics,
    pub ports: PortMetrics,
    pub uptime_secs: u64,
    pub persistence_healthy: bool,
    pub maintenance_enabled: bool,
    /// Optional additive field; clients can still decode an older server.
    #[serde(default)]
    pub host: HostTelemetry,
}

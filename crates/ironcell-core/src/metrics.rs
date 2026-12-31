// SPDX-License-Identifier: AGPL-3.0-only
//! Node-wide aggregate metrics and separate authenticated cell VMM wire types.
//! Aggregate metrics contain no per-resource names, and neither projection
//! contains guest addresses, tokens, or host filesystem paths.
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
    /// Aggregate failed cells: degraded and recovery_required (not a lifecycle state).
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

/// One on-demand host VMM process observation, not guest or workload usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmmProcessMetrics {
    pub rss_bytes: u64,
    /// Cumulative process user+system CPU time since VMM process start.
    pub cpu_time_ms: u64,
}

/// Separate authorized logical cell projection, intentionally not Prometheus
/// labels. Null is unknown/unobserved, never substituted with zero.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellVmmMetrics {
    pub name: String,
    pub vmm: Option<VmmProcessMetrics>,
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
/// allocations include stopped/degraded/recovery-required/starting cells until deletion and do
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
    /// None when decoding a server without request instrumentation.
    #[serde(default)]
    pub api_requests: Option<ApiRequestMetrics>,
}

/// Fixed cumulative request latency bucket boundaries, from one millisecond
/// through five minutes. The +Inf bucket is represented by latency.count.
pub const API_LATENCY_BUCKETS_MS: [u64; 16] = [
    1, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000, 60000, 120000, 300000,
];

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiResponseCounts {
    pub informational: u64,
    pub success: u64,
    pub redirection: u64,
    pub client_error: u64,
    pub server_error: u64,
    pub other: u64,
}

/// Selected status codes, a subset of client_error rather than extra
/// responses. These count response codes, not inferred security incidents.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiSelectedStatusCounts {
    pub unauthorized: u64,
    pub forbidden: u64,
    pub rate_limited: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ApiLatencyBucket {
    pub le_seconds: f64,
    pub count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ApiLatencyMetrics {
    pub count: u64,
    pub sum_seconds: f64,
    pub buckets: [ApiLatencyBucket; API_LATENCY_BUCKETS_MS.len()],
}

impl Default for ApiLatencyMetrics {
    fn default() -> Self {
        Self {
            count: 0,
            sum_seconds: 0.0,
            buckets: API_LATENCY_BUCKETS_MS.map(|ms| ApiLatencyBucket {
                le_seconds: ms as f64 / 1000.0,
                count: 0,
            }),
        }
    }
}

/// Process-lifetime aggregate protected API middleware metrics. No URI,
/// method, identity or resource label is kept. Current scrape is in flight;
/// completed latency excludes middleware futures dropped before response.
#[derive(Debug, Default, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ApiRequestMetrics {
    pub started: u64,
    pub completed: u64,
    pub aborted: u64,
    pub in_flight: u64,
    pub responses: ApiResponseCounts,
    pub selected_status: ApiSelectedStatusCounts,
    pub latency: ApiLatencyMetrics,
}

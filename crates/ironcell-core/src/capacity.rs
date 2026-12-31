// SPDX-License-Identifier: AGPL-3.0-only
//! Node-wide allocation accounting. Each persisted cell constitutes a
//! reservation regardless of observed process state. Workload memory/CPU
//! is contained within the cell allocation and is not counted twice.

use crate::config::CapacityConfig;
use crate::types::CellInfo;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CapacityError {
    #[error("invalid cell allocation: {0}")]
    InvalidAllocation(&'static str),
    #[error("node allocation counter overflow: {0}")]
    Overflow(&'static str),
    #[error(
        "node capacity exceeded for {resource}: projected allocation {allocated}, limit {limit}"
    )]
    Exceeded {
        resource: &'static str,
        allocated: u64,
        limit: u64,
    },
}

/// The exact resources allocated to one VM. No silent rounding of admission
/// requests: the values checked by the budget are the values sent to the VMM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CellAllocation {
    pub vcpus: u32,
    pub memory_mib: u64,
    pub disk_gib: u64,
}

impl CellAllocation {
    pub fn new(vcpus: u32, memory_mib: u64, disk_gib: u64) -> Result<Self, CapacityError> {
        if vcpus == 0 {
            return Err(CapacityError::InvalidAllocation("vcpus must be at least 1"));
        }
        if memory_mib < 256 || memory_mib.checked_mul(1 << 20).is_none() {
            return Err(CapacityError::InvalidAllocation(
                "memory_mib must be at least 256 and representable in bytes",
            ));
        }
        if disk_gib < 2 || disk_gib.checked_mul(1 << 30).is_none() {
            return Err(CapacityError::InvalidAllocation(
                "disk_gib must be at least 2 and representable in bytes",
            ));
        }
        Ok(Self {
            vcpus,
            memory_mib,
            disk_gib,
        })
    }
}

/// Aggregate logical capacity reservations, not physical host utilization.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AllocationUsage {
    pub cells: u64,
    pub vcpus: u64,
    pub memory_mib: u64,
    pub disk_gib: u64,
}

impl AllocationUsage {
    /// Count all persisted cells, including stopped and failed cells. A failed
    /// boot may still own an IP, guest disk or process, so its reservation
    /// stays until confirmed deletion.
    pub fn from_cells<'a>(
        cells: impl IntoIterator<Item = &'a CellInfo>,
    ) -> Result<Self, CapacityError> {
        let mut usage = Self::default();
        for cell in cells {
            if cell.reserved_memory_mib > cell.memory_mib {
                return Err(CapacityError::InvalidAllocation(
                    "persisted workload memory exceeds its cell allocation",
                ));
            }
            usage = usage.with_cell(CellAllocation::new(
                cell.vcpus,
                cell.memory_mib,
                cell.disk_gib,
            )?)?;
        }
        Ok(usage)
    }

    /// Project the aggregate with one additional cell. The caller must reserve
    /// it under the same mutation lock before performing external side effects.
    pub fn with_cell(self, cell: CellAllocation) -> Result<Self, CapacityError> {
        let cell = CellAllocation::new(cell.vcpus, cell.memory_mib, cell.disk_gib)?;
        let checked = |a: u64, b: u64, name| a.checked_add(b).ok_or(CapacityError::Overflow(name));
        Ok(Self {
            cells: checked(self.cells, 1, "cells")?,
            vcpus: checked(self.vcpus, u64::from(cell.vcpus), "vcpus")?,
            memory_mib: checked(self.memory_mib, cell.memory_mib, "memory_mib")?,
            disk_gib: checked(self.disk_gib, cell.disk_gib, "disk_gib")?,
        })
    }

    /// Exact-limit usage is admitted. Explicit zero means no allocation for
    /// that dimension (not unlimited). Values are never saturated or wrapped.
    pub fn check(self, limits: &CapacityConfig) -> Result<(), CapacityError> {
        for (resource, allocated, limit) in [
            ("cells", self.cells, limits.max_cells),
            ("vcpus", self.vcpus, limits.max_vcpus),
            ("memory_mib", self.memory_mib, limits.max_memory_mib),
            ("disk_gib", self.disk_gib, limits.max_disk_gib),
        ] {
            if allocated > limit {
                return Err(CapacityError::Exceeded {
                    resource,
                    allocated,
                    limit,
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{CellKind, CellState};
    use chrono::Utc;

    fn cell(state: CellState) -> CellInfo {
        CellInfo {
            guest_variant: Default::default(), guest_bundle_pin: None, remap_owner: None,
            name: format!("{state:?}"),
            kind: CellKind::Shared,
            state,
            vcpus: 2,
            memory_mib: 1024,
            reserved_memory_mib: 512,
            disk_gib: 8,
            ip_address: None,
            socket_path: String::new(),
            pid: None,
            process_identity: None,
            container_count: 1,
            pending_deployments: Vec::new(),
            volume_owner: None,
            created_at: Utc::now(),
            last_error: None,
        }
    }

    #[test]
    fn exact_boundary_and_each_projected_limit() {
        let limits = CapacityConfig {
            max_cells: 2,
            max_vcpus: 4,
            max_memory_mib: 2048,
            max_disk_gib: 16,
        };
        let one = AllocationUsage::from_cells([&cell(CellState::Running)]).unwrap();
        let exact = one
            .with_cell(CellAllocation::new(2, 1024, 8).unwrap())
            .unwrap();
        assert_eq!(
            exact,
            AllocationUsage {
                cells: 2,
                vcpus: 4,
                memory_mib: 2048,
                disk_gib: 16
            }
        );
        exact.check(&limits).unwrap();
        for (candidate, resource) in [
            (AllocationUsage { cells: 3, ..exact }, "cells"),
            (AllocationUsage { vcpus: 5, ..exact }, "vcpus"),
            (
                AllocationUsage {
                    memory_mib: 2049,
                    ..exact
                },
                "memory_mib",
            ),
            (
                AllocationUsage {
                    disk_gib: 17,
                    ..exact
                },
                "disk_gib",
            ),
        ] {
            assert!(
                matches!(candidate.check(&limits), Err(CapacityError::Exceeded { resource: r, .. }) if r == resource)
            );
        }
        assert!(exact
            .check(&CapacityConfig {
                max_cells: 0,
                ..limits
            })
            .is_err());
    }

    #[test]
    fn stopped_failed_and_pending_cells_hold_reservations_without_double_counting_workloads() {
        let mut cells = vec![
            cell(CellState::Running),
            cell(CellState::Stopped),
            cell(CellState::Starting),
            cell(CellState::Degraded),
        ];
        let usage = AllocationUsage::from_cells(&cells).unwrap();
        assert_eq!(
            usage,
            AllocationUsage {
                cells: 4,
                vcpus: 8,
                memory_mib: 4096,
                disk_gib: 32
            }
        );
        // Confirmed deletion releases precisely the recorded reservation.
        cells.remove(3);
        assert_eq!(
            AllocationUsage::from_cells(&cells).unwrap(),
            AllocationUsage {
                cells: 3,
                vcpus: 6,
                memory_mib: 3072,
                disk_gib: 24
            }
        );
        cells[0].reserved_memory_mib = 1025;
        assert!(AllocationUsage::from_cells(&cells).is_err());
    }

    #[test]
    fn invalid_allocations_and_sum_overflows_fail_closed() {
        assert!(CellAllocation::new(0, 256, 2).is_err());
        assert!(CellAllocation::new(1, 255, 2).is_err());
        assert!(CellAllocation::new(1, 256, 1).is_err());
        assert!(CellAllocation::new(1, u64::MAX, 2).is_err());
        assert!(CellAllocation::new(1, 256, u64::MAX).is_err());
        let next = CellAllocation::new(1, 256, 2).unwrap();
        for usage in [
            AllocationUsage {
                cells: u64::MAX,
                ..Default::default()
            },
            AllocationUsage {
                vcpus: u64::MAX,
                ..Default::default()
            },
            AllocationUsage {
                memory_mib: u64::MAX,
                ..Default::default()
            },
            AllocationUsage {
                disk_gib: u64::MAX,
                ..Default::default()
            },
        ] {
            assert!(matches!(
                usage.with_cell(next),
                Err(CapacityError::Overflow(_))
            ));
        }
    }
}

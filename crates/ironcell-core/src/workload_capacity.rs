// SPDX-License-Identifier: AGPL-3.0-only
//! Checked workload admission within a VM. These are logical requests
//! reserved against the VM's hard vCPU and memory allocations, not measured
//! guest CPU use. Every recorded workload retains its reservation until deletion.
use crate::types::{CellInfo, CellKind, ContainerInfo};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WorkloadCapacityError {
    #[error("invalid recorded workload reservation")]
    Invalid,
    #[error("workload reservation counter overflow")]
    Overflow,
    #[error(
        "cell reservation counters do not match recorded workloads; reconcile before new admission"
    )]
    Inconsistent,
    #[error("cell includes legacy workloads with unknown CPU reservations; cannot admit another workload")]
    UnknownCpu,
    #[error("cell reached its configured workload count limit")]
    CountLimit,
    #[error("cell lacks unreserved workload memory")]
    MemoryLimit,
    #[error("cell lacks unreserved workload vCPUs")]
    CpuLimit,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct WorkloadUsage {
    pub count: usize,
    pub memory_mib: u64,
    pub vcpus: u64,
    pub unknown_cpu: bool,
}

impl WorkloadUsage {
    pub fn from_records<'a>(
        records: impl IntoIterator<Item = &'a ContainerInfo>,
    ) -> Result<Self, WorkloadCapacityError> {
        let mut usage = Self::default();
        for record in records {
            if record.memory_mib == 0 || record.vcpus == Some(0) {
                return Err(WorkloadCapacityError::Invalid);
            }
            usage.count = usage
                .count
                .checked_add(1)
                .ok_or(WorkloadCapacityError::Overflow)?;
            usage.memory_mib = usage
                .memory_mib
                .checked_add(record.memory_mib)
                .ok_or(WorkloadCapacityError::Overflow)?;
            if let Some(vcpus) = record.vcpus {
                usage.vcpus = usage
                    .vcpus
                    .checked_add(u64::from(vcpus))
                    .ok_or(WorkloadCapacityError::Overflow)?;
            } else {
                usage.unknown_cpu = true;
            }
        }
        Ok(usage)
    }

    /// The persisted cached counters are used by placement and exposed in the
    /// API; refuse inconsistent state rather than accidentally undercount.
    pub fn admit_existing(
        self,
        cell: &CellInfo,
        memory_mib: u64,
        vcpus: u32,
        max_shared: usize,
    ) -> Result<Self, WorkloadCapacityError> {
        if self.count != cell.container_count || self.memory_mib != cell.reserved_memory_mib {
            return Err(WorkloadCapacityError::Inconsistent);
        }
        self.project(
            cell.kind,
            cell.memory_mib,
            cell.vcpus,
            memory_mib,
            vcpus,
            max_shared,
        )
    }

    pub fn admit_new(
        kind: CellKind,
        cell_memory_mib: u64,
        cell_vcpus: u32,
        memory_mib: u64,
        vcpus: u32,
        max_shared: usize,
    ) -> Result<Self, WorkloadCapacityError> {
        Self::default().project(
            kind,
            cell_memory_mib,
            cell_vcpus,
            memory_mib,
            vcpus,
            max_shared,
        )
    }

    fn project(
        self,
        kind: CellKind,
        cell_memory_mib: u64,
        cell_vcpus: u32,
        memory_mib: u64,
        vcpus: u32,
        max_shared: usize,
    ) -> Result<Self, WorkloadCapacityError> {
        if self.unknown_cpu {
            return Err(WorkloadCapacityError::UnknownCpu);
        }
        if memory_mib == 0 || vcpus == 0 {
            return Err(WorkloadCapacityError::Invalid);
        }
        let count = self
            .count
            .checked_add(1)
            .ok_or(WorkloadCapacityError::Overflow)?;
        let memory_mib = self
            .memory_mib
            .checked_add(memory_mib)
            .ok_or(WorkloadCapacityError::Overflow)?;
        let vcpus = self
            .vcpus
            .checked_add(u64::from(vcpus))
            .ok_or(WorkloadCapacityError::Overflow)?;
        let count_limit = if kind == CellKind::Isolated {
            1
        } else {
            max_shared
        };
        if count > count_limit {
            return Err(WorkloadCapacityError::CountLimit);
        }
        if memory_mib > cell_memory_mib {
            return Err(WorkloadCapacityError::MemoryLimit);
        }
        if vcpus > u64::from(cell_vcpus) {
            return Err(WorkloadCapacityError::CpuLimit);
        }
        Ok(Self {
            count,
            memory_mib,
            vcpus,
            unknown_cpu: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_cpu_memory_count_and_arithmetic_bounds() {
        let used = WorkloadUsage::admit_new(CellKind::Shared, 1024, 2, 512, 1, 2).unwrap();
        let full = used.project(CellKind::Shared, 1024, 2, 512, 1, 2).unwrap();
        assert_eq!(
            full,
            WorkloadUsage {
                count: 2,
                memory_mib: 1024,
                vcpus: 2,
                unknown_cpu: false
            }
        );
        assert_eq!(
            used.project(CellKind::Shared, 1024, 2, 512, 2, 2),
            Err(WorkloadCapacityError::CpuLimit)
        );
        assert_eq!(
            used.project(CellKind::Shared, 1024, 2, 513, 1, 2),
            Err(WorkloadCapacityError::MemoryLimit)
        );
        assert_eq!(
            used.project(CellKind::Shared, 1024, 2, 512, 1, 1),
            Err(WorkloadCapacityError::CountLimit)
        );
        assert_eq!(
            WorkloadUsage::admit_new(CellKind::Stack, 1024, 2, 128, 1, 0),
            Err(WorkloadCapacityError::CountLimit)
        );
        assert_eq!(
            used.project(CellKind::Isolated, 1024, 2, 128, 1, 10),
            Err(WorkloadCapacityError::CountLimit)
        );
        assert_eq!(
            WorkloadUsage {
                unknown_cpu: true,
                ..used
            }
            .project(CellKind::Shared, 1024, 2, 128, 1, 10),
            Err(WorkloadCapacityError::UnknownCpu)
        );
        assert_eq!(
            WorkloadUsage {
                vcpus: u64::MAX,
                ..used
            }
            .project(CellKind::Shared, 1024, 2, 128, 1, 10),
            Err(WorkloadCapacityError::Overflow)
        );
    }
}

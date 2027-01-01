// SPDX-License-Identifier: AGPL-3.0-only
//! Held test-only transactions over the real schema11 reader/writer.
//! No VM, packet, DNS, registry or guest call. Every external witness is a
//! synthetic projection; production must obtain it from independent
//! authentic current kernel/asset/guest observations under mutation lock.
use super::*;
use ironcell_client::numeric_echo::NumericEchoObjectId;
use std::path::{Path, PathBuf};

fn same<T: Serialize>(a: &T, b: &T) -> Result<bool> {
    Ok(serde_json::to_value(a)? == serde_json::to_value(b)?)
}
struct FreshFacts {
    absent_disk_and_snapshots: bool,
    source: SourcePin,
    session: String,
}
#[derive(Clone)]
struct BootFacts {
    source: SourcePin,
    ip: String,
    token: String,
    session: String,
    pid: u32,
    process: ProcessIdentity,
}
struct FreshPermit(Record);
struct FencePermit(Record);
struct OpenPermit {
    record: Record,
    boot: BootFacts,
}
struct AcquirePermit {
    record: Record,
    boot: BootFacts,
}
struct AcquiredPermit {
    record: Record,
    boot: BootFacts,
}
struct RevokedPermit {
    record: Record,
    boot: BootFacts,
}
struct RunPermit {
    record: Record,
    boot: BootFacts,
}

// Physical observation must bind the full sealed identity. Expiry or a
// successful command alone can never be promoted to VerifiedClosed.
#[derive(Clone)]
enum FenceState {
    VerifiedClosed {
        tls_empty: bool,
        dns_empty: bool,
    },
    VerifiedActive {
        lease: Box<LeaseBinding>,
        observed_boottime_ms: u64,
    },
    ExpiredOnly,
    Unknown,
}
#[derive(Clone)]
struct FenceFacts {
    physical: PhysicalBinding,
    session: String,
    generation: Option<String>,
    permanent_deny_verified: bool,
    tap_down: bool,
    readback_sha256: String,
    state: FenceState,
}
impl FenceFacts {
    fn binding(&self, r: &Record) -> Result<bool> {
        Ok(r.network
            .as_ref()
            .is_some_and(|n| same(n, &self.physical).unwrap_or(false))
            && self.session == r.session_sha256
            && self.generation.as_deref() == r.lease.as_ref().map(|l| l.generation_sha256.as_str())
            && self.permanent_deny_verified
            && hex(&self.readback_sha256, 64))
    }
    fn closed(&self, r: &Record) -> Result<bool> {
        Ok(self.binding(r)?
            && matches!(
                self.state,
                FenceState::VerifiedClosed {
                    tls_empty: true,
                    dns_empty: true
                }
            ))
    }
    fn active(&self, r: &Record) -> Result<bool> {
        let Some(expected) = &r.lease else {
            return Ok(false);
        };
        let FenceState::VerifiedActive {
            lease,
            observed_boottime_ms,
        } = &self.state
        else {
            return Ok(false);
        };
        Ok(self.binding(r)?
            && same(expected, lease.as_ref())?
            && *observed_boottime_ms >= expected.opening_boottime_ms
            && *observed_boottime_ms < expected.deadline_boottime_ms)
    }
}
// The exact ten-field current guest wire, plus an outer synthetic host
// session witness. An unknown/expired/lost receipt is not reconstructible.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheWire {
    name: String,
    profile: String,
    version: u32,
    manifest_digest: String,
    config_digest: String,
    cache_receipt_sha256: String,
    containers_empty: bool,
    volumes_empty: bool,
    image_mounts_empty: bool,
    sole_pinned_image: bool,
}
struct CacheFacts {
    wire: CacheWire,
    session: String,
}
impl CacheFacts {
    fn exact(&self, r: &Record) -> bool {
        let w = &self.wire;
        self.session == r.session_sha256
            && w.name == r.owner
            && w.profile == "http_echo_numeric_sealed_v1"
            && w.version == 1
            && w.manifest_digest == r.manifest_digest
            && w.config_digest == r.config_digest
            && hex(&w.cache_receipt_sha256, 64)
            && w.containers_empty
            && w.volumes_empty
            && w.image_mounts_empty
            && w.sole_pinned_image
    }
}
struct PreparedAcquire {
    owner: String,
    session: String,
    verified_empty: bool,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Status {
    Running,
    Stopped,
    Deleted,
}
struct Receipt {
    owner: String,
    object: NumericEchoObjectId,
    status: Status,
}
enum Inventory {
    Exact(Receipt),
    VerifiedEmpty,
    Unknown,
}
struct ResultFacts {
    primary: Receipt,
    proof: Option<Receipt>,
    inventory: Inventory,
    session: String,
}
fn matches_receipt(v: &Receipt, r: &Record, id: &str, status: Status) -> bool {
    v.owner == r.owner && v.object.as_str() == id && v.status == status
}
fn result_exact(e: &ResultFacts, r: &Record, id: &str, status: Status) -> bool {
    e.session == r.session_sha256
        && matches_receipt(&e.primary, r, id, status)
        && match status {
            Status::Running => {
                e.proof
                    .as_ref()
                    .is_some_and(|p| matches_receipt(p, r, id, status))
                    && matches!(&e.inventory,Inventory::Exact(i) if matches_receipt(i,r,id,status))
            }
            Status::Stopped => {
                e.proof.is_none()
                    && matches!(&e.inventory,Inventory::Exact(i) if matches_receipt(i,r,id,status))
            }
            Status::Deleted => e.proof.is_none() && matches!(e.inventory, Inventory::VerifiedEmpty),
        }
}

struct Transaction {
    path: PathBuf,
    state: PersistedState,
    unhealthy: bool,
    write_limit: usize,
}
impl Transaction {
    fn open(path: &Path) -> Result<Self> {
        let state = super::super::read_state(path)?;
        state.validate_startup_numeric_inert()?;
        Ok(Self {
            path: path.into(),
            state,
            unhealthy: false,
            write_limit: super::super::MAX_PERSISTED_STATE_BYTES,
        })
    }
    fn healthy(&self) -> Result<()> {
        ensure!(!self.unhealthy, "sealed persistence uncertain");
        Ok(())
    }
    fn copy(&self) -> Result<PersistedState> {
        self.healthy()?;
        Ok(serde_json::from_slice(&serde_json::to_vec(&self.state)?)?)
    }
    fn persist(&mut self, next: PersistedState) -> Result<()> {
        self.healthy()?;
        let result = (|| -> Result<()> {
            let disk = super::super::read_state(&self.path)?;
            ensure!(same(&disk, &self.state)?, "durable state changed");
            super::super::write_state_with_limit(&self.path, &next, self.write_limit)
        })();
        if result.is_err() {
            self.unhealthy = true;
        }
        result?;
        self.state = next;
        Ok(())
    }
    fn current(&self, key: &str) -> Result<&Record> {
        self.healthy()?;
        self.state
            .sealed_numeric_echo_ledger
            .as_ref()
            .and_then(|l| l.0.get(key))
            .ok_or_else(|| anyhow::anyhow!("unknown sealed owner"))
    }
    fn lease(&self, r: &Record) -> Result<()> {
        ensure!(same(self.current(&r.cell)?, r)?, "stale sealed transaction");
        Ok(())
    }
    fn set(next: &mut PersistedState, r: Record) {
        next.sealed_numeric_echo_ledger
            .as_mut()
            .unwrap()
            .0
            .insert(r.cell.clone(), r);
    }
    fn boot_facts(&self, r: &Record, b: &BootFacts) -> Result<()> {
        ensure!(
            same(&r.source, &b.source)?
                && r.target_ip == b.ip
                && r.session_sha256 == b.session
                && self.state.guest_tokens.get(&r.cell) == Some(&b.token),
            "sealed source, session, token or IP changed"
        );
        Ok(())
    }
    fn current_boot(&self, r: &Record, b: &BootFacts) -> Result<()> {
        self.boot_facts(r, b)?;
        let c = self
            .state
            .cells
            .get(&r.cell)
            .ok_or_else(|| anyhow::anyhow!("sealed cell absent"))?;
        ensure!(
            c.state == CellState::Running
                && c.pid == Some(b.pid)
                && c.process_identity.as_ref() == Some(&b.process),
            "sealed VMM identity changed"
        );
        Ok(())
    }
    // Actual typed reservation, no public input. The supplied synthetic
    // fixed candidate has no rows except cell/token/private record.
    fn reserve(&mut self, candidate: PersistedState, facts: FreshFacts) -> Result<FreshPermit> {
        self.healthy()?;
        let l = candidate
            .sealed_numeric_echo_ledger
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("candidate missing"))?;
        ensure!(l.0.len() == 1, "single sealed reservation required");
        let r = l.0.values().next().unwrap().clone();
        ensure!(
            matches!(r.state, Phase::Reserved {})
                && facts.absent_disk_and_snapshots
                && same(&r.source, &facts.source)?
                && facts.session == r.session_sha256,
            "fresh sealed artifact/storage/session unverified"
        );
        candidate.validate_schema_marker()?;
        validate(&candidate)?;
        let mut next = self.copy()?;
        ensure!(
            next.numeric_remap_ledger
                .as_ref()
                .is_none_or(super::super::numeric_ledger::Ledger::is_empty)
                && next
                    .sealed_numeric_echo_ledger
                    .as_ref()
                    .is_none_or(Ledger::is_empty),
            "prior numeric attempt exists"
        );
        ensure!(
            !next.cells.contains_key(&r.cell)
                && !next.guest_tokens.contains_key(&r.cell)
                && !next.containers.contains_key(&r.owner)
                && !next.pending_deployments.contains_key(&r.owner)
                && !next.spec_hashes.contains_key(&r.owner),
            "sealed owner/cell not fresh"
        );
        next.schema_version = 11;
        next.numeric_remap_ledger = Some(super::super::numeric_ledger::Ledger::default());
        next.sealed_numeric_echo_ledger = Some(l.clone());
        next.cells.insert(
            r.cell.clone(),
            candidate.cells.get(&r.cell).unwrap().clone(),
        );
        next.guest_tokens.insert(
            r.cell.clone(),
            candidate.guest_tokens.get(&r.cell).unwrap().clone(),
        );
        self.persist(next)?;
        Ok(FreshPermit(r))
    }
    // Fresh permit permits only verified storage clone and DOWN-TAP
    // construction in future code; this model records the closed fence
    // BEFORE authorizing any TAP UP or boot. No initial open lease.
    fn install_closed(
        &mut self,
        p: FreshPermit,
        physical: PhysicalBinding,
        witness: &FenceFacts,
    ) -> Result<FencePermit> {
        let mut r = p.0;
        self.lease(&r)?;
        ensure!(
            matches!(r.state, Phase::Reserved {}),
            "not fresh sealed reservation"
        );
        r.network = Some(physical);
        ensure!(
            witness.tap_down
                && witness.closed(&r)?
                && witness.readback_sha256 == r.network.as_ref().unwrap().installed_guard_sha256,
            "closed DOWN-TAP guard unverified"
        );
        r.state = Phase::ClosedFenceInstalled {};
        let mut next = self.copy()?;
        Self::set(&mut next, r.clone());
        self.persist(next)?;
        Ok(FencePermit(r))
    }
    // Burn the lease exactly once BEFORE an external open transaction.
    // Preflight preparation precedes opening; the same owner/client
    // session and closed guard must still be verified.
    fn begin_lease(
        &mut self,
        p: FencePermit,
        boot: BootFacts,
        lease: LeaseBinding,
        prepared: PreparedAcquire,
        closed: &FenceFacts,
    ) -> Result<OpenPermit> {
        let mut r = p.0;
        self.lease(&r)?;
        self.boot_facts(&r, &boot)?;
        ensure!(
            matches!(r.state, Phase::ClosedFenceInstalled {})
                && closed.closed(&r)?
                && !closed.tap_down
                && prepared.owner == r.owner
                && prepared.session == r.session_sha256
                && prepared.verified_empty
                && lease.vmm_pid == boot.pid
                && lease.vmm_identity == boot.process,
            "sealed acquisition preflight unverified"
        );
        let mut next = self.copy()?;
        let c = next.cells.get_mut(&r.cell).unwrap();
        c.state = CellState::Running;
        c.pid = Some(boot.pid);
        c.process_identity = Some(boot.process.clone());
        r.lease = Some(lease);
        r.state = Phase::LeaseOpening {};
        Self::set(&mut next, r.clone());
        next.pending_deployments.insert(
            r.owner.clone(),
            super::super::workload_admission::PendingDeployment {
                cell_name: r.cell.clone(),
                vmm_identity: Some(boot.process.clone()),
                port_intents: vec![],
                named_volumes: false,
                runtime_profile: None,
                publication_scope: None,
            },
        );
        self.persist(next)?;
        Ok(OpenPermit { record: r, boot })
    }
    fn acquiring(&mut self, p: OpenPermit, active: &FenceFacts) -> Result<AcquirePermit> {
        let mut r = p.record;
        self.lease(&r)?;
        self.current_boot(&r, &p.boot)?;
        ensure!(
            matches!(r.state, Phase::LeaseOpening {}) && active.active(&r)? && !active.tap_down,
            "sealed active lease unverified"
        );
        r.state = Phase::Acquiring {};
        let mut next = self.copy()?;
        Self::set(&mut next, r.clone());
        self.persist(next)?;
        Ok(AcquirePermit {
            record: r,
            boot: p.boot,
        })
    }
    fn acquired(&mut self, p: AcquirePermit, cache: &CacheFacts) -> Result<AcquiredPermit> {
        let mut r = p.record;
        self.lease(&r)?;
        self.current_boot(&r, &p.boot)?;
        ensure!(
            matches!(r.state, Phase::Acquiring {}) && cache.exact(&r),
            "sealed acquire receipt lost or invalid"
        );
        r.state = Phase::Acquired {
            cache: Cache {
                cache_receipt_sha256: cache.wire.cache_receipt_sha256.clone(),
            },
        };
        let mut next = self.copy()?;
        Self::set(&mut next, r.clone());
        self.persist(next)?;
        Ok(AcquiredPermit {
            record: r,
            boot: p.boot,
        })
    }
    // Explicit uncertain close keeps all identity and cache knowledge;
    // it neither recovers a lost receipt nor creates a new run permit.
    fn record_revocation_uncertain(&mut self, key: &str) -> Result<()> {
        let mut r = self.current(key)?.clone();
        ensure!(
            matches!(
                r.state,
                Phase::LeaseOpening {} | Phase::Acquiring {} | Phase::Acquired { .. }
            ),
            "no attempted lease"
        );
        let cache = r.state.cache().cloned();
        r.state = Phase::LeaseRevocationUncertain { cache };
        let mut next = self.copy()?;
        Self::set(&mut next, r);
        self.persist(next)
    }
    fn revoked(&mut self, p: AcquiredPermit, closed: &FenceFacts) -> Result<RevokedPermit> {
        let mut r = p.record;
        self.lease(&r)?;
        self.current_boot(&r, &p.boot)?;
        let Phase::Acquired { cache } = r.state.clone() else {
            anyhow::bail!("no acquired receipt")
        };
        if !closed.closed(&r)? || closed.tap_down {
            self.record_revocation_uncertain(&r.cell)?;
            anyhow::bail!("sealed revoke not verified");
        }
        r.state = Phase::LeaseRevokedVerified {
            revoked: Revoked {
                cache,
                closed_readback_sha256: closed.readback_sha256.clone(),
            },
        };
        let mut next = self.copy()?;
        Self::set(&mut next, r.clone());
        self.persist(next)?;
        Ok(RevokedPermit {
            record: r,
            boot: p.boot,
        })
    }
    // Follows verified durable revoke, then an independent GET cache
    // proof. The nonserial permit is not recoverable from a stored hash.
    // Recheck current closed guard immediately before persisting RunPosted.
    fn begin_run(
        &mut self,
        p: RevokedPermit,
        proof: &CacheFacts,
        closed: &FenceFacts,
    ) -> Result<RunPermit> {
        let mut r = p.record;
        self.lease(&r)?;
        self.current_boot(&r, &p.boot)?;
        let Phase::LeaseRevokedVerified { revoked } = r.state.clone() else {
            anyhow::bail!("sealed lease not revoked")
        };
        ensure!(
            closed.closed(&r)?
                && !closed.tap_down
                && proof.exact(&r)
                && proof.wire.cache_receipt_sha256 == revoked.cache.cache_receipt_sha256,
            "sealed post-revoke cache proof absent or changed"
        );
        r.state = Phase::RunPosted { revoked };
        let mut next = self.copy()?;
        Self::set(&mut next, r.clone());
        self.persist(next)?;
        Ok(RunPermit {
            record: r,
            boot: p.boot,
        })
    }
    fn registered(
        &mut self,
        p: RunPermit,
        result: &ResultFacts,
        closed: &FenceFacts,
    ) -> Result<()> {
        let mut r = p.record;
        self.lease(&r)?;
        self.current_boot(&r, &p.boot)?;
        let Phase::RunPosted { revoked } = r.state.clone() else {
            anyhow::bail!("sealed run not posted")
        };
        let id = result.primary.object.as_str();
        ensure!(
            closed.closed(&r)? && !closed.tap_down && result_exact(result, &r, id, Status::Running),
            "sealed run result not independently confirmed"
        );
        r.state = Phase::Registered {
            object: Object {
                revoked,
                stable_object_sha256: id.into(),
            },
        };
        let mut next = self.copy()?;
        Self::set(&mut next, r.clone());
        next.pending_deployments.remove(&r.owner);
        let req: DeployContainerRequest = serde_json::from_value(
            serde_json::json!({"name":r.owner,"image":r.image,"placement":"isolated","sensitive":true,"memory_mib":128,"vcpus":1}),
        )?;
        let placement = ironcell_core::placement::decide_placement(
            &req,
            &[],
            &ironcell_core::Config::default().placement,
        );
        next.containers.insert(
            r.owner.clone(),
            ironcell_core::ContainerInfo {
                publication_scope: None,
                colocation_verified: false,
                runtime_profile: None,
                name: r.owner.clone(),
                image: r.image.clone(),
                cell_name: r.cell.clone(),
                state: "running".into(),
                ports: vec![],
                volumes: vec![],
                stack: None,
                memory_mib: 128,
                vcpus: Some(1),
                placement,
                created_at: chrono::Utc::now(),
                last_error: None,
            },
        );
        next.spec_hashes
            .insert(r.owner.clone(), r.descriptor_sha256.clone());
        let c = next.cells.get_mut(&r.cell).unwrap();
        c.container_count = 1;
        c.reserved_memory_mib = 128;
        self.persist(next)
    }
}

#[derive(Clone, Copy)]
enum Action {
    Start,
    Stop,
    Delete,
}
struct ActionPermit {
    record: Record,
    boot: BootFacts,
    action: Action,
}
impl Transaction {
    fn begin_action(
        &mut self,
        key: &str,
        action: Action,
        boot: BootFacts,
        inventory: &Receipt,
        closed: &FenceFacts,
    ) -> Result<ActionPermit> {
        let mut r = self.current(key)?.clone();
        self.current_boot(&r, &boot)?;
        let Phase::Registered { object } = r.state.clone() else {
            anyhow::bail!("sealed object not registered")
        };
        let input = match action {
            Action::Stop => Status::Running,
            _ => Status::Stopped,
        };
        ensure!(
            closed.closed(&r)?
                && !closed.tap_down
                && matches_receipt(inventory, &r, &object.stable_object_sha256, input)
                && self.state.containers.get(&r.owner).is_some_and(|c| c.state
                    == if input == Status::Running {
                        "running"
                    } else {
                        "stopped"
                    }),
            "sealed action not verified closed"
        );
        r.state = match action {
            Action::Start => Phase::Starting { object },
            Action::Stop => Phase::Stopping { object },
            Action::Delete => Phase::Retiring { object },
        };
        let mut next = self.copy()?;
        Self::set(&mut next, r.clone());
        next.containers.get_mut(&r.owner).unwrap().state = "unknown".into();
        self.persist(next)?;
        Ok(ActionPermit {
            record: r,
            boot,
            action,
        })
    }
    fn finish_action(
        &mut self,
        p: ActionPermit,
        result: &ResultFacts,
        closed: &FenceFacts,
    ) -> Result<()> {
        let mut r = p.record;
        self.lease(&r)?;
        self.current_boot(&r, &p.boot)?;
        ensure!(
            matches!(
                (p.action, &r.state),
                (Action::Start, Phase::Starting { .. })
                    | (Action::Stop, Phase::Stopping { .. })
                    | (Action::Delete, Phase::Retiring { .. })
            ),
            "stale sealed action"
        );
        let object = r.state.object().unwrap().clone();
        let wanted = match p.action {
            Action::Start => Status::Running,
            Action::Stop => Status::Stopped,
            Action::Delete => Status::Deleted,
        };
        ensure!(
            closed.closed(&r)?
                && !closed.tap_down
                && result_exact(result, &r, &object.stable_object_sha256, wanted),
            "sealed action result not confirmed"
        );
        let mut next = self.copy()?;
        if wanted == Status::Deleted {
            r.state = Phase::Retired { object };
            next.containers.remove(&r.owner);
            next.spec_hashes.remove(&r.owner);
            let c = next.cells.get_mut(&r.cell).unwrap();
            c.container_count = 0;
            c.reserved_memory_mib = 0;
        } else {
            r.state = Phase::Registered { object };
            next.containers.get_mut(&r.owner).unwrap().state = if wanted == Status::Running {
                "running".into()
            } else {
                "stopped".into()
            };
        }
        Self::set(&mut next, r);
        self.persist(next)
    }
}

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!("ironcell-sealed-txn-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> PathBuf {
        self.0.join("state.json")
    }
    fn txn(&self) -> Transaction {
        super::super::write_state(&self.path(), &PersistedState::default()).unwrap();
        Transaction::open(&self.path()).unwrap()
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn candidate() -> PersistedState {
    super::reserved_fixture()
}
fn record() -> Record {
    super::fixture(Phase::LeaseOpening {})
        .sealed_numeric_echo_ledger
        .unwrap()
        .0
        .into_values()
        .next()
        .unwrap()
}
fn key() -> String {
    record().cell
}
fn facts() -> FreshFacts {
    let r = record();
    FreshFacts {
        absent_disk_and_snapshots: true,
        source: r.source,
        session: r.session_sha256,
    }
}
fn boot() -> BootFacts {
    let s = super::fixture(Phase::LeaseOpening {});
    let r = s
        .sealed_numeric_echo_ledger
        .unwrap()
        .0
        .into_values()
        .next()
        .unwrap();
    let l = r.lease.unwrap();
    BootFacts {
        source: r.source,
        ip: r.target_ip,
        token: s.guest_tokens[&r.cell].clone(),
        session: r.session_sha256,
        pid: l.vmm_pid,
        process: l.vmm_identity,
    }
}
fn closed(opened: bool, down: bool) -> FenceFacts {
    let r = record();
    let physical = r.network.unwrap();
    FenceFacts {
        readback_sha256: physical.installed_guard_sha256.clone(),
        physical,
        session: r.session_sha256,
        generation: opened.then(|| r.lease.unwrap().generation_sha256),
        permanent_deny_verified: true,
        tap_down: down,
        state: FenceState::VerifiedClosed {
            tls_empty: true,
            dns_empty: true,
        },
    }
}
fn active() -> FenceFacts {
    let mut f = closed(true, false);
    let lease = record().lease.unwrap();
    f.state = FenceState::VerifiedActive {
        observed_boottime_ms: lease.opening_boottime_ms + 1,
        lease: Box::new(lease),
    };
    f
}
fn cache() -> CacheFacts {
    let r = record();
    let wire=serde_json::from_value(serde_json::json!({"name":r.owner,"profile":"http_echo_numeric_sealed_v1","version":1,
        "manifest_digest":r.manifest_digest,"config_digest":r.config_digest,"cache_receipt_sha256":"a".repeat(64),
        "containers_empty":true,"volumes_empty":true,"image_mounts_empty":true,"sole_pinned_image":true})).unwrap();
    CacheFacts {
        wire,
        session: r.session_sha256,
    }
}
fn prepared() -> PreparedAcquire {
    let r = record();
    PreparedAcquire {
        owner: r.owner,
        session: r.session_sha256,
        verified_empty: true,
    }
}
fn receipt(id: &str, status: Status) -> Receipt {
    Receipt {
        owner: record().owner,
        object: NumericEchoObjectId::parse(id).unwrap(),
        status,
    }
}
fn result(id: &str, status: Status) -> ResultFacts {
    ResultFacts {
        primary: receipt(id, status),
        proof: (status == Status::Running).then(|| receipt(id, status)),
        inventory: if status == Status::Deleted {
            Inventory::VerifiedEmpty
        } else {
            Inventory::Exact(receipt(id, status))
        },
        session: record().session_sha256,
    }
}
fn phase(tx: &Transaction) -> &Phase {
    &tx.current(&key()).unwrap().state
}
fn opening(tx: &mut Transaction) -> OpenPermit {
    let f = tx.reserve(candidate(), facts()).unwrap();
    let fence = tx
        .install_closed(f, record().network.unwrap(), &closed(false, true))
        .unwrap();
    tx.begin_lease(
        fence,
        boot(),
        record().lease.unwrap(),
        prepared(),
        &closed(false, false),
    )
    .unwrap()
}
fn acquired(tx: &mut Transaction) -> AcquiredPermit {
    let p = opening(tx);
    let p = tx.acquiring(p, &active()).unwrap();
    tx.acquired(p, &cache()).unwrap()
}
fn posted(tx: &mut Transaction) -> RunPermit {
    let p = acquired(tx);
    let p = tx.revoked(p, &closed(true, false)).unwrap();
    tx.begin_run(p, &cache(), &closed(true, false)).unwrap()
}
fn sealed_registered(tx: &mut Transaction, id: &str) {
    let p = posted(tx);
    tx.registered(p, &result(id, Status::Running), &closed(true, false))
        .unwrap();
}
fn disk_phase(s: &Scratch) -> Phase {
    super::super::read_state(&s.path())
        .unwrap()
        .sealed_numeric_echo_ledger
        .unwrap()
        .0
        .into_values()
        .next()
        .unwrap()
        .state
}

#[test]
fn actual_durable_path_fence_before_up_lease_burn_revoke_cache_run_and_retire() {
    let scratch = Scratch::new();
    let mut tx = scratch.txn();
    let id = "b".repeat(64);
    let f = tx.reserve(candidate(), facts()).unwrap();
    assert!(matches!(disk_phase(&scratch), Phase::Reserved {}));
    assert!(Transaction::open(&scratch.path()).is_err());
    let f = tx
        .install_closed(f, record().network.unwrap(), &closed(false, true))
        .unwrap();
    assert!(matches!(
        disk_phase(&scratch),
        Phase::ClosedFenceInstalled {}
    ));
    let p = tx
        .begin_lease(
            f,
            boot(),
            record().lease.unwrap(),
            prepared(),
            &closed(false, false),
        )
        .unwrap();
    assert!(matches!(disk_phase(&scratch), Phase::LeaseOpening {}));
    let p = tx.acquiring(p, &active()).unwrap();
    assert!(matches!(disk_phase(&scratch), Phase::Acquiring {}));
    let p = tx.acquired(p, &cache()).unwrap();
    assert!(matches!(disk_phase(&scratch), Phase::Acquired { .. }));
    let p = tx.revoked(p, &closed(true, false)).unwrap();
    assert!(matches!(
        disk_phase(&scratch),
        Phase::LeaseRevokedVerified { .. }
    ));
    let p = tx.begin_run(p, &cache(), &closed(true, false)).unwrap();
    assert!(matches!(disk_phase(&scratch), Phase::RunPosted { .. }));
    tx.registered(p, &result(&id, Status::Running), &closed(true, false))
        .unwrap();
    assert!(matches!(disk_phase(&scratch), Phase::Registered { .. }));
    let p = tx
        .begin_action(
            &key(),
            Action::Stop,
            boot(),
            &receipt(&id, Status::Running),
            &closed(true, false),
        )
        .unwrap();
    assert!(matches!(disk_phase(&scratch), Phase::Stopping { .. }));
    tx.finish_action(p, &result(&id, Status::Stopped), &closed(true, false))
        .unwrap();
    let p = tx
        .begin_action(
            &key(),
            Action::Start,
            boot(),
            &receipt(&id, Status::Stopped),
            &closed(true, false),
        )
        .unwrap();
    assert!(matches!(disk_phase(&scratch), Phase::Starting { .. }));
    tx.finish_action(p, &result(&id, Status::Running), &closed(true, false))
        .unwrap();
    let p = tx
        .begin_action(
            &key(),
            Action::Stop,
            boot(),
            &receipt(&id, Status::Running),
            &closed(true, false),
        )
        .unwrap();
    tx.finish_action(p, &result(&id, Status::Stopped), &closed(true, false))
        .unwrap();
    let p = tx
        .begin_action(
            &key(),
            Action::Delete,
            boot(),
            &receipt(&id, Status::Stopped),
            &closed(true, false),
        )
        .unwrap();
    assert!(matches!(disk_phase(&scratch), Phase::Retiring { .. }));
    tx.finish_action(p, &result(&id, Status::Deleted), &closed(true, false))
        .unwrap();
    assert!(matches!(disk_phase(&scratch), Phase::Retired { .. }));
    assert_eq!(phase(&tx).object().unwrap().stable_object_sha256, id);
    assert!(
        tx.state.containers.is_empty()
            && tx.state.pending_deployments.is_empty()
            && tx.state.port_forwards.is_empty()
    );
    assert!(tx.state.desired_cells.is_empty() && tx.state.desired_containers.is_empty());
    assert!(tx.reserve(candidate(), facts()).is_err());
    assert!(Transaction::open(&scratch.path()).is_err());
}
#[test]
fn failed_first_reservation_and_lease_burn_write_never_return_permits() {
    let s = Scratch::new();
    let mut tx = s.txn();
    let initial = std::fs::read(s.path()).unwrap();
    tx.write_limit = 0;
    assert!(tx.reserve(candidate(), facts()).is_err());
    assert!(tx.unhealthy);
    tx.write_limit = usize::MAX;
    assert!(tx.reserve(candidate(), facts()).is_err());
    assert_eq!(std::fs::read(s.path()).unwrap(), initial);
    assert_eq!(
        Transaction::open(&s.path()).unwrap().state.schema_version,
        1
    );
    let s = Scratch::new();
    let mut tx = s.txn();
    let p = tx.reserve(candidate(), facts()).unwrap();
    let p = tx
        .install_closed(p, record().network.unwrap(), &closed(false, true))
        .unwrap();
    let before = std::fs::read(s.path()).unwrap();
    tx.write_limit = 0;
    assert!(
        tx.begin_lease(
            p,
            boot(),
            record().lease.unwrap(),
            prepared(),
            &closed(false, false)
        )
        .is_err()
    );
    assert!(tx.unhealthy);
    assert_eq!(std::fs::read(s.path()).unwrap(), before);
    assert!(matches!(disk_phase(&s), Phase::ClosedFenceInstalled {}));
    assert!(Transaction::open(&s.path()).is_err());
}
#[test]
fn no_open_without_exact_down_guard_or_session_and_active_readback() {
    let s = Scratch::new();
    let mut tx = s.txn();
    let p = tx.reserve(candidate(), facts()).unwrap();
    let mut bad = closed(false, true);
    bad.tap_down = false;
    assert!(
        tx.install_closed(p, record().network.unwrap(), &bad)
            .is_err()
    );
    assert!(matches!(phase(&tx), Phase::Reserved {}));
    let s = Scratch::new();
    let mut tx = s.txn();
    let p = opening(&mut tx);
    let mut bad = active();
    bad.physical.tap_index += 1;
    assert!(tx.acquiring(p, &bad).is_err());
    assert!(matches!(phase(&tx), Phase::LeaseOpening {}));
    tx.record_revocation_uncertain(&key()).unwrap();
    assert!(matches!(
        phase(&tx),
        Phase::LeaseRevocationUncertain { cache: None }
    ));
    assert!(tx.reserve(candidate(), facts()).is_err());
    let s = Scratch::new();
    let mut tx = s.txn();
    let p = opening(&mut tx);
    let mut bad = active();
    if let FenceState::VerifiedActive {
        lease,
        observed_boottime_ms,
    } = &mut bad.state
    {
        *observed_boottime_ms = lease.deadline_boottime_ms;
    }
    assert!(tx.acquiring(p, &bad).is_err());
    assert!(Transaction::open(&s.path()).is_err());
}
#[test]
fn lost_acquire_receipt_or_revoke_expiry_never_grants_run() {
    let s = Scratch::new();
    let mut tx = s.txn();
    let p = opening(&mut tx);
    let p = tx.acquiring(p, &active()).unwrap();
    drop(p);
    assert!(matches!(disk_phase(&s), Phase::Acquiring {}));
    assert!(Transaction::open(&s.path()).is_err());
    tx.record_revocation_uncertain(&key()).unwrap();
    assert!(matches!(
        phase(&tx),
        Phase::LeaseRevocationUncertain { cache: None }
    ));
    let s = Scratch::new();
    let mut tx = s.txn();
    let p = acquired(&mut tx);
    let mut expired = closed(true, false);
    expired.state = FenceState::ExpiredOnly;
    assert!(tx.revoked(p, &expired).is_err());
    assert!(matches!(
        phase(&tx),
        Phase::LeaseRevocationUncertain { cache: Some(_) }
    ));
    assert!(Transaction::open(&s.path()).is_err());
    let s = Scratch::new();
    let mut tx = s.txn();
    let p = acquired(&mut tx);
    let mut unknown = closed(true, false);
    unknown.state = FenceState::Unknown;
    assert!(tx.revoked(p, &unknown).is_err());
    assert!(matches!(phase(&tx), Phase::LeaseRevocationUncertain { .. }));
}
#[test]
fn only_same_session_cache_after_verified_revoke_and_closed_runposted() {
    let s = Scratch::new();
    let mut tx = s.txn();
    let p = acquired(&mut tx);
    let p = tx.revoked(p, &closed(true, false)).unwrap();
    let mut wrong = cache();
    wrong.session = "d".repeat(64);
    assert!(tx.begin_run(p, &wrong, &closed(true, false)).is_err());
    assert!(matches!(phase(&tx), Phase::LeaseRevokedVerified { .. }));
    assert!(Transaction::open(&s.path()).is_err());
    let s = Scratch::new();
    let mut tx = s.txn();
    let p = acquired(&mut tx);
    let p = tx.revoked(p, &closed(true, false)).unwrap();
    let mut wrong = cache();
    wrong.wire.cache_receipt_sha256 = "b".repeat(64);
    assert!(tx.begin_run(p, &wrong, &closed(true, false)).is_err());
    assert!(matches!(phase(&tx), Phase::LeaseRevokedVerified { .. }));
    let s = Scratch::new();
    let mut tx = s.txn();
    let p = acquired(&mut tx);
    let p = tx.revoked(p, &closed(true, false)).unwrap();
    let before = std::fs::read(s.path()).unwrap();
    tx.write_limit = 0;
    assert!(tx.begin_run(p, &cache(), &closed(true, false)).is_err());
    assert!(tx.unhealthy);
    assert_eq!(std::fs::read(s.path()).unwrap(), before);
}
#[test]
fn run_final_failure_or_cancel_no_replay_and_unknown_delete_not_absent() {
    let id = "b".repeat(64);
    let s = Scratch::new();
    let mut tx = s.txn();
    let p = posted(&mut tx);
    let mut bad = result(&id, Status::Running);
    bad.proof = Some(receipt(&"c".repeat(64), Status::Running));
    assert!(tx.registered(p, &bad, &closed(true, false)).is_err());
    assert!(matches!(phase(&tx), Phase::RunPosted { .. }));
    assert!(Transaction::open(&s.path()).is_err());
    let s = Scratch::new();
    let mut tx = s.txn();
    let p = posted(&mut tx);
    let before = std::fs::read(s.path()).unwrap();
    tx.write_limit = 0;
    assert!(
        tx.registered(p, &result(&id, Status::Running), &closed(true, false))
            .is_err()
    );
    assert!(tx.unhealthy);
    assert_eq!(std::fs::read(s.path()).unwrap(), before);
    assert!(Transaction::open(&s.path()).is_err());
    let s = Scratch::new();
    let mut tx = s.txn();
    let p = posted(&mut tx);
    drop(p);
    assert!(matches!(disk_phase(&s), Phase::RunPosted { .. }));
    assert!(Transaction::open(&s.path()).is_err());
    let s = Scratch::new();
    let mut tx = s.txn();
    sealed_registered(&mut tx, &id);
    assert!(
        tx.begin_action(
            &key(),
            Action::Stop,
            boot(),
            &receipt(&id, Status::Running),
            &active()
        )
        .is_err()
    );
    let p = tx
        .begin_action(
            &key(),
            Action::Stop,
            boot(),
            &receipt(&id, Status::Running),
            &closed(true, false),
        )
        .unwrap();
    tx.finish_action(p, &result(&id, Status::Stopped), &closed(true, false))
        .unwrap();
    let p = tx
        .begin_action(
            &key(),
            Action::Delete,
            boot(),
            &receipt(&id, Status::Stopped),
            &closed(true, false),
        )
        .unwrap();
    let mut unknown = result(&id, Status::Deleted);
    unknown.inventory = Inventory::Unknown;
    assert!(tx.finish_action(p, &unknown, &closed(true, false)).is_err());
    assert!(matches!(phase(&tx), Phase::Retiring { .. }));
    assert!(Transaction::open(&s.path()).is_err());
}

#[test]
fn failed_verified_revoke_save_or_foreign_cache_cannot_recover_permissions() {
    let s = Scratch::new();
    let mut tx = s.txn();
    let p = acquired(&mut tx);
    let before = std::fs::read(s.path()).unwrap();
    tx.write_limit = 0;
    assert!(tx.revoked(p, &closed(true, false)).is_err());
    assert!(tx.unhealthy);
    assert_eq!(std::fs::read(s.path()).unwrap(), before);
    assert!(matches!(disk_phase(&s), Phase::Acquired { .. }));
    assert!(Transaction::open(&s.path()).is_err());
    let s = Scratch::new();
    let mut tx = s.txn();
    let p = opening(&mut tx);
    let p = tx.acquiring(p, &active()).unwrap();
    let mut wrong = cache();
    wrong.wire.sole_pinned_image = false;
    assert!(tx.acquired(p, &wrong).is_err());
    assert!(matches!(phase(&tx), Phase::Acquiring {}));
    tx.record_revocation_uncertain(&key()).unwrap();
    assert!(matches!(
        phase(&tx),
        Phase::LeaseRevocationUncertain { cache: None }
    ));
    assert!(Transaction::open(&s.path()).is_err());
}
#[test]
fn prospectively_mislabeled_existing_port_denies_first_reservation() {
    let s = Scratch::new();
    let path = s.path();
    let mut old = PersistedState::default();
    old.port_forwards.push(ironcell_core::PortForwardRule {
        host_port: 20000,
        container_port: 80,
        protocol: "tcp".into(),
        cell_name: "unrelated".into(),
        container_name: "unrelated".into(),
        target_ip: record().target_ip,
        active: false,
    });
    super::super::write_state(&path, &old).unwrap();
    let before = std::fs::read(&path).unwrap();
    let mut tx = Transaction::open(&path).unwrap();
    assert!(tx.reserve(candidate(), facts()).is_err());
    assert!(tx.unhealthy);
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

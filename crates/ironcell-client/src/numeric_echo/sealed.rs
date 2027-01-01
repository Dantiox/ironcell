// SPDX-License-Identifier: AGPL-3.0-only
//! Separate sealed numeric Echo transport. The host, not this client, owns
//! the exact VMM/bundle/owner, durable state and verified kernel lease fence.
//! Neither a cache receipt nor a client permit is evidence of firewall state.
use super::*;
use std::{
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

const SEALED_VARIANT: &str = "disjoint_numeric_echo_sealed_v1";
const SEALED_PROFILE: &str = "http_echo_numeric_sealed_v1";
const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(110);
const RUN_TIMEOUT: Duration = Duration::from_secs(125);
const DURABLE_FENCE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedHealth {
    status: String,
    agent: String,
    guest_variant: String,
    numeric_echo_sealed_profile: u64,
}
impl SealedHealth {
    fn valid(&self) -> bool {
        self.status == "ok"
            && self.agent == "ironcell-guestd"
            && self.guest_variant == SEALED_VARIANT
            && self.numeric_echo_sealed_profile == 1
    }
}
#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct CacheReceipt {
    name: String,
    profile: String,
    version: u64,
    manifest_digest: String,
    config_digest: String,
    cache_receipt_sha256: String,
    containers_empty: bool,
    volumes_empty: bool,
    image_mounts_empty: bool,
    sole_pinned_image: bool,
}
fn valid_cache_hash(value: &str) -> bool {
    value.len() == 64
        && value.bytes().any(|b| b != b'0')
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
impl CacheReceipt {
    fn valid(&self, name: &str) -> bool {
        self.name == name
            && self.profile == SEALED_PROFILE
            && self.version == 1
            && self.manifest_digest == MANIFEST
            && self.config_digest == CONFIG
            && valid_cache_hash(&self.cache_receipt_sha256)
            && self.containers_empty
            && self.volumes_empty
            && self.image_mounts_empty
            && self.sole_pinned_image
    }
}
/// Same-client preflight permit. Mint before opening the independently timed
/// lease, and consume only once after host has durably fenced AcquirePosted.
pub struct SealedAcquirePermit {
    name: String,
    session: Arc<()>,
}
impl SealedAcquirePermit {
    pub fn name(&self) -> &str {
        &self.name
    }
}
/// Nonclone, nonserializable acquisition minted only after exact successful
/// acquire response. A lost response cannot be reconstructed by this API.
pub struct SealedAcquisition {
    receipt: CacheReceipt,
    session: Arc<()>,
}
impl SealedAcquisition {
    pub fn name(&self) -> &str {
        &self.receipt.name
    }
    pub fn cache_receipt_sha256(&self) -> &str {
        &self.receipt.cache_receipt_sha256
    }
}
/// Nonclone transport permit, minted solely by consuming a successful
/// same-instance acquisition and exact cache proof. NOT kernel lease evidence.
pub struct SealedRunPermit {
    acquired: SealedAcquisition,
}
/// Read-only context delivered to the host's mandatory durable RunPosted
/// callback. It is not a permission assertion or externally constructible
/// token. Host must compare its durable phase, receipt, VMM and revocation.
pub struct SealedRunContext {
    owner: String,
    cache_receipt_sha256: String,
}
impl SealedRunContext {
    pub fn name(&self) -> &str {
        &self.owner
    }
    pub fn cache_receipt_sha256(&self) -> &str {
        &self.cache_receipt_sha256
    }
}
#[derive(Serialize)]
struct Run<'a> {
    cache_receipt_sha256: &'a str,
}

/// Fixed protocol and peer port only. Each public operation has bounded
/// serial network wait: health 5s, inventory/proof/preflight 70s before
/// opening lease, acquire 115s while lease open (independent max120s, no
/// renewal), cache proof 70s, run 270s incl 10s async fence callback, start 265s,
/// stop/delete 200s, quiesce 205s. A blocked synchronous callback/fsync cannot
/// be interrupted by Tokio; cancellation/failure always means uncertainty.
pub struct SealedNumericEchoClient {
    transport: NumericEchoClient,
    session: Arc<()>,
    acquire_attempted: AtomicBool,
}
impl SealedNumericEchoClient {
    pub fn new(peer: SocketAddrV4, token: String) -> Result<Self> {
        Ok(Self::from_transport(NumericEchoClient::new(peer, token)?))
    }
    fn from_transport(transport: NumericEchoClient) -> Self {
        Self {
            transport,
            session: Arc::new(()),
            acquire_attempted: AtomicBool::new(false),
        }
    }
    fn name(name: &str) -> Result<()> {
        NumericEchoClient::validate_name(name)?;
        ensure!(name != "acquire", "reserved sealed numeric Echo owner");
        Ok(())
    }
    pub async fn health(&self) -> Result<()> {
        let health: SealedHealth = self
            .transport
            .request("GET", "/guest/v1/health", b"", HEALTH_TIMEOUT)
            .await?;
        ensure!(health.valid(), "unsupported sealed numeric Echo guest");
        Ok(())
    }
    pub async fn inventory(
        &self,
        expected: Option<(&str, &NumericEchoObjectId)>,
    ) -> Result<Option<NumericEchoInventory>> {
        if let Some((name, _)) = expected {
            Self::name(name)?;
        }
        self.health().await?;
        self.transport.inventory_inner(expected).await
    }
    /// Before host opens the independently timed lease. A local attempt is
    /// consumed even if preflight fails; the host owns permanent fencing.
    pub async fn prepare_acquire(&self, name: &str) -> Result<SealedAcquirePermit> {
        Self::name(name)?;
        ensure!(
            !self.acquire_attempted.swap(true, Ordering::AcqRel),
            "sealed acquisition already attempted"
        );
        self.inventory(None).await?;
        Ok(SealedAcquirePermit {
            name: name.into(),
            session: self.session.clone(),
        })
    }
    /// Called only after host durably fenced AcquirePosted and independently
    /// opened the single acquisition lease. Health and one POST consume at
    /// most 115s, preserving the independent 120s lease expiry.
    pub async fn acquire(&self, permit: SealedAcquirePermit) -> Result<SealedAcquisition> {
        ensure!(
            Arc::ptr_eq(&self.session, &permit.session),
            "sealed preflight belongs to another client"
        );
        Self::name(permit.name())?;
        self.health().await?;
        let body = serde_json::to_vec(&Admit {
            name: permit.name(),
        })?;
        let receipt: CacheReceipt = self
            .transport
            .request("POST", &format!("{BASE}/acquire"), &body, ACQUIRE_TIMEOUT)
            .await?;
        ensure!(
            receipt.valid(permit.name()),
            "sealed acquisition receipt mismatch"
        );
        Ok(SealedAcquisition {
            receipt,
            session: self.session.clone(),
        })
    }
    /// Host must independently revoke and verify the actual kernel lease
    /// first. This operation only validates guest cache, not network state.
    /// No public read-by-hash API: a lost acquire response cannot be recovered
    /// into a permit.
    pub async fn cache_proof_after_revocation(
        &self,
        acquired: SealedAcquisition,
    ) -> Result<SealedRunPermit> {
        ensure!(
            Arc::ptr_eq(&self.session, &acquired.session),
            "sealed acquisition belongs to another client"
        );
        Self::name(acquired.name())?;
        self.health().await?;
        let receipt: CacheReceipt = self
            .transport
            .request(
                "GET",
                &format!("{BASE}/{}/cache-proof", acquired.name()),
                b"",
                OP_TIMEOUT,
            )
            .await?;
        ensure!(
            receipt.valid(acquired.name()) && receipt == acquired.receipt,
            "sealed post-revocation cache receipt mismatch"
        );
        Ok(SealedRunPermit { acquired })
    }
    /// Consumes the same-instance permit exactly once. The mandatory callback
    /// must verify the host's durable revoked/readback state and exact
    /// VMM/owner/receipt, and fsync RunPosted before returning OK. No boolean
    /// supplied to the guest claims revocation. A caller supplying a trivial
    /// callback would violate the API contract; there is no active caller yet.
    pub async fn run<F, Fut>(
        &self,
        permit: SealedRunPermit,
        authorize_and_fence: F,
    ) -> Result<NumericEchoProof>
    where
        F: FnOnce(SealedRunContext) -> Fut,
        Fut: Future<Output = Result<()>>,
    {
        let acquired = permit.acquired;
        ensure!(
            Arc::ptr_eq(&self.session, &acquired.session),
            "sealed permit belongs to another client"
        );
        Self::name(acquired.name())?;
        self.health().await?;
        let context = SealedRunContext {
            owner: acquired.name().into(),
            cache_receipt_sha256: acquired.cache_receipt_sha256().into(),
        };
        ensure!(
            matches!(
                timeout(DURABLE_FENCE_TIMEOUT, authorize_and_fence(context)).await,
                Ok(Ok(()))
            ),
            "sealed host run fence unavailable; outcome unknown"
        );
        let body = serde_json::to_vec(&Run {
            cache_receipt_sha256: acquired.cache_receipt_sha256(),
        })?;
        let proof: NumericEchoProof = self
            .transport
            .request(
                "POST",
                &format!("{BASE}/{}/run", acquired.name()),
                &body,
                RUN_TIMEOUT,
            )
            .await?;
        ensure!(
            proof.valid_for(acquired.name(), None, SEALED_PROFILE),
            "sealed launch proof mismatch"
        );
        self.independent_running_proof(acquired.name(), proof.object_id())
            .await
    }
    async fn proof_inner(
        &self,
        name: &str,
        expected: &NumericEchoObjectId,
    ) -> Result<NumericEchoProof> {
        let proof: NumericEchoProof = self
            .transport
            .request("GET", &format!("{BASE}/{name}/proof"), b"", OP_TIMEOUT)
            .await?;
        ensure!(
            proof.valid_for(name, Some(expected), SEALED_PROFILE),
            "sealed selected-init proof mismatch"
        );
        Ok(proof)
    }
    async fn independent_running_proof(
        &self,
        name: &str,
        expected: &NumericEchoObjectId,
    ) -> Result<NumericEchoProof> {
        self.transport
            .require_status(name, expected, NumericEchoStatus::Running)
            .await?;
        self.proof_inner(name, expected).await
    }
    pub async fn proof(
        &self,
        name: &str,
        expected: &NumericEchoObjectId,
    ) -> Result<NumericEchoProof> {
        Self::name(name)?;
        self.health().await?;
        self.proof_inner(name, expected).await
    }
    /// All mutations require the caller's independently verified absent lease
    /// and durable lifecycle phase. These methods do not manage that ledger.
    pub async fn start(
        &self,
        name: &str,
        expected: &NumericEchoObjectId,
    ) -> Result<NumericEchoProof> {
        Self::name(name)?;
        self.health().await?;
        self.transport
            .require_status(name, expected, NumericEchoStatus::Stopped)
            .await?;
        let proof: NumericEchoProof = self
            .transport
            .request("POST", &format!("{BASE}/{name}/start"), b"", OP_TIMEOUT)
            .await?;
        ensure!(
            proof.valid_for(name, Some(expected), SEALED_PROFILE),
            "sealed start proof mismatch"
        );
        self.independent_running_proof(name, expected).await
    }
    async fn lifecycle(
        &self,
        name: &str,
        expected: &NumericEchoObjectId,
        delete: bool,
    ) -> Result<NumericEchoLifecycleReceipt> {
        Self::name(name)?;
        self.health().await?;
        self.transport
            .require_status(
                name,
                expected,
                if delete {
                    NumericEchoStatus::Stopped
                } else {
                    NumericEchoStatus::Running
                },
            )
            .await?;
        let (method, path, status) = if delete {
            ("DELETE", format!("{BASE}/{name}"), "deleted")
        } else {
            ("POST", format!("{BASE}/{name}/stop"), "stopped")
        };
        let row: NumericEchoLifecycleReceipt = self
            .transport
            .request(method, &path, b"", OP_TIMEOUT)
            .await?;
        ensure!(
            row.name == name && row.status == status && row.object_id() == expected,
            "sealed lifecycle receipt mismatch"
        );
        if delete {
            self.transport.inventory_inner(None).await?;
        } else {
            self.transport
                .require_status(name, expected, NumericEchoStatus::Stopped)
                .await?;
        }
        Ok(row)
    }
    pub async fn stop(
        &self,
        name: &str,
        expected: &NumericEchoObjectId,
    ) -> Result<NumericEchoLifecycleReceipt> {
        self.lifecycle(name, expected, false).await
    }
    pub async fn delete(
        &self,
        name: &str,
        expected: &NumericEchoObjectId,
    ) -> Result<NumericEchoLifecycleReceipt> {
        self.lifecycle(name, expected, true).await
    }
    pub async fn quiesce(&self, expected: Option<(&str, &NumericEchoObjectId)>) -> Result<()> {
        self.inventory(expected).await?;
        let result: Quiesce = self
            .transport
            .request("POST", "/guest/v1/quiesce", b"", OP_TIMEOUT)
            .await?;
        ensure!(result.synced, "sealed sync unverified");
        let row = self.inventory(expected).await?;
        ensure!(
            row.is_none_or(|r| r.status == NumericEchoStatus::Stopped),
            "sealed quiesce state unverified"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{inventory_json, object, proof_json, response, server};
    use super::*;
    use serde_json::{Value, json};
    const OWNER: &str = "echo";
    fn health() -> Value {
        json!({"status":"ok","agent":"ironcell-guestd","guest_variant":SEALED_VARIANT,"numeric_echo_sealed_profile":1})
    }
    fn receipt() -> Value {
        json!({"name":OWNER,"profile":SEALED_PROFILE,"version":1,"manifest_digest":MANIFEST,"config_digest":CONFIG,
        "cache_receipt_sha256":"d".repeat(64),"containers_empty":true,"volumes_empty":true,"image_mounts_empty":true,"sole_pinned_image":true})
    }
    fn proof() -> Value {
        let mut p = proof_json();
        p["profile"] = json!(SEALED_PROFILE);
        p
    }
    fn preflight() -> Vec<(&'static str, &'static str, String)> {
        vec![
            ("GET /guest/v1/health HTTP/1.1", "", response(health())),
            (
                "GET /guest/v1/numeric-echo HTTP/1.1",
                "",
                response(json!([])),
            ),
        ]
    }
    fn acquired() -> Vec<(&'static str, &'static str, String)> {
        let mut script = preflight();
        script.extend([
            ("GET /guest/v1/health HTTP/1.1", "", response(health())),
            (
                "POST /guest/v1/numeric-echo/acquire HTTP/1.1",
                r#"{"name":"echo"}"#,
                response(receipt()),
            ),
        ]);
        script
    }
    fn permitted() -> Vec<(&'static str, &'static str, String)> {
        let mut script = acquired();
        script.extend([
            ("GET /guest/v1/health HTTP/1.1", "", response(health())),
            (
                "GET /guest/v1/numeric-echo/echo/cache-proof HTTP/1.1",
                "",
                response(receipt()),
            ),
        ]);
        script
    }
    async fn prepare(client: &SealedNumericEchoClient) -> SealedAcquisition {
        let permit = client.prepare_acquire(OWNER).await.unwrap();
        client.acquire(permit).await.unwrap()
    }
    async fn run_permit(client: &SealedNumericEchoClient) -> SealedRunPermit {
        let acquisition = prepare(client).await;
        client
            .cache_proof_after_revocation(acquisition)
            .await
            .unwrap()
    }
    #[tokio::test]
    async fn exact_split_acquisition_run_and_lifecycle() {
        let run_body = r#"{"cache_receipt_sha256":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"}"#;
        let mut script = permitted();
        script.extend([
            ("GET /guest/v1/health HTTP/1.1","",response(health())),
            ("POST /guest/v1/numeric-echo/echo/run HTTP/1.1",run_body,response(proof())),
            ("GET /guest/v1/numeric-echo HTTP/1.1","",response(inventory_json("running"))),
            ("GET /guest/v1/numeric-echo/echo/proof HTTP/1.1","",response(proof())),
            ("GET /guest/v1/health HTTP/1.1","",response(health())),
            ("GET /guest/v1/numeric-echo HTTP/1.1","",response(inventory_json("running"))),
            ("POST /guest/v1/numeric-echo/echo/stop HTTP/1.1","",response(json!({"name":OWNER,"status":"stopped","container_id_sha256":object().as_str()}))),
            ("GET /guest/v1/numeric-echo HTTP/1.1","",response(inventory_json("stopped"))),
            ("GET /guest/v1/health HTTP/1.1","",response(health())),
            ("GET /guest/v1/numeric-echo HTTP/1.1","",response(inventory_json("stopped"))),
            ("POST /guest/v1/numeric-echo/echo/start HTTP/1.1","",response(proof())),
            ("GET /guest/v1/numeric-echo HTTP/1.1","",response(inventory_json("running"))),
            ("GET /guest/v1/numeric-echo/echo/proof HTTP/1.1","",response(proof())),
            ("GET /guest/v1/health HTTP/1.1","",response(health())),
            ("GET /guest/v1/numeric-echo HTTP/1.1","",response(inventory_json("running"))),
            ("POST /guest/v1/quiesce HTTP/1.1","",response(json!({"synced":true}))),
            ("GET /guest/v1/health HTTP/1.1","",response(health())),
            ("GET /guest/v1/numeric-echo HTTP/1.1","",response(inventory_json("stopped"))),
            ("GET /guest/v1/health HTTP/1.1","",response(health())),
            ("GET /guest/v1/numeric-echo HTTP/1.1","",response(inventory_json("stopped"))),
            ("DELETE /guest/v1/numeric-echo/echo HTTP/1.1","",response(json!({"name":OWNER,"status":"deleted","container_id_sha256":object().as_str()}))),
            ("GET /guest/v1/numeric-echo HTTP/1.1","",response(json!([]))),
        ]);
        let (transport, task) = server(script).await;
        let client = SealedNumericEchoClient::from_transport(transport);
        let permit = run_permit(&client).await;
        let result = client
            .run(permit, |context| async move {
                assert_eq!(context.name(), OWNER);
                assert_eq!(context.cache_receipt_sha256(), "d".repeat(64));
                Ok(())
            })
            .await
            .unwrap();
        assert!(result.object_id() == &object());
        client.stop(OWNER, result.object_id()).await.unwrap();
        client.start(OWNER, result.object_id()).await.unwrap();
        client
            .quiesce(Some((OWNER, result.object_id())))
            .await
            .unwrap();
        client.delete(OWNER, result.object_id()).await.unwrap();
        assert!(client.prepare_acquire(OWNER).await.is_err());
        task.await.unwrap();
    }
    #[tokio::test]
    async fn old_variant_invalid_health_and_wrong_port_never_acquire() {
        let mut old = health();
        old["guest_variant"] = json!("disjoint_numeric_echo_release_v1");
        for raw in [
            response(old),
            response(health()).replace("no-store", "private"),
        ] {
            let (transport, task) = server(vec![("GET /guest/v1/health HTTP/1.1", "", raw)]).await;
            let client = SealedNumericEchoClient::from_transport(transport);
            assert!(client.prepare_acquire(OWNER).await.is_err());
            assert!(client.prepare_acquire(OWNER).await.is_err());
            task.await.unwrap();
        }
        let (transport, task) = server(vec![]).await;
        let client = SealedNumericEchoClient::from_transport(transport);
        assert!(client.prepare_acquire("acquire").await.is_err());
        assert!(client.delete("acquire", &object()).await.is_err());
        task.await.unwrap();
        assert!(
            SealedNumericEchoClient::new(
                "127.0.0.1:9443".parse().unwrap(),
                format!("ic_{}", "a".repeat(64))
            )
            .is_err()
        );
    }
    #[tokio::test]
    async fn invalid_or_lost_acquisition_cannot_be_retried() {
        for raw in [
            response(receipt()).replace("200 OK", "503 Service Unavailable"),
            response(receipt()).replace(&"d".repeat(64), &"0".repeat(64)),
            response(receipt()).replace("no-store", "private"),
        ] {
            let mut script = preflight();
            script.extend([
                ("GET /guest/v1/health HTTP/1.1", "", response(health())),
                (
                    "POST /guest/v1/numeric-echo/acquire HTTP/1.1",
                    r#"{"name":"echo"}"#,
                    raw,
                ),
            ]);
            let (transport, task) = server(script).await;
            let client = SealedNumericEchoClient::from_transport(transport);
            let permit = client.prepare_acquire(OWNER).await.unwrap();
            assert!(client.acquire(permit).await.is_err());
            assert!(client.prepare_acquire(OWNER).await.is_err());
            task.await.unwrap();
        }
    }
    #[tokio::test]
    async fn receipt_change_or_other_client_never_mints_run_permission() {
        let mut script = acquired();
        let mut changed = receipt();
        changed["cache_receipt_sha256"] = json!("e".repeat(64));
        script.extend([
            ("GET /guest/v1/health HTTP/1.1", "", response(health())),
            (
                "GET /guest/v1/numeric-echo/echo/cache-proof HTTP/1.1",
                "",
                response(changed),
            ),
        ]);
        let (transport, task) = server(script).await;
        let client = SealedNumericEchoClient::from_transport(transport);
        let acquisition = prepare(&client).await;
        assert!(
            client
                .cache_proof_after_revocation(acquisition)
                .await
                .is_err()
        );
        task.await.unwrap();
        let (transport, task) = server(acquired()).await;
        let client = SealedNumericEchoClient::from_transport(transport);
        let acquisition = prepare(&client).await;
        let (other, other_task) = server(vec![]).await;
        assert!(
            SealedNumericEchoClient::from_transport(other)
                .cache_proof_after_revocation(acquisition)
                .await
                .is_err()
        );
        task.await.unwrap();
        other_task.await.unwrap();
    }
    #[tokio::test]
    async fn denied_durable_fence_never_posts_run() {
        let mut script = permitted();
        script.push(("GET /guest/v1/health HTTP/1.1", "", response(health())));
        let (transport, task) = server(script).await;
        let client = SealedNumericEchoClient::from_transport(transport);
        let permit = run_permit(&client).await;
        assert!(
            client
                .run(permit, |_| async { anyhow::bail!("private details") })
                .await
                .is_err()
        );
        task.await.unwrap();
    }
    #[tokio::test]
    async fn launch_success_requires_independent_running_and_exact_profile() {
        let run_body = r#"{"cache_receipt_sha256":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"}"#;
        for (post, independent) in [
            (inventory_json("stopped"), None),
            (inventory_json("running"), Some(proof_json())),
        ] {
            let mut script = permitted();
            script.extend([
                ("GET /guest/v1/health HTTP/1.1", "", response(health())),
                (
                    "POST /guest/v1/numeric-echo/echo/run HTTP/1.1",
                    run_body,
                    response(proof()),
                ),
                ("GET /guest/v1/numeric-echo HTTP/1.1", "", response(post)),
            ]);
            if let Some(receipt) = independent {
                script.push((
                    "GET /guest/v1/numeric-echo/echo/proof HTTP/1.1",
                    "",
                    response(receipt),
                ));
            }
            let (transport, task) = server(script).await;
            let client = SealedNumericEchoClient::from_transport(transport);
            let permit = run_permit(&client).await;
            assert!(client.run(permit, |_| async { Ok(()) }).await.is_err());
            task.await.unwrap();
        }
    }
    #[tokio::test]
    async fn cross_instance_preflight_and_run_permits_are_rejected_without_io() {
        let (transport, task) = server(preflight()).await;
        let client = SealedNumericEchoClient::from_transport(transport);
        let permit = client.prepare_acquire(OWNER).await.unwrap();
        let (other, other_task) = server(vec![]).await;
        let other = SealedNumericEchoClient::from_transport(other);
        assert!(other.acquire(permit).await.is_err());
        task.await.unwrap();
        other_task.await.unwrap();
        let (transport, task) = server(permitted()).await;
        let client = SealedNumericEchoClient::from_transport(transport);
        let permit = run_permit(&client).await;
        let (other, other_task) = server(vec![]).await;
        let other = SealedNumericEchoClient::from_transport(other);
        assert!(
            other
                .run(permit, |_| async {
                    panic!("wrong-instance callback invoked")
                })
                .await
                .is_err()
        );
        task.await.unwrap();
        other_task.await.unwrap();
    }

    #[tokio::test]
    async fn sealed_lifecycle_preconditions_prevent_mutation() {
        for (verb, status) in [
            ("start", "running"),
            ("delete", "running"),
            ("stop", "stopped"),
        ] {
            let (transport, task) = server(vec![
                ("GET /guest/v1/health HTTP/1.1", "", response(health())),
                (
                    "GET /guest/v1/numeric-echo HTTP/1.1",
                    "",
                    response(inventory_json(status)),
                ),
            ])
            .await;
            let client = SealedNumericEchoClient::from_transport(transport);
            let id = object();
            assert!(match verb {
                "start" => client.start(OWNER, &id).await.is_err(),
                "delete" => client.delete(OWNER, &id).await.is_err(),
                "stop" => client.stop(OWNER, &id).await.is_err(),
                _ => unreachable!(),
            });
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn sealed_lifecycle_postconditions_deny_uncertain_state() {
        for (verb, pre, request, receipt, post) in [
            (
                "start",
                inventory_json("stopped"),
                "POST /guest/v1/numeric-echo/echo/start HTTP/1.1",
                proof(),
                inventory_json("stopped"),
            ),
            (
                "stop",
                inventory_json("running"),
                "POST /guest/v1/numeric-echo/echo/stop HTTP/1.1",
                json!({"name":OWNER,"status":"stopped","container_id_sha256":object().as_str()}),
                inventory_json("running"),
            ),
            (
                "delete",
                inventory_json("stopped"),
                "DELETE /guest/v1/numeric-echo/echo HTTP/1.1",
                json!({"name":OWNER,"status":"deleted","container_id_sha256":object().as_str()}),
                inventory_json("stopped"),
            ),
        ] {
            let (transport, task) = server(vec![
                ("GET /guest/v1/health HTTP/1.1", "", response(health())),
                ("GET /guest/v1/numeric-echo HTTP/1.1", "", response(pre)),
                (request, "", response(receipt)),
                ("GET /guest/v1/numeric-echo HTTP/1.1", "", response(post)),
            ])
            .await;
            let client = SealedNumericEchoClient::from_transport(transport);
            let id = object();
            assert!(match verb {
                "start" => client.start(OWNER, &id).await.is_err(),
                "delete" => client.delete(OWNER, &id).await.is_err(),
                "stop" => client.stop(OWNER, &id).await.is_err(),
                _ => unreachable!(),
            });
            task.await.unwrap();
        }
    }

    #[test]
    fn exact_ten_acquisition_fields_and_no_unsafe_variants() {
        assert_eq!(receipt().as_object().unwrap().len(), 10);
        for (key, bad) in [
            ("name", json!("other")),
            ("profile", json!("http_echo_numeric_v1")),
            ("version", json!(2)),
            ("manifest_digest", json!("wrong")),
            ("config_digest", json!("wrong")),
            ("cache_receipt_sha256", json!("0".repeat(64))),
            ("containers_empty", json!(false)),
            ("volumes_empty", json!(false)),
            ("image_mounts_empty", json!(false)),
            ("sole_pinned_image", json!(false)),
        ] {
            let mut value = receipt();
            value[key] = bad;
            assert!(
                !serde_json::from_value::<CacheReceipt>(value)
                    .unwrap()
                    .valid(OWNER)
            );
            let mut value = receipt();
            value.as_object_mut().unwrap().remove(key);
            assert!(serde_json::from_value::<CacheReceipt>(value).is_err());
        }
        let mut extra = receipt();
        extra["lease_revoked"] = json!(true);
        assert!(serde_json::from_value::<CacheReceipt>(extra).is_err());
        let dup = receipt()
            .to_string()
            .replace("\"version\":1", "\"version\":1,\"version\":1");
        assert!(serde_json::from_str::<CacheReceipt>(&dup).is_err());
    }
}

// SPDX-License-Identifier: AGPL-3.0-only
//! Closed host-to-guest client for the release numeric Echo variant only.
//! This is not an admission or recovery authority. The caller must fence
//! mutations with the durable owner/phase and exact VMM/bundle identity.
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{net::SocketAddrV4, time::Duration};
use tokio::{net::TcpStream, time::timeout};

const VARIANT: &str = "disjoint_numeric_echo_release_v1";
const IMAGE: &str = "docker.io/hashicorp/http-echo@sha256:2c213d6c05a0f68adfe9c7fe1a78a314e5c4fee783e2ee8592d49f10d0c4513f";
const MANIFEST: &str = "sha256:2c213d6c05a0f68adfe9c7fe1a78a314e5c4fee783e2ee8592d49f10d0c4513f";
const CONFIG: &str = "sha256:04fa556e62bddac2a783622a3cccc35d6d5c599199eecf75b6b4f2bc76c8c825";
const BASE: &str = "/guest/v1/numeric-echo";
const MAX_RESPONSE: usize = 4096;
const HEALTH_TIMEOUT: Duration = Duration::from_secs(5);
const OP_TIMEOUT: Duration = Duration::from_secs(65);
const ADMIT_TIMEOUT: Duration = Duration::from_secs(245);

pub mod sealed;

#[derive(Clone, PartialEq, Eq)]
pub struct NumericEchoObjectId(String);
impl NumericEchoObjectId {
    pub fn parse(value: &str) -> Result<Self> {
        ensure!(
            value.len() == 64
                && value.bytes().any(|b| b != b'0')
                && value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "invalid numeric Echo object fingerprint"
        );
        Ok(Self(value.to_owned()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl<'de> Deserialize<'de> for NumericEchoObjectId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        Self::parse(&String::deserialize(d)?)
            .map_err(|_| serde::de::Error::custom("invalid object fingerprint"))
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NumericEchoStatus {
    Running,
    Stopped,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Health {
    status: String,
    agent: String,
    guest_variant: String,
    numeric_echo_profile: u64,
}
impl Health {
    fn valid(&self) -> bool {
        self.status == "ok"
            && self.agent == "ironcell-guestd"
            && self.guest_variant == VARIANT
            && self.numeric_echo_profile == 1
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NumericEchoInventory {
    name: String,
    image: String,
    status: NumericEchoStatus,
    container_id_sha256: NumericEchoObjectId,
}
impl NumericEchoInventory {
    pub fn status(&self) -> NumericEchoStatus {
        self.status
    }
    pub fn object_id(&self) -> &NumericEchoObjectId {
        &self.container_id_sha256
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NumericEchoProof {
    name: String,
    image: String,
    status: NumericEchoStatus,
    profile: String,
    version: u64,
    container_id_sha256: NumericEchoObjectId,
    manifest_digest: String,
    config_digest: String,
    outer_uid_count: u32,
    outer_gid_count: u32,
    child_uid_base: u32,
    child_gid_base: u32,
    child_uid_count: u32,
    child_gid_count: u32,
    guest_uid: u32,
    guest_gid: u32,
    distinct_user_namespace: bool,
    zero_capabilities: bool,
    no_new_privileges: bool,
    seccomp_filter: bool,
    pids_limit: u32,
    no_ports: bool,
}
impl NumericEchoProof {
    pub fn object_id(&self) -> &NumericEchoObjectId {
        &self.container_id_sha256
    }
    fn valid(&self, name: &str, expected: Option<&NumericEchoObjectId>) -> bool {
        self.valid_for(name, expected, "http_echo_numeric_v1")
    }
    fn valid_for(&self, name: &str, expected: Option<&NumericEchoObjectId>, profile: &str) -> bool {
        self.name == name
            && self.image == IMAGE
            && self.status == NumericEchoStatus::Running
            && self.profile == profile
            && self.version == 1
            && expected.is_none_or(|id| self.object_id() == id)
            && self.manifest_digest == MANIFEST
            && self.config_digest == CONFIG
            && self.outer_uid_count == 131072
            && self.outer_gid_count == 131072
            && self.child_uid_base == 65536
            && self.child_gid_base == 65536
            && self.child_uid_count == 65536
            && self.child_gid_count == 65536
            && self.guest_uid == 66536
            && self.guest_gid == 66536
            && self.distinct_user_namespace
            && self.zero_capabilities
            && self.no_new_privileges
            && self.seccomp_filter
            && self.pids_limit == 512
            && self.no_ports
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NumericEchoLifecycleReceipt {
    name: String,
    status: String,
    container_id_sha256: NumericEchoObjectId,
}
impl NumericEchoLifecycleReceipt {
    pub fn object_id(&self) -> &NumericEchoObjectId {
        &self.container_id_sha256
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Quiesce {
    synced: bool,
}
#[derive(Serialize)]
struct Admit<'a> {
    name: &'a str,
}

/// A fixed IPv4 peer, no DNS, redirects, generic requests, proxies or fallback.
/// The caller independently binds this address and bearer to the selected cell.
/// Serial per-request deadlines bound the aggregate network wait: health 5s,
/// inventory/proof 70s, admit 445s, start 265s, stop/delete 200s, quiesce 205s.
/// Caller cancellation or postcondition failure is an uncertain outcome.
pub struct NumericEchoClient {
    peer: SocketAddrV4,
    token: String,
}
impl NumericEchoClient {
    pub fn new(peer: SocketAddrV4, token: String) -> Result<Self> {
        ensure!(
            peer.port() == ironcell_core::config::DEFAULT_GUEST_AGENT_PORT,
            "unsupported numeric Echo guest port"
        );
        Self::with_peer(peer, token)
    }
    // Private constructor also permits isolated ephemeral loopback fixtures.
    fn with_peer(peer: SocketAddrV4, token: String) -> Result<Self> {
        ensure!(
            peer.port() != 0
                && !peer.ip().is_unspecified()
                && !peer.ip().is_multicast()
                && !peer.ip().is_broadcast(),
            "invalid numeric Echo peer"
        );
        ensure!(
            token.strip_prefix("ic_").is_some_and(|s| s.len() == 64
                && s.bytes().any(|b| b != b'0')
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))),
            "invalid numeric Echo bearer"
        );
        Ok(Self { peer, token })
    }
    /// Error means unknown outcome, especially after a mutation: caller must
    /// retain durable uncertainty. No automatic retry or alternate transport.
    async fn request<R: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        payload: &[u8],
        deadline: Duration,
    ) -> Result<R> {
        let operation = async {
            let mut req = format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nConnection: close\r\nAccept: application/json\r\nContent-Length: {}\r\n",
                self.peer,
                self.token,
                payload.len()
            );
            if !payload.is_empty() {
                req.push_str("Content-Type: application/json\r\n");
            }
            req.push_str("\r\n");
            let mut stream = TcpStream::connect(self.peer).await?;
            let bytes =
                super::exchange(&mut stream, req.as_bytes(), payload, Some(MAX_RESPONSE)).await?;
            let (status, body) = super::parse_strict_http_response_with_cache(&bytes, true)?;
            ensure!(status == 200, "numeric Echo request rejected");
            Ok::<R, anyhow::Error>(serde_json::from_slice(&body)?)
        };
        match timeout(deadline, operation).await {
            Ok(Ok(value)) => Ok(value),
            _ => anyhow::bail!("numeric Echo request unavailable or invalid; outcome unknown"),
        }
    }
    pub async fn health(&self) -> Result<()> {
        let health: Health = self
            .request("GET", "/guest/v1/health", b"", HEALTH_TIMEOUT)
            .await?;
        ensure!(health.valid(), "unsupported numeric Echo guest");
        Ok(())
    }
    fn validate_name(name: &str) -> Result<()> {
        ironcell_core::validate_container_name(name)
            .map_err(|_| anyhow::anyhow!("invalid numeric Echo owner"))
    }
    async fn inventory_inner(
        &self,
        expected: Option<(&str, &NumericEchoObjectId)>,
    ) -> Result<Option<NumericEchoInventory>> {
        if let Some((name, _)) = expected {
            Self::validate_name(name)?;
        }
        let mut rows: Vec<NumericEchoInventory> =
            self.request("GET", BASE, b"", OP_TIMEOUT).await?;
        match (expected, rows.len()) {
            (None, 0) => Ok(None),
            (Some((name, id)), 1) => {
                let row = rows.pop().expect("singleton");
                ensure!(
                    row.name == name && row.image == IMAGE && row.object_id() == id,
                    "numeric Echo inventory mismatch"
                );
                Ok(Some(row))
            }
            _ => anyhow::bail!("numeric Echo inventory mismatch"),
        }
    }
    /// None means expect empty inventory; it cannot distinguish fresh from
    /// retired. The durable host owner/phase ledger must make that distinction.
    pub async fn inventory(
        &self,
        expected: Option<(&str, &NumericEchoObjectId)>,
    ) -> Result<Option<NumericEchoInventory>> {
        self.health().await?;
        self.inventory_inner(expected).await
    }
    async fn require_status(
        &self,
        name: &str,
        expected: &NumericEchoObjectId,
        status: NumericEchoStatus,
    ) -> Result<()> {
        let row = self.inventory_inner(Some((name, expected))).await?;
        ensure!(
            row.is_some_and(|row| row.status == status),
            "numeric Echo inventory state mismatch"
        );
        Ok(())
    }
    async fn independent_running_proof(
        &self,
        name: &str,
        expected: &NumericEchoObjectId,
    ) -> Result<NumericEchoProof> {
        self.require_status(name, expected, NumericEchoStatus::Running)
            .await?;
        self.proof_inner(name, expected).await
    }
    pub async fn admit(&self, name: &str) -> Result<NumericEchoProof> {
        Self::validate_name(name)?;
        self.inventory(None).await?;
        let body = serde_json::to_vec(&Admit { name })?;
        let proof: NumericEchoProof = self
            .request("POST", &format!("{BASE}/admit"), &body, ADMIT_TIMEOUT)
            .await?;
        ensure!(
            proof.valid(name, None),
            "numeric Echo admission proof mismatch"
        );
        self.independent_running_proof(name, proof.object_id())
            .await
    }
    pub async fn proof(
        &self,
        name: &str,
        expected: &NumericEchoObjectId,
    ) -> Result<NumericEchoProof> {
        Self::validate_name(name)?;
        self.health().await?;
        self.proof_inner(name, expected).await
    }
    async fn proof_inner(
        &self,
        name: &str,
        expected: &NumericEchoObjectId,
    ) -> Result<NumericEchoProof> {
        let proof: NumericEchoProof = self
            .request("GET", &format!("{BASE}/{name}/proof"), b"", OP_TIMEOUT)
            .await?;
        ensure!(
            proof.valid(name, Some(expected)),
            "numeric Echo selected-init proof mismatch"
        );
        Ok(proof)
    }
    pub async fn start(
        &self,
        name: &str,
        expected: &NumericEchoObjectId,
    ) -> Result<NumericEchoProof> {
        Self::validate_name(name)?;
        self.health().await?;
        self.require_status(name, expected, NumericEchoStatus::Stopped)
            .await?;
        let proof: NumericEchoProof = self
            .request("POST", &format!("{BASE}/{name}/start"), b"", OP_TIMEOUT)
            .await?;
        ensure!(
            proof.valid(name, Some(expected)),
            "numeric Echo start proof mismatch"
        );
        self.independent_running_proof(name, expected).await
    }
    async fn lifecycle(
        &self,
        name: &str,
        expected: &NumericEchoObjectId,
        delete: bool,
    ) -> Result<NumericEchoLifecycleReceipt> {
        Self::validate_name(name)?;
        self.health().await?;
        self.require_status(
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
        let row: NumericEchoLifecycleReceipt = self.request(method, &path, b"", OP_TIMEOUT).await?;
        ensure!(
            row.name == name && row.status == status && row.object_id() == expected,
            "numeric Echo lifecycle receipt mismatch"
        );
        if delete {
            self.inventory_inner(None).await?;
        } else {
            self.require_status(name, expected, NumericEchoStatus::Stopped)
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
            .request("POST", "/guest/v1/quiesce", b"", OP_TIMEOUT)
            .await?;
        ensure!(result.synced, "numeric Echo sync unverified");
        let row = self.inventory(expected).await?;
        ensure!(
            row.is_none_or(|r| r.status == NumericEchoStatus::Stopped),
            "numeric Echo quiesce state unverified"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    const OWNER: &str = "echo";
    pub(super) fn object() -> NumericEchoObjectId {
        NumericEchoObjectId::parse(&"a".repeat(64)).unwrap()
    }
    fn health_json() -> Value {
        json!({"status":"ok","agent":"ironcell-guestd","guest_variant":VARIANT,"numeric_echo_profile":1})
    }
    pub(super) fn inventory_json(status: &str) -> Value {
        json!([{"name":OWNER,"image":IMAGE,"status":status,"container_id_sha256":object().as_str()}])
    }
    pub(super) fn proof_json() -> Value {
        json!({"name":OWNER,"image":IMAGE,"status":"running","profile":"http_echo_numeric_v1","version":1,"container_id_sha256":object().as_str(),"manifest_digest":MANIFEST,"config_digest":CONFIG,
            "outer_uid_count":131072,"outer_gid_count":131072,"child_uid_base":65536,"child_gid_base":65536,"child_uid_count":65536,"child_gid_count":65536,
            "guest_uid":66536,"guest_gid":66536,"distinct_user_namespace":true,"zero_capabilities":true,"no_new_privileges":true,"seccomp_filter":true,"pids_limit":512,"no_ports":true})
    }
    pub(super) fn response(value: Value) -> String {
        let data = value.to_string();
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\n\r\n{}",
            data.len(),
            data
        )
    }
    // Real loopback TCP; require exactly the listed requests and no retries.
    pub(super) async fn server(
        script: Vec<(&str, &str, String)>,
    ) -> (NumericEchoClient, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let std::net::SocketAddr::V4(peer) = listener.local_addr().unwrap() else {
            panic!("IPv4 required")
        };
        let token = format!("ic_{}", "b".repeat(64));
        let client = NumericEchoClient::with_peer(peer, token.clone()).unwrap();
        let script: Vec<_> = script
            .into_iter()
            .map(|(line, body, resp)| (line.to_owned(), body.to_owned(), resp))
            .collect();
        let task = tokio::spawn(async move {
            for (line, body, response) in script {
                let (mut stream, _) = timeout(Duration::from_secs(2), listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
                let mut raw = Vec::new();
                loop {
                    let mut b = [0u8; 1];
                    timeout(Duration::from_secs(2), stream.read_exact(&mut b))
                        .await
                        .unwrap()
                        .unwrap();
                    raw.push(b[0]);
                    assert!(raw.len() < 4096);
                    if raw.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                let req = String::from_utf8(raw).unwrap();
                assert_eq!(req.lines().next(), Some(line.as_str()));
                assert!(req.contains(&format!("Authorization: Bearer {token}\r\n")));
                assert!(req.contains(&format!("Content-Length: {}\r\n", body.len())));
                let mut actual = vec![0; body.len()];
                if !actual.is_empty() {
                    stream.read_exact(&mut actual).await.unwrap();
                }
                assert_eq!(actual, body.as_bytes());
                stream.write_all(response.as_bytes()).await.unwrap();
                stream.shutdown().await.unwrap();
            }
            assert!(
                timeout(Duration::from_millis(100), listener.accept())
                    .await
                    .is_err(),
                "unexpected request/retry"
            );
        });
        (client, task)
    }
    #[tokio::test]
    async fn exact_admit_then_start_stop_delete_and_quiesce() {
        let (client,task)=server(vec![
            ("GET /guest/v1/health HTTP/1.1","",response(health_json())),
            ("GET /guest/v1/numeric-echo HTTP/1.1","",response(json!([]))),
            ("POST /guest/v1/numeric-echo/admit HTTP/1.1",r#"{"name":"echo"}"#,response(proof_json())),
            ("GET /guest/v1/numeric-echo HTTP/1.1","",response(inventory_json("running"))),
            ("GET /guest/v1/numeric-echo/echo/proof HTTP/1.1","",response(proof_json())),
            ("GET /guest/v1/health HTTP/1.1","",response(health_json())),
            ("GET /guest/v1/numeric-echo/echo/proof HTTP/1.1","",response(proof_json())),
            ("GET /guest/v1/health HTTP/1.1","",response(health_json())),
            ("GET /guest/v1/numeric-echo HTTP/1.1","",response(inventory_json("stopped"))),
            ("POST /guest/v1/numeric-echo/echo/start HTTP/1.1","",response(proof_json())),
            ("GET /guest/v1/numeric-echo HTTP/1.1","",response(inventory_json("running"))),
            ("GET /guest/v1/numeric-echo/echo/proof HTTP/1.1","",response(proof_json())),
            ("GET /guest/v1/health HTTP/1.1","",response(health_json())),
            ("GET /guest/v1/numeric-echo HTTP/1.1","",response(inventory_json("running"))),
            ("POST /guest/v1/numeric-echo/echo/stop HTTP/1.1","",response(json!({"name":OWNER,"status":"stopped","container_id_sha256":object().as_str()}))),
            ("GET /guest/v1/numeric-echo HTTP/1.1","",response(inventory_json("stopped"))),
            ("GET /guest/v1/health HTTP/1.1","",response(health_json())),
            ("GET /guest/v1/numeric-echo HTTP/1.1","",response(inventory_json("stopped"))),
            ("DELETE /guest/v1/numeric-echo/echo HTTP/1.1","",response(json!({"name":OWNER,"status":"deleted","container_id_sha256":object().as_str()}))),
            ("GET /guest/v1/numeric-echo HTTP/1.1","",response(json!([]))),
            ("GET /guest/v1/health HTTP/1.1","",response(health_json())),
            ("GET /guest/v1/numeric-echo HTTP/1.1","",response(json!([]))),
            ("POST /guest/v1/quiesce HTTP/1.1","",response(json!({"synced":true}))),
            ("GET /guest/v1/health HTTP/1.1","",response(health_json())),
            ("GET /guest/v1/numeric-echo HTTP/1.1","",response(json!([]))),
        ]).await;
        let admitted = client.admit(OWNER).await.unwrap();
        assert!(admitted.object_id() == &object());
        client.proof(OWNER, admitted.object_id()).await.unwrap();
        client.start(OWNER, admitted.object_id()).await.unwrap();
        client.stop(OWNER, admitted.object_id()).await.unwrap();
        client.delete(OWNER, admitted.object_id()).await.unwrap();
        client.quiesce(None).await.unwrap();
        task.await.unwrap();
    }
    #[tokio::test]
    async fn invalid_health_prevents_any_mutation() {
        let good = response(health_json());
        let mut bad = health_json();
        bad["guest_variant"] = json!("disjoint_numeric_v1");
        for raw in [
            response(bad),
            good.replace("no-store", "private"),
            good.replace(
                "Cache-Control: no-store",
                "Cache-Control: no-store\r\nCache-Control: no-store",
            ),
            good.replace("200 OK", "201 Created"),
            good.replace("HTTP/1.1", "HTTP/1.0"),
            good.replace("application/json", "text/plain"),
            good.clone() + "extra",
            "x".repeat(4097),
        ]
        .into_iter()
        {
            let (client, task) = server(vec![("GET /guest/v1/health HTTP/1.1", "", raw)]).await;
            assert!(client.admit(OWNER).await.is_err());
            task.await.unwrap();
        }
    }
    #[tokio::test]
    async fn wrong_durable_object_prevents_mutation() {
        let (client, task) = server(vec![
            ("GET /guest/v1/health HTTP/1.1", "", response(health_json())),
            (
                "GET /guest/v1/numeric-echo HTTP/1.1",
                "",
                response(inventory_json("stopped")),
            ),
        ])
        .await;
        assert!(
            client
                .delete(OWNER, &NumericEchoObjectId::parse(&"c".repeat(64)).unwrap())
                .await
                .is_err()
        );
        task.await.unwrap();
    }
    #[tokio::test]
    async fn malformed_mutation_receipt_never_retries() {
        let mut wrong = proof_json();
        wrong["container_id_sha256"] = json!("c".repeat(64));
        let (client, task) = server(vec![
            ("GET /guest/v1/health HTTP/1.1", "", response(health_json())),
            (
                "GET /guest/v1/numeric-echo HTTP/1.1",
                "",
                response(inventory_json("stopped")),
            ),
            (
                "POST /guest/v1/numeric-echo/echo/start HTTP/1.1",
                "",
                response(wrong),
            ),
        ])
        .await;
        assert!(client.start(OWNER, &object()).await.is_err());
        task.await.unwrap();
    }

    #[tokio::test]
    async fn hung_peer_is_bounded_and_connection_is_dropped() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let std::net::SocketAddr::V4(peer) = listener.local_addr().unwrap() else {
            panic!("IPv4 required")
        };
        let client = NumericEchoClient::with_peer(peer, format!("ic_{}", "b".repeat(64))).unwrap();
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut raw = Vec::new();
            timeout(Duration::from_secs(2), socket.read_to_end(&mut raw))
                .await
                .unwrap()
                .unwrap();
            assert!(raw.starts_with(b"GET /guest/v1/health HTTP/1.1"));
            assert!(
                timeout(Duration::from_millis(100), listener.accept())
                    .await
                    .is_err()
            );
        });
        let result = client
            .request::<Health>("GET", "/guest/v1/health", b"", Duration::from_millis(100))
            .await;
        assert!(result.is_err());
        task.await.unwrap();
    }

    #[tokio::test]
    async fn quiesce_requires_stopped_post_inventory() {
        let (client, task) = server(vec![
            ("GET /guest/v1/health HTTP/1.1", "", response(health_json())),
            (
                "GET /guest/v1/numeric-echo HTTP/1.1",
                "",
                response(inventory_json("running")),
            ),
            (
                "POST /guest/v1/quiesce HTTP/1.1",
                "",
                response(json!({"synced":true})),
            ),
            ("GET /guest/v1/health HTTP/1.1", "", response(health_json())),
            (
                "GET /guest/v1/numeric-echo HTTP/1.1",
                "",
                response(inventory_json("running")),
            ),
        ])
        .await;
        assert!(client.quiesce(Some((OWNER, &object()))).await.is_err());
        task.await.unwrap();
    }

    #[tokio::test]
    async fn wrong_pre_status_never_sends_mutation() {
        for (verb, status) in [
            ("start", "running"),
            ("delete", "running"),
            ("stop", "stopped"),
        ] {
            let (client, task) = server(vec![
                ("GET /guest/v1/health HTTP/1.1", "", response(health_json())),
                (
                    "GET /guest/v1/numeric-echo HTTP/1.1",
                    "",
                    response(inventory_json(status)),
                ),
            ])
            .await;
            let id = object();
            let denied = match verb {
                "start" => client.start(OWNER, &id).await.is_err(),
                "delete" => client.delete(OWNER, &id).await.is_err(),
                "stop" => client.stop(OWNER, &id).await.is_err(),
                _ => unreachable!(),
            };
            assert!(denied);
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn independent_post_inventory_mismatch_denies_every_mutation() {
        for (verb, pre, request, body, receipt, post) in [
            (
                "admit",
                json!([]),
                "POST /guest/v1/numeric-echo/admit HTTP/1.1",
                r#"{"name":"echo"}"#,
                proof_json(),
                inventory_json("stopped"),
            ),
            (
                "start",
                inventory_json("stopped"),
                "POST /guest/v1/numeric-echo/echo/start HTTP/1.1",
                "",
                proof_json(),
                json!([]),
            ),
            (
                "stop",
                inventory_json("running"),
                "POST /guest/v1/numeric-echo/echo/stop HTTP/1.1",
                "",
                json!({"name":OWNER,"status":"stopped","container_id_sha256":object().as_str()}),
                inventory_json("running"),
            ),
            (
                "delete",
                inventory_json("stopped"),
                "DELETE /guest/v1/numeric-echo/echo HTTP/1.1",
                "",
                json!({"name":OWNER,"status":"deleted","container_id_sha256":object().as_str()}),
                inventory_json("stopped"),
            ),
        ] {
            let (client, task) = server(vec![
                ("GET /guest/v1/health HTTP/1.1", "", response(health_json())),
                ("GET /guest/v1/numeric-echo HTTP/1.1", "", response(pre)),
                (request, body, response(receipt)),
                ("GET /guest/v1/numeric-echo HTTP/1.1", "", response(post)),
            ])
            .await;
            let id = object();
            let denied = match verb {
                "admit" => client.admit(OWNER).await.is_err(),
                "start" => client.start(OWNER, &id).await.is_err(),
                "stop" => client.stop(OWNER, &id).await.is_err(),
                "delete" => client.delete(OWNER, &id).await.is_err(),
                _ => unreachable!(),
            };
            assert!(denied);
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn independent_proof_must_match_after_running_receipt() {
        let mut wrong = proof_json();
        wrong["zero_capabilities"] = json!(false);
        for (admit, pre, request, body) in [
            (
                true,
                json!([]),
                "POST /guest/v1/numeric-echo/admit HTTP/1.1",
                r#"{"name":"echo"}"#,
            ),
            (
                false,
                inventory_json("stopped"),
                "POST /guest/v1/numeric-echo/echo/start HTTP/1.1",
                "",
            ),
        ] {
            let (client, task) = server(vec![
                ("GET /guest/v1/health HTTP/1.1", "", response(health_json())),
                ("GET /guest/v1/numeric-echo HTTP/1.1", "", response(pre)),
                (request, body, response(proof_json())),
                (
                    "GET /guest/v1/numeric-echo HTTP/1.1",
                    "",
                    response(inventory_json("running")),
                ),
                (
                    "GET /guest/v1/numeric-echo/echo/proof HTTP/1.1",
                    "",
                    response(wrong.clone()),
                ),
            ])
            .await;
            assert!(if admit {
                client.admit(OWNER).await.is_err()
            } else {
                client.start(OWNER, &object()).await.is_err()
            });
            task.await.unwrap();
        }
    }

    #[test]
    fn exact_receipt_fields_and_fingerprint() {
        for (field, bad) in [
            ("name", json!("other")),
            ("image", json!("other")),
            ("profile", json!("other")),
            ("version", json!(2)),
            ("status", json!("stopped")),
            ("container_id_sha256", json!("b".repeat(64))),
            ("manifest_digest", json!("wrong")),
            ("config_digest", json!("wrong")),
            ("outer_uid_count", json!(65536)),
            ("outer_gid_count", json!(65536)),
            ("child_uid_base", json!(0)),
            ("child_gid_base", json!(0)),
            ("child_uid_count", json!(1)),
            ("child_gid_count", json!(1)),
            ("guest_uid", json!(65536)),
            ("guest_gid", json!(65536)),
            ("distinct_user_namespace", json!(false)),
            ("zero_capabilities", json!(false)),
            ("no_new_privileges", json!(false)),
            ("seccomp_filter", json!(false)),
            ("pids_limit", json!(513)),
            ("no_ports", json!(false)),
        ] {
            let mut value = proof_json();
            value[field] = bad;
            let parsed = serde_json::from_value::<NumericEchoProof>(value).unwrap();
            assert!(!parsed.valid(OWNER, Some(&object())), "field {field}");
        }
        let mut extra = proof_json();
        extra["pid"] = json!(4);
        assert!(serde_json::from_value::<NumericEchoProof>(extra).is_err());
        let duplicate = proof_json()
            .to_string()
            .replace("\"version\":1", "\"version\":1,\"version\":1");
        assert!(serde_json::from_str::<NumericEchoProof>(&duplicate).is_err());
        assert!(NumericEchoObjectId::parse(&"A".repeat(64)).is_err());
        assert!(NumericEchoObjectId::parse(&"0".repeat(64)).is_err());
        let mut zero = proof_json();
        zero["container_id_sha256"] = json!("0".repeat(64));
        assert!(serde_json::from_value::<NumericEchoProof>(zero).is_err());
        assert!(
            NumericEchoClient::new(
                "127.0.0.1:9444".parse().unwrap(),
                format!("ic_{}", "0".repeat(64))
            )
            .is_err()
        );
        assert!(
            NumericEchoClient::new(
                "127.0.0.1:9443".parse().unwrap(),
                format!("ic_{}", "a".repeat(64))
            )
            .is_err()
        );
        assert!(
            NumericEchoClient::new(
                "127.0.0.1:9444".parse().unwrap(),
                format!("ic_{}", "a".repeat(64))
            )
            .is_ok()
        );
    }
}

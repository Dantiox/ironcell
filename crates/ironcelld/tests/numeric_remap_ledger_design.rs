// SPDX-License-Identifier: AGPL-3.0-only
//! Held, test-compiled durable ledger shape/transition model.
//! NO production schema, state reader/writer, selector, guest proof, or runtime.
//! All supplied evidence is synthetic; a future integration must derive it
//! from independently verified guest assets, registry state and guest proof.
use ironcell_core::{
    DeployContainerRequest, GuestBundlePin, HTTP_ECHO_REMAP_CONFIG_DIGEST, HTTP_ECHO_REMAP_IMAGE,
    HTTP_ECHO_REMAP_MANIFEST_DIGEST, NGINX_READONLY_IMAGE, placement::isolated_cell_name,
    validate_cell_name, validate_container_name,
};
use serde::de::{Error as _, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

type Checked<T> = Result<T, &'static str>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Candidate {
    HttpEcho1000,
    Nginx101,
}
impl Candidate {
    fn spec(self) -> (&'static str, &'static str, &'static str, u32) {
        match self {
            Self::HttpEcho1000 => (
                HTTP_ECHO_REMAP_IMAGE,
                HTTP_ECHO_REMAP_MANIFEST_DIGEST,
                HTTP_ECHO_REMAP_CONFIG_DIGEST,
                1000,
            ),
            Self::Nginx101 => (
                NGINX_READONLY_IMAGE,
                "sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8",
                "sha256:005e8888e201134b2cc14026d226638eb1ff8e3f011360b3cdd707c4c66cf4f1",
                101,
            ),
        }
    }

    fn request(self, owner: &str) -> DeployContainerRequest {
        let (image, _, _, id) = self.spec();
        serde_json::from_value(json!({
            "name": owner,"image": image,"user":format!("{id}:{id}"),
            "identity_policy":"non_root_numeric","placement":"isolated",
            "sensitive":true,"memory_mib":128,"vcpus":1
        }))
        .unwrap()
    }

    fn descriptor_sha256(self, owner: &str) -> String {
        let mut hash = Sha256::new();
        hash.update(b"ironcell-disjoint-numeric-v1-descriptor\0");
        hash.update(serde_json::to_vec(&self.request(owner)).unwrap());
        hex::encode(hash.finalize())
    }
}

fn canonical_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && s.bytes().any(|b| b != b'0')
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourcePin {
    source_commit: String,
    bundle: GuestBundlePin,
    init_sha256: String,
}
impl SourcePin {
    fn valid(&self) -> bool {
        canonical_hex(&self.source_commit, 40)
            && canonical_hex(&self.init_sha256, 64)
            && self.bundle.valid()
            && [
                &self.bundle.manifest_sha256,
                &self.bundle.kernel_sha256,
                &self.bundle.rootfs_sha256,
            ]
            .iter()
            .all(|s| canonical_hex(s, 64))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "knowledge", rename_all = "snake_case", deny_unknown_fields)]
enum RetiredObject {
    Unknown {},
    Known { stable_object_sha256: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case", deny_unknown_fields)]
enum Phase {
    Reserved {},
    Posting {},
    Registered { stable_object_sha256: String },
    Retiring { stable_object_sha256: String },
    Retired { object: RetiredObject },
}
impl Phase {
    fn stable_digest(&self) -> Option<&str> {
        match self {
            Self::Registered {
                stable_object_sha256,
            }
            | Self::Retiring {
                stable_object_sha256,
            }
            | Self::Retired {
                object:
                    RetiredObject::Known {
                        stable_object_sha256,
                    },
            } => Some(stable_object_sha256),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    owner: String,
    cell: String,
    candidate: Candidate,
    mapping_version: u32,
    outer_uid_count: u32,
    outer_gid_count: u32,
    child_uid_base: u32,
    child_gid_base: u32,
    child_uid_count: u32,
    child_gid_count: u32,
    expected_uid: u32,
    expected_gid: u32,
    expected_guest_uid: u32,
    expected_guest_gid: u32,
    manifest_digest: String,
    config_digest: String,
    descriptor_sha256: String,
    source: SourcePin,
    state: Phase,
}

impl Record {
    // Constructor from a separately verified exact request and bundle.
    // Equality with the closed descriptor rejects any extra intent.
    fn reserve(
        candidate: Candidate,
        req: &DeployContainerRequest,
        source: SourcePin,
    ) -> Checked<Self> {
        let owner = &req.name;
        if serde_json::to_vec(req).map_err(|_| "descriptor")?
            != serde_json::to_vec(&candidate.request(owner)).map_err(|_| "descriptor")?
        {
            return Err("descriptor");
        }
        let (_, manifest, config, id) = candidate.spec();
        let record = Self {
            owner: owner.clone(),
            cell: isolated_cell_name(owner),
            candidate,
            mapping_version: 1,
            outer_uid_count: 131072,
            outer_gid_count: 131072,
            child_uid_base: 65536,
            child_gid_base: 65536,
            child_uid_count: 65536,
            child_gid_count: 65536,
            expected_uid: id,
            expected_gid: id,
            expected_guest_uid: 65536 + id,
            expected_guest_gid: 65536 + id,
            manifest_digest: manifest.into(),
            config_digest: config.into(),
            descriptor_sha256: candidate.descriptor_sha256(owner),
            source,
            state: Phase::Reserved {},
        };
        record.validate()?;
        Ok(record)
    }

    fn validate(&self) -> Checked<()> {
        let (_, manifest, config, id) = self.candidate.spec();
        if validate_container_name(&self.owner).is_err()
            || validate_cell_name(&self.cell).is_err()
            || self.cell != isolated_cell_name(&self.owner)
            || self.mapping_version != 1
            || self.outer_uid_count != 131072
            || self.outer_gid_count != 131072
            || self.child_uid_base != 65536
            || self.child_gid_base != 65536
            || self.child_uid_count != 65536
            || self.child_gid_count != 65536
            || self.expected_uid != id
            || self.expected_gid != id
            || self.expected_guest_uid != 65536 + id
            || self.expected_guest_gid != 65536 + id
            || self.manifest_digest != manifest
            || self.config_digest != config
            || self.descriptor_sha256 != self.candidate.descriptor_sha256(&self.owner)
            || !self.source.valid()
            || self
                .state
                .stable_digest()
                .is_some_and(|s| !canonical_hex(s, 64))
        {
            return Err("invalid ledger record");
        }
        Ok(())
    }

    fn check_binding(&self, source: &SourcePin, descriptor: &str) -> Checked<()> {
        self.validate()?;
        if &self.source != source || self.descriptor_sha256 != descriptor {
            return Err("bound source or descriptor changed");
        }
        Ok(())
    }

    // Only the fresh transaction may enter Posting; callers must make this
    // transition durable BEFORE the first guest mutation. No retry after it.
    fn begin_post(&self, source: &SourcePin, descriptor: &str) -> Checked<Self> {
        self.check_binding(source, descriptor)?;
        if self.state != (Phase::Reserved {}) {
            return Err("not fresh");
        }
        let mut next = self.clone();
        next.state = Phase::Posting {};
        Ok(next)
    }

    fn register(&self, source: &SourcePin, descriptor: &str, object: &str) -> Checked<Self> {
        self.check_binding(source, descriptor)?;
        if self.state != (Phase::Posting {}) || !canonical_hex(object, 64) {
            return Err("registration unproven");
        }
        let mut next = self.clone();
        next.state = Phase::Registered {
            stable_object_sha256: object.into(),
        };
        Ok(next)
    }

    fn confirm_existing(&self, source: &SourcePin, descriptor: &str, object: &str) -> Checked<()> {
        self.check_binding(source, descriptor)?;
        if !matches!(&self.state, Phase::Registered { stable_object_sha256 } if stable_object_sha256 == object)
        {
            return Err("not the registered object");
        }
        Ok(())
    }

    // Called only after independently confirmed explicit deletion/reconciliation;
    // no guest mutation implied here. Unknown Posting may retire only unknown;
    // it must not gain an object identity through cleanup.
    fn retire(&self, confirmed_absent: bool, confirmed_object: Option<&str>) -> Checked<Self> {
        self.validate()?;
        if !confirmed_absent {
            return Err("absence unconfirmed");
        }
        let object = match &self.state {
            Phase::Posting {} if confirmed_object.is_none() => RetiredObject::Unknown {},
            Phase::Registered {
                stable_object_sha256,
            } if Some(stable_object_sha256.as_str()) == confirmed_object => RetiredObject::Known {
                stable_object_sha256: stable_object_sha256.clone(),
            },
            _ => return Err("cannot retire"),
        };
        let mut next = self.clone();
        next.state = Phase::Retired { object };
        Ok(next)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
struct Ledger(BTreeMap<String, Record>);

// Deliberately neither Clone nor Deserialize: a durable Reserved row does
// not recreate the original in-flight fresh-clone/POST authority.
// A production integration must keep this inside the serialized mutation
// transaction and issue it only AFTER the fresh reservation is persisted.
struct FreshPostPermit {
    exact_reservation: Record,
}

impl Ledger {
    fn reserve_fresh(&self, record: Record) -> Checked<(Self, FreshPostPermit)> {
        let next = self.insert_fresh(record.clone())?;
        Ok((
            next,
            FreshPostPermit {
                exact_reservation: record,
            },
        ))
    }

    fn begin_fresh_post(
        &self,
        permit: FreshPostPermit,
        source: &SourcePin,
        descriptor: &str,
    ) -> Checked<Self> {
        let previous = permit.exact_reservation;
        let next = previous.begin_post(source, descriptor)?;
        self.replace(&previous, next)
    }

    fn validate(&self) -> Checked<()> {
        let mut owners = BTreeSet::new();
        let mut objects = BTreeSet::new();
        for (cell, record) in &self.0 {
            record.validate()?;
            if cell != &record.cell
                || !owners.insert(&record.owner)
                || record
                    .state
                    .stable_digest()
                    .is_some_and(|digest| !objects.insert(digest))
            {
                return Err("ambiguous ledger");
            }
        }
        Ok(())
    }

    fn insert_fresh(&self, record: Record) -> Checked<Self> {
        if record.state != (Phase::Reserved {}) || self.0.contains_key(&record.cell) {
            return Err("cell already reserved");
        }
        let mut next = self.clone();
        next.0.insert(record.cell.clone(), record);
        next.validate()?;
        Ok(next)
    }

    // Apply a proposed transition only against exact current previous bytes,
    // preserving immutable binding even if caller constructed another Record.
    fn replace(&self, previous: &Record, next: Record) -> Checked<Self> {
        if self.0.get(&previous.cell) != Some(previous) {
            return Err("stale ledger");
        }
        let permitted = matches!(
            (&previous.state, &next.state),
            (Phase::Reserved {}, Phase::Posting {})
                | (Phase::Posting {}, Phase::Registered { .. })
                | (
                    Phase::Posting {},
                    Phase::Retired {
                        object: RetiredObject::Unknown {}
                    }
                )
        ) || matches!(
            (&previous.state,&next.state),
            (Phase::Registered {stable_object_sha256:a},
             Phase::Retired {object:RetiredObject::Known {stable_object_sha256:b}}) if a==b
        );
        let mut binding = next.clone();
        binding.state = previous.state.clone();
        if !permitted || binding != *previous {
            return Err("invalid transition");
        }
        let mut out = self.clone();
        out.0.insert(next.cell.clone(), next);
        out.validate()?;
        Ok(out)
    }
}

impl<'de> Deserialize<'de> for Ledger {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrictMap;
        impl<'de> Visitor<'de> for StrictMap {
            type Value = Ledger;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("unique canonical numeric remap ledger records")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Ledger, A::Error> {
                let mut records = BTreeMap::new();
                while let Some((cell, record)) = map.next_entry::<String, Record>()? {
                    if records.insert(cell, record).is_some() {
                        return Err(A::Error::custom("duplicate ledger cell"));
                    }
                }
                let ledger = Ledger(records);
                ledger.validate().map_err(A::Error::custom)?;
                Ok(ledger)
            }
        }
        deserializer.deserialize_map(StrictMap)
    }
}

fn fixture_source() -> SourcePin {
    SourcePin {
        source_commit: "1".repeat(40),
        init_sha256: "2".repeat(64),
        bundle: GuestBundlePin {
            manifest_sha256: "3".repeat(64),
            kernel_sha256: "4".repeat(64),
            rootfs_sha256: "5".repeat(64),
        },
    }
}
fn reserved(candidate: Candidate, owner: &str) -> Record {
    Record::reserve(candidate, &candidate.request(owner), fixture_source()).unwrap()
}
fn posting(r: &Record) -> Record {
    r.begin_post(&r.source, &r.descriptor_sha256).unwrap()
}
fn registered(r: &Record, digest: &str) -> Record {
    r.register(&r.source, &r.descriptor_sha256, digest).unwrap()
}

#[test]
fn monotonic_phases_with_exact_current_record_and_retirement() {
    for candidate in [Candidate::HttpEcho1000, Candidate::Nginx101] {
        let r = reserved(candidate, "demo");
        let p = posting(&r);
        let object = "a".repeat(64);
        let a = registered(&p, &object);
        let t = a.retire(true, Some(&object)).unwrap();
        let l = Ledger(BTreeMap::new()).insert_fresh(r.clone()).unwrap();
        let l = l.replace(&r, p.clone()).unwrap();
        assert!(l.replace(&r, p.clone()).is_err());
        let l = l.replace(&p, a.clone()).unwrap();
        assert!(
            a.confirm_existing(&a.source, &a.descriptor_sha256, &object)
                .is_ok()
        );
        assert!(
            a.confirm_existing(&a.source, &a.descriptor_sha256, &"b".repeat(64))
                .is_err()
        );
        assert!(a.retire(true, Some(&"b".repeat(64))).is_err());
        assert!(a.retire(false, Some(&object)).is_err());
        let l = l.replace(&a, t.clone()).unwrap();
        assert!(l.insert_fresh(r.clone()).is_err());
        assert!(l.replace(&t, p.clone()).is_err());
        assert!(t.begin_post(&t.source, &t.descriptor_sha256).is_err());
        assert!(p.begin_post(&p.source, &p.descriptor_sha256).is_err());
        assert!(
            a.register(&a.source, &a.descriptor_sha256, &object)
                .is_err()
        );
        assert!(
            t.confirm_existing(&t.source, &t.descriptor_sha256, &object)
                .is_err()
        );
        assert_eq!(
            l,
            serde_json::from_slice::<Ledger>(&serde_json::to_vec(&l).unwrap()).unwrap()
        );
        let u = p.retire(true, None).unwrap();
        assert!(matches!(
            u.state,
            Phase::Retired {
                object: RetiredObject::Unknown {}
            }
        ));
        assert!(p.retire(true, Some(&object)).is_err());
        assert!(r.retire(true, None).is_err());
    }
}

#[test]
fn strict_bindings_and_no_request_override() {
    let c = Candidate::HttpEcho1000;
    let r = reserved(c, "alpha");
    let mut wrong = r.source.clone();
    wrong.source_commit = "b".repeat(40);
    assert!(r.begin_post(&wrong, &r.descriptor_sha256).is_err());
    assert!(r.begin_post(&r.source, &"b".repeat(64)).is_err());
    let mut request = c.request("alpha");
    request.command.push("override".into());
    assert!(Record::reserve(c, &request, fixture_source()).is_err());
    let request = Candidate::Nginx101.request("alpha");
    assert!(Record::reserve(c, &request, fixture_source()).is_err());
    let p = posting(&r);
    assert!(
        p.register(&p.source, &p.descriptor_sha256, &"0".repeat(64))
            .is_err()
    );
    let l = Ledger(BTreeMap::new()).insert_fresh(r.clone()).unwrap();
    let mut changed = p.clone();
    changed.source = wrong;
    assert!(l.replace(&r, changed).is_err());
    let mut changed = p.clone();
    changed.state = Phase::Registered {
        stable_object_sha256: "a".repeat(64),
    };
    assert!(l.replace(&r, changed).is_err());
    let unique = reserved(c, "a--b");
    assert_eq!(unique.cell, isolated_cell_name("a--b"));
    let l = Ledger(BTreeMap::new()).insert_fresh(unique).unwrap();
    assert!(l.insert_fresh(reserved(c, "a-b")).is_err());
    let long = "a".repeat(48);
    assert_eq!(reserved(c, &long).cell, isolated_cell_name(&long));
}

#[test]
fn malformed_records_and_duplicate_keys_reject_at_load() {
    let r = reserved(Candidate::Nginx101, "demo");
    let l = Ledger(BTreeMap::new()).insert_fresh(r.clone()).unwrap();
    let good = serde_json::to_string(&l).unwrap();
    let record = serde_json::to_string(&r).unwrap();
    for malformed in [
        format!("{{\"{}\":{},\"{}\":{}}}", r.cell, record, r.cell, record),
        format!("{{\"foreign\":{record}}}"),
        good.replace("\"owner\":\"demo\",", ""),
        good.replace(
            "\"owner\":\"demo\"",
            "\"owner\":\"demo\",\"owner\":\"demo\"",
        ),
        good.replace(
            "\"mapping_version\":1",
            "\"mapping_version\":1,\"mapping_version\":1",
        ),
        good.replace("\"source_commit\":", "\"unknown\":1,\"source_commit\":"),
        good.replace(
            "\"phase\":\"reserved\"",
            "\"phase\":\"reserved\",\"phase\":\"reserved\"",
        ),
        good.replace(
            "\"phase\":\"reserved\"",
            "\"phase\":\"posting\",\"stable_object_sha256\":\"extra\"",
        ),
        good.replace("\"phase\":\"reserved\"", "\"phase\":\"registered\""),
        good.replace("\"phase\":\"reserved\"", "\"phase\":\"retired\""),
        good.replace("\"phase\":\"reserved\"", "\"phase\":\"unknown\""),
        good.replace("\"expected_guest_uid\":65637", "\"expected_guest_uid\":101"),
        good.replace(
            "\"candidate\":\"nginx101\"",
            "\"candidate\":\"http_echo1000\"",
        ),
        good.replace(&r.source.source_commit, &"A".repeat(40)),
        good.replace(&r.descriptor_sha256, &"f".repeat(64)),
        good.replace(&r.config_digest, "sha256:"),
    ] {
        assert!(
            serde_json::from_str::<Ledger>(&malformed).is_err(),
            "accepted {malformed}"
        );
    }
    let p = posting(&r);
    let t = p.retire(true, None).unwrap();
    let l = Ledger(BTreeMap::from([(t.cell.clone(), t)]));
    let good = serde_json::to_string(&l).unwrap();
    assert!(
        serde_json::from_str::<Ledger>(&good.replace(
            "\"knowledge\":\"unknown\"",
            "\"knowledge\":\"unknown\",\"stable_object_sha256\":\"extra\""
        ))
        .is_err()
    );
}

#[test]
fn fresh_authority_is_issued_only_by_new_reservation_and_not_from_loaded_rows() {
    let candidate = Candidate::HttpEcho1000;
    let r = reserved(candidate, "demo");
    let (fresh, permit) = Ledger(BTreeMap::new()).reserve_fresh(r.clone()).unwrap();
    let loaded: Ledger = serde_json::from_slice(&serde_json::to_vec(&fresh).unwrap()).unwrap();
    // A restart cannot reissue authority by rediscovering a Reserved row.
    assert!(loaded.reserve_fresh(r.clone()).is_err());
    let post = fresh
        .begin_fresh_post(permit, &r.source, &r.descriptor_sha256)
        .unwrap();
    assert_eq!(post.0[&r.cell].state, Phase::Posting {});
    assert!(post.reserve_fresh(r.clone()).is_err());
    assert!(post.replace(&r, posting(&r)).is_err());

    let (other, permit) = Ledger(BTreeMap::new()).reserve_fresh(r.clone()).unwrap();
    let unrelated = Ledger(BTreeMap::new());
    assert!(
        unrelated
            .begin_fresh_post(permit, &r.source, &r.descriptor_sha256)
            .is_err()
    );
    assert_eq!(other.0[&r.cell].state, Phase::Reserved {});
}

#[test]
fn cross_record_stable_object_cannot_reappear() {
    let a = registered(
        &posting(&reserved(Candidate::HttpEcho1000, "a")),
        &"a".repeat(64),
    );
    let b = registered(
        &posting(&reserved(Candidate::Nginx101, "b")),
        &"a".repeat(64),
    );
    for first in [a.clone(), a.retire(true, Some(&"a".repeat(64))).unwrap()] {
        let ledger = Ledger(BTreeMap::from([
            (first.cell.clone(), first),
            (b.cell.clone(), b.clone()),
        ]));
        assert!(ledger.validate().is_err());
        assert!(serde_json::from_slice::<Ledger>(&serde_json::to_vec(&ledger).unwrap()).is_err());
    }
}

// A projected, TEST-ONLY cross-registry consistency oracle. It does not
// deserialize the actual PersistedState, modify its schema gates, or perform
// disk/runtime verification. Future projection must use the exact registries
// and fail closed rather than fill missing evidence with synthetic defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ProjectedVariant {
    Standard,
    WorkloadRootRemapV1,
    NumericRemapV1,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CellProjection {
    name: String,
    ip: String,
    kind: ironcell_core::CellKind,
    variant: ProjectedVariant,
    source: Option<SourcePin>,
    numeric_owner: Option<String>,
    old_remap_owner: Option<String>,
    volume_owner: Option<String>,
    registered_count: usize,
    reserved_memory_mib: u64,
    vcpus: u32,
    memory_mib: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkloadProjection {
    name: String,
    cell: String,
    candidate: Option<Candidate>,
    image: String,
    descriptor_sha256: String,
    memory_mib: u64,
    vcpus: u32,
    legacy_profile: Option<ironcell_core::RuntimeProfile>,
    guest_only: bool,
    colocated: bool,
    port_count: usize,
    volume_count: usize,
    stack: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingProjection {
    cell: String,
    candidate: Option<Candidate>,
    descriptor_sha256: String,
    old_profile: Option<ironcell_core::RuntimeProfile>,
    guest_only: bool,
    named_volumes: bool,
    intents: Vec<RuleProjection>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleProjection {
    cell: String,
    owner: String,
    target_ip: String,
    active: bool,
}

fn unique_map<'de, D, V>(d: D) -> Result<BTreeMap<String, V>, D::Error>
where
    D: Deserializer<'de>,
    V: Deserialize<'de>,
{
    struct Unique<V>(std::marker::PhantomData<V>);
    impl<'de, V: Deserialize<'de>> Visitor<'de> for Unique<V> {
        type Value = BTreeMap<String, V>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("map with no repeated keys")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
            let mut out = BTreeMap::new();
            while let Some((key, value)) = a.next_entry()? {
                if out.insert(key, value).is_some() {
                    return Err(A::Error::custom("duplicate registry key"));
                }
            }
            Ok(out)
        }
    }
    d.deserialize_map(Unique(std::marker::PhantomData))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistryProjection {
    schema: u32,
    // Missing is the only acceptable pre-10 representation. An explicit
    // empty/null numeric field must not make a manually downgraded file valid.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_ledger"
    )]
    numeric: Option<Ledger>,
    #[serde(deserialize_with = "unique_map")]
    cells: BTreeMap<String, CellProjection>,
    #[serde(deserialize_with = "unique_map")]
    workloads: BTreeMap<String, WorkloadProjection>,
    #[serde(deserialize_with = "unique_map")]
    pending: BTreeMap<String, PendingProjection>,
    #[serde(deserialize_with = "unique_map")]
    guest_only: BTreeMap<String, String>,
    #[serde(deserialize_with = "unique_map")]
    old_remap_ids: BTreeMap<String, String>,
    #[serde(deserialize_with = "unique_map")]
    spec_hashes: BTreeMap<String, String>,
    desired_cells: BTreeSet<String>,
    desired_workloads: BTreeSet<String>,
    rules: Vec<RuleProjection>,
}
fn present_ledger<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Ledger>, D::Error> {
    // A present null must not be indistinguishable from an absent field.
    Ledger::deserialize(d).map(Some)
}
fn supported_schema(v: u32) -> bool {
    [1, 2, 3, 4, 5, 6, 7, 8, 9, 10].contains(&v)
}
fn guest_only_schema(v: u32) -> bool {
    matches!(v, 9 | 10)
}
fn ip(raw: &str) -> Option<std::net::Ipv4Addr> {
    let parsed = raw.parse::<std::net::Ipv4Addr>().ok()?;
    (parsed.to_string() == raw).then_some(parsed)
}

#[derive(Debug, PartialEq, Eq)]
enum DiskProjection {
    VerifiedNoSnapshots,
    SnapshotAlias,
    Unknown,
}
impl RegistryProjection {
    // All legacy predicates are still independently necessary. This oracle
    // only checks the new cross-record fence and guest-only coexistence.
    fn validate(&self) -> Checked<()> {
        if !supported_schema(self.schema)
            || (self.schema == 10) != self.numeric.is_some()
            || (!self.guest_only.is_empty() && !guest_only_schema(self.schema))
        {
            return Err("unsupported or inconsistent schema");
        }
        let empty = Ledger(BTreeMap::new());
        let ledger = self.numeric.as_ref().unwrap_or(&empty);
        ledger.validate()?;
        for (key, cell) in &self.cells {
            // No numeric-looking cell or owner field outside the exact ledger.
            if (cell.variant == ProjectedVariant::NumericRemapV1) != ledger.0.contains_key(key)
                || (cell.numeric_owner.is_some() && !ledger.0.contains_key(key))
            {
                return Err("unbound numeric variant");
            }
        }
        for (key, item) in &self.workloads {
            if item.candidate.is_some()
                && !ledger.0.get(&item.cell).is_some_and(|r| &r.owner == key)
            {
                return Err("unbound numeric workload");
            }
        }
        for (key, pending) in &self.pending {
            if pending.candidate.is_some()
                && !ledger.0.get(&pending.cell).is_some_and(|r| &r.owner == key)
            {
                return Err("unbound numeric pending");
            }
        }

        for (key, record) in &ledger.0 {
            let cell = self.cells.get(key).ok_or("missing numeric cell")?;
            let address = ip(&cell.ip).ok_or("invalid numeric IP")?;
            if cell.name != *key
                || cell.kind != ironcell_core::CellKind::Isolated
                || cell.variant != ProjectedVariant::NumericRemapV1
                || cell.numeric_owner.as_ref() != Some(&record.owner)
                || cell.source.as_ref() != Some(&record.source)
                || cell.old_remap_owner.is_some()
                || cell.volume_owner.is_some()
                || cell.memory_mib != 128
                || cell.vcpus != 1
                || self.cells.iter().any(|(other, c)| {
                    other != key
                        && (c.name == *key
                            || ip(&c.ip) == Some(address)
                            || c.old_remap_owner.as_ref() == Some(&record.owner)
                            || c.volume_owner.as_ref() == Some(&record.owner)
                            || c.numeric_owner.as_ref() == Some(&record.owner))
                })
                || self.guest_only.contains_key(key)
                || self.guest_only.values().any(|owner| owner == &record.owner)
                || self.old_remap_ids.contains_key(&record.owner)
                || self
                    .rules
                    .iter()
                    .chain(self.pending.values().flat_map(|p| &p.intents))
                    .any(|rule| {
                        rule.cell == *key
                            || rule.owner == record.owner
                            || rule.target_ip.parse::<std::net::Ipv4Addr>().ok() == Some(address)
                    })
            {
                return Err("numeric cell binding or publication overlap");
            }

            // Check every row that references either side, not just the
            // canonical map entry. This catches mismatched labels and aliases.
            if self.workloads.iter().any(|(name, item)| {
                (name == &record.owner || item.name == record.owner || item.cell == *key)
                    && !(name == &record.owner && item.name == record.owner && item.cell == *key)
            }) || self.pending.iter().any(|(name, p)| {
                (name == &record.owner || p.cell == *key)
                    && !(name == &record.owner && p.cell == *key)
            }) {
                return Err("numeric owner alias");
            }
            let workload = self.workloads.get(&record.owner);
            let pending = self.pending.get(&record.owner);
            let spec = self.spec_hashes.get(&record.owner);
            let desired = self.desired_workloads.contains(&record.owner);
            let wanted_cell = self.desired_cells.contains(key);
            match &record.state {
                Phase::Reserved {} | Phase::Retired { .. } => {
                    if workload.is_some()
                        || pending.is_some()
                        || spec.is_some()
                        || desired
                        || wanted_cell
                        || cell.registered_count != 0
                        || cell.reserved_memory_mib != 0
                    {
                        return Err("inactive phase has live registry intent");
                    }
                }
                Phase::Posting {} => {
                    let p = pending.ok_or("missing exact pending reservation")?;
                    if workload.is_some()
                        || spec.is_some()
                        || desired
                        || wanted_cell
                        || cell.registered_count != 0
                        || cell.reserved_memory_mib != 0
                        || p.candidate != Some(record.candidate)
                        || p.descriptor_sha256 != record.descriptor_sha256
                        || p.old_profile.is_some()
                        || p.guest_only
                        || p.named_volumes
                        || !p.intents.is_empty()
                    {
                        return Err("inconsistent posting fence");
                    }
                }
                Phase::Registered { .. } | Phase::Retiring { .. } => {
                    let item = workload.ok_or("registered workload missing")?;
                    if pending.is_some()
                        || spec != Some(&record.descriptor_sha256)
                        || cell.registered_count != 1
                        || cell.reserved_memory_mib != 128
                        || item.candidate != Some(record.candidate)
                        || item.image != record.candidate.spec().0
                        || item.descriptor_sha256 != record.descriptor_sha256
                        || item.memory_mib != 128
                        || item.vcpus != 1
                        || item.legacy_profile.is_some()
                        || item.guest_only
                        || item.colocated
                        || item.port_count != 0
                        || item.volume_count != 0
                        || item.stack
                    {
                        return Err("registered descriptor mismatch");
                    }
                    // Desired flags are permitted only on Registered records;
                    // a stopped cell may retain workload intent. Neither
                    // flag establishes actual runtime state.
                }
            }
        }
        Ok(())
    }

    // The prospective inert reader is narrower than the structural model:
    // until lifecycle/recovery is reviewed, do not allow any numeric variant
    // records into the actual daemon registry. Only empty schema10 can be
    // round-tripped, preserving the floor, no migration or implicit selection.
    fn validate_inert(&self) -> Checked<()> {
        self.validate()?;
        if self.numeric.as_ref().is_some_and(|l| !l.0.is_empty()) {
            return Err("numeric registry needs unsupported lifecycle");
        }
        Ok(())
    }

    // Prospective admission check: no existing cell, owner, or prospective
    // IP may alias existing metadata, even if a rule is labelled elsewhere.
    // Disk absence is an independent caller-supplied verified fact, not JSON.
    fn check_fresh(
        &self,
        record: &Record,
        prospective_ip: &str,
        disk: DiskProjection,
    ) -> Checked<()> {
        self.validate()?;
        record.validate()?;
        let address = ip(prospective_ip).ok_or("invalid prospective IP")?;
        if self.schema != 10
            || record.state != (Phase::Reserved {})
            || disk != DiskProjection::VerifiedNoSnapshots
            || self
                .numeric
                .as_ref()
                .is_some_and(|l| l.0.contains_key(&record.cell))
            || self.cells.iter().any(|(name, c)| {
                name == &record.cell
                    || c.name == record.cell
                    || ip(&c.ip) == Some(address)
                    || c.numeric_owner.as_ref() == Some(&record.owner)
                    || c.old_remap_owner.as_ref() == Some(&record.owner)
                    || c.volume_owner.as_ref() == Some(&record.owner)
            })
            || self.guest_only.contains_key(&record.cell)
            || self.guest_only.values().any(|o| o == &record.owner)
            || self.old_remap_ids.contains_key(&record.owner)
            || self.spec_hashes.contains_key(&record.owner)
            || self.desired_cells.contains(&record.cell)
            || self.desired_workloads.contains(&record.owner)
            || self
                .workloads
                .iter()
                .any(|(n, c)| n == &record.owner || c.name == record.owner || c.cell == record.cell)
            || self
                .pending
                .iter()
                .any(|(n, p)| n == &record.owner || p.cell == record.cell)
            || self
                .rules
                .iter()
                .chain(self.pending.values().flat_map(|p| &p.intents))
                .any(|r| {
                    r.cell == record.cell
                        || r.owner == record.owner
                        || r.target_ip.parse::<std::net::Ipv4Addr>().ok() == Some(address)
                })
        {
            return Err("numeric admission not verified fresh");
        }
        Ok(())
    }
}

fn projection(schema: u32) -> RegistryProjection {
    RegistryProjection {
        schema,
        numeric: (schema == 10).then(|| Ledger(BTreeMap::new())),
        cells: BTreeMap::new(),
        workloads: BTreeMap::new(),
        pending: BTreeMap::new(),
        guest_only: BTreeMap::new(),
        old_remap_ids: BTreeMap::new(),
        spec_hashes: BTreeMap::new(),
        desired_cells: BTreeSet::new(),
        desired_workloads: BTreeSet::new(),
        rules: vec![],
    }
}
fn cell_projection(record: &Record) -> CellProjection {
    CellProjection {
        name: record.cell.clone(),
        ip: "10.77.0.10".into(),
        kind: ironcell_core::CellKind::Isolated,
        variant: ProjectedVariant::NumericRemapV1,
        source: Some(record.source.clone()),
        numeric_owner: Some(record.owner.clone()),
        old_remap_owner: None,
        volume_owner: None,
        registered_count: 0,
        reserved_memory_mib: 0,
        vcpus: 1,
        memory_mib: 128,
    }
}
fn workload_projection(record: &Record) -> WorkloadProjection {
    WorkloadProjection {
        name: record.owner.clone(),
        cell: record.cell.clone(),
        candidate: Some(record.candidate),
        image: record.candidate.spec().0.into(),
        descriptor_sha256: record.descriptor_sha256.clone(),
        memory_mib: 128,
        vcpus: 1,
        legacy_profile: None,
        guest_only: false,
        colocated: false,
        port_count: 0,
        volume_count: 0,
        stack: false,
    }
}
fn pending_projection(record: &Record) -> PendingProjection {
    PendingProjection {
        cell: record.cell.clone(),
        candidate: Some(record.candidate),
        descriptor_sha256: record.descriptor_sha256.clone(),
        old_profile: None,
        guest_only: false,
        named_volumes: false,
        intents: vec![],
    }
}
fn projected_record(record: &Record) -> RegistryProjection {
    let mut p = projection(10);
    p.numeric = Some(Ledger(BTreeMap::from([(
        record.cell.clone(),
        record.clone(),
    )])));
    let mut c = cell_projection(record);
    match record.state {
        Phase::Posting {} => {
            p.pending
                .insert(record.owner.clone(), pending_projection(record));
        }
        Phase::Registered { .. } | Phase::Retiring { .. } => {
            p.workloads
                .insert(record.owner.clone(), workload_projection(record));
            p.spec_hashes
                .insert(record.owner.clone(), record.descriptor_sha256.clone());
            c.registered_count = 1;
            c.reserved_memory_mib = 128;
        }
        _ => {}
    }
    p.cells.insert(record.cell.clone(), c);
    p
}
fn unrelated_guest_only(p: &mut RegistryProjection) {
    let r = reserved(Candidate::Nginx101, "private");
    let mut c = cell_projection(&r);
    c.ip = "10.77.0.22".into();
    c.variant = ProjectedVariant::Standard;
    c.source = None;
    c.numeric_owner = None;
    p.cells.insert(r.cell.clone(), c);
    p.guest_only.insert(r.cell, r.owner);
}
fn mislabeled_rule() -> RuleProjection {
    RuleProjection {
        cell: "unrelated".into(),
        owner: "other".into(),
        target_ip: "10.77.0.10".into(),
        active: false,
    }
}

#[test]
fn schema_projection_preserves_explicit_legacy_floors_and_never_migrates() {
    for schema in [1, 2, 3, 4, 5, 6, 7, 8, 9, 10] {
        let p = projection(schema);
        let wire = serde_json::to_string(&p).unwrap();
        let recovered: RegistryProjection = serde_json::from_str(&wire).unwrap();
        assert_eq!(p, recovered);
        assert!(recovered.validate_inert().is_ok());
        assert_eq!(wire.contains("\"numeric\""), schema == 10);
    }
    for schema in [0, 11, 100, u32::MAX] {
        assert!(projection(schema).validate().is_err());
    }
    let mut old = projection(9);
    unrelated_guest_only(&mut old);
    assert!(old.validate_inert().is_ok());
    let mut mixed = projection(10);
    unrelated_guest_only(&mut mixed);
    assert!(mixed.validate_inert().is_ok());
    let mut wrong = old.clone();
    wrong.schema = 8;
    assert!(wrong.validate().is_err());
    wrong = old.clone();
    wrong.numeric = Some(Ledger(BTreeMap::new()));
    assert!(wrong.validate().is_err());
    let mut wrong = projection(10);
    wrong.numeric = None;
    assert!(wrong.validate().is_err());
    let raw = serde_json::to_string(&old).unwrap();
    assert!(
        serde_json::from_str::<RegistryProjection>(
            &raw.replace("\"schema\":9", "\"schema\":9,\"numeric\":null")
        )
        .is_err()
    );
}

#[test]
fn phase_cross_registry_projection_requires_exact_rows_and_no_inert_active_registry() {
    let r = reserved(Candidate::HttpEcho1000, "echo");
    let p = posting(&r);
    let a = registered(&p, &"a".repeat(64));
    let t = a.retire(true, Some(&"a".repeat(64))).unwrap();
    let u = p.retire(true, None).unwrap();
    for record in [&r, &p, &a, &t, &u] {
        let mut state = projected_record(record);
        unrelated_guest_only(&mut state);
        assert!(state.validate().is_ok());
        assert!(state.validate_inert().is_err());
        let encoded = serde_json::to_string(&state).unwrap();
        let loaded: RegistryProjection = serde_json::from_str(&encoded).unwrap();
        assert_eq!(loaded, state);
        let mut downgrade = loaded.clone();
        downgrade.schema = 9;
        assert!(downgrade.validate().is_err());
        let mut wrong = state.clone();
        wrong.cells.remove(&record.cell);
        assert!(wrong.validate().is_err());
        let mut wrong = state.clone();
        wrong.cells.get_mut(&record.cell).unwrap().variant = ProjectedVariant::Standard;
        assert!(wrong.validate().is_err());
        let mut wrong = state.clone();
        wrong
            .cells
            .get_mut(&record.cell)
            .unwrap()
            .source
            .as_mut()
            .unwrap()
            .source_commit = "f".repeat(40);
        assert!(wrong.validate().is_err());
        let mut wrong = state.clone();
        wrong.rules.push(mislabeled_rule());
        assert!(wrong.validate().is_err());
        let mut wrong = state.clone();
        wrong
            .guest_only
            .insert("elsewhere".into(), record.owner.clone());
        assert!(wrong.validate().is_err());
        if !matches!(record.state, Phase::Registered { .. }) {
            let mut wrong = state.clone();
            wrong.desired_workloads.insert(record.owner.clone());
            assert!(wrong.validate().is_err());
        }
    }
    let mut wrong = projected_record(&p);
    wrong.pending.clear();
    assert!(wrong.validate().is_err());
    let mut wrong = projected_record(&a);
    wrong.spec_hashes.clear();
    assert!(wrong.validate().is_err());
    let mut wrong = projected_record(&a);
    wrong.workloads.get_mut(&a.owner).unwrap().colocated = true;
    assert!(wrong.validate().is_err());
    let mut wrong = projected_record(&t);
    wrong
        .workloads
        .insert(t.owner.clone(), workload_projection(&t));
    assert!(wrong.validate().is_err());
}

#[test]
fn numeric_projection_rejects_aliases_in_both_rows_and_hidden_publication_intents() {
    let r = reserved(Candidate::Nginx101, "nginx");
    let a = registered(&posting(&r), &"a".repeat(64));
    let valid = projected_record(&a);
    let mut wrong = valid.clone();
    let mut alias = cell_projection(&r);
    alias.name = "other".into();
    alias.numeric_owner = None;
    alias.source = None;
    alias.variant = ProjectedVariant::Standard;
    wrong.cells.insert("other".into(), alias);
    assert!(wrong.validate().is_err());

    let mut wrong = valid.clone();
    wrong.pending.insert(
        "foreign".into(),
        PendingProjection {
            cell: "unrelated".into(),
            candidate: None,
            descriptor_sha256: "unknown".into(),
            old_profile: None,
            guest_only: false,
            named_volumes: false,
            intents: vec![mislabeled_rule()],
        },
    );
    assert!(wrong.validate().is_err());
    let mut wrong = valid.clone();
    wrong
        .workloads
        .insert("foreign".into(), workload_projection(&a));
    assert!(wrong.validate().is_err());
    let mut wrong = valid.clone();
    wrong.workloads.get_mut(&r.owner).unwrap().cell = "foreign".into();
    assert!(wrong.validate().is_err());
    let mut wrong = valid.clone();
    wrong.old_remap_ids.insert(r.owner.clone(), "b".repeat(64));
    assert!(wrong.validate().is_err());
    let mut wrong = valid.clone();
    wrong.cells.get_mut(&r.cell).unwrap().volume_owner = Some(r.owner.clone());
    assert!(wrong.validate().is_err());
    let mut wrong = valid.clone();
    wrong.cells.get_mut(&r.cell).unwrap().ip = "10.077.0.10".into();
    assert!(wrong.validate().is_err());
    let mut wrong = valid.clone();
    wrong.numeric = Some(Ledger(BTreeMap::new()));
    assert!(wrong.validate().is_err());

    let encoded = serde_json::to_string(&valid).unwrap();
    let cell = serde_json::to_string(&valid.cells[&r.cell]).unwrap();
    let original = format!("\"{}\":{}", r.cell, cell);
    let duplicate = format!("{original},{original}");
    assert!(
        serde_json::from_str::<RegistryProjection>(&encoded.replace(&original, &duplicate))
            .is_err()
    );
    assert!(
        serde_json::from_str::<RegistryProjection>(
            &encoded.replace("\"schema\":10", "\"schema\":10,\"schema\":10")
        )
        .is_err()
    );
}

#[test]
fn prospective_admission_requires_fresh_owner_cell_ip_and_independent_disk_absence() {
    let r = reserved(Candidate::Nginx101, "nginx");
    let valid = projection(10);
    assert!(
        valid
            .check_fresh(&r, "10.77.0.10", DiskProjection::VerifiedNoSnapshots)
            .is_ok()
    );
    for bad in [DiskProjection::Unknown, DiskProjection::SnapshotAlias] {
        assert!(valid.check_fresh(&r, "10.77.0.10", bad).is_err());
    }
    assert!(
        projection(9)
            .check_fresh(&r, "10.77.0.10", DiskProjection::VerifiedNoSnapshots)
            .is_err()
    );
    let t = posting(&r).retire(true, None).unwrap();
    assert!(
        projected_record(&t)
            .check_fresh(&r, "10.77.0.11", DiskProjection::VerifiedNoSnapshots)
            .is_err()
    );
    let mut wrong = valid.clone();
    wrong.rules.push(mislabeled_rule());
    assert!(
        wrong
            .check_fresh(&r, "10.77.0.10", DiskProjection::VerifiedNoSnapshots)
            .is_err()
    );
    let mut wrong = valid.clone();
    wrong.pending.insert(
        "other".into(),
        PendingProjection {
            cell: "other".into(),
            candidate: None,
            descriptor_sha256: "unknown".into(),
            old_profile: None,
            guest_only: false,
            named_volumes: false,
            intents: vec![mislabeled_rule()],
        },
    );
    assert!(
        wrong
            .check_fresh(&r, "10.77.0.10", DiskProjection::VerifiedNoSnapshots)
            .is_err()
    );
    let mut wrong = valid.clone();
    unrelated_guest_only(&mut wrong);
    assert!(
        wrong
            .check_fresh(&r, "10.77.0.22", DiskProjection::VerifiedNoSnapshots)
            .is_err()
    );
    assert!(
        wrong
            .check_fresh(&r, "10.77.0.10", DiskProjection::VerifiedNoSnapshots)
            .is_ok()
    );
}

// Fixed release-Echo refinement of the earlier prospective two-candidate
// oracle. Not a real daemon state format, guest receipt verifier or effect.
mod release_echo {
    use super::*;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum ReleaseVariant {
        DisjointNumericEchoReleaseV1,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ReleaseRegistry {
        variant: ReleaseVariant,
        registry: RegistryProjection,
    }

    #[derive(Debug, PartialEq, Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Proof {
        name: String,
        image: String,
        status: String,
        profile: String,
        version: u32,
        container_id_sha256: String,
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
    impl Proof {
        fn exact(&self, r: &Record) -> bool {
            self.name == r.owner
                && self.image == Candidate::HttpEcho1000.spec().0
                && self.status == "running"
                && self.profile == "http_echo_numeric_v1"
                && self.version == 1
                && canonical_hex(&self.container_id_sha256, 64)
                && self.manifest_digest == r.manifest_digest
                && self.config_digest == r.config_digest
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
    #[derive(Debug, PartialEq, Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Removed {
        name: String,
        status: String,
        container_id_sha256: String,
    }

    // A nonserial lease for the same in-flight POST. The existence of a
    // persisted Posting row does not grant another POST or receipt authority.
    struct PostLease {
        exact: Record,
    }
    struct RetireLease {
        exact: Record,
    }

    impl ReleaseRegistry {
        fn empty() -> Self {
            Self {
                variant: ReleaseVariant::DisjointNumericEchoReleaseV1,
                registry: projection(10),
            }
        }
        fn ledger(&self) -> Checked<&Ledger> {
            self.registry
                .numeric
                .as_ref()
                .ok_or("missing release ledger")
        }
        fn validate(&self) -> Checked<()> {
            self.registry.validate()?;
            if self.registry.schema != 10 {
                return Err("release requires exact schema10");
            }
            for r in self.ledger()?.0.values() {
                if r.candidate != Candidate::HttpEcho1000
                    || self.registry.desired_cells.contains(&r.cell)
                    || self.registry.desired_workloads.contains(&r.owner)
                    || matches!(
                        r.state,
                        Phase::Retired {
                            object: RetiredObject::Unknown {}
                        }
                    )
                {
                    return Err("invalid closed release phase or desired intent");
                }
            }
            Ok(())
        }
        fn decode(bytes: &[u8]) -> Checked<Self> {
            let state: Self = serde_json::from_slice(bytes).map_err(|_| "invalid release model")?;
            state.validate()?;
            // The parent typed decoder rejects duplicate map/struct keys.
            // Compare semantic canonical JSON as well, so BTreeSet cannot
            // silently discard duplicate or noncanonical desired entries.
            let raw: serde_json::Value =
                serde_json::from_slice(bytes).map_err(|_| "invalid release model")?;
            if serde_json::to_value(&state).map_err(|_| "invalid release model")? != raw {
                return Err("noncanonical release model");
            }
            Ok(state)
        }
        // Before even a generic existing-match fast path, guard both
        // canonical selection and durable owner; do not allow an alias to
        // claim an exact-match means numeric repeat admission.
        fn ordinary_allowed(
            &self,
            owner: &str,
            cell: &str,
            prospective_ip: Option<&str>,
        ) -> Checked<()> {
            self.validate()?;
            let prospective = prospective_ip
                .map(|v| ip(v).ok_or("invalid prospective IP"))
                .transpose()?;
            if self.ledger()?.0.values().any(|r| {
                r.owner == owner
                    || r.cell == cell
                    || r.cell == isolated_cell_name(owner)
                    || prospective.is_some_and(|address| {
                        self.registry.cells.get(&r.cell).and_then(|c| ip(&c.ip)) == Some(address)
                    })
            }) {
                return Err("numeric ownership cannot enter ordinary match or selection");
            }
            Ok(())
        }
        fn publish_allowed(&self, rule: &RuleProjection) -> Checked<()> {
            self.validate()?;
            let target = ip(&rule.target_ip).ok_or("invalid publication IP")?;
            if self.ledger()?.0.values().any(|r| {
                r.owner == rule.owner
                    || r.cell == rule.cell
                    || self.registry.cells.get(&r.cell).and_then(|c| ip(&c.ip)) == Some(target)
            }) {
                return Err("numeric publication denied");
            }
            Ok(())
        }
        fn reserve(
            &self,
            r: Record,
            address: &str,
            disk: DiskProjection,
        ) -> Checked<(Self, FreshPostPermit)> {
            self.validate()?;
            if r.candidate != Candidate::HttpEcho1000 {
                return Err("closed Echo only");
            }
            self.registry.check_fresh(&r, address, disk)?;
            let (ledger, permit) = self.ledger()?.reserve_fresh(r.clone())?;
            let mut next = self.clone();
            let mut cell = cell_projection(&r);
            cell.ip = address.into();
            next.registry.cells.insert(r.cell.clone(), cell);
            next.registry.numeric = Some(ledger);
            next.validate()?;
            Ok((next, permit))
        }
        fn begin_post(
            &self,
            permit: FreshPostPermit,
            verified_source: &SourcePin,
        ) -> Checked<(Self, PostLease)> {
            self.validate()?;
            let previous = permit.exact_reservation.clone();
            let ledger = self.ledger()?.begin_fresh_post(
                permit,
                verified_source,
                &previous.descriptor_sha256,
            )?;
            let exact = ledger.0[&previous.cell].clone();
            let mut next = self.clone();
            next.registry.numeric = Some(ledger);
            next.registry
                .pending
                .insert(exact.owner.clone(), pending_projection(&exact));
            next.validate()?;
            Ok((next, PostLease { exact }))
        }
        // Caller still needs independently authenticated current VMM/asset
        // checks before both responses. Boolean is a projected test fact.
        fn register(
            &self,
            lease: PostLease,
            first: &Proof,
            second: &Proof,
            current_binding_verified: bool,
        ) -> Checked<Self> {
            self.validate()?;
            let r = lease.exact;
            if !current_binding_verified
                || self.ledger()?.0.get(&r.cell) != Some(&r)
                || r.state != (Phase::Posting {})
                || !first.exact(&r)
                || first != second
            {
                return Err("registration evidence not exact");
            }
            let registered =
                r.register(&r.source, &r.descriptor_sha256, &first.container_id_sha256)?;
            let mut next = self.clone();
            next.registry.numeric = Some(self.ledger()?.replace(&r, registered.clone())?);
            next.registry.pending.remove(&r.owner);
            next.registry
                .workloads
                .insert(r.owner.clone(), workload_projection(&registered));
            next.registry
                .spec_hashes
                .insert(r.owner.clone(), r.descriptor_sha256.clone());
            let cell = next.registry.cells.get_mut(&r.cell).ok_or("missing cell")?;
            cell.registered_count = 1;
            cell.reserved_memory_mib = 128;
            next.validate()?;
            Ok(next)
        }
        fn confirm_existing(
            &self,
            cell: &str,
            proof: &Proof,
            current_binding_verified: bool,
        ) -> Checked<()> {
            self.validate()?;
            let r = self.ledger()?.0.get(cell).ok_or("no numeric cell")?;
            if !current_binding_verified || !proof.exact(r) {
                return Err("unconfirmed current proof");
            }
            r.confirm_existing(&r.source, &r.descriptor_sha256, &proof.container_id_sha256)
        }
        // Retiring must be durable before an exact delete. Retiring does
        // not authorize another delete after restart, nor lose the ID.
        fn begin_retire(
            &self,
            cell: &str,
            stopped: &Removed,
            current_binding_verified: bool,
        ) -> Checked<(Self, RetireLease)> {
            self.validate()?;
            let r = self.ledger()?.0.get(cell).ok_or("no numeric cell")?;
            if !current_binding_verified || stopped.name != r.owner || stopped.status != "stopped" {
                return Err("unconfirmed cleanup identity");
            }
            r.confirm_existing(
                &r.source,
                &r.descriptor_sha256,
                &stopped.container_id_sha256,
            )?;
            let mut next = self.clone();
            let mut exact = r.clone();
            exact.state = Phase::Retiring {
                stable_object_sha256: stopped.container_id_sha256.clone(),
            };
            next.registry
                .numeric
                .as_mut()
                .unwrap()
                .0
                .insert(cell.into(), exact.clone());
            next.validate()?;
            Ok((next, RetireLease { exact }))
        }
        fn finish_retire(
            &self,
            lease: RetireLease,
            removed: &Removed,
            verified_empty: bool,
            current_binding_verified: bool,
        ) -> Checked<Self> {
            self.validate()?;
            let r = lease.exact;
            if !verified_empty
                || !current_binding_verified
                || self.ledger()?.0.get(&r.cell) != Some(&r)
                || !matches!(&r.state,Phase::Retiring{stable_object_sha256} if stable_object_sha256==&removed.container_id_sha256)
                || removed.name != r.owner
                || removed.status != "deleted"
            {
                return Err("retirement unconfirmed");
            }
            let mut next = self.clone();
            let mut retired = r.clone();
            retired.state = Phase::Retired {
                object: RetiredObject::Known {
                    stable_object_sha256: removed.container_id_sha256.clone(),
                },
            };
            next.registry
                .numeric
                .as_mut()
                .unwrap()
                .0
                .insert(r.cell.clone(), retired);
            next.registry.workloads.remove(&r.owner);
            next.registry.spec_hashes.remove(&r.owner);
            let cell = next.registry.cells.get_mut(&r.cell).ok_or("missing cell")?;
            cell.registered_count = 0;
            cell.reserved_memory_mib = 0;
            next.validate()?;
            Ok(next)
        }
    }

    fn proof_value(r: &Record, id: &str) -> serde_json::Value {
        json!({"name":r.owner,"image":Candidate::HttpEcho1000.spec().0,
            "status":"running","profile":"http_echo_numeric_v1","version":1,"container_id_sha256":id,
            "manifest_digest":r.manifest_digest,"config_digest":r.config_digest,
            "outer_uid_count":131072,"outer_gid_count":131072,"child_uid_base":65536,
            "child_gid_base":65536,"child_uid_count":65536,"child_gid_count":65536,
            "guest_uid":66536,"guest_gid":66536,"distinct_user_namespace":true,
            "zero_capabilities":true,"no_new_privileges":true,"seccomp_filter":true,
            "pids_limit":512,"no_ports":true})
    }
    fn proof(r: &Record, id: &str) -> Proof {
        serde_json::from_value(proof_value(r, id)).unwrap()
    }
    fn stopped(r: &Record, id: &str) -> Removed {
        Removed {
            name: r.owner.clone(),
            status: "stopped".into(),
            container_id_sha256: id.into(),
        }
    }
    fn restore(r: &ReleaseRegistry) -> ReleaseRegistry {
        ReleaseRegistry::decode(&serde_json::to_vec(r).unwrap()).unwrap()
    }
    fn fixture() -> (Record, ReleaseRegistry, PostLease) {
        let r = reserved(Candidate::HttpEcho1000, "echo");
        let (s, permit) = ReleaseRegistry::empty()
            .reserve(r.clone(), "10.77.0.10", DiskProjection::VerifiedNoSnapshots)
            .unwrap();
        let (posting, lease) = s.begin_post(permit, &r.source).unwrap();
        (r, posting, lease)
    }
    #[test]
    fn release_lifecycle_requires_live_leases_and_keeps_stable_identity() {
        let r = reserved(Candidate::HttpEcho1000, "echo");
        let e = ReleaseRegistry::empty();
        assert!(
            e.reserve(
                reserved(Candidate::Nginx101, "wrong"),
                "10.77.0.10",
                DiskProjection::VerifiedNoSnapshots
            )
            .is_err()
        );
        let (s, permit) = e
            .reserve(r.clone(), "10.77.0.10", DiskProjection::VerifiedNoSnapshots)
            .unwrap();
        assert!(
            restore(&s)
                .reserve(r.clone(), "10.77.0.10", DiskProjection::VerifiedNoSnapshots)
                .is_err()
        );
        let (p, lease) = s.begin_post(permit, &r.source).unwrap();
        let object = "a".repeat(64);
        let exact = proof(&r, &object);
        let recovered = restore(&p);
        assert!(
            recovered
                .reserve(r.clone(), "10.77.0.11", DiskProjection::VerifiedNoSnapshots)
                .is_err()
        );
        assert!(recovered.confirm_existing(&r.cell, &exact, true).is_err());
        assert!(
            recovered
                .begin_retire(&r.cell, &stopped(&r, &object), true)
                .is_err()
        );
        let a = p.register(lease, &exact, &exact, true).unwrap();
        let a = restore(&a);
        assert!(a.confirm_existing(&r.cell, &exact, true).is_ok());
        assert!(
            a.confirm_existing(&r.cell, &proof(&r, &"b".repeat(64)), true)
                .is_err()
        );
        assert!(
            a.begin_retire(&r.cell, &stopped(&r, &"b".repeat(64)), true)
                .is_err()
        );
        let mut wrong_stop = stopped(&r, &object);
        wrong_stop.status = "running".into();
        assert!(a.begin_retire(&r.cell, &wrong_stop, true).is_err());
        wrong_stop.status = "stopped".into();
        wrong_stop.name = "foreign".into();
        assert!(a.begin_retire(&r.cell, &wrong_stop, true).is_err());
        let (t, lease) = a
            .begin_retire(&r.cell, &stopped(&r, &object), true)
            .unwrap();
        let crashed = restore(&t);
        assert!(
            crashed
                .begin_retire(&r.cell, &stopped(&r, &object), true)
                .is_err()
        );
        assert!(crashed.confirm_existing(&r.cell, &exact, true).is_err());
        assert!(
            crashed
                .reserve(r.clone(), "10.77.0.11", DiskProjection::VerifiedNoSnapshots)
                .is_err()
        );
        let gone = Removed {
            name: r.owner.clone(),
            status: "deleted".into(),
            container_id_sha256: object.clone(),
        };
        let retired = t.finish_retire(lease, &gone, true, true).unwrap();
        assert!(retired.registry.workloads.is_empty());
        assert_eq!(
            retired.ledger().unwrap().0[&r.cell].state.stable_digest(),
            Some(object.as_str())
        );
        assert!(
            restore(&retired)
                .reserve(r, "10.77.0.10", DiskProjection::VerifiedNoSnapshots)
                .is_err()
        );
    }
    #[test]
    fn release_negative_proof_and_cleanup_keep_unknown_without_desired_or_retry() {
        for (field, bad) in [
            ("guest_uid", json!(65536)),
            ("guest_gid", json!(1000)),
            ("no_ports", json!(false)),
            ("zero_capabilities", json!(false)),
            ("version", json!(2)),
            ("config_digest", json!("sha256:wrong")),
            ("name", json!("foreign")),
            ("seccomp_filter", json!(false)),
        ] {
            let (r, p, lease) = fixture();
            let object = "a".repeat(64);
            let mut v = proof_value(&r, &object);
            v[field] = bad;
            let bad: Proof = serde_json::from_value(v).unwrap();
            assert!(p.register(lease, &bad, &bad, true).is_err());
            assert!(p.registry.desired_workloads.is_empty());
            assert!(
                restore(&p)
                    .reserve(r, "10.77.0.10", DiskProjection::VerifiedNoSnapshots)
                    .is_err()
            );
        }
        let (r, p, lease) = fixture();
        let exact = proof(&r, &"a".repeat(64));
        assert!(
            p.register(lease, &exact, &proof(&r, &"b".repeat(64)), true)
                .is_err()
        );
        let (r, p, lease) = fixture();
        let exact = proof(&r, &"a".repeat(64));
        assert!(p.register(lease, &exact, &exact, false).is_err());
        let (r, p, lease) = fixture();
        let object = "a".repeat(64);
        let exact = proof(&r, &object);
        let a = p.register(lease, &exact, &exact, true).unwrap();
        let (t, lease) = a
            .begin_retire(&r.cell, &stopped(&r, &object), true)
            .unwrap();
        let wrong = Removed {
            name: r.owner.clone(),
            status: "deleted".into(),
            container_id_sha256: "b".repeat(64),
        };
        assert!(t.finish_retire(lease, &wrong, true, true).is_err());
        assert!(
            restore(&t)
                .begin_retire(&r.cell, &stopped(&r, &object), true)
                .is_err()
        );
        let (t, lease) = a
            .begin_retire(&r.cell, &stopped(&r, &object), true)
            .unwrap();
        let good = Removed {
            name: r.owner,
            status: "deleted".into(),
            container_id_sha256: object,
        };
        assert!(t.finish_retire(lease, &good, false, true).is_err());
    }

    #[test]
    fn release_aliases_and_raw_duplicate_fields_refused() {
        let r = reserved(Candidate::HttpEcho1000, "echo--owner");
        let (s, _) = ReleaseRegistry::empty()
            .reserve(r.clone(), "10.77.0.10", DiskProjection::VerifiedNoSnapshots)
            .unwrap();
        for (owner, cell, address) in [
            (&r.owner[..], "foreign", None),
            ("foreign", &r.cell[..], None),
            ("echo-owner", "foreign", None),
            ("foreign", "foreign", Some("10.77.0.10")),
        ] {
            assert!(s.ordinary_allowed(owner, cell, address).is_err());
        }
        assert!(
            s.ordinary_allowed("foreign", "foreign", Some("10.77.0.11"))
                .is_ok()
        );
        for active in [true, false] {
            let mut rule = mislabeled_rule();
            rule.active = active;
            assert!(s.publish_allowed(&rule).is_err());
            let mut corrupt = s.clone();
            corrupt.registry.rules.push(rule);
            assert!(corrupt.validate().is_err());
        }
        let mut bad = s.clone();
        bad.registry.desired_cells.insert(r.cell.clone());
        assert!(bad.validate().is_err());
        let raw = serde_json::to_string(&s).unwrap();
        for invalid in [raw.replace("\"phase\":\"reserved\"","\"phase\":\"reserved\",\"foreign\":true"),
            raw.replace("\"variant\":\"disjoint_numeric_echo_release_v1\"","\"variant\":\"disjoint_numeric_echo_release_v1\",\"variant\":\"disjoint_numeric_echo_release_v1\""),
            raw.replace("\"schema\":10","\"schema\":9")]{
            assert_ne!(raw,invalid);assert!(ReleaseRegistry::decode(invalid.as_bytes()).is_err());
        }
        let p = proof_value(&r, &"a".repeat(64));
        let raw = serde_json::to_string(&p).unwrap();
        assert!(
            serde_json::from_str::<Proof>(
                &raw.replace("\"version\":1", "\"version\":1,\"version\":1")
            )
            .is_err()
        );
        assert!(
            ReleaseRegistry::empty()
                .reserve(r, "10.77.0.10", DiskProjection::SnapshotAlias)
                .is_err()
        );
    }
}

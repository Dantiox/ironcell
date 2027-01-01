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
    Retired { object: RetiredObject },
}
impl Phase {
    fn stable_digest(&self) -> Option<&str> {
        match self {
            Self::Registered {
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

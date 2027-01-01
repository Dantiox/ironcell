// SPDX-License-Identifier: AGPL-3.0-only
//! Held executable design oracle, deliberately compiled only as a test.
//! This is NOT a production admission path, serialized policy, image
//! verifier, durable registry, runtime mapping or proof of compatibility.
//! It constrains the first prospective disjoint_numeric_v1 descriptor
//! before future separately reviewed state/guest/host integration.
use ironcell_core::{
    DeployContainerRequest, HTTP_ECHO_REMAP_CONFIG_DIGEST, HTTP_ECHO_REMAP_IMAGE,
    HTTP_ECHO_REMAP_MANIFEST_DIGEST, IdentityPolicy, NGINX_READONLY_IMAGE, PlacementMode,
    RuntimeProfile,
};
use serde_json::{Value, json};

const MAP_BASE: u32 = 65536;
const MAP_COUNT: u32 = 65536;
const OUTER_COUNT: u32 = 131072;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Candidate {
    HttpEcho1000,
    Nginx101,
}

#[derive(Clone, Copy)]
struct Spec {
    image: &'static str,
    manifest: &'static str,
    config: &'static str,
    uid: u32,
    gid: u32,
}

impl Candidate {
    fn spec(self) -> Spec {
        match self {
            Self::HttpEcho1000 => Spec {
                image: HTTP_ECHO_REMAP_IMAGE,
                manifest: HTTP_ECHO_REMAP_MANIFEST_DIGEST,
                config: HTTP_ECHO_REMAP_CONFIG_DIGEST,
                uid: 1000,
                gid: 1000,
            },
            Self::Nginx101 => Spec {
                image: NGINX_READONLY_IMAGE,
                manifest: "sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8",
                config: "sha256:005e8888e201134b2cc14026d226638eb1ff8e3f011360b3cdd707c4c66cf4f1",
                uid: 101,
                gid: 101,
            },
        }
    }
}

// These are test-only projected facts that a future independent image and
// registry verifier must supply, not caller assertions or live evidence.
#[derive(Clone, Copy)]
struct ImageMetadata<'a> {
    reference: &'a str,
    manifest: &'a str,
    config: &'a str,
    selected_local_image_id: &'a str,
    os: &'a str,
    architecture: &'a str,
    declares_volumes: Option<bool>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum NamespaceChoice {
    DisjointNumericV1,
    Standard,
    RemappedRoot,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum CellAvailability {
    VerifiedFresh,
    ExistingOrdinary,
    ExistingRemap,
    RetainedVolume,
    Retired,
    OrphanArtifact,
    Unknown,
}

#[derive(Debug, PartialEq, Eq)]
struct ValidatedDescriptor {
    candidate: Candidate,
    cell: String,
    uid: u32,
    gid: u32,
    mapped_uid: u32,
    mapped_gid: u32,
}

fn positive_id(value: &str) -> Option<u32> {
    if value.is_empty() || value.starts_with('0') || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let id = value.parse::<u32>().ok()?;
    (1..MAP_COUNT).contains(&id).then_some(id)
}
fn mapped_id(id: u32) -> Option<u32> {
    if !(1..MAP_COUNT).contains(&id) {
        return None;
    }
    MAP_BASE
        .checked_add(id)
        .filter(|mapped| *mapped < OUTER_COUNT)
}
fn user_pair(value: &str) -> Option<(u32, u32)> {
    let (uid, gid) = value.split_once(':')?;
    Some((positive_id(uid)?, positive_id(gid)?))
}
fn valid_supplementary_groups(groups: &[u32]) -> bool {
    groups
        .iter()
        .all(|group| (MAP_BASE + 1..OUTER_COUNT).contains(group))
}

fn validate(
    choice: Option<NamespaceChoice>,
    candidate: Candidate,
    request: &DeployContainerRequest,
    metadata: Option<ImageMetadata<'_>>,
    selected_cell: &str,
    availability: CellAvailability,
) -> Option<ValidatedDescriptor> {
    let spec = candidate.spec();
    let metadata = metadata?;
    if choice != Some(NamespaceChoice::DisjointNumericV1)
        || availability != CellAvailability::VerifiedFresh
        || ironcell_core::validate_container_name(&request.name).is_err()
        || ironcell_core::validate_cell_name(selected_cell).is_err()
        || selected_cell != ironcell_core::placement::isolated_cell_name(&request.name)
        || request.image != spec.image
        || metadata.reference != spec.image
        || metadata.manifest != spec.manifest
        || metadata.config != spec.config
        || metadata.selected_local_image_id != spec.config
        || metadata.os != "linux"
        || metadata.architecture != "amd64"
        || metadata.declares_volumes != Some(false)
        || request.identity_policy != Some(IdentityPolicy::NonRootNumeric)
        || request.runtime_profile.is_some()
        || request.publication_scope.is_some()
        || request.placement != PlacementMode::Isolated
        || !request.sensitive
        || request.memory_mib != Some(128)
        || request.vcpus != Some(1)
        || request.privileged
        || request.host_network
        || request.stack.is_some()
        || !request.command.is_empty()
        || !request.env.is_empty()
        || !request.volumes.is_empty()
        || !request.ports.is_empty()
        || !request.cap_add.is_empty()
        || !request.devices.is_empty()
    {
        return None;
    }
    let (uid, gid) = user_pair(request.user.as_deref()?)?;
    if (uid, gid) != (spec.uid, spec.gid) {
        return None;
    }
    Some(ValidatedDescriptor {
        candidate,
        cell: selected_cell.into(),
        uid,
        gid,
        mapped_uid: mapped_id(uid)?,
        mapped_gid: mapped_id(gid)?,
    })
}

fn request_value(candidate: Candidate) -> Value {
    let spec = candidate.spec();
    json!({"name":"numeric-demo","image":spec.image,"user":format!("{}:{}",spec.uid,spec.gid),
        "identity_policy":"non_root_numeric","placement":"isolated","sensitive":true,"memory_mib":128,"vcpus":1})
}
fn metadata(candidate: Candidate) -> ImageMetadata<'static> {
    let spec = candidate.spec();
    ImageMetadata {
        reference: spec.image,
        manifest: spec.manifest,
        config: spec.config,
        selected_local_image_id: spec.config,
        os: "linux",
        architecture: "amd64",
        declares_volumes: Some(false),
    }
}
fn accepted(candidate: Candidate, value: Value) -> Option<ValidatedDescriptor> {
    let request: DeployContainerRequest = serde_json::from_value(value).ok()?;
    validate(
        Some(NamespaceChoice::DisjointNumericV1),
        candidate,
        &request,
        Some(metadata(candidate)),
        "iso-numeric-demo",
        CellAvailability::VerifiedFresh,
    )
}

#[test]
fn fixed_two_candidates_are_exact_and_map_to_disjoint_positive_ids() {
    for (candidate, uid, expected) in [
        (Candidate::HttpEcho1000, 1000, 66536),
        (Candidate::Nginx101, 101, 65637),
    ] {
        let result = accepted(candidate, request_value(candidate)).unwrap();
        assert_eq!(
            result,
            ValidatedDescriptor {
                candidate,
                cell: "iso-numeric-demo".into(),
                uid,
                gid: uid,
                mapped_uid: expected,
                mapped_gid: expected
            }
        );
    }
    assert_eq!(
        Candidate::HttpEcho1000.spec().image,
        "docker.io/hashicorp/http-echo@sha256:2c213d6c05a0f68adfe9c7fe1a78a314e5c4fee783e2ee8592d49f10d0c4513f"
    );
    assert_eq!(
        Candidate::HttpEcho1000.spec().config,
        "sha256:04fa556e62bddac2a783622a3cccc35d6d5c599199eecf75b6b4f2bc76c8c825"
    );
    assert_eq!(
        Candidate::Nginx101.spec().image,
        "docker.io/nginx/nginx-unprivileged@sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8"
    );
    assert_eq!(
        Candidate::Nginx101.spec().config,
        "sha256:005e8888e201134b2cc14026d226638eb1ff8e3f011360b3cdd707c4c66cf4f1"
    );
    assert_eq!(
        RuntimeProfile::NginxReadonlyV1.spec().config_digest,
        Candidate::Nginx101.spec().config
    );
    // Exact membership is narrower than representability: other numeric
    // IDs may map mathematically but are not reviewed app identities.
    let mut different = request_value(Candidate::Nginx101);
    different["user"] = json!("1:65535");
    assert!(accepted(Candidate::Nginx101, different).is_none());
}
#[test]
fn fixed_numeric_map_bounds_and_supplementary_groups() {
    assert_eq!(user_pair("1:65535"), Some((1, 65535)));
    assert_eq!(mapped_id(1), Some(65537));
    assert_eq!(mapped_id(65535), Some(131071));
    for id in [0, 65536, 65537, 131072, u32::MAX] {
        assert_eq!(mapped_id(id), None);
    }
    for value in [
        "0:1",
        "1:0",
        "65536:1",
        "1:65536",
        "4294967295:1",
        "4294967296:1",
        "01:1",
        "1:01",
        "+1:1",
        "1:-1",
        "1:1:1",
        "root:root",
        "1000",
        "user:1000",
        "",
        " 1:1",
        "1:1 ",
    ] {
        assert_eq!(user_pair(value), None);
    }
    assert!(valid_supplementary_groups(&[]));
    assert!(valid_supplementary_groups(&[65537, 66536, 131071]));
    for bad in [0, 1, 65535, 65536, 131072, u32::MAX] {
        assert!(!valid_supplementary_groups(&[66536, bad]));
    }
}
#[test]
fn explicit_namespace_and_only_fresh_canonical_cell_are_required() {
    let candidate = Candidate::HttpEcho1000;
    let req: DeployContainerRequest = serde_json::from_value(request_value(candidate)).unwrap();
    let evidence = Some(metadata(candidate));
    for mode in [
        None,
        Some(NamespaceChoice::Standard),
        Some(NamespaceChoice::RemappedRoot),
    ] {
        assert!(
            validate(
                mode,
                candidate,
                &req,
                evidence,
                "iso-numeric-demo",
                CellAvailability::VerifiedFresh
            )
            .is_none()
        );
    }
    for old in [
        CellAvailability::ExistingOrdinary,
        CellAvailability::ExistingRemap,
        CellAvailability::RetainedVolume,
        CellAvailability::Retired,
        CellAvailability::OrphanArtifact,
        CellAvailability::Unknown,
    ] {
        assert!(
            validate(
                Some(NamespaceChoice::DisjointNumericV1),
                candidate,
                &req,
                evidence,
                "iso-numeric-demo",
                old
            )
            .is_none()
        );
    }
    for wrong in ["iso-other", "shared-1", "../numeric-demo", ""] {
        assert!(
            validate(
                Some(NamespaceChoice::DisjointNumericV1),
                candidate,
                &req,
                evidence,
                wrong,
                CellAvailability::VerifiedFresh
            )
            .is_none()
        );
    }
    for owner in ["a--b".to_owned(), "a".repeat(48)] {
        let mut input = request_value(candidate);
        input["name"] = json!(owner);
        let req: DeployContainerRequest = serde_json::from_value(input).unwrap();
        let canonical = ironcell_core::placement::isolated_cell_name(&req.name);
        let naive = format!("iso-{}", req.name);
        assert_ne!(canonical, naive);
        assert!(
            validate(
                Some(NamespaceChoice::DisjointNumericV1),
                candidate,
                &req,
                evidence,
                &canonical,
                CellAvailability::VerifiedFresh
            )
            .is_some()
        );
        assert!(
            validate(
                Some(NamespaceChoice::DisjointNumericV1),
                candidate,
                &req,
                evidence,
                &naive,
                CellAvailability::VerifiedFresh
            )
            .is_none()
        );
    }
}
#[test]
fn rejects_every_excluded_request_field_without_compatibility_fallback() {
    for candidate in [Candidate::HttpEcho1000, Candidate::Nginx101] {
        let expected = request_value(candidate);
        for (field, wrong) in [
            ("name", json!("../invalid")),
            ("image", json!("docker.io/hashicorp/http-echo:latest")),
            ("user", Value::Null),
            ("user", json!("0:0")),
            ("user", json!("65536:1")),
            ("identity_policy", Value::Null),
            ("identity_policy", json!("image_user_acknowledged")),
            ("identity_policy", json!("explicit_user_acknowledged")),
            ("identity_policy", json!("remapped_root_acknowledged")),
            ("runtime_profile", json!("http_echo_remap_v1")),
            ("runtime_profile", json!("nginx_readonly_v1")),
            ("publication_scope", json!("guest_only")),
            ("placement", json!("auto")),
            ("placement", json!("shared")),
            ("placement", json!({"named":"iso-numeric-demo"})),
            ("sensitive", json!(false)),
            ("memory_mib", Value::Null),
            ("memory_mib", json!(512)),
            ("vcpus", Value::Null),
            ("vcpus", json!(2)),
            ("command", json!(["--port=8080"])),
            ("env", json!({"A":"B"})),
            ("volumes", json!(["data:/data"])),
            (
                "ports",
                json!([{"host_port":18080,"container_port":8080,"protocol":"tcp"}]),
            ),
            ("stack", json!("demo")),
            ("privileged", json!(true)),
            ("cap_add", json!(["NET_BIND_SERVICE"])),
            ("host_network", json!(true)),
            ("devices", json!(["/dev/null"])),
        ] {
            let mut changed = expected.clone();
            changed[field] = wrong;
            assert!(
                accepted(candidate, changed).is_none(),
                "excluded field {field}"
            );
        }
        let other = if candidate == Candidate::HttpEcho1000 {
            Candidate::Nginx101
        } else {
            Candidate::HttpEcho1000
        };
        assert!(accepted(candidate, request_value(other)).is_none());
    }
    // Existing production request parsing must still reject any new wire
    // field/value; the test oracle is not an implemented namespace selector.
    for (field, value) in [
        ("namespace_policy", json!("disjoint_numeric_v1")),
        ("identity_policy", json!("disjoint_numeric_v1")),
        ("runtime_profile", json!("disjoint_numeric_v1")),
        ("mounts", json!([])),
        ("security_opt", json!([])),
        ("host_mounts", json!([])),
    ] {
        let mut input = request_value(Candidate::Nginx101);
        input[field] = value;
        assert!(serde_json::from_value::<DeployContainerRequest>(input).is_err());
    }
}
#[test]
fn immutable_metadata_and_no_volume_must_be_verified_not_inferred() {
    for candidate in [Candidate::HttpEcho1000, Candidate::Nginx101] {
        let req: DeployContainerRequest = serde_json::from_value(request_value(candidate)).unwrap();
        let base = metadata(candidate);
        let other = metadata(if candidate == Candidate::HttpEcho1000 {
            Candidate::Nginx101
        } else {
            Candidate::HttpEcho1000
        });
        for evidence in [
            None,
            Some(other),
            Some(ImageMetadata {
                reference: "alias.example/image@sha256:invalid",
                ..base
            }),
            Some(ImageMetadata {
                manifest: other.manifest,
                ..base
            }),
            Some(ImageMetadata {
                config: other.config,
                ..base
            }),
            Some(ImageMetadata {
                selected_local_image_id: other.selected_local_image_id,
                ..base
            }),
            Some(ImageMetadata {
                os: "windows",
                ..base
            }),
            Some(ImageMetadata {
                architecture: "arm64",
                ..base
            }),
            Some(ImageMetadata {
                declares_volumes: Some(true),
                ..base
            }),
            Some(ImageMetadata {
                declares_volumes: None,
                ..base
            }),
        ] {
            assert!(
                validate(
                    Some(NamespaceChoice::DisjointNumericV1),
                    candidate,
                    &req,
                    evidence,
                    "iso-numeric-demo",
                    CellAvailability::VerifiedFresh
                )
                .is_none()
            );
        }
    }
}

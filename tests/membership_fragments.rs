//! The membership contract (pep 0.5.29) — wire-reproducing tests on the MOCK
//! tier (ADD553: pep's suite is ONE tier — the in-process mocks; declared here
//! and in the ship record).
//!
//! THE WIRE-FIXTURE LAW (ADD553 clause (3) for pep): the fixture below is pdt
//! v0.3.58's ADD556 member arm — `policies/rbac.cedar:128–136` @ 3e1886f5 —
//! copied BYTE-EXACT: the consumer's as-built policy text, never a shape pep
//! wishes the wire had. If pdt's text moves, this pin moves WITH it, on purpose.

use cedar_policy::{Authorizer, Context, Decision, Entities, PolicySet, Request};
use std::collections::HashMap;

use pep::cedar::fragments::{
    member_workspaces_expr, membership_permit, membership_schema, MEMBER_WORKSPACES_ATTR,
    MEMBER_WORKSPACES_KEY, WORKSPACE_ATTR, WORKSPACE_KEY,
};
use pep::cedar::{
    build_principal_entity, build_principal_entity_with, parse_schema, validate_policies,
    ResourceInfo,
};
use pep::JwtClaims;

/// pdt v0.3.58 @ 3e1886f5 — `policies/rbac.cedar:128–136`, byte-exact.
const PDT_V0_3_58_MEMBER_ARM: &str = concat!(
    "permit(\n",
    "    principal,\n",
    "    action == Action::\"View\",\n",
    "    resource\n",
    ") when {\n",
    "    resource has workspace\n",
    "    && principal has member_workspaces\n",
    "    && principal.member_workspaces.contains(resource.workspace)\n",
    "};\n",
);

/// A service's schema composed from the fragments the way a service composes
/// them — the attribute lines INSIDE its own entity blocks, its own extra
/// attributes beside them, its own action set (Edit rides along to prove the
/// permit is View-only).
fn service_schema() -> String {
    format!(
        "entity User = {{\n    email?: String,\n    {MEMBER_WORKSPACES_ATTR},\n}};\n\
         entity Asset = {{\n    visibility?: String,\n    {WORKSPACE_ATTR},\n}};\n\
         action View, Edit appliesTo {{\n    principal: [User],\n    resource: [Asset],\n}};\n"
    )
}

fn claims() -> JwtClaims {
    JwtClaims {
        sub: "alice".to_string(),
        iss: "https://idp.example.test".to_string(),
        aud: None,
        exp: 4_102_444_800,
        iat: None,
        email: None,
        name: None,
        preferred_username: None,
        extra: HashMap::new(),
    }
}

/// Decide `action` for a caller carrying `seats` (None = the attribute absent)
/// on a resource whose workspace tag is `workspace` (None = untagged).
fn decide(seats: Option<&[&str]>, action: &str, workspace: Option<&str>) -> bool {
    let schema = parse_schema(&service_schema()).unwrap();
    let policies: PolicySet = membership_permit("View").unwrap().parse().unwrap();
    let user = match seats {
        Some(seats) => {
            let seats: Vec<String> = seats.iter().map(|s| s.to_string()).collect();
            let mut extra = HashMap::new();
            extra.insert(
                MEMBER_WORKSPACES_KEY.to_string(),
                member_workspaces_expr(&seats),
            );
            build_principal_entity_with(&claims(), extra).unwrap()
        }
        None => build_principal_entity(&claims()).unwrap(),
    };
    let mut info = ResourceInfo::new("Asset", "doc-1");
    if let Some(ws) = workspace {
        info = info.with_attribute(WORKSPACE_KEY, ws);
    }
    let entities =
        Entities::from_entities([user, info.to_cedar_entity().unwrap()], Some(&schema)).unwrap();
    let request = Request::new(
        "User::\"alice\"".parse().unwrap(),
        format!("Action::\"{action}\"").parse().unwrap(),
        "Asset::\"doc-1\"".parse().unwrap(),
        Context::empty(),
        Some(&schema),
    )
    .unwrap();
    Authorizer::new()
        .is_authorized(&request, &policies, &entities)
        .decision()
        == Decision::Allow
}

#[test]
fn the_permit_is_pdt_v0_3_58_byte_exact() {
    // The wire-fixture law: for pdt's own View the delta is ZERO bytes.
    assert_eq!(membership_permit("View").unwrap(), PDT_V0_3_58_MEMBER_ARM);
    // The action id is the one parameter — nothing else moves.
    assert_eq!(
        membership_permit("view_workspace").unwrap(),
        PDT_V0_3_58_MEMBER_ARM.replace("Action::\"View\"", "Action::\"view_workspace\"")
    );
}

#[test]
fn the_contract_parses_and_the_permit_validates() {
    // (a) composed the service way — the attribute lines inside its blocks:
    let policies: PolicySet = membership_permit("View").unwrap().parse().unwrap();
    let schema = parse_schema(&service_schema()).unwrap();
    validate_policies(&schema, &policies).unwrap();
    // (b) the standalone rendering — the drift guard's shape, same bytes:
    let standalone = membership_schema("User", "Asset", "View").unwrap();
    assert!(standalone.contains(MEMBER_WORKSPACES_ATTR));
    assert!(standalone.contains(WORKSPACE_ATTR));
    let schema = parse_schema(&standalone).unwrap();
    validate_policies(&schema, &policies).unwrap();
}

#[test]
fn a_member_of_w_views_w_children_only() {
    assert!(
        decide(Some(&["W1"]), "View", Some("W1")),
        "a seat on W1 admits View on W1's child"
    );
    assert!(
        !decide(Some(&["W1"]), "View", Some("W2")),
        "never across workspaces"
    );
    assert!(
        decide(Some(&["W1", "W2"]), "View", Some("W2")),
        "two seats, two workspaces — each its own"
    );
}

#[test]
fn the_permit_is_inert_when_either_side_is_absent_or_empty() {
    assert!(
        !decide(Some(&["W1"]), "View", None),
        "an untagged resource admits nobody new"
    );
    assert!(
        !decide(None, "View", Some("W1")),
        "a caller without the set is seat-less"
    );
    assert!(
        !decide(Some(&[]), "View", Some("W1")),
        "an empty set is inert"
    );
}

#[test]
fn the_permit_is_view_only() {
    assert!(
        !decide(Some(&["W1"]), "Edit", Some("W1")),
        "Edit keeps the service's own arms"
    );
}

#[test]
fn the_caller_set_rides_the_principal_entity_deterministically() {
    // Deterministic bytes: sorted + deduplicated, whatever the caller's order.
    assert_eq!(
        member_workspaces_expr(&["W2".to_string(), "W1".to_string(), "W1".to_string()]),
        member_workspaces_expr(&["W1".to_string(), "W2".to_string()]),
    );
    let mut extra = HashMap::new();
    extra.insert(
        MEMBER_WORKSPACES_KEY.to_string(),
        member_workspaces_expr(&["W1".to_string()]),
    );
    let with = build_principal_entity_with(&claims(), extra).unwrap();
    assert!(with.attr(MEMBER_WORKSPACES_KEY).is_some());
    // The pre-existing builder keeps its old behavior byte-for-byte: no seat set.
    let plain = build_principal_entity(&claims()).unwrap();
    assert!(plain.attr(MEMBER_WORKSPACES_KEY).is_none());
}

#[test]
fn the_action_id_is_refused_never_rendered() {
    // An injectable policy stops at the library boundary.
    assert!(membership_permit("View\"}\nforbid(").is_err());
    // The refused render maps through the existing PolicyParse arm (pinned).
    assert_eq!(membership_permit("").unwrap_err().status_code(), 500);
}

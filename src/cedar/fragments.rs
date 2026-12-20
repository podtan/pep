//! Generic Cedar policy fragments — the fleet's SHARED concepts, lifted once
//! (0.5.29; the CPO's policy-plane ruling on nghr `f4ad7e59` / response
//! `adacd90d`; the publish word = CPO work order `5764e2d7`).
//!
//! pep is the fleet's shared policy library: it carries the GENERIC form of a
//! shared concept — **parameterized, with zero internal names** (no group names,
//! no SPN forms, no hostnames: the public-crate law). Each service composes from
//! pep + its own private policy file (which carries its own names) and pins the
//! pep version — a shared concept compiled from one source cannot diverge
//! ("version drift is a bug", applied to policy). pep hardcodes no entity types
//! (the `schema` module's law): the fragments are TEXT the service places
//! inside ITS OWN schema and policy files.
//!
//! # The membership contract (the workspace-share law, ADD556)
//!
//! First built in pdt v0.3.58 (`policies/rbac.cedar` — the ADD556 member arm):
//! **membership on a workspace carries View on that workspace's own contents.**
//!
//! - the attribute contract — `principal.member_workspaces` (a `Set<String>`:
//!   the workspace ids the caller holds a seat on, resolved by the SERVICE at
//!   read time from its membership rows, never from token claims) ×
//!   `resource.workspace` (a `String`: the owning workspace the resource's
//!   birth stamped);
//! - the permit — VIEW ONLY, exact per-workspace match (`contains`), never
//!   across workspaces; inert when either attribute is absent (the `has`
//!   guards — fail closed: an untagged resource or a seat-less caller admits
//!   nobody new);
//! - the entity side — the caller's set rides the principal entity through
//!   [`super::entity::build_principal_entity_with`] with
//!   [`member_workspaces_expr`]; the resource's workspace rides
//!   [`super::entity::ResourceInfo::with_attribute`] with [`WORKSPACE_KEY`].
//!
//! Edit / Delete keep the service's own arms (creator ownership, bands) — the
//! permit is View-only by its shape, as the order named.
//!
//! ```rust
//! use pep::cedar::fragments::{membership_permit, MEMBER_WORKSPACES_ATTR, WORKSPACE_ATTR};
//!
//! # fn main() -> Result<(), pep::CedarError> {
//! // 1. The attribute contract — inside YOUR schema's entity blocks:
//! let schema = format!(
//!     "entity Caller = {{\n    {MEMBER_WORKSPACES_ATTR},\n}};\n\
//!      entity Document = {{\n    {WORKSPACE_ATTR},\n}};\n\
//!      action View appliesTo {{ principal: [Caller], resource: [Document] }};"
//! );
//! // 2. The permit — the View action id is the one parameter (validated):
//! let permit = membership_permit("View")?;
//! assert!(permit.contains(r#"action == Action::"View""#));
//! # let _ = schema;
//! # Ok(())
//! # }
//! ```

use cedar_policy::RestrictedExpression;

use super::error::{CedarError, CedarResult};

/// The caller-side attribute of the membership contract, as a Cedar schema
/// line: the workspace ids the caller holds a seat on (`Set<String>`, always
/// present — EMPTY = inert). Place it inside YOUR principal entity block.
pub const MEMBER_WORKSPACES_ATTR: &str = "member_workspaces?: Set<String>";

/// The resource-side attribute of the membership contract, as a Cedar schema
/// line: the owning workspace the resource's birth stamped (`String`; ABSENT
/// when untagged = inert). Place it inside YOUR resource entity block.
pub const WORKSPACE_ATTR: &str = "workspace?: String";

/// The attribute KEY of [`MEMBER_WORKSPACES_ATTR`] — the entity-builder name.
pub const MEMBER_WORKSPACES_KEY: &str = "member_workspaces";

/// The attribute KEY of [`WORKSPACE_ATTR`] — the entity-builder name.
pub const WORKSPACE_KEY: &str = "workspace";

/// The membership permit — pdt v0.3.58's text byte-exact, `{action}` the one
/// parameter. Render through [`membership_permit`] (validated), never by hand.
pub const MEMBERSHIP_PERMIT_TEMPLATE: &str = concat!(
    "permit(\n",
    "    principal,\n",
    "    action == Action::\"{action}\",\n",
    "    resource\n",
    ") when {\n",
    "    resource has workspace\n",
    "    && principal has member_workspaces\n",
    "    && principal.member_workspaces.contains(resource.workspace)\n",
    "};\n",
);

/// A Cedar identifier (an action id, an entity type name): an ASCII letter or
/// `_`, then ASCII letters, digits or `_`; `::` namespace segments are legal.
fn is_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn validate_identifier(kind: &str, name: &str) -> CedarResult<()> {
    if name.split("::").all(is_identifier) {
        Ok(())
    } else {
        // Refused, never rendered: a template is not an injection surface.
        Err(CedarError::PolicyParse(format!(
            "membership fragment: the {kind} {name:?} is not a Cedar identifier \
             (ASCII letters, digits, `_`; `::` segments allowed)"
        )))
    }
}

/// Validate an action id for [`membership_permit`] (a Cedar identifier — the
/// module law). A non-conforming id is refused, never rendered.
pub fn validate_action_id(action: &str) -> CedarResult<()> {
    validate_identifier("action id", action)
}

/// Render the membership permit for the service's View action — pdt v0.3.58's
/// text byte-exact, the action id the one parameter. The id is VALIDATED: a
/// non-conforming id is refused (`CedarError::PolicyParse`), never rendered.
pub fn membership_permit(view_action: &str) -> CedarResult<String> {
    validate_action_id(view_action)?;
    Ok(MEMBERSHIP_PERMIT_TEMPLATE.replace("{action}", view_action))
}

/// Render a STANDALONE membership contract — the two entity blocks carrying
/// the attribute lines + the View action — for a service's test tier and the
/// fleet drift guard (CI: every service composes the SAME contract from this
/// pep version). The entity names are the service's OWN (validated); the
/// contract lines are the shared bytes.
pub fn membership_schema(
    principal_entity: &str,
    resource_entity: &str,
    view_action: &str,
) -> CedarResult<String> {
    validate_identifier("principal entity name", principal_entity)?;
    validate_identifier("resource entity name", resource_entity)?;
    validate_action_id(view_action)?;
    Ok(format!(
        "entity {p} = {{\n    {MEMBER_WORKSPACES_ATTR},\n}};\n\n\
         entity {r} = {{\n    {WORKSPACE_ATTR},\n}};\n\n\
         action {a} appliesTo {{\n    principal: [{p}],\n    resource: [{r}],\n}};\n",
        p = principal_entity,
        r = resource_entity,
        a = view_action,
    ))
}

/// The caller's seat set as a Cedar `Set` expression — the entity-side value of
/// [`MEMBER_WORKSPACES_KEY`]. Sorted + deduplicated for deterministic entity
/// bytes (the pdt as-built); an empty slice renders an EMPTY set — the permit
/// stays inert (a member of nothing admits nothing).
pub fn member_workspaces_expr(member_workspaces: &[String]) -> RestrictedExpression {
    let mut seats: Vec<String> = member_workspaces.to_vec();
    seats.sort();
    seats.dedup();
    RestrictedExpression::new_set(seats.into_iter().map(RestrictedExpression::new_string))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_carries_exactly_one_placeholder() {
        assert_eq!(MEMBERSHIP_PERMIT_TEMPLATE.matches("{action}").count(), 1);
    }

    #[test]
    fn action_id_matrix() {
        for ok in [
            "View",
            "view",
            "view_workspace",
            "View2",
            "_view",
            "NS::View",
            "a::b::c",
        ] {
            assert!(membership_permit(ok).is_ok(), "{ok} should render");
        }
        for bad in [
            "", "View\"", "a b", "View;}", "view-x", "1view", "::", "A::", "::A", "View\n", "víew",
        ] {
            assert!(membership_permit(bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn entity_names_are_validated() {
        assert!(membership_schema("User", "Asset", "View").is_ok());
        assert!(membership_schema("NS::User", "Doc", "View").is_ok());
        assert!(membership_schema("User\"", "Asset", "View").is_err());
        assert!(membership_schema("User", "Asset x", "View").is_err());
        assert!(membership_schema("User", "Asset", "V\"iew").is_err());
    }
}

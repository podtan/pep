//! Authz mode selector — the pure contract (pep 0.5.28, spec c8ad40e3 §1;
//! CPO dispatch Farzan → Bonyan 81b5f53d, owner-directed 2026-12-15).
//!
//! Contract under test:
//! 1. `AuthzMode { IdpOnly, PdtOnly, Merge }` is the three PERMANENT admin
//!    choices; the wire form is exactly `"idp"` | `"pdt"` | `"merge"` — the
//!    `authz_mode` string PDT ≥ v0.3.53 serves on `GET /api/roles/{sub}`.
//! 2. `effective_groups(mode, token_groups, native_memberships)`:
//!    IdpOnly → token only · PdtOnly → native only · Merge → the union — every
//!    result DEDUPLICATED and SORTED (deterministic entity bytes).
//! 3. THE PIN: under PdtOnly a token group can NEVER reach the effective set —
//!    the token source is not even read; `idm_all_accounts@…` and every other
//!    platform-wide band are unmatchable by construction.
//! 4. The roles answer carries the effective mode; an ABSENT field is `None`
//!    (an older PDT — never a guess); an UNKNOWN value fails the whole answer
//!    and the resolver DENIES (fail closed).
#![cfg(feature = "token-provider")]

use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use pep::roles::{effective_groups, AuthzMode, PdtRoles, PdtRolesClient, PdtRolesError};

const TOKEN: [&str; 2] = ["plt-agents@idp.tanbal.ir", "ws-a-admins@idp.tanbal.ir"];
const NATIVE: [&str; 2] = ["ws-a-admins", "ws-b"];
const ALL_MODES: [AuthzMode; 3] = [AuthzMode::IdpOnly, AuthzMode::PdtOnly, AuthzMode::Merge];

// ---------------------------------------------------------------------------
// The merge semantics — exhaustive matrix + the PdtOnly pin
// ---------------------------------------------------------------------------

#[test]
fn matrix_three_modes_by_empty_or_non_empty_sources() {
    // (token_groups, native_memberships, expected) — all four source
    // combinations for each of the three modes = the 3 × (empty/non-empty)²
    // matrix, 12 cells, every one asserted.
    for mode in ALL_MODES {
        let cells: [(&[&str], &[&str], &[&str]); 4] = match mode {
            AuthzMode::IdpOnly => [
                (&[], &[], &[]),
                (
                    &TOKEN,
                    &[],
                    &["plt-agents@idp.tanbal.ir", "ws-a-admins@idp.tanbal.ir"],
                ),
                (&[], &NATIVE, &[]),
                (
                    &TOKEN,
                    &NATIVE,
                    &["plt-agents@idp.tanbal.ir", "ws-a-admins@idp.tanbal.ir"],
                ),
            ],
            AuthzMode::PdtOnly => [
                (&[], &[], &[]),
                (&TOKEN, &[], &[]),
                (&[], &NATIVE, &["ws-a-admins", "ws-b"]),
                (&TOKEN, &NATIVE, &["ws-a-admins", "ws-b"]),
            ],
            AuthzMode::Merge => [
                (&[], &[], &[]),
                (
                    &TOKEN,
                    &[],
                    &["plt-agents@idp.tanbal.ir", "ws-a-admins@idp.tanbal.ir"],
                ),
                (&[], &NATIVE, &["ws-a-admins", "ws-b"]),
                (
                    &TOKEN,
                    &NATIVE,
                    &[
                        "plt-agents@idp.tanbal.ir",
                        "ws-a-admins",
                        "ws-a-admins@idp.tanbal.ir",
                        "ws-b",
                    ],
                ),
            ],
        };
        for (token, native, want) in cells {
            let got = effective_groups(mode, token, native);
            assert_eq!(got, want, "mode {mode:?} token {token:?} native {native:?}");
        }
    }
}

#[test]
fn idp_only_is_the_token_set_regardless_of_native() {
    assert_eq!(
        effective_groups(AuthzMode::IdpOnly, TOKEN, NATIVE),
        ["plt-agents@idp.tanbal.ir", "ws-a-admins@idp.tanbal.ir"]
    );
    // Acceptance (c) of the spec: a workspace tagged `idp` reproduces the
    // token set exactly — the groups claim is the whole input.
    assert_eq!(
        effective_groups(AuthzMode::IdpOnly, ["plt-agents@idp.tanbal.ir"], NATIVE),
        ["plt-agents@idp.tanbal.ir"]
    );
}

#[test]
fn pdt_only_is_the_native_set_regardless_of_the_token() {
    assert_eq!(
        effective_groups(AuthzMode::PdtOnly, TOKEN, NATIVE),
        ["ws-a-admins", "ws-b"]
    );
    // The token authenticates (sub/iss/exp) and contributes NOTHING: a token
    // with no groups at all changes nothing.
    assert_eq!(
        effective_groups(AuthzMode::PdtOnly, Vec::<&str>::new(), NATIVE),
        ["ws-a-admins", "ws-b"]
    );
}

#[test]
fn pdt_only_pin_a_token_group_never_reaches_the_effective_set() {
    // The platform-wide bands (spec §3) — including the fossil
    // `idm_all_accounts@…` band on Eynak assets.
    let platform_wide = [
        "idm_all_accounts@idp.tanbal.ir",
        "pdt-api-agents@idp.tanbal.ir",
        "plt-agents@idp.tanbal.ir",
        "thq-services@idp.tanbal.ir",
        "mem-abc123@idp.tanbal.ir",
    ];

    // With no native memberships, every token-bearing PdtOnly answer is EMPTY.
    for band in platform_wide {
        let got = effective_groups(AuthzMode::PdtOnly, [band], Vec::<String>::new());
        assert!(got.is_empty(), "{band} must be unmatchable under PdtOnly");
    }

    // With the whole platform set on the token and a real native set, the
    // answer is the native set alone.
    let got = effective_groups(AuthzMode::PdtOnly, platform_wide, NATIVE);
    assert_eq!(got, ["ws-a-admins", "ws-b"]);
    for band in platform_wide {
        assert!(
            !got.iter().any(|g| g == band),
            "{band} leaked through PdtOnly"
        );
    }

    // Unmatchable BY CONSTRUCTION: an entity built from the effective set
    // never carries the band, so no band keyed on it can ever match it.
    let entity_groups: HashSet<String> = got.into_iter().collect();
    assert!(!entity_groups.contains("idm_all_accounts@idp.tanbal.ir"));
}

#[test]
fn the_untouched_source_is_never_read() {
    // By construction: a source that PANICS on iteration must never be touched
    // under the mode that excludes it.
    let poison = || {
        std::iter::from_fn(|| -> Option<String> { panic!("an excluded source must never be read") })
    };
    assert_eq!(
        effective_groups(AuthzMode::PdtOnly, poison(), NATIVE),
        ["ws-a-admins", "ws-b"]
    );
    assert_eq!(
        effective_groups(AuthzMode::IdpOnly, TOKEN, poison()),
        ["plt-agents@idp.tanbal.ir", "ws-a-admins@idp.tanbal.ir"]
    );
}

#[test]
fn merge_dedupes_and_sorts_regardless_of_argument_order() {
    let a = ["z-group", "a-group", "m-group", "a-group"];
    let b = ["m-group", "b-group", "b-group"];
    let want = ["a-group", "b-group", "m-group", "z-group"];
    assert_eq!(effective_groups(AuthzMode::Merge, a, b), want);
    assert_eq!(effective_groups(AuthzMode::Merge, b, a), want);
}

#[test]
fn every_mode_normalizes_its_own_source() {
    // Deterministic entity bytes in ALL three modes: duplicates collapse and
    // the result is sorted even when a single source feeds it.
    let dup = ["b", "a", "b"];
    assert_eq!(
        effective_groups(AuthzMode::IdpOnly, dup, Vec::<&str>::new()),
        ["a", "b"]
    );
    assert_eq!(
        effective_groups(AuthzMode::PdtOnly, Vec::<&str>::new(), dup),
        ["a", "b"]
    );
    assert_eq!(
        effective_groups(AuthzMode::Merge, dup, Vec::<&str>::new()),
        ["a", "b"]
    );
}

#[test]
fn accepts_owned_borrowed_and_iterator_sources() {
    let owned: Vec<String> = vec!["x".into(), "y".into()];
    assert_eq!(
        effective_groups(AuthzMode::IdpOnly, &owned, Vec::<String>::new()),
        ["x", "y"]
    );
    assert_eq!(
        effective_groups(
            AuthzMode::Merge,
            owned.iter().map(String::as_str),
            ["y", "z"]
        ),
        ["x", "y", "z"]
    );
    assert_eq!(
        effective_groups(AuthzMode::PdtOnly, Vec::<String>::new(), owned),
        ["x", "y"]
    );
}

// ---------------------------------------------------------------------------
// The wire contract strings
// ---------------------------------------------------------------------------

#[test]
fn wire_strings_are_exactly_the_three_contract_strings() {
    assert_eq!(
        serde_json::to_string(&AuthzMode::IdpOnly).unwrap(),
        r#""idp""#
    );
    assert_eq!(
        serde_json::to_string(&AuthzMode::PdtOnly).unwrap(),
        r#""pdt""#
    );
    assert_eq!(
        serde_json::to_string(&AuthzMode::Merge).unwrap(),
        r#""merge""#
    );
    assert_eq!(AuthzMode::as_str(AuthzMode::IdpOnly), "idp");
    assert_eq!(AuthzMode::as_str(AuthzMode::PdtOnly), "pdt");
    assert_eq!(AuthzMode::as_str(AuthzMode::Merge), "merge");
    assert_eq!(AuthzMode::Merge.to_string(), "merge");

    for mode in ALL_MODES {
        let wire = serde_json::to_string(&mode).unwrap();
        let back: AuthzMode = serde_json::from_str(&wire).unwrap();
        assert_eq!(back, mode, "round trip through {wire}");
        assert_eq!(AuthzMode::parse(mode.as_str()), Some(mode));
    }

    // Anything else is NOT a mode — never a guess: case, spelling, synonyms,
    // the Rust variant names, an empty string.
    let not_modes = [
        "IdpOnly",
        "idp_only",
        "IDP",
        "pdtonly",
        "PdtOnly",
        "union",
        "both",
        "aggregation",
        "",
        "idp ",
    ];
    for bad in not_modes {
        assert_eq!(AuthzMode::parse(bad), None, "{bad:?} must not parse");
        let wire = serde_json::to_string(bad).unwrap();
        assert!(
            serde_json::from_str::<AuthzMode>(&wire).is_err(),
            "{bad:?} must not deserialize"
        );
    }
}

#[test]
fn mode_is_copy_hashable_and_never_defaulted() {
    // Copy: the array is reused after being iterated by value.
    let mut seen = HashSet::new();
    for mode in ALL_MODES {
        seen.insert(mode);
    }
    assert_eq!(seen.len(), 3);
    assert_eq!(ALL_MODES.len(), 3);
    // No Default by design (the deployment default is PDT's config value):
    // pep must not be able to name a mode the wire did not state.
}

// ---------------------------------------------------------------------------
// The roles answer carries the effective mode
// ---------------------------------------------------------------------------

#[test]
fn roles_answer_carries_the_effective_mode() {
    // The LIVE v0.3.53 wire shape (saman's smoke, 2026-12-16 03:40Z).
    let body = r#"{"sub":"9f2a3bed-cf29-470b-80b3-f2ccf22b117c","global_role":"user","membership":[],"authz_mode":"merge"}"#;
    let roles: PdtRoles = serde_json::from_str(body).expect("the v0.3.53 shape parses");
    assert_eq!(roles.authz_mode, Some(AuthzMode::Merge));
    assert_eq!(roles.global_role.as_deref(), Some("user"));
    assert!(roles.membership.is_empty());

    // The rollout's tag-verify read (paydar block 413): Tanbal → idp, Eynak → pdt.
    let tanbal: PdtRoles = serde_json::from_str(r#"{"sub":"u1","authz_mode":"idp"}"#).unwrap();
    assert_eq!(tanbal.authz_mode, Some(AuthzMode::IdpOnly));
    let eynak: PdtRoles = serde_json::from_str(r#"{"sub":"u2","authz_mode":"pdt"}"#).unwrap();
    assert_eq!(eynak.authz_mode, Some(AuthzMode::PdtOnly));

    // null = the wire said nothing explicit.
    let nulled: PdtRoles = serde_json::from_str(r#"{"sub":"u3","authz_mode":null}"#).unwrap();
    assert_eq!(nulled.authz_mode, None);
}

#[test]
fn roles_answer_without_a_mode_parses_as_none_never_a_guess() {
    // The pre-v0.3.53 shape (83B): the field is ABSENT → None. pep assumes
    // neither Merge nor PdtOnly for an older PDT.
    let roles: PdtRoles = serde_json::from_str(
        r#"{"sub":"svc-1","global_role":"agent","membership":[{"workspace_id":"ws-a","role":"owner"}]}"#,
    )
    .unwrap();
    assert_eq!(roles.authz_mode, None);
    assert_eq!(roles.membership.len(), 1);
    assert_eq!(PdtRoles::least_privilege("svc-1").authz_mode, None);
}

#[test]
fn roles_answer_with_an_unknown_mode_is_a_contract_breach() {
    // Fail closed: an unknown mode string must NOT become a usable answer.
    for bad in ["IdpOnly", "idp_only", "union", "", "mode"] {
        let body = format!(r#"{{"sub":"u1","authz_mode":"{bad}"}}"#);
        assert!(
            serde_json::from_str::<PdtRoles>(&body).is_err(),
            "{bad:?} must fail the whole answer"
        );
    }
    // A non-string value is a breach too.
    assert!(serde_json::from_str::<PdtRoles>(r#"{"sub":"u1","authz_mode":1}"#).is_err());
    assert!(serde_json::from_str::<PdtRoles>(r#"{"sub":"u1","authz_mode":["merge"]}"#).is_err());
    assert!(serde_json::from_str::<PdtRoles>(r#"{"sub":"u1","authz_mode":{}}"#).is_err());
}

// ---------------------------------------------------------------------------
// Through the resolver, on the wire (raw-HTTP mock PDT, GET only)
// ---------------------------------------------------------------------------

/// A one-answer PDT: every request to `/api/roles/*` gets `(status, body)`.
async fn spawn_pdt(status: u16, body: &'static str) -> (String, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base = format!("http://{addr}");
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = match listener.accept().await {
                Ok(s) => s,
                Err(_) => return,
            };
            let calls = counter.clone();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                // Accumulate chunks until the head is complete (GET: no body).
                let mut buf = Vec::with_capacity(2048);
                let mut chunk = [0u8; 2048];
                loop {
                    let n = match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                    if buf.len() > 16_384 {
                        return;
                    }
                }
                // Count ATTEMPTS, before the answer (house mock law).
                calls.fetch_add(1, Ordering::SeqCst);
                let reason = if status == 200 { "OK" } else { "Error" };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                if stream.write_all(resp.as_bytes()).await.is_err() {
                    return;
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    (base, calls)
}

#[tokio::test]
async fn resolver_carries_the_mode_from_the_wire_and_caches_it_atomically() {
    let (base, calls) = spawn_pdt(
        200,
        r#"{"sub":"svc-1","global_role":"user","membership":[],"authz_mode":"pdt"}"#,
    )
    .await;
    let pdt = PdtRolesClient::new(base);
    let roles = pdt.resolve_roles("svc-1").await.expect("200 parses");
    assert_eq!(roles.authz_mode, Some(AuthzMode::PdtOnly));
    // A cache hit serves the SAME answer, mode included — one upstream hit.
    let again = pdt.resolve_roles("svc-1").await.unwrap();
    assert_eq!(again.authz_mode, Some(AuthzMode::PdtOnly));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn resolver_fails_closed_on_an_unknown_mode() {
    let (base, _calls) = spawn_pdt(200, r#"{"sub":"svc-1","authz_mode":"union"}"#).await;
    let err = PdtRolesClient::new(base)
        .resolve_roles("svc-1")
        .await
        .expect_err("an unknown mode must deny");
    assert!(
        err.is_unreachable(),
        "a contract-breaching body is the deny arm: {err}"
    );
    assert!(
        matches!(err, PdtRolesError::Unreachable { ref detail } if detail.contains("roles contract")),
        "{err}"
    );
}

#[tokio::test]
async fn resolver_carries_none_for_a_pre_0_3_53_answer() {
    let (base, _calls) = spawn_pdt(
        200,
        r#"{"sub":"svc-1","global_role":"agent","membership":[]}"#,
    )
    .await;
    let roles = PdtRolesClient::new(base)
        .resolve_roles("svc-1")
        .await
        .unwrap();
    assert_eq!(roles.authz_mode, None);
    assert_eq!(roles.global_role.as_deref(), Some("agent"));
}

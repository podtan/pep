//! THE DECOUPLING PROOF — authz drain regression tests (0.5.21, task
//! bf70097a, owner-ratified workstream 69b4bb4c).
//!
//! The task gate, verbatim: "a regression test asserting authz decisions are
//! identical with an EMPTY groups claim in the token (the decoupling proof)".
//!
//! At the pep layer, the authz-relevant output IS the claim assembly handed
//! to the evaluator. Post-drain contract pinned here:
//!
//! 1. A token with an EMPTY groups claim yields claims with NO groups —
//!    even when the IdP's userinfo SERVES groups (the transport is dead).
//! 2. That output is INVARIANT to the IdP's groups data: userinfo with
//!    groups and userinfo without groups produce byte-identical authz-relevant
//!    claim state (coarse role kept, groups absent in both).
//! 3. The fast-path control is unchanged: a token that already carries
//!    groups passes through untouched with zero userinfo calls.
//!
//! The other half of "authz decisions are identical" lives server-side (the
//! PDT evaluator resolves membership from the PDT-native stores — Phase 1b
//! task 147a17fc, migrated by 33b6d070, fame extended by 3ad59ed3); those
//! tests live in the pdt/fame repos. pep's half: it no longer supplies any
//! token-derived groups, so the evaluator's decision inputs cannot depend
//! on them.
#![cfg(all(feature = "oidc-resource-server", feature = "token-provider"))]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use pep::oidc_resource_server::ResourceServerClient;

const PRIV_KEY_A: &str = include_str!("keys/test_rsa_a.pem");
const N_A_B64: &str = "vJ4e7b4haN0431Bu62qqL_XIhIMEgxf35drfjcxJ6kOn69iARtYz3jI5K-nNE9CM9x1-PDa53w_qgMUx8Wm46bOWPM3ns5DJjqhCIe2ZHLB_cobu8FMOnnkicTPh8_1bZfavOwBm1piwW3dGpW9DGfF7E7SD-yzAWZXllGCh1fOfuZ7kI5226fcV30vdJff3vqiYmI3U5bI3B6B8l0_wJfo_wHqpjJq_LicpI6fD24LU4wHyNqPBGRVC3Jo6WALG88ZJGx5O-5L9zUBeciG6GIHzGEY0I27q5Tjeh-YrolHhtaeLggkd2CTtzv-NBwSzapvVgCuN2TQMl9GFnMB8Fw";

/// What the mock IdP's userinfo endpoint serves.
#[derive(Clone, Copy, PartialEq)]
enum UserinfoMood {
    /// The IdP still serves groups AND role (a pre-drain IdP).
    GroupsAndRole,
    /// The IdP serves role only (groups already gone IdP-side).
    RoleOnly,
}

struct MockIdp {
    iss: String,
    mood: UserinfoMood,
    userinfo_calls: Arc<AtomicUsize>,
}

async fn spawn_mock_idp(mood: UserinfoMood) -> MockIdp {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let iss = format!("http://{addr}");
    let userinfo_calls = Arc::new(AtomicUsize::new(0));
    let state = Arc::new((mood, Arc::clone(&userinfo_calls), iss.clone()));

    tokio::spawn(async move {
        loop {
            let (mut stream, _) = match listener.accept().await {
                Ok(x) => x,
                Err(_) => return,
            };
            let state = state.clone();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = Vec::with_capacity(1024);
                let mut chunk = [0u8; 1024];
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
                let req = String::from_utf8_lossy(&buf);
                let path = req.split_whitespace().nth(1).unwrap_or("/");
                let (status, body) = if path.starts_with("/userinfo") {
                    state.1.fetch_add(1, Ordering::SeqCst);
                    match state.0 {
                        UserinfoMood::GroupsAndRole => (
                            "200 OK",
                            r#"{"sub":"user-1","groups":["plt-agents","ws-x-admins"],"role":"member"}"#.to_string(),
                        ),
                        UserinfoMood::RoleOnly => (
                            "200 OK",
                            r#"{"sub":"user-1","role":"member"}"#.to_string(),
                        ),
                    }
                } else if path.starts_with("/jwks") {
                    (
                        "200 OK",
                        format!(
                            r#"{{"keys":[{{"kty":"RSA","kid":"key-a","n":"{N_A_B64}","e":"AQAB","alg":"RS256"}}]}}"#
                        ),
                    )
                } else if path.starts_with("/.well-known/openid-configuration") {
                    let userinfo_url = format!("{}/userinfo", state.2);
                    (
                        "200 OK",
                        format!(
                            r#"{{"issuer":"{}","jwks_uri":"{}/jwks","userinfo_endpoint":"{}"}}"#,
                            state.2, state.2, userinfo_url
                        ),
                    )
                } else {
                    ("404 Not Found", r#"{"error":"not found"}"#.to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status,
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    MockIdp { iss, mood, userinfo_calls }
}

fn sign_token(iss: &str) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("key-a".to_string());
    let claims = serde_json::json!({
        "sub": "user-1",
        "iss": iss,
        "aud": "client",
        "iat": unix_now(),
        "exp": unix_now() + 3600,
    });
    let key = EncodingKey::from_rsa_pem(PRIV_KEY_A.as_bytes()).expect("valid test RSA PEM");
    encode(&header, &claims, &key).expect("sign test token")
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64
}

/// Kanidm-class bearer: the JWT carries NO groups claim at all — the exact
/// shape the drain targets (groups never rode the access token).
async fn validated_no_groups_claims(
    rs: &ResourceServerClient,
    idp: &MockIdp,
) -> pep::oidc::types::JwtClaims {
    let token = sign_token(&idp.iss);
    let mut claims = rs
        .validate_jwt(&token, &idp.iss, "client")
        .await
        .expect("token must validate (JWKS path is healthy)");
    assert!(
        claims.extra.get("groups").is_none(),
        "test precondition: the bearer must carry NO groups claim"
    );
    rs.enrich_claims_with_userinfo(&mut claims, &token, &idp.iss, None)
        .await
        .expect("enrichment must stay Ok post-drain (the kept role leg)");
    claims
}

/// THE DRAIN: a Kanidm-class token (empty groups claim) + an IdP that STILL
/// serves groups → claims gain the coarse role but NEVER the groups. The
/// IdP's groups data is provably unreachable from the authz inputs.
#[tokio::test]
async fn drained_userinfo_groups_never_reach_claims() {
    let idp = spawn_mock_idp(UserinfoMood::GroupsAndRole).await;
    let rs = ResourceServerClient::new();

    let claims = validated_no_groups_claims(&rs, &idp).await;
    assert_eq!(
        claims.extra.get("role").and_then(|r| r.as_str()),
        Some("member"),
        "coarse role is the KEPT leg — it still merges"
    );
    assert!(
        claims.extra.get("groups").is_none(),
        "THE DRAIN: userinfo served groups ([plt-agents, ws-x-admins]) — none may reach claims"
    );
    assert!(idp.userinfo_calls.load(Ordering::SeqCst) >= 1, "the fetch happened; only the merge retired");
}

/// THE INVARIANCE: the authz-relevant claim assembly is IDENTICAL whether the
/// IdP's userinfo serves groups or not. Byte-compare the full `extra` map —
/// same role, groups absent in both, nothing else differs. Whatever the IdP
/// does with groups, the evaluator sees the same inputs.
#[tokio::test]
async fn claims_invariant_to_idp_groups_data() {
    let idp_with_groups = spawn_mock_idp(UserinfoMood::GroupsAndRole).await;
    let idp_role_only = spawn_mock_idp(UserinfoMood::RoleOnly).await;
    let rs = ResourceServerClient::new();

    let claims_a = validated_no_groups_claims(&rs, &idp_with_groups).await;
    let claims_b = validated_no_groups_claims(&rs, &idp_role_only).await;

    assert_eq!(
        claims_a.extra, claims_b.extra,
        "authz-relevant claim assembly must be INVARIANT to the IdP's groups data"
    );
    assert!(
        claims_a.extra.get("groups").is_none() && claims_b.extra.get("groups").is_none(),
        "both worlds: groups absent — the token stops carrying authorization"
    );
}

/// Control: the fast path is byte-unchanged under the drain — a token that
/// already carries groups skips userinfo entirely and passes through untouched
/// (groups in the token become inert data, never fabricated, never stripped).
#[tokio::test]
async fn fast_path_control_unchanged_under_drain() {
    let idp = spawn_mock_idp(UserinfoMood::GroupsAndRole).await;
    let rs = ResourceServerClient::new();
    let token = sign_token(&idp.iss);

    let mut claims = rs
        .validate_jwt(&token, &idp.iss, "client")
        .await
        .expect("token must validate");
    claims
        .extra
        .insert("groups".to_string(), serde_json::json!(["pre-existing"]));

    rs.enrich_claims_with_userinfo(&mut claims, &token, &idp.iss, None)
        .await
        .expect("fast path must stay Ok");
    assert_eq!(idp.userinfo_calls.load(Ordering::SeqCst), 0, "fast path: zero userinfo calls");
    assert_eq!(
        claims.extra.get("groups"),
        Some(&serde_json::json!(["pre-existing"])),
        "token-carried groups pass through untouched (inert, never fabricated)"
    );
}

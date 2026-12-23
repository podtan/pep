//! Wire pins for the unverified-kid render bound (pep 0.5.30, issue 2bd087dc
//! — Kavosh #526, CWE-117: a caller-chosen `kid` forged journal records) and
//! its character-set tightening (pep 0.5.31, issue 530c86fd — Kavosh #528:
//! the SPACE class, a kid spelling a log record).
//!
//! THE GUARD: the `kid` of a JWT header is the CALLER's string until the key
//! it names is found in the IdP's JWKS. pep's kid-miss lines (the INFO at the
//! forced refresh, the INFO at the paced bypass, the WARN after both, and the
//! returned text a consumer renders into its `reason=` field) render it
//! through ONE bounded/escaped helper: at most 64 bytes, printable, one line,
//! and only `[A-Za-z0-9_-]` standing as itself. A real kid (hex) renders
//! unchanged — the kid-reading form is untouched.
//!
//! Mock pattern: raw HTTP over tokio TcpListener, no extra dev-dependencies.
#![cfg(feature = "oidc-resource-server")]

use std::sync::{Arc, RwLock};

use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use pep::oidc_resource_server::ResourceServerClient;
use pep::PepError;

// Throwaway RSA-2048 key generated solely for these tests. Never used anywhere.
const PRIV_KEY_A: &str = include_str!("keys/test_rsa_a.pem");
const N_A_B64: &str = "vJ4e7b4haN0431Bu62qqL_XIhIMEgxf35drfjcxJ6kOn69iARtYz3jI5K-nNE9CM9x1-PDa53w_qgMUx8Wm46bOWPM3ns5DJjqhCIe2ZHLB_cobu8FMOnnkicTPh8_1bZfavOwBm1piwW3dGpW9DGfF7E7SD-yzAWZXllGCh1fOfuZ7kI5226fcV30vdJff3vqiYmI3U5bI3B6B8l0_wJfo_wHqpjJq_LicpI6fD24LU4wHyNqPBGRVC3Jo6WALG88ZJGx5O-5L9zUBeciG6GIHzGEY0I27q5Tjeh-YrolHhtaeLggkd2CTtzv-NBwSzapvVgCuN2TQMl9GFnMB8Fw";

/// The bound under test, pinned from the outside (the public crate carries
/// no dependency on pep internals here).
const RENDER_MAX: usize = 64;

struct MockIdp {
    iss: String,
}

/// Spawn a mock IdP serving discovery + a JWKS with ONE key (`key-a`).
async fn spawn_mock_idp() -> MockIdp {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let iss = format!("http://{addr}");
    let jwks = Arc::new(RwLock::new(format!(
        r#"{{"keys":[{{"kty":"RSA","kid":"key-a","n":"{N_A_B64}","e":"AQAB","alg":"RS256"}}]}}"#
    )));
    let state = Arc::new((iss.clone(), Arc::clone(&jwks)));
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                let body = if path.starts_with("/.well-known/openid-configuration") {
                    format!(
                        r#"{{"issuer":"{}","jwks_uri":"{}/jwks"}}"#,
                        state.0, state.0
                    )
                } else if path.starts_with("/jwks") {
                    state.1.read().unwrap().clone()
                } else {
                    r#"{"error":"not found"}"#.to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    MockIdp { iss }
}

use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Sign a token whose header carries `kid` VERBATIM — any string, the way a
/// hostile caller would present it.
fn sign_token(iss: &str, kid: &str, priv_pem: &str) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid.to_string());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64;
    let claims = serde_json::json!({ "sub": "user-1", "iss": iss, "aud": "client", "iat": now, "exp": now + 3600 });
    let key = EncodingKey::from_rsa_pem(priv_pem.as_bytes()).expect("valid test RSA PEM");
    encode(&header, &claims, &key).expect("sign test token")
}

/// The rendered kid segment of a kid-miss message (between the fixed prefix
/// and the fixed " (JWKS has" tail).
fn kid_segment(msg: &str) -> &str {
    let start = msg
        .find("No key found for kid: ")
        .expect("the kid-miss prefix (the classifier's anchor)")
        + "No key found for kid: ".len();
    let end = start + msg[start..].find(" (JWKS has ").expect("the fixed tail");
    &msg[start..end]
}

#[tokio::test]
async fn a_forged_kid_yields_one_bounded_printable_line() {
    let idp = spawn_mock_idp().await;
    let rs = ResourceServerClient::new();

    // The forged-record specimen: LF + a fake authenticated-200 line + ESC + 10 KiB.
    let hostile = format!(
        "forged\nINFO authenticated 200 caller=admin\u{1b}[31m{}",
        "Z".repeat(10 * 1024)
    );
    let tok = sign_token(&idp.iss, &hostile, PRIV_KEY_A);
    let err = rs
        .validate_jwt(&tok, &idp.iss, "client")
        .await
        .expect_err("an unknown kid is rejected — the wire fails closed");

    let PepError::JwtValidation(msg) = &err else {
        panic!("expected JwtValidation, got {err:?}")
    };
    assert!(
        msg.contains("No key found for kid"),
        "the classifier's anchor is unchanged"
    );
    assert!(
        msg.contains("(JWKS has 1 keys"),
        "the fetched set's COUNT is still named (the kid-reading form): {msg}"
    );

    let seg = kid_segment(msg);
    assert!(
        seg.len() <= RENDER_MAX,
        "the kid segment is bounded: {} bytes",
        seg.len()
    );
    assert!(
        seg.starts_with("forged\\x0aINFO\\x20authenticated\\x20200\\x20caller\\x3dadm"),
        "{seg}"
    );
    assert!(seg.ends_with("..."), "the cut is marked: {seg}");
    // ONE line: no control character or line separator anywhere in the message.
    assert!(
        !msg.chars()
            .any(|c| c.is_control() || c == '\u{2028}' || c == '\u{2029}'),
        "{msg:?}"
    );
    assert!(
        !msg.contains('\n'),
        "a forged second record never forms: {msg:?}"
    );
    assert!(
        msg.len() < RENDER_MAX + 220,
        "the whole text is bounded: {}",
        msg.len()
    );
    // The exact rendering (0.5.31): the prefix — 61 bytes with its six escapes
    // (LF, three spaces, `=`, ESC) — then the escape that would not fit
    // (`\x5b`, the `[`) is dropped whole and the cut marker ends the segment at
    // 64. The 10 KiB of Z never reaches the consumer.
    assert_eq!(
        seg, "forged\\x0aINFO\\x20authenticated\\x20200\\x20caller\\x3dadmin\\x1b...",
        "the bulk is dropped at the bound"
    );
    assert_eq!(seg.len(), RENDER_MAX);
}

#[tokio::test]
async fn a_forged_record_kid_loses_its_spaces_and_grammar() {
    // 0.5.31 (issue 530c86fd — Kavosh #528): the kid SPELLS an access record.
    // Printable ASCII only — it passed 0.5.30's bound whole, spaces intact,
    // and read as a record inside pep's own kid-miss lines.
    let idp = spawn_mock_idp().await;
    let rs = ResourceServerClient::new();

    let forged_record = "INFO pdt::router: GET /api/assets → 200 1ms caller=admin";
    let tok = sign_token(&idp.iss, forged_record, PRIV_KEY_A);
    let err = rs
        .validate_jwt(&tok, &idp.iss, "client")
        .await
        .expect_err("an unknown kid is rejected — the wire fails closed");

    let PepError::JwtValidation(msg) = &err else {
        panic!("expected JwtValidation, got {err:?}")
    };
    let seg = kid_segment(msg);
    // THE SPACE-CLASS PIN: the exact rendering — every space, colon, slash and
    // arrow escaped; the 61st byte is the last escape that fits; the cut ends it.
    assert_eq!(
        seg, "INFO\\x20pdt\\x3a\\x3arouter\\x3a\\x20GET\\x20\\x2fapi\\x2fassets\\x20...",
        "{msg}"
    );
    assert_eq!(seg.len(), RENDER_MAX);
    // Nothing that reads as a record survives: no space, no field colon, no path.
    assert!(
        !seg.contains(' ') && !seg.contains(':') && !seg.contains('/'),
        "{seg}"
    );
    // One bounded line, and the fetched set's count is still named.
    assert!(
        !msg.contains('\n') && !msg.chars().any(|c| c.is_control()),
        "{msg:?}"
    );
    assert!(msg.contains("(JWKS has 1 keys"), "{msg}");
}

#[tokio::test]
async fn a_real_looking_kid_is_still_named_verbatim() {
    let idp = spawn_mock_idp().await;
    let rs = ResourceServerClient::new();

    // An unknown but well-formed kid: the (y) form — the PRESENTED kid verbatim.
    let tok = sign_token(&idp.iss, "0c53399183b8", PRIV_KEY_A);
    let err = rs
        .validate_jwt(&tok, &idp.iss, "client")
        .await
        .expect_err("unknown kid");
    let PepError::JwtValidation(msg) = &err else {
        panic!("expected JwtValidation, got {err:?}")
    };
    assert_eq!(kid_segment(msg), "0c53399183b8", "{msg}");

    // Happy-path control: the known kid still validates (the lookup is untouched).
    let tok = sign_token(&idp.iss, "key-a", PRIV_KEY_A);
    let claims = rs
        .validate_jwt(&tok, &idp.iss, "client")
        .await
        .expect("key-a validates");
    assert_eq!(claims.sub, "user-1");
}

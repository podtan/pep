//! Wire tests for the bounded IdP client + `warm()` (0.5.22 — owner-directed
//! fix, Roshan 23759cd7).
//!
//! Field failure: `ResourceServerClient` built a bare `reqwest::Client::new()`
//! (NO connect or total timeout) and fetched discovery + JWKS lazily INSIDE
//! the first validated request (and again on every 1h expiry, per process) —
//! a slow IdP put 2× IdP latency on a user call with no upper bound (aether
//! measured ~13 s/call; 6009 ms first request → 5 ms after the fix on the
//! reporter's rig).
//!
//! Fix under test:
//! - `new()` bounds EVERY IdP fetch by default: connect
//!   `DEFAULT_IDP_CONNECT_TIMEOUT` (5 s) + total `DEFAULT_IDP_TIMEOUT` (15 s).
//! - `with_http_client(client)` injects a host client VERBATIM — a stalled
//!   IdP (accepts TCP, never answers) yields a transport error inside the
//!   host's bound, on the discovery leg AND the JWKS leg, not a hang.
//! - `warm(issuer)` populates the exact caches `validate_jwt` reads: after a
//!   warm, the first validated request issues ZERO new IdP requests.
//!
//! Mock pattern: raw HTTP over tokio TcpListener, no extra dev-dependencies.
//! The mock counts REQUEST ATTEMPTS (incremented before the behaviour branch).
#![cfg(feature = "oidc-resource-server")]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use pep::oidc_resource_server::{
    ResourceServerClient, DEFAULT_IDP_CONNECT_TIMEOUT, DEFAULT_IDP_TIMEOUT,
};
use pep::PepError;

// Throwaway RSA-2048 key generated solely for the wire tests; shared with
// tests/trusted_issuers.rs. Never used anywhere else.
const PRIV_KEY_A: &str = include_str!("keys/test_rsa_a.pem");
const N_A_B64: &str = "vJ4e7b4haN0431Bu62qqL_XIhIMEgxf35drfjcxJ6kOn69iARtYz3jI5K-nNE9CM9x1-PDa53w_qgMUx8Wm46bOWPM3ns5DJjqhCIe2ZHLB_cobu8FMOnnkicTPh8_1bZfavOwBm1piwW3dGpW9DGfF7E7SD-yzAWZXllGCh1fOfuZ7kI5226fcV30vdJff3vqiYmI3U5bI3B6B8l0_wJfo_wHqpjJq_LicpI6fD24LU4wHyNqPBGRVC3Jo6WALG88ZJGx5O-5L9zUBeciG6GIHzGEY0I27q5Tjeh-YrolHhtaeLggkd2CTtzv-NBwSzapvVgCuN2TQMl9GFnMB8Fw";

/// What the mock does with an accepted request.
#[derive(Clone, Copy)]
enum Behaviour {
    /// Serve discovery + a fixed JWKS document (healthy control).
    Healthy,
    /// Read the request head, then never answer (black-holed IdP).
    StallAll,
    /// Serve discovery instantly, stall the JWKS leg.
    StallJwks,
}

struct MockIdp {
    iss: String,
    /// HTTP request ATTEMPTS the mock accepted (discovery + JWKS).
    hits: Arc<AtomicUsize>,
}

/// Spawn a mock IdP over a raw TcpListener (single listener serves every path).
async fn spawn_mock_idp(behaviour: Behaviour) -> MockIdp {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let iss = format!("http://{addr}");
    let hits = Arc::new(AtomicUsize::new(0));
    let state = Arc::new((iss.clone(), Arc::clone(&hits)));

    tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(x) => x,
                Err(_) => return,
            };
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut stream = stream;
                // Consume the request head (the client sends a plain GET).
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
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                let is_jwks = path.starts_with("/jwks");
                let is_discovery = path.starts_with("/.well-known/openid-configuration");
                state.1.fetch_add(1, Ordering::Relaxed); // count the ATTEMPT

                let stall = match behaviour {
                    Behaviour::StallAll => true,
                    Behaviour::StallJwks => is_jwks,
                    Behaviour::Healthy => false,
                };
                if stall {
                    // Hold the connection open and never answer. The stream
                    // must stay alive: dropping it would read as a closed
                    // connection, not the timeout under test.
                    let _held = stream;
                    std::future::pending::<()>().await;
                    return;
                }

                let body = if is_jwks {
                    format!(
                        r#"{{"keys":[{{"kty":"RSA","kid":"test-a","n":"{N_A_B64}","e":"AQAB","alg":"RS256"}}]}}"#
                    )
                } else if is_discovery {
                    format!(r#"{{"issuer":"{}","jwks_uri":"{}/jwks"}}"#, state.0, state.0)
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

    MockIdp { iss, hits }
}

fn sign_token(iss: &str, kid: &str, priv_pem: &str, aud: &str) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid.to_string());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64;
    let claims = serde_json::json!({
        "sub": "user-1",
        "iss": iss,
        "aud": aud,
        "iat": now,
        "exp": now + 3600,
    });
    let key = EncodingKey::from_rsa_pem(priv_pem.as_bytes()).expect("valid test RSA PEM");
    encode(&header, &claims, &key).expect("sign test token")
}

/// A host client with a SHORT total budget — proves the injected client is
/// used verbatim and that a budget surfaces as pep's transport-error class.
fn short_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_millis(300))
        .build()
        .expect("short test client")
}

/// The defaults are the documented budgets (5 s connect / 15 s total).
#[test]
fn default_timeouts_are_pinned() {
    assert_eq!(DEFAULT_IDP_CONNECT_TIMEOUT, Duration::from_secs(5));
    assert_eq!(DEFAULT_IDP_TIMEOUT, Duration::from_secs(15));
}

/// THE CONTRACT: `new()` alone bounds a black-holed IdP. The 0.5.21 client
/// hung on this mock for the OS TCP budget; the default client must fail
/// closed inside the 15 s total budget. (Runs at real time: ~15 s.)
#[tokio::test]
async fn default_client_fails_closed_inside_the_total_budget() {
    let idp = spawn_mock_idp(Behaviour::StallAll).await;
    let client = ResourceServerClient::new();

    let started = Instant::now();
    let outcome = tokio::time::timeout(
        DEFAULT_IDP_TIMEOUT + Duration::from_secs(10),
        client.get_discovery_document(&idp.iss),
    )
    .await
    .expect("the default client must bound the fetch (pre-0.5.22 hang class)");

    assert!(
        matches!(outcome, Err(PepError::OidcDiscovery(_))),
        "a timed-out discovery fetch must fail closed as OidcDiscovery, got {outcome:?}"
    );
    let elapsed = started.elapsed();
    assert!(
        elapsed >= DEFAULT_IDP_TIMEOUT - Duration::from_millis(250),
        "fetch returned in {elapsed:?} — earlier than the total budget means it never met the stall"
    );
    assert_eq!(idp.hits.load(Ordering::Relaxed), 1, "exactly one discovery attempt");
}

/// `with_http_client` uses the injected client VERBATIM: a 300 ms host budget
/// bounds the discovery leg — same fail-closed class, no hang.
#[tokio::test]
async fn injected_client_bounds_the_discovery_leg() {
    let idp = spawn_mock_idp(Behaviour::StallAll).await;
    let client = ResourceServerClient::new().with_http_client(short_client());

    let started = Instant::now();
    let outcome = tokio::time::timeout(Duration::from_secs(5), client.get_discovery_document(&idp.iss))
        .await
        .expect("the injected 300 ms client must bound the fetch");

    assert!(
        matches!(outcome, Err(PepError::OidcDiscovery(_))),
        "got {outcome:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "bounded by the host budget, not by the outer guard"
    );
    assert_eq!(idp.hits.load(Ordering::Relaxed), 1);
}

/// The bound covers the JWKS leg too: discovery answers, JWKS stalls — `warm`
/// fails closed as `JwksFetch` inside the host budget (both attempts counted).
#[tokio::test]
async fn injected_client_bounds_the_jwks_leg_through_warm() {
    let idp = spawn_mock_idp(Behaviour::StallJwks).await;
    let client = ResourceServerClient::new().with_http_client(short_client());

    let started = Instant::now();
    let outcome = tokio::time::timeout(Duration::from_secs(5), client.warm(&idp.iss))
        .await
        .expect("the injected 300 ms client must bound the JWKS fetch");

    assert!(matches!(outcome, Err(PepError::JwksFetch(_))), "got {outcome:?}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "bounded by the host budget, not by the outer guard"
    );
    assert_eq!(idp.hits.load(Ordering::Relaxed), 2, "discovery attempt + JWKS attempt");
}

/// Happy path + the point of `warm`: a healthy IdP is warmed with the DEFAULT
/// client (exactly discovery + JWKS), and the first validated request then
/// issues ZERO new IdP requests — IdP latency stays off the user call.
#[tokio::test]
async fn warm_populates_the_caches_validate_reads() {
    let idp = spawn_mock_idp(Behaviour::Healthy).await;
    let client = ResourceServerClient::new();

    client.warm(&idp.iss).await.expect("healthy IdP warms cleanly");
    assert_eq!(idp.hits.load(Ordering::Relaxed), 2, "warm = exactly discovery + JWKS");

    let token = sign_token(&idp.iss, "test-a", PRIV_KEY_A, "client");
    let claims = client
        .validate_jwt(&token, &idp.iss, "client")
        .await
        .expect("token validates against the warmed caches");
    assert_eq!(claims.sub, "user-1");
    assert_eq!(
        idp.hits.load(Ordering::Relaxed),
        2,
        "a validated request after warm must make NO IdP request"
    );
}

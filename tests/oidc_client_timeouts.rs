//! Wire tests for the bounded IdP client on `OidcClient` (0.5.23 — CPO
//! ruling via Farzan's routing, relayed by Ravand 2026-11-28 17:14Z: "pep
//! OidcClient bounded-client fix — GO, trustee rides that path").
//!
//! Field defect: `OidcClient::new()` built a bare `reqwest::Client::new()`
//! (NO connect or total timeout) — the class 0.5.22 closed on
//! `ResourceServerClient`, on the OTHER IdP client. Every discovery fetch,
//! authorization-code exchange, refresh-token renewal and RFC 8693 exchange
//! of the token-provider hosts (trustee / fame / pdt mint paths) and of the
//! per-request MCP web-login handlers carried unbounded IdP latency: a hung
//! IdP hung the handler or the mint, indefinitely.
//!
//! Fix under test:
//! - `new()` bounds EVERY IdP round-trip with the SAME budgets as
//!   `ResourceServerClient` (connect `DEFAULT_IDP_CONNECT_TIMEOUT` 5 s / total
//!   `DEFAULT_IDP_TIMEOUT` 15 s — one shared builder, no second set of consts).
//! - `with_http_client(client)` injects a host client VERBATIM — a stalled
//!   IdP (accepts TCP, never answers) yields pep's existing transport-error
//!   class inside the host's bound, on the discovery leg AND on every
//!   token-endpoint leg, not a hang.
//! - The discovery cache is untouched: against a healthy IdP the default
//!   client round-trips cleanly and a cached issuer costs ZERO extra fetches,
//!   so the bound adds no latency.
//!
//! Mock pattern: raw HTTP over tokio TcpListener, no extra dev-dependencies
//! (mirrors tests/idp_timeouts.rs). The mock counts REQUEST ATTEMPTS
//! (incremented before the behaviour branch).
#![cfg(feature = "oidc-client")]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use pep::oidc_client::{OidcClient, OidcClientConfig, DEFAULT_IDP_TIMEOUT};
use pep::PepError;

/// What the mock does with an accepted request.
#[derive(Clone, Copy)]
enum Behaviour {
    /// Serve discovery + a token response (healthy control).
    Healthy,
    /// Read the request, then never answer (black-holed IdP).
    StallAll,
    /// Serve discovery instantly, stall every token-endpoint request.
    StallToken,
}

struct MockIdp {
    iss: String,
    /// HTTP request ATTEMPTS the mock accepted (discovery + token endpoint).
    hits: Arc<AtomicUsize>,
}

/// Read one request (head + `content-length` body) off the stream. Returns
/// `None` on EOF/error before a complete head arrives.
async fn read_request(stream: &mut tokio::net::TcpStream) -> Option<String> {
    use tokio::io::AsyncReadExt;
    let mut buf: Vec<u8> = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 65_536 {
            return None;
        }
        let n = match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => n,
        };
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    // hyper writes header names LOWERCASE.
    let content_length = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    while buf.len() < head_end + content_length {
        if buf.len() > 65_536 {
            return None;
        }
        let n = match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        buf.extend_from_slice(&chunk[..n]);
    }
    Some(String::from_utf8_lossy(&buf).to_string())
}

/// Spawn a mock IdP over a raw TcpListener (single listener serves every path).
async fn spawn_mock_idp(behaviour: Behaviour) -> MockIdp {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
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
                use tokio::io::AsyncWriteExt;
                let mut stream = stream;
                let req = match read_request(&mut stream).await {
                    Some(r) => r,
                    None => return,
                };
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                let is_discovery = path.starts_with("/.well-known/openid-configuration");
                let is_token = path.starts_with("/token");
                state.1.fetch_add(1, Ordering::Relaxed); // count the ATTEMPT

                let stall = match behaviour {
                    Behaviour::StallAll => true,
                    Behaviour::StallToken => is_token,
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

                let (status, body) = if is_discovery {
                    let doc = serde_json::json!({
                        "issuer": state.0,
                        "jwks_uri": format!("{}/jwks", state.0),
                        "authorization_endpoint": format!("{}/authorize", state.0),
                        "token_endpoint": format!("{}/token", state.0),
                    });
                    ("200 OK", doc.to_string())
                } else if is_token {
                    (
                        "200 OK",
                        serde_json::json!({
                            "access_token": "test-access-token",
                            "token_type": "Bearer",
                            "expires_in": 900,
                            "refresh_token": "test-refresh-token",
                        })
                        .to_string(),
                    )
                } else {
                    ("404 Not Found", r#"{"error":"not found"}"#.to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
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

fn cfg(iss: &str) -> OidcClientConfig {
    OidcClientConfig {
        issuer_url: iss.to_string(),
        client_id: "test-client".to_string(),
        client_secret: None,
        redirect_uri: "http://127.0.0.1/callback".to_string(),
        scope: "openid".to_string(),
        code_challenge_method: "S256".to_string(),
    }
}

/// A host client with a SHORT total budget — proves the injected client is
/// used verbatim and that a budget surfaces as pep's transport-error class.
fn short_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_millis(300))
        .build()
        .expect("short test client")
}

/// THE CONTRACT: `new()` alone bounds a black-holed IdP. The 0.5.22 client
/// hung on this mock for the OS TCP budget; the default client must fail
/// closed inside the shared 15 s total budget (`DEFAULT_IDP_TIMEOUT` — the
/// same constant `ResourceServerClient` rides). (Runs at real time: ~15 s.)
#[tokio::test]
async fn default_client_fails_closed_inside_the_total_budget() {
    let idp = spawn_mock_idp(Behaviour::StallAll).await;
    let client = OidcClient::new();

    let started = Instant::now();
    let outcome = tokio::time::timeout(
        DEFAULT_IDP_TIMEOUT + Duration::from_secs(10),
        client.get_discovery_document(&idp.iss),
    )
    .await
    .expect("the default client must bound the fetch (pre-0.5.23 hang class)");

    assert!(
        matches!(outcome, Err(PepError::OidcDiscovery(_))),
        "a timed-out discovery fetch must fail closed as OidcDiscovery, got {outcome:?}"
    );
    let elapsed = started.elapsed();
    assert!(
        elapsed >= DEFAULT_IDP_TIMEOUT - Duration::from_millis(250),
        "fetch returned in {elapsed:?} — earlier than the total budget means it never met the stall"
    );
    assert_eq!(
        idp.hits.load(Ordering::Relaxed),
        1,
        "exactly one discovery attempt"
    );
}

/// `with_http_client` uses the injected client VERBATIM, on the exact call
/// trustee's per-request web-login handler makes: a 300 ms host budget bounds
/// the discovery leg behind `build_authorization_url` — fail-closed, no hang.
#[tokio::test]
async fn injected_client_bounds_the_discovery_leg_through_authorization_url() {
    let idp = spawn_mock_idp(Behaviour::StallAll).await;
    let client = OidcClient::new().with_http_client(short_client());

    let started = Instant::now();
    let outcome = tokio::time::timeout(
        Duration::from_secs(5),
        client.build_authorization_url(&cfg(&idp.iss), "state-1", None),
    )
    .await
    .expect("the injected 300 ms client must bound the discovery fetch");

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

/// Which token-endpoint grant a leg test drives.
#[derive(Clone, Copy)]
enum Leg {
    /// `exchange_code_for_tokens` — the authorization-code grant.
    CodeExchange,
    /// `refresh_access_token` — the refresh-token grant.
    Refresh,
    /// `exchange_token` — the RFC 8693 grant.
    TokenExchange,
}

/// The bound covers the token-endpoint legs (discovery answers, the token
/// endpoint stalls): each of the three grants fails closed inside the host
/// budget with its existing transport-error class — not a hang. (Each leg
/// gets its own mock so the attempt counts stay exact.)
async fn assert_token_leg_bounded(label: &str, leg: Leg) {
    let idp = spawn_mock_idp(Behaviour::StallToken).await;
    let client = OidcClient::new().with_http_client(short_client());

    let started = Instant::now();
    let call = async {
        match leg {
            Leg::CodeExchange => {
                client
                    .exchange_code_for_tokens(&cfg(&idp.iss), "code-1", Some("verifier-1"))
                    .await
            }
            Leg::Refresh => {
                client
                    .refresh_access_token(&idp.iss, "test-client", None, "refresh-1", None)
                    .await
            }
            Leg::TokenExchange => {
                client
                    .exchange_token(&idp.iss, "test-client", None, "subject-1", "aud-1", None)
                    .await
            }
        }
    };
    let outcome = tokio::time::timeout(Duration::from_secs(5), call)
        .await
        .unwrap_or_else(|_| panic!("the injected 300 ms client must bound the {label} request"));

    assert!(
        matches!(outcome, Err(PepError::BadRequest(_))),
        "{label}: a timed-out token-endpoint request must fail closed as BadRequest, got {outcome:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{label}: bounded by the host budget, not by the outer guard"
    );
    assert_eq!(
        idp.hits.load(Ordering::Relaxed),
        2,
        "{label}: discovery attempt + token-endpoint attempt"
    );
}

#[tokio::test]
async fn injected_client_bounds_the_code_exchange_leg() {
    assert_token_leg_bounded("authorization-code exchange", Leg::CodeExchange).await;
}

#[tokio::test]
async fn injected_client_bounds_the_refresh_leg() {
    assert_token_leg_bounded("refresh-token renewal", Leg::Refresh).await;
}

#[tokio::test]
async fn injected_client_bounds_the_token_exchange_leg() {
    assert_token_leg_bounded("RFC 8693 exchange", Leg::TokenExchange).await;
}

/// Happy path + the cache control: against a healthy IdP the DEFAULT client
/// builds the authorization URL and exchanges a code cleanly, and the second
/// authorization URL costs ZERO extra IdP requests (discovery cached 1h) —
/// the bound adds no latency and no round-trips.
#[tokio::test]
async fn healthy_idp_round_trip_under_the_default_client_with_cache_control() {
    let idp = spawn_mock_idp(Behaviour::Healthy).await;
    let client = OidcClient::new();

    let url = client
        .build_authorization_url(&cfg(&idp.iss), "state-1", None)
        .await
        .expect("healthy IdP: authorization URL builds under the bounded default client");
    assert!(
        url.starts_with(&format!("{}/authorize?", idp.iss)),
        "got {url}"
    );
    assert!(url.contains("client_id=test-client"), "got {url}");

    let tokens = client
        .exchange_code_for_tokens(&cfg(&idp.iss), "code-1", Some("verifier-1"))
        .await
        .expect("healthy IdP: code exchange succeeds under the bounded default client");
    assert_eq!(tokens.access_token, "test-access-token");
    assert_eq!(tokens.token_type, "Bearer");
    assert_eq!(
        idp.hits.load(Ordering::Relaxed),
        2,
        "exactly one discovery fetch + one token-endpoint request"
    );

    client
        .build_authorization_url(&cfg(&idp.iss), "state-2", None)
        .await
        .expect("second authorization URL builds");
    assert_eq!(
        idp.hits.load(Ordering::Relaxed),
        2,
        "a cached issuer must cost ZERO new IdP requests"
    );
}

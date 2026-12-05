//! F3 circuit-breaker wire tests (pep 0.5.27, CPO ADD461 — the 54-hour
//! darkness root cause).
//!
//! THE SPECIMEN: paydar's LEG-4 retire deleted the CPO identity's PATs; the
//! nox trustee web process kept an IN-PROCESS proactive refresher presenting
//! the now-dead credential in a 5-s loop for 54 HOURS — 75,630 rejections on
//! the IdP wire, the IdP degrading for everyone. The loop ran under the
//! 0.23.22 per-request 401-cure: the cure covered `get_token()`'s retry-once,
//! not the background loop's forever-retry.
//!
//! THE CONTRACT UNDER TEST (CPO ADD461 F3 acceptance, verbatim):
//!   1. "a unit/integration test drives the provider with a token the IdP
//!      rejects as gone → the loop terminates within N attempts" — the
//!      refresher breaks after DEAD_CREDENTIAL_THRESHOLD consecutive
//!      credential rejections (token-endpoint hit count STOPS at N).
//!   2. "the credential is marked dead" — `is_dead()` flips true and
//!      `get_token()` fails with the NAMED `PepError::CredentialDead`
//!      without another IdP round-trip (the session surface).
//!   3. "the retry-once path for live tokens is untouched" — a healthy IdP:
//!      get_token → invalidate → get_token keeps minting; the breaker never
//!      counts a successful mint.
//!   4. IdP WEATHER never kills a credential: a 5xx-ing token endpoint is
//!      NOT credential evidence — the breaker stays at zero and the loop
//!      keeps retrying (the revocation-window class, fb82b866).
//!   5. A loader rebuild that re-spawns the refresher on a dead credential
//!      no-ops (no resurrected hammering).
//!
//! Mock pattern: raw HTTP over tokio TcpListener (the exchange_error_
//! redaction precedent), plus a request counter on the token endpoint —
//! the loop-terminated proof is the counter going QUIET.
#![cfg(feature = "token-provider")]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use pep::token_provider::{ServiceAccountConfig, ServiceAccountTokenProvider};
use pep::{PepError, TokenProvider};

/// The gone-token signature the dispatch names (Kanidm's rejection of a
/// deleted/revoked PAT on the exchange grant).
const GONE_BODY: &str =
    r#"{"error":"invalid_grant","error_description":"SessionExpired: grace window has passed"}"#;

struct MockIdp {
    iss: String,
    token_hits: Arc<AtomicUsize>,
}

/// Spawn a mock IdP: healthy discovery, token endpoint answers
/// `status_line` + `body` on EVERY hit; `token_hits` counts token-endpoint
/// requests (the hammering meter).
async fn spawn_idp(status_line: &str, body: &str) -> MockIdp {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let iss = format!("http://{addr}");
    let token_hits = Arc::new(AtomicUsize::new(0));
    let state = Arc::new((
        iss.clone(),
        format!(
            "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        ),
        token_hits.clone(),
    ));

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
                // Read the head, then drain the POST body by content-length
                // (cap 64 KiB): a server that answers before the body is
                // consumed can reset the connection under the client — the
                // mock flake class.
                let head_end = loop {
                    let n = match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i + 4;
                    }
                    if buf.len() > 16_384 {
                        return;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
                let content_length = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0)
                    .min(64 * 1024);
                while buf.len() < head_end + content_length {
                    let n = match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&chunk[..n]);
                }
                let req = String::from_utf8_lossy(&buf);
                let path = req.split_whitespace().nth(1).unwrap_or("/");
                let resp = if path.starts_with("/.well-known/openid-configuration") {
                    let body = format!(
                        r#"{{"issuer":"{}","jwks_uri":"{}/jwks","token_endpoint":"{}/token"}}"#,
                        state.0, state.0, state.0
                    );
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else if path.starts_with("/token") {
                    state.2.fetch_add(1, Ordering::SeqCst);
                    state.1.clone()
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                };
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    MockIdp { iss, token_hits }
}

fn config(iss: &str) -> ServiceAccountConfig {
    ServiceAccountConfig {
        service_token: "DEADPAT-hostan-legacy-credential".to_string(),
        issuer_url: iss.to_string(),
        client_id: "pdt-api".to_string(),
        client_secret: None,
        audience: "pdt-api".to_string(),
        scope: None,
    }
}

/// Poll `f` until it returns true or the budget expires (100ms cadence).
async fn wait_for(f: impl Fn() -> bool, budget: Duration, what: &str) {
    let deadline = tokio::time::Instant::now() + budget;
    while !f() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// ACCEPTANCE 1 + 2: the IdP rejects the credential as gone → the refresher
/// terminates within N attempts (the token-endpoint counter goes QUIET at N)
/// and the credential is marked dead with the NAMED get_token failure.
#[tokio::test]
async fn gone_credential_stops_the_loop_within_threshold_and_marks_dead() {
    let idp = spawn_idp("HTTP/1.1 400 Bad Request", GONE_BODY).await;
    let provider = ServiceAccountTokenProvider::new(config(&idp.iss));

    let handle = provider.spawn_proactive_refresh();
    let threshold = ServiceAccountTokenProvider::DEAD_CREDENTIAL_THRESHOLD as usize;

    // The breaker trips after N consecutive rejections (each round = one
    // token-endpoint POST: empty cache → no refresh token → exchange only;
    // 5s backoff between rounds → N rounds ≈ (N-1)×5s + slack).
    wait_for(
        || provider.is_dead(),
        Duration::from_secs(30),
        "the circuit breaker to trip",
    )
    .await;
    assert_eq!(
        idp.token_hits.load(Ordering::SeqCst),
        threshold,
        "the loop must terminate within N attempts — exactly N token-endpoint hits"
    );
    handle.abort(); // the task already exited on the breaker; abort is a formality

    // The session surface: get_token fails LOUD and NAMED, with ZERO further
    // IdP round-trips.
    let err = provider
        .get_token()
        .await
        .expect_err("dead credential must fail loud");
    match &err {
        PepError::CredentialDead {
            audience, failures, ..
        } => {
            assert_eq!(audience, "pdt-api");
            assert!(*failures >= threshold as u32);
        }
        other => panic!("expected CredentialDead, got: {other}"),
    }
    let hits_after_err = idp.token_hits.load(Ordering::SeqCst);
    assert_eq!(
        hits_after_err, threshold,
        "the dead short-circuit must not touch the IdP"
    );

    // ACCEPTANCE 5: a loader rebuild re-spawning the refresher on a dead
    // credential must NOT resurrect the hammering.
    let _respawn = provider.spawn_proactive_refresh();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        idp.token_hits.load(Ordering::SeqCst),
        threshold,
        "a re-spawn on a dead credential is a no-op — the hammer stays dead"
    );

    // invalidate() (the 401-retry-once entry) does NOT clear the dead mark.
    provider.invalidate().await;
    assert!(
        provider.is_dead(),
        "invalidate must not revive a dead credential"
    );
    assert!(matches!(
        provider.get_token().await,
        Err(PepError::CredentialDead { .. })
    ));
    assert_eq!(
        idp.token_hits.load(Ordering::SeqCst),
        threshold,
        "still zero IdP traffic after invalidate + get_token"
    );
}

/// ACCEPTANCE 3: the retry-once path for LIVE tokens is untouched — a
/// healthy IdP: mint → invalidate → mint works, the breaker never counts.
#[tokio::test]
async fn live_token_retry_once_path_is_untouched() {
    let body = r#"{"access_token":"aa.bb.cc","token_type":"Bearer","expires_in":900}"#;
    let idp = spawn_idp("HTTP/1.1 200 OK", body).await;
    let provider = ServiceAccountTokenProvider::new(config(&idp.iss));

    let t1 = provider.get_token().await.expect("first mint");
    assert!(!t1.is_empty());
    // The 401-retry-once pattern: invalidate, then re-request.
    provider.invalidate().await;
    let t2 = provider
        .get_token()
        .await
        .expect("re-mint after invalidate");
    assert!(!t2.is_empty());

    assert!(!provider.is_dead());
    assert_eq!(
        provider.auth_failure_count(),
        0,
        "successful mints never count toward the breaker"
    );
    assert_eq!(idp.token_hits.load(Ordering::SeqCst), 2);

    // The refresher on a healthy IdP never trips either.
    let handle = provider.spawn_proactive_refresh();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!provider.is_dead());
    assert_eq!(provider.auth_failure_count(), 0);
    handle.abort();
}

/// ACCEPTANCE 4: IdP WEATHER (5xx) is not credential evidence — the breaker
/// never counts a 5xx round and the loop keeps retrying (the
/// revocation-window class: wait it out, never kill a healthy credential).
#[tokio::test]
async fn idp_5xx_weather_never_trips_the_breaker() {
    let idp = spawn_idp(
        "HTTP/1.1 503 Service Unavailable",
        r#"{"error":"temporarily_unavailable"}"#,
    )
    .await;
    let provider = ServiceAccountTokenProvider::new(config(&idp.iss));

    let handle = provider.spawn_proactive_refresh();
    // Long enough for ≥3 rounds at the 5s backoff — the threshold the
    // gone-credential test trips within.
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert!(
        idp.token_hits.load(Ordering::SeqCst) >= 3,
        "the loop keeps retrying through IdP weather"
    );
    assert!(
        !provider.is_dead(),
        "a 5xx-ing IdP must NEVER mark the credential dead"
    );
    assert_eq!(
        provider.auth_failure_count(),
        0,
        "5xx rounds are not credential evidence"
    );
    // get_token fails with the transport-class error, NOT CredentialDead.
    assert!(matches!(
        provider.get_token().await,
        Err(PepError::TokenExchangeFailed { status: 503, .. })
    ));
    handle.abort();
}

/// The classifier: only 400/401/403 mint rejections are credential
/// evidence; transport and 5xx are not.
#[test]
fn classifier_matches_the_dispatch_signature_class() {
    use pep::error::PepError as E;
    assert!(E::TokenExchangeFailed {
        status: 400,
        detail: GONE_BODY.into()
    }
    .is_credential_rejected());
    assert!(E::TokenExchangeFailed {
        status: 401,
        detail: "x".into()
    }
    .is_credential_rejected());
    assert!(E::TokenExchangeFailed {
        status: 403,
        detail: "x".into()
    }
    .is_credential_rejected());
    assert!(!E::TokenExchangeFailed {
        status: 500,
        detail: "x".into()
    }
    .is_credential_rejected());
    assert!(!E::TokenExchangeFailed {
        status: 503,
        detail: "x".into()
    }
    .is_credential_rejected());
    assert!(E::TokenRefreshFailed {
        status: 400,
        detail: "x".into()
    }
    .is_credential_rejected());
    assert!(!E::TokenRefreshFailed {
        status: 502,
        detail: "x".into()
    }
    .is_credential_rejected());
    assert!(
        !E::BadRequest("Token exchange request failed: connection refused".into())
            .is_credential_rejected()
    );
    assert!(!E::OidcDiscovery("timeout".into()).is_credential_rejected());
}

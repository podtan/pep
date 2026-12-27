//! Token-renewal integration tests (pep 0.5.17, owner work order 2026-11-02).
//!
//! Acceptance criteria under test (farzan relay of the owner directive,
//! payam 28491636):
//! 1. RENEWAL PATH: the provider renews via the `refresh_token` grant; a
//!    fresh RFC 8693 exchange runs ONLY when the refresh token itself is
//!    rejected (400/401 — session revoked/expired).
//! 2. REFRESHER LIFECYCLE: ONE live proactive refresher task per provider
//!    across loader rebuilds — the 6121fc76 immortal-task accumulation is
//!    dead (the leak test).
//! 3. MID-TTL REVOCATION: a revoked token recovers INSIDE the window
//!    (invalidate → re-mint → operation succeeds; no 2–4 min dead zone).
//! 4. CHURN EVIDENCE: across renewals the exchange endpoint (a NEW OAuth2
//!    session at the IdP) is hit exactly once — session count ~1 per
//!    provider, not dozens/day.
//!
//! Incident wire being closed (issue fb82b866, nox, 2026-11-02): two
//! mid-TTL token deaths in one hour (11:27Z ~2 min, 11:48Z 4+ min) — the
//! RFC 8693 exchange-per-renewal churn created dozens of sessions per
//! account per day, and the exchange response's refresh_token was
//! discarded, so the IdP's designed renewal path was never used.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use pep::{
    with_token_retry, AccountConfig, AccountTokenProvider, Attempt, PepError, ServiceAccountConfig,
    ServiceAccountTokenProvider, TokenProvider,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// ---------------------------------------------------------------------------
// Minimal unsigned-JWT minting (payload inspection only — no signature needed)
// ---------------------------------------------------------------------------

fn b64(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

/// JWT with `exp` = now + `lifetime_secs`, a distinct `jti` per call, and the
/// requested `scope` as the IdP's grant (the mock echoes what was asked —
/// ADD597 (3): the slot reads the grant back from the token).
fn mint_jwt(lifetime_secs: u64, jti: usize, scope: &str) -> String {
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + lifetime_secs;
    let header = b64(br#"{"alg":"none","typ":"JWT"}"#);
    let payload = b64(format!(r#"{{"exp":{exp},"jti":{jti},"scope":"{scope}"}}"#).as_bytes());
    format!("{header}.{payload}.sig")
}

fn http_ok(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
}

fn http_status(status: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        body.len(),
        body
    )
}

// ---------------------------------------------------------------------------
// Mock IdP: discovery + token (exchange AND refresh grants) + a protected
// app path, over a raw TcpListener (no new deps). The mock DISTINGUISHES
// the two grants — that is the whole point: renewal churn is measured by
// which endpoint flavor was hit.
// ---------------------------------------------------------------------------

struct MockIdp {
    issuer: String,
    state: MockShared,
}

impl MockIdp {
    async fn spawn(lifetime_secs: u64) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let issuer = format!("http://{addr}");
        let state = MockShared {
            exchanges: Arc::new(AtomicUsize::new(0)),
            refresh_attempts: Arc::new(AtomicUsize::new(0)),
            refreshes: Arc::new(AtomicUsize::new(0)),
            live: Arc::new(std::sync::RwLock::new(std::collections::HashMap::new())),
            reject_credentials: Arc::new(AtomicBool::new(false)),
            revoked: Arc::new(std::sync::RwLock::new(Vec::new())),
            fail_tokens: Arc::new(AtomicBool::new(false)),
            lifetime: Arc::new(AtomicU64::new(lifetime_secs)),
            issue_refresh: Arc::new(AtomicBool::new(true)),
        };

        let s = state.clone();
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = match listener.accept().await {
                    Ok(x) => x,
                    Err(_) => continue,
                };
                let s = s.clone();
                tokio::spawn(async move {
                    // Read headers, then keep reading until Content-Length
                    // bytes of body arrived (reqwest may split the write).
                    let mut data = Vec::new();
                    let mut body_needed = 0usize;
                    loop {
                        let mut chunk = [0u8; 4096];
                        match sock.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(k) => {
                                data.extend_from_slice(&chunk[..k]);
                                let head_end = data
                                    .windows(4)
                                    .position(|w| w == b"\r\n\r\n")
                                    .map(|p| p + 4);
                                if let Some(head_end) = head_end {
                                    if body_needed == 0 {
                                        let head =
                                            String::from_utf8_lossy(&data[..head_end]);
                                        body_needed = head
                                            .lines()
                                            .find_map(|l| {
                                                let (n, v) = l.split_once(':')?;
                                                n.eq_ignore_ascii_case("content-length")
                                                    .then(|| v.trim().parse().ok())?
                                            })
                                            .unwrap_or(0);
                                    }
                                    if data.len() >= head_end + body_needed {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    if data.is_empty() {
                        return;
                    }
                    let req = String::from_utf8_lossy(&data).to_string();
                    let first_line = req.lines().next().unwrap_or("").to_string();
                    let head_end = req.find("\r\n\r\n").map(|p| p + 4).unwrap_or(req.len());
                    let body = &req[head_end..];

                    let resp = if first_line.starts_with("POST /token") {
                        s.handle_token(body).await
                    } else if first_line.starts_with("GET /api/echo") {
                        s.handle_echo(&req)
                    } else {
                        // Discovery document. `jwks_uri` is a REQUIRED
                        // field of OidcDiscoveryDocument. Host from the
                        // wire, scheme prepended (a bare host:port makes
                        // token_endpoint RELATIVE → RelativeUrlWithoutBase).
                        let host = req_host(&req);
                        let issuer_path = format!("http://{host}");
                        http_ok(&format!(
                            r#"{{"issuer":"{issuer_path}","jwks_uri":"{issuer_path}/jwks","token_endpoint":"{issuer_path}/token"}}"#
                        ))
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        Self { issuer, state }
    }

    fn exchange_count(&self) -> usize {
        self.state.exchanges.load(Ordering::SeqCst)
    }
    fn refresh_attempt_count(&self) -> usize {
        self.state.refresh_attempts.load(Ordering::SeqCst)
    }
    fn refresh_success_count(&self) -> usize {
        self.state.refreshes.load(Ordering::SeqCst)
    }
    fn set_lifetime(&self, secs: u64) {
        self.state.lifetime.store(secs, Ordering::SeqCst);
    }
    /// Make EXCHANGE responses omit the refresh_token (control: an IdP
    /// that never allows refresh — renewal must stay exchange-per-renewal,
    /// exactly the pre-0.5.17 behavior).
    fn never_issue_refresh_tokens(&self) {
        self.state.issue_refresh.store(false, Ordering::SeqCst);
    }
    /// Revoke ALL refresh tokens (session revoked at the IdP): the next
    /// refresh-grant attempt gets 400 invalid_grant.
    fn revoke_refresh_tokens(&self) {
        self.state.live.write().unwrap().clear();
    }
    /// The IdP rejects the credential on both mint paths (401 invalid_client).
    fn reject_credentials(&self, yes: bool) {
        self.state.reject_credentials.store(yes, Ordering::SeqCst);
    }
    /// Revoke an access token mid-TTL: its JWT exp still says valid, but
    /// the protected app path now answers 401 invalid_token (fb82b866).
    fn revoke_access_token(&self, token: &str) {
        self.state.revoked.write().unwrap().push(token.to_string());
    }
}

#[derive(Clone)]
struct MockShared {
    exchanges: Arc<AtomicUsize>,
    refresh_attempts: Arc<AtomicUsize>,
    refreshes: Arc<AtomicUsize>,
    /// The live refresh token per (subject credential, audience) — the
    /// ruling's model: ONE live session per (credential, audience); a fresh
    /// exchange for a key retires that key's prior refresh token (Kanidm's
    /// single-active-grant shape).
    live: Arc<std::sync::RwLock<std::collections::HashMap<(String, String), String>>>,
    /// The IdP ANSWERS and rejects the credential on both mint paths (401
    /// invalid_client — F3's class).
    reject_credentials: Arc<AtomicBool>,
    revoked: Arc<std::sync::RwLock<Vec<String>>>,
    fail_tokens: Arc<AtomicBool>,
    lifetime: Arc<AtomicU64>,
    issue_refresh: Arc<AtomicBool>,
}

/// Extract a form field value from an `application/x-www-form-urlencoded`
/// body. Test tokens are plain ASCII (`rt-3`), so no percent-decoding.
/// A form field's value, form-decoded (space as `%20` or `+`).
fn form_value(body: &str, key: &str) -> String {
    form_field(body, key)
        .map(|v| v.replace("%20", " ").replace('+', " "))
        .unwrap_or_default()
}

fn form_field<'a>(body: &'a str, key: &str) -> Option<&'a str> {
    for pair in body.split('&') {
        let (k, v) = pair.split_once('=')?;
        if k == key {
            return Some(v);
        }
    }
    None
}

impl MockShared {
    async fn handle_token(&self, body: &str) -> String {
        if body.contains("grant_type=refresh_token") {
            // RFC 6749 §6 refresh grant — the SAME session renewed.
            self.refresh_attempts.fetch_add(1, Ordering::SeqCst);
            if self.reject_credentials.load(Ordering::SeqCst) {
                return http_status(
                    "401 Unauthorized",
                    r#"{"error":"invalid_client","error_description":"The credential was rejected"}"#,
                );
            }
            if self.fail_tokens.load(Ordering::SeqCst) {
                return http_status("500 Internal Server Error", r#"{"error":"server_error"}"#);
            }
            let presented = form_field(body, "refresh_token").unwrap_or("");
            let live = self.live.read().unwrap().clone();
            // The presented refresh token must be THE live one of its (credential,
            // audience) session — a token the IdP already rotated away is stale.
            let Some((key, _expected)) = live.iter().find(|(_, t)| t.as_str() == presented) else {
                return http_status(
                    "400 Bad Request",
                    r#"{"error":"invalid_grant","error_description":"Refresh token is invalid (session revoked or expired)"}"#,
                );
            };
            // Success: renew the session, ROTATE the refresh token (the
            // client.rs contract: "the provider may rotate the refresh
            // token — always check the refresh_token field").
            let n = self.refreshes.fetch_add(1, Ordering::SeqCst) + 1;
            let jwt = mint_jwt(
                self.lifetime.load(Ordering::SeqCst),
                10_000 + n,
                &form_value(body, "scope"),
            );
            let rotated = format!("rt-{n}");
            self.live
                .write()
                .unwrap()
                .insert(key.clone(), rotated.clone());
            http_ok(&format!(
                r#"{{"access_token":"{jwt}","token_type":"Bearer","expires_in":900,"refresh_token":"{rotated}"}}"#
            ))
        } else {
            // RFC 8693 token exchange — a NEW OAuth2 session at the IdP.
            self.exchanges.fetch_add(1, Ordering::SeqCst);
            if self.reject_credentials.load(Ordering::SeqCst) {
                return http_status(
                    "401 Unauthorized",
                    r#"{"error":"invalid_client","error_description":"The credential was rejected"}"#,
                );
            }
            if self.fail_tokens.load(Ordering::SeqCst) {
                return http_status("500 Internal Server Error", "idp-down");
            }
            let n = self.exchanges.load(Ordering::SeqCst);
            let jwt = mint_jwt(
                self.lifetime.load(Ordering::SeqCst),
                n - 1,
                &form_value(body, "scope"),
            );
            // Kanidm docs: the exchange "returns a refresh_token when
            // allowed" — the designed renewal path, previously DISCARDED.
            if self.issue_refresh.load(Ordering::SeqCst) {
                let issued = format!("rt-init-{n}");
                // The issued refresh token is the session's LIVE token — keyed by
                // (credential, audience); the exchange retires that key's prior one.
                let key = (
                    form_field(body, "subject_token").unwrap_or("").to_string(),
                    form_field(body, "audience").unwrap_or("").to_string(),
                );
                self.live.write().unwrap().insert(key, issued.clone());
                http_ok(&format!(
                    r#"{{"access_token":"{jwt}","token_type":"Bearer","expires_in":900,"refresh_token":"{issued}"}}"#
                ))
            } else {
                http_ok(&format!(
                    r#"{{"access_token":"{jwt}","token_type":"Bearer","expires_in":900}}"#
                ))
            }
        }
    }

    fn handle_echo(&self, req: &str) -> String {
        let bearer = req
            .lines()
            .find_map(|l| {
                let (name, value) = l.split_once(':')?;
                name.eq_ignore_ascii_case("authorization")
                    .then(|| value.trim().strip_prefix("Bearer ").map(|s| s.to_string()))
                    .flatten()
            })
            .unwrap_or_default();
        if self.revoked.read().unwrap().iter().any(|t| *t == bearer) {
            return http_status(
                "401 Unauthorized",
                r#"{"error":"invalid_token","error_description":"The access token provided is expired, revoked, or malformed"}"#,
            );
        }
        http_ok(&format!(r#"{{"served":"{bearer}"}}"#))
    }
}

fn req_host(req: &str) -> String {
    req.lines()
        .find_map(|l| {
            // hyper writes header names LOWERCASE — match case-insensitively.
            let (name, value) = l.split_once(':')?;
            if name.eq_ignore_ascii_case("host") {
                Some(value.trim().to_string())
            } else {
                None
            }
        })
        .unwrap_or_default()
}

fn svc_provider(idp: &MockIdp) -> ServiceAccountTokenProvider {
    ServiceAccountTokenProvider::new(ServiceAccountConfig {
        service_token: "svc-long-lived".to_string(),
        issuer_url: idp.issuer.clone(),
        client_id: "pdt-api".to_string(),
        client_secret: None,
        audience: "pdt-api".to_string(),
        scope: Some("openid profile".to_string()),
    })
}

/// GET the protected app path with the given bearer (raw HTTP).
async fn app_echo(addr_host: &str, token: &str) -> Result<u16, String> {
    let mut sock = tokio::net::TcpStream::connect(addr_host).await.map_err(|e| e.to_string())?;
    let req = format!("GET /api/echo HTTP/1.1\r\nHost: {addr_host}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n");
    sock.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    sock.read_to_end(&mut buf).await.map_err(|e| e.to_string())?;
    let resp = String::from_utf8_lossy(&buf);
    resp.lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "no status line".to_string())
}

fn app_host(idp: &MockIdp) -> String {
    idp.issuer.trim_start_matches("http://").to_string()
}

// ---------------------------------------------------------------------------
// Acceptance 1 + 4: the renewal path prefers the refresh grant; the fresh
// exchange is the fallback ONLY on refresh-token rejection.
// ---------------------------------------------------------------------------

/// The provider renews via the refresh_token grant; a fresh RFC 8693
/// exchange runs ONLY when the refresh token itself is rejected. The
/// exchange counter (new sessions) must stay FLAT across clean renewals.
///
/// All mints are 200s (cached remaining ≈ 80s < the serve horizon), so
/// EVERY get_token after the first is a renewal — the sequence exercises
/// the renewal machinery without real-time waits.
#[tokio::test]
async fn renewal_uses_refresh_grant_and_exchanges_only_on_refresh_failure() {
    let idp = MockIdp::spawn(200).await;
    let provider = svc_provider(&idp);

    // First mint: a fresh exchange (the ONE session), which issues rt-init-1.
    let t1 = provider.get_token().await.unwrap();
    assert_eq!(idp.exchange_count(), 1, "first mint = one session");
    assert_eq!(idp.refresh_attempt_count(), 0);

    // Renewal #1: below the horizon → refresh grant, NOT a new exchange.
    let t2 = provider.get_token().await.unwrap();
    assert_ne!(t1, t2, "renewal must mint a fresh access token");
    assert_eq!(idp.refresh_success_count(), 1, "renewal #1 = refresh grant");
    assert_eq!(
        idp.exchange_count(),
        1,
        "renewal must NOT open a new OAuth2 session (no churn)"
    );

    // Renewal #2: still one session — the churn-evidence core.
    let t3 = provider.get_token().await.unwrap();
    assert_ne!(t2, t3);
    assert_eq!(idp.refresh_success_count(), 2, "renewal #2 = refresh grant");
    assert_eq!(idp.exchange_count(), 1, "churn evidence: still ONE session");

    // The refresh token is now REVOKED at the IdP (session killed): the
    // refresh grant must fail 400 and the fresh exchange must be the
    // fallback — exactly one new session, and the provider recovers.
    idp.revoke_refresh_tokens();
    let t4 = provider.get_token().await.unwrap();
    assert_eq!(
        idp.refresh_attempt_count(),
        3,
        "the revoked-refresh attempt is counted"
    );
    assert_eq!(
        idp.refresh_success_count(),
        2,
        "no refresh success after revocation"
    );
    assert_eq!(idp.exchange_count(), 2, "fallback = exactly ONE new session");
    assert_ne!(t3, t4, "the fallback serves a genuinely new token");

    // The new session came with a NEW refresh token (rt-init-2): renewals
    // work again with still no further exchanges.
    let t5 = provider.get_token().await.unwrap();
    assert_ne!(t4, t5);
    assert_eq!(idp.refresh_success_count(), 3);
    assert_eq!(idp.exchange_count(), 2, "recovered session renews, not churns");
}

/// Acceptance 4, dedicated: across MANY clean renewal cycles the IdP
/// exchange endpoint (a new OAuth2 session) is hit EXACTLY ONCE — the
/// session count per provider stays ~1, not dozens/day.
#[tokio::test]
async fn four_renewal_cycles_keep_the_session_count_at_one() {
    let idp = MockIdp::spawn(200).await; // every mint lands below the horizon
    let provider = svc_provider(&idp);

    let mut prev = provider.get_token().await.unwrap();
    assert_eq!(idp.exchange_count(), 1);
    for i in 1..=4 {
        let next = provider.get_token().await.unwrap();
        assert_ne!(prev, next, "cycle {i} must mint a new access token");
        prev = next;
    }

    assert_eq!(
        idp.refresh_success_count(),
        4,
        "every renewal went through the refresh grant"
    );
    assert_eq!(
        idp.exchange_count(),
        1,
        "CHURN EVIDENCE: four renewals, ONE OAuth2 session"
    );
}

// ---------------------------------------------------------------------------
// Acceptance 2: the refresher lifecycle — ONE live task per SLOT.
// ---------------------------------------------------------------------------

/// Loader rebuilds call spawn_proactive_refresh on every rebuild (every
/// 600s). Under the session slot (ADD597 (5)) a re-spawn while the slot's
/// refresher is live is a NO-OP whose handle completes when the live
/// refresher ENDS — the 0.5.17 abort-previous was the per-instance cure for
/// per-rebuild accumulation; the slot makes the collapse structural. The
/// immortal-task accumulation (6/hour/user/server, 6121fc76) stays dead,
/// the live refresher is never aborted by a rebuild, and the explicit
/// teardown ends every handle.
#[tokio::test]
async fn loader_rebuilds_collapse_to_exactly_one_live_refresher() {
    let idp = MockIdp::spawn(900).await;
    let provider = svc_provider(&idp);

    // Rebuild #0: spawn. Cache empty → the refresher mints immediately,
    // then sleeps ~690s (900 - 120 buffer - 90 horizon-ish). No further
    // mints until the horizon.
    let mut h1 = std::pin::pin!(provider.spawn_proactive_refresh());
    tokio::time::sleep(Duration::from_millis(400)).await;
    let after_h1 = idp.exchange_count();
    assert!(after_h1 >= 1, "the first refresher must have minted");
    assert!(provider.refresher_is_live(), "the slot's refresher is live");

    // Rebuild #1: a NO-OP — the returned handle is a waiter on the live
    // refresher, still pending while the live refresher sleeps at the
    // horizon. The live refresher (#0) is NOT aborted.
    let mut h2 = std::pin::pin!(provider.spawn_proactive_refresh());
    assert!(
        tokio::time::timeout(Duration::from_millis(200), &mut h2).await.is_err(),
        "rebuild #1 is a NO-OP: its handle waits on the live refresher (pending), it does not replace it"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(200), &mut h1)
            .await
            .is_err(),
        "rebuild #1 must NOT abort refresher #0 — one live refresher, never a re-arm race"
    );

    // Rebuild #2: same again.
    let mut h3 = std::pin::pin!(provider.spawn_proactive_refresh());
    assert!(tokio::time::timeout(Duration::from_millis(200), &mut h3)
        .await
        .is_err());

    // Exactly one live refresher: total IdP attempts stable across readings.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let a = idp.exchange_count() + idp.refresh_attempt_count();
    tokio::time::sleep(Duration::from_millis(400)).await;
    let b = idp.exchange_count() + idp.refresh_attempt_count();
    assert_eq!(
        a, b,
        "exactly one live refresher: total IdP attempts stable"
    );

    // Explicit teardown ends the live refresher (its real handle is
    // cancelled) and completes the waiters.
    provider.stop_proactive_refresh().await;
    assert!(
        matches!(&mut h1.await, Err(e) if e.is_cancelled()),
        "stop_proactive_refresh must abort the live refresher"
    );
    assert!(
        h2.await.is_ok(),
        "the NO-OP waiter completes when the live refresher ends"
    );
    assert!(
        h3.await.is_ok(),
        "the NO-OP waiter completes when the live refresher ends"
    );
    assert!(
        !provider.refresher_is_live(),
        "no live refresher after the teardown"
    );

    // Re-arm after a stop: a NEW real refresher for the slot (one LIVE at a
    // time — the lifecycle is "one live per slot", not "one ever").
    let h4 = std::pin::pin!(provider.spawn_proactive_refresh());
    assert!(provider.refresher_is_live(), "a stopped slot re-arms");
    provider.stop_proactive_refresh().await;
    assert!(matches!(&mut h4.await, Err(e) if e.is_cancelled()));
}

// ---------------------------------------------------------------------------
// Acceptance 3: mid-TTL revocation recovers INSIDE the window.
// ---------------------------------------------------------------------------

/// The fb82b866 wire, simulated: the IdP revokes the access token mid-TTL
/// (its JWT exp still says ~13 min left; the cache believes it valid), the
/// protected app answers 401 invalid_token. with_token_retry must
/// invalidate → re-mint → retry ONCE and the operation must succeed
/// immediately — no 2–4 minute dead zone.
#[tokio::test]
async fn mid_ttl_revocation_recovers_inside_the_window() {
    let idp = MockIdp::spawn(900).await;
    let provider = svc_provider(&idp);
    let host = app_host(&idp);

    let t1 = provider.get_token().await.unwrap();
    assert_eq!(idp.exchange_count(), 1);

    // The IdP revokes t1 mid-TTL. The cache still believes it valid.
    idp.revoke_access_token(&t1);
    let first = app_echo(&host, &t1).await.unwrap();
    assert_eq!(first, 401, "the revoked token must be rejected upstream");

    let started = Instant::now();
    let served: String = with_token_retry(&provider, |tok| {
        let host = host.clone();
        async move {
            match app_echo(&host, &tok).await {
                Ok(200) => Attempt::Served(tok),
                Ok(401) => Attempt::StaleToken,
                Ok(code) => Attempt::Failed(pep::PepError::BadRequest(format!(
                    "unexpected app status {code}"
                ))),
                Err(e) => Attempt::Failed(pep::PepError::BadRequest(format!(
                    "app transport error: {e}"
                ))),
            }
        }
    })
    .await
    .unwrap();
    let elapsed = started.elapsed();

    assert_eq!(
        served, t2_expectation(&provider).await,
        "the retried operation served the FRESH token"
    );
    assert_eq!(
        idp.exchange_count(),
        2,
        "recovery = exactly one re-mint (fresh session; the revoked session's refresh token is equally dead)"
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "recovery must be immediate (no 2–4 min dead zone), took {elapsed:?}"
    );
}

/// The served token must be the CURRENT cache content — i.e. the re-mint,
/// not the dead t1. (Same-module assertion via a second get_token, which
/// serves from cache without another mint.)
async fn t2_expectation(provider: &ServiceAccountTokenProvider) -> String {
    TokenProvider::get_token(provider).await.unwrap()
}

// ---------------------------------------------------------------------------
// CONTROL (no-regression): an IdP that never issues a refresh token keeps
// the exact pre-0.5.17 behavior — every renewal is a fresh exchange.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn idp_without_refresh_tokens_keeps_exchange_per_renewal() {
    let idp = MockIdp::spawn(200).await;
    idp.never_issue_refresh_tokens();
    let provider = svc_provider(&idp);

    let t1 = provider.get_token().await.unwrap();
    assert_eq!(idp.exchange_count(), 1);

    // 200s mint → below the horizon → renewal. No refresh token stored →
    // straight to the exchange, no refresh attempt.
    let t2 = provider.get_token().await.unwrap();
    assert_ne!(t1, t2);
    assert_eq!(idp.exchange_count(), 2, "renewal = fresh exchange");
    assert_eq!(
        idp.refresh_attempt_count(),
        0,
        "no refresh grant is attempted when no refresh token exists"
    );
}

// ---------------------------------------------------------------------------
// Acceptance 5 (W351 → W352, CPO RULING ADD597): THE REFRESHER-ROTATION
// RACE — ONE live OAuth2 session per (credential, audience) per PROCESS.
//
// The field (W350/W351): the dispatch provider (trustee-api, an
// audience slot on the engine's shared OidcClient) and the MCP loader's
// provider (abk, its own OidcClient::new()) renewed ONE session's rotating
// refresh token against each other — one refresh-token REJECTION per
// refresh mint (340↔347↔295; 350↔354↔298). Bonyan's review (d3748c35, (C)):
// the pin sees the field's THREE doors (two ServiceAccountTokenProviders on
// different clients + an AccountTokenProvider audience slot) and the
// field's TWO scopes (`openid groups` vs `openid groups profile`), and
// asserts the superset invariant. RED on the unfixed tree (4 rejections /
// 4 renewals; one session per door). GREEN after the cure (the session
// slot shared per (credential, audience) across every OidcClient in the
// process): zero rejections, zero new sessions across the renewals, ONE
// live refresher per slot, each view served its own requested scope.
// ---------------------------------------------------------------------------

fn scopes(s: &str) -> std::collections::BTreeSet<String> {
    s.split_whitespace().map(str::to_string).collect()
}

/// The `scope` claim a minted test JWT states — the IdP's grant as the
/// token itself reads (string-parsed: no dev-dependency for one claim).
fn jwt_scope_claim(token: &str) -> String {
    let payload_b64 = token.split('.').nth(1).expect("a JWT payload segment");
    let payload = String::from_utf8(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload_b64)
            .expect("b64 payload"),
    )
    .expect("utf8 payload");
    let open = payload
        .find("\"scope\":\"")
        .expect("the mock echoes the requested scope");
    let rest = &payload[open + "\"scope\":\"".len()..];
    rest[..rest.find('"').expect("the claim's close")].to_string()
}

#[tokio::test]
async fn two_providers_one_credential_share_one_session_the_rotation_race() {
    let idp = MockIdp::spawn(200).await; // every mint lands below the horizon → every get_token after the first is a renewal
    let cfg = |scope: &str| ServiceAccountConfig {
        service_token: "svc-long-lived".to_string(),
        issuer_url: idp.issuer.clone(),
        client_id: "pdt-api".to_string(),
        client_secret: None,
        audience: "pdt-api".to_string(),
        scope: Some(scope.to_string()),
    };

    // THE FIELD'S THREE DOORS on ONE (credential, audience) — Bonyan (C)(a):
    // two ServiceAccountTokenProviders through the field's two constructors
    // on DIFFERENT OidcClients (a per-client registry is invisible to a pin
    // that builds both through `new()` on one client), plus the
    // AccountTokenProvider's audience slot on a third client. The doors
    // attach IN ORDER so the widen is exercised AFTER a narrow mint.
    let dispatch = ServiceAccountTokenProvider::with_client(
        pep::oidc_client::OidcClient::new(),
        cfg("openid groups"), // trustee-api xagent.rs — the dispatch slot's scope
    );
    // Door 1 mints first — the slot's ONE session, at the narrow scope.
    let t_dispatch = dispatch.get_token().await.unwrap();

    // Door 2 attaches WIDER (abk mcp.rs — the MCP service-account
    // credential's scope, (C)(b)): the slot's union grows; the wider view
    // is NEVER served the narrow token — it forces ONE re-mint at the union
    // (a fresh exchange: RFC 6749 §6 cannot widen through the refresh grant).
    let loader = ServiceAccountTokenProvider::new(cfg("openid groups profile"));
    let t_loader = loader.get_token().await.unwrap();

    // Door 3 (the AccountTokenProvider's audience slot, the dispatch shape):
    // attaches within the union — served from the slot, no new session.
    let account = AccountTokenProvider::with_client(
        pep::oidc_client::OidcClient::new(),
        AccountConfig {
            service_token: "svc-long-lived".to_string(),
            issuer_url: idp.issuer.clone(),
            client_id: "pdt-api".to_string(),
            client_secret: None,
            scope: Some("openid groups".to_string()),
        },
    );
    let t_account = account.get_token("pdt-api").await.unwrap();
    assert_eq!(
        idp.exchange_count(),
        2,
        "ONE live session per (credential, audience): the slot's first exchange + ONE re-mint at the \
         union when the wider view attached — the unfixed tree opened one per door (ADD597)"
    );

    // (C)(c) THE SUPERSET INVARIANT — each view's served token carries its
    // own requested scope.
    assert!(
        scopes(&jwt_scope_claim(&t_dispatch)).is_superset(&scopes("openid groups")),
        "the dispatch view is served a token carrying its requested scope, got {:?}",
        jwt_scope_claim(&t_dispatch)
    );
    assert!(
        scopes(&jwt_scope_claim(&t_loader)).is_superset(&scopes("openid groups profile")),
        "the wider (loader) view is served a token carrying ITS requested scope — the slot re-minted at the union before serving it, got {:?}",
        jwt_scope_claim(&t_loader)
    );
    assert!(
        scopes(&jwt_scope_claim(&t_account)).is_superset(&scopes("openid groups")),
        "the account door is served a token carrying its requested scope, got {:?}",
        jwt_scope_claim(&t_account)
    );

    let sessions_before = idp.exchange_count();
    let rejections_before = idp.refresh_attempt_count() - idp.refresh_success_count();

    // Six renewal rounds, rotating through the THREE doors — the field's
    // shape: several refreshers, one session each believes it owns.
    for round in 1..=6 {
        match round % 3 {
            1 => {
                dispatch.get_token().await.unwrap();
            }
            2 => {
                loader.get_token().await.unwrap();
            }
            _ => {
                account.get_token("pdt-api").await.unwrap();
            }
        }
    }

    let rejections =
        (idp.refresh_attempt_count() - idp.refresh_success_count()) - rejections_before;
    let new_sessions = idp.exchange_count() - sessions_before;
    assert_eq!(
        rejections, 0,
        "THE REFRESHER-ROTATION RACE (CPO ADD597): {rejections} refresh-token rejection(s) across 6 renewals of ONE (credential, audience) by three provider doors on three OidcClients — the IdP rotated the session's refresh token under the door that did not renew last (the W350 field read: 340 rejections / 245 min). ONE REFRESHER PER (CREDENTIAL, AUDIENCE) EVER."
    );
    assert_eq!(
        new_sessions, 0,
        "THE REFRESHER-ROTATION RACE (CPO ADD597): {new_sessions} NEW OAuth2 session(s) opened by fallback exchanges across 6 clean renewals — the churn is per renewal, not per actual revocation (pep's designed posture, 0.5.17)."
    );

    // ONE live refresher per SLOT (ADD597 (5)): armed from any door, a
    // re-spawn from another door is a NO-OP, a stop from a THIRD door ends
    // it (slot-wide). The token is re-minted long-lived first so the
    // refresher sleeps at its horizon instead of spinning.
    idp.set_lifetime(900);
    dispatch.get_token().await.unwrap();
    let real = std::pin::pin!(dispatch.spawn_proactive_refresh());
    let mut noop = std::pin::pin!(loader.spawn_proactive_refresh());
    assert!(
        dispatch.refresher_is_live() && loader.refresher_is_live(),
        "ONE live refresher per slot — visible from every door"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(200), &mut noop)
            .await
            .is_err(),
        "a re-spawn from another door is a NO-OP: its handle waits on the live refresher"
    );
    account.stop_proactive_refresh("pdt-api").await;
    assert!(
        matches!(&mut real.await, Err(e) if e.is_cancelled()),
        "a stop from ANY door ends the SLOT's refresher (slot-wide)"
    );
    assert!(noop.await.is_ok());
    assert!(
        !dispatch.refresher_is_live() && !loader.refresher_is_live(),
        "no live refresher after the slot-wide stop"
    );
}

// ---------------------------------------------------------------------------
// Acceptance 6 (W352, Bonyan's (4)): THE F3 DEAD-MARK'S HOME IS THE SLOT.
// ---------------------------------------------------------------------------

/// A credential the IdP rejects DEAD_CREDENTIAL_THRESHOLD consecutive times
/// is DEAD for EVERY view of the (credential, audience): the sibling view —
/// built on another client through another constructor — sees the mark,
/// fails loud by name, and makes ZERO further IdP round-trips; a re-spawn
/// from the sibling is a no-op (re-spawning cannot resurrect the
/// hammering). Never lifted to the credential: this is evidence about ONE
/// (credential, audience) grant.
#[tokio::test]
async fn a_dead_slot_is_visible_on_every_sibling_view() {
    let idp = MockIdp::spawn(900).await;
    let cfg = ServiceAccountConfig {
        service_token: "svc-long-lived".to_string(),
        issuer_url: idp.issuer.clone(),
        client_id: "pdt-api".to_string(),
        client_secret: None,
        audience: "pdt-api".to_string(),
        scope: Some("openid groups".to_string()),
    };
    let a = ServiceAccountTokenProvider::new(cfg.clone());
    let b = ServiceAccountTokenProvider::with_client(pep::oidc_client::OidcClient::new(), cfg);
    idp.reject_credentials(true);

    // The slot's refresher: empty cache → mint → 401 → 5s → 401 → 5s → 401
    // → DEAD (F3: three, not one).
    let trip = std::pin::pin!(a.spawn_proactive_refresh());
    let deadline = Instant::now() + Duration::from_secs(45);
    while !a.is_dead() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        a.is_dead(),
        "the F3 breaker must trip after {} consecutive credential rejections",
        ServiceAccountTokenProvider::DEAD_CREDENTIAL_THRESHOLD
    );
    assert!(
        b.is_dead(),
        "THE DEAD-MARK'S HOME IS THE SLOT (ADD597 (4)): visible on the sibling view built on another client"
    );
    assert_eq!(a.auth_failure_count(), b.auth_failure_count());
    assert_eq!(
        idp.exchange_count(),
        ServiceAccountTokenProvider::DEAD_CREDENTIAL_THRESHOLD as usize,
        "exactly THRESHOLD IdP hits — the loop stops at the trip"
    );
    let hits_at_trip = idp.exchange_count() + idp.refresh_attempt_count();

    for view in [&a, &b] {
        let err = view
            .get_token()
            .await
            .expect_err("a dead slot fails every view loud");
        assert!(
            matches!(&err, PepError::CredentialDead { audience, .. } if audience == "pdt-api"),
            "the named fast failure from either view, got {err:?}"
        );
    }
    let _respawn_from_the_sibling = b.spawn_proactive_refresh();
    tokio::time::sleep(Duration::from_millis(6_500)).await; // one retry interval + margin
    assert_eq!(
        idp.exchange_count() + idp.refresh_attempt_count(),
        hits_at_trip,
        "ZERO further IdP round-trips from either view after the trip"
    );
    assert!(
        trip.await.is_ok(),
        "the refresher loop RETURNED at the trip (not aborted)"
    );
    assert!(!b.refresher_is_live());
}

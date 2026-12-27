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
    with_token_retry, Attempt, ServiceAccountConfig, ServiceAccountTokenProvider, TokenProvider,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// ---------------------------------------------------------------------------
// Minimal unsigned-JWT minting (payload inspection only — no signature needed)
// ---------------------------------------------------------------------------

fn b64(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

/// JWT with `exp` = now + `lifetime_secs` and a distinct `jti` per call.
fn mint_jwt(lifetime_secs: u64, jti: usize) -> String {
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + lifetime_secs;
    let header = b64(br#"{"alg":"none","typ":"JWT"}"#);
    let payload = b64(format!(r#"{{"exp":{exp},"jti":{jti}}}"#).as_bytes());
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
            live_refresh: Arc::new(std::sync::RwLock::new(None)),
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
        *self.state.live_refresh.write().unwrap() = None;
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
    live_refresh: Arc<std::sync::RwLock<Option<String>>>,
    revoked: Arc<std::sync::RwLock<Vec<String>>>,
    fail_tokens: Arc<AtomicBool>,
    lifetime: Arc<AtomicU64>,
    issue_refresh: Arc<AtomicBool>,
}

/// Extract a form field value from an `application/x-www-form-urlencoded`
/// body. Test tokens are plain ASCII (`rt-3`), so no percent-decoding.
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
            if self.fail_tokens.load(Ordering::SeqCst) {
                return http_status("500 Internal Server Error", r#"{"error":"server_error"}"#);
            }
            let presented = form_field(body, "refresh_token").unwrap_or("");
            let live = self.live_refresh.read().unwrap().clone();
            let Some(expected) = live else {
                return http_status(
                    "400 Bad Request",
                    r#"{"error":"invalid_grant","error_description":"Refresh token is invalid (session revoked or expired)"}"#,
                );
            };
            if presented != expected {
                return http_status(
                    "400 Bad Request",
                    r#"{"error":"invalid_grant","error_description":"Refresh token is invalid (stale)"}"#,
                );
            }
            // Success: renew the session, ROTATE the refresh token (the
            // client.rs contract: "the provider may rotate the refresh
            // token — always check the refresh_token field").
            let n = self.refreshes.fetch_add(1, Ordering::SeqCst) + 1;
            let jwt = mint_jwt(self.lifetime.load(Ordering::SeqCst), 10_000 + n);
            let rotated = format!("rt-{n}");
            *self.live_refresh.write().unwrap() = Some(rotated.clone());
            http_ok(&format!(
                r#"{{"access_token":"{jwt}","token_type":"Bearer","expires_in":900,"refresh_token":"{rotated}"}}"#
            ))
        } else {
            // RFC 8693 token exchange — a NEW OAuth2 session at the IdP.
            self.exchanges.fetch_add(1, Ordering::SeqCst);
            if self.fail_tokens.load(Ordering::SeqCst) {
                return http_status("500 Internal Server Error", "idp-down");
            }
            let n = self.exchanges.load(Ordering::SeqCst);
            let jwt = mint_jwt(self.lifetime.load(Ordering::SeqCst), n - 1);
            // Kanidm docs: the exchange "returns a refresh_token when
            // allowed" — the designed renewal path, previously DISCARDED.
            if self.issue_refresh.load(Ordering::SeqCst) {
                let issued = format!("rt-init-{n}");
                // The issued refresh token is the session's LIVE token.
                *self.live_refresh.write().unwrap() = Some(issued.clone());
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
// Acceptance 2: the refresher lifecycle — one live task per provider.
// ---------------------------------------------------------------------------

/// Loader rebuilds call spawn_proactive_refresh on every rebuild (every
/// 600s). The PREVIOUS refresher must be aborted on each rebuild — the
/// immortal-task accumulation (6/hour/user/server, 6121fc76) is dead —
/// and the surviving refresher must still renew the cache.
#[tokio::test]
async fn loader_rebuilds_collapse_to_exactly_one_live_refresher() {
    let idp = MockIdp::spawn(900).await;
    let provider = svc_provider(&idp);

    // Rebuild #0: spawn. Cache empty → the refresher mints immediately,
    // then sleeps ~690s (900 - 120 buffer - 90 horizon-ish). No further
    // mints until the horizon.
    let h1 = provider.spawn_proactive_refresh();
    tokio::time::sleep(Duration::from_millis(400)).await;
    let after_h1 = idp.exchange_count();
    assert!(after_h1 >= 1, "the first refresher must have minted");

    // Rebuild #1: the previous refresher's handle must DIE.
    let h2 = provider.spawn_proactive_refresh();
    let h1_out = h1.await;
    assert!(
        matches!(&h1_out, Err(e) if e.is_cancelled()),
        "rebuild #1 must abort refresher #0, got {h1_out:?}"
    );

    // Rebuild #2: same again.
    let h3 = provider.spawn_proactive_refresh();
    let h2_out = h2.await;
    assert!(
        matches!(&h2_out, Err(e) if e.is_cancelled()),
        "rebuild #2 must abort refresher #1, got {h2_out:?}"
    );

    // The survivor (h3) settles: no mint churn while it sleeps at the
    // horizon, and its predecessor's possible in-flight mint (if any) has
    // landed or died — two consecutive readings must agree.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let a = idp.exchange_count() + idp.refresh_attempt_count();
    tokio::time::sleep(Duration::from_millis(400)).await;
    let b = idp.exchange_count() + idp.refresh_attempt_count();
    assert_eq!(a, b, "exactly one live refresher: total IdP attempts stable");

    // Explicit teardown aborts the survivor.
    provider.stop_proactive_refresh().await;
    let h3_out = h3.await;
    assert!(
        matches!(&h3_out, Err(e) if e.is_cancelled()),
        "stop_proactive_refresh must abort the live refresher, got {h3_out:?}"
    );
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
// THE REFRESHER-ROTATION RACE (CPO RULING ADD597 — the W350 field read; the
// W351 pin, written RED before the cure). TWO provider instances on ONE
// (credential, audience): the dispatch provider (trustee-api xagent.rs,
// keyed by user_key) and the MCP loader's provider (abk mcp.rs, keyed by
// the config hash) — each with its own cache + its own proactive refresher;
// pep's single-flight mint gate is PER-INSTANCE. The refresh token is
// session state held as PROVIDER state: the first refresher's renewal
// rotates it; the second's copy is one rotation behind → 400 invalid_grant
// → the fallback exchange = a NEW session per renewal. The field (nox, 245
// min): 340 rejections ↔ 347 exchange-mints ↔ 295 refresh-mints — no call
// failed, but the designed posture ("one session per actual revocation, not
// per renewal") was violated per renewal (≈2,000 exchanges/day/engine
// fleet-wide + the WARN load). THE LAW (ADD597): ONE REFRESHER PER
// (CREDENTIAL, AUDIENCE) EVER — a session's rotation is not a race two
// providers run.
//
// THE PIN: two providers, one credential, one audience, a rotating scripted
// IdP; the renewals alternate between them (each refresher renews on its
// own cadence). RED on the unfixed tree: every renewal by the provider that
// did NOT rotate last is a rejection + a fallback exchange. GREEN after the
// cure (the session slot shared per (credential-hash, audience) in the
// OidcClient layer): zero rejections, zero new sessions across the renewals.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn two_providers_one_credential_share_one_session_the_rotation_race() {
    let idp = MockIdp::spawn(200).await; // every mint lands below the horizon → every get_token after the first is a renewal
    let dispatch = svc_provider(&idp); // the trustee-api xagent.rs provider
    let loader = svc_provider(&idp); // the abk mcp.rs provider — SAME credential, SAME audience, its OWN instance

    // The first mints: whatever sessions the cure opens (one shared, or one
    // each) are the baseline — the contract governs the RENEWALS.
    dispatch.get_token().await.unwrap();
    loader.get_token().await.unwrap();
    let sessions_before = idp.exchange_count();
    let rejections_before = idp.refresh_attempt_count() - idp.refresh_success_count();

    // Four renewal rounds, alternating — the field's shape: two refreshers,
    // one session each believes it owns.
    for round in 1..=4 {
        let p = if round % 2 == 1 { &dispatch } else { &loader };
        p.get_token().await.unwrap();
    }

    let rejections = (idp.refresh_attempt_count() - idp.refresh_success_count()) - rejections_before;
    let new_sessions = idp.exchange_count() - sessions_before;
    assert_eq!(
        rejections, 0,
        "THE REFRESHER-ROTATION RACE (CPO ADD597): {rejections} refresh-token rejection(s) across 4 renewals of ONE (credential, audience) by two providers — the IdP rotated the session's refresh token under the provider that did not renew last (the W350 field: 340 rejections / 245 min on nox). ONE REFRESHER PER (CREDENTIAL, AUDIENCE) EVER."
    );
    assert_eq!(
        new_sessions, 0,
        "THE REFRESHER-ROTATION RACE (CPO ADD597): {new_sessions} NEW OAuth2 session(s) opened by fallback exchanges across 4 clean renewals — the churn is per renewal, not per actual revocation (pep's designed posture, 0.5.17)."
    );
}

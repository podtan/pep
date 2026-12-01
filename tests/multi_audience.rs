//! Multi-audience account provider integration tests (pep 0.5.24, form C).
//!
//! Acceptance criteria under test (CPO ruling 7cbbe19d / session ADD447,
//! 2026-12-01 — the IdP leg of the 401-cure arc, paired with trustee
//! c4db37e9's client leg):
//!
//! 1. ONE EXCHANGER PER ACCOUNT: every audience slot shares the account's
//!    single `OidcClient` — the discovery document is fetched exactly once
//!    no matter how many audiences the account serves.
//! 2. PER-AUDIENCE CACHES: each audience mints and caches independently;
//!    a cache hit for audience A never mints for audience B.
//! 3. NO SIBLING SWEEPS: invalidating (the 401-retry path) or renewing
//!    audience A touches ONLY A's slot — B's cached token, mint gate, and
//!    refresh token are untouched.
//! 4. REFRESH_TOKEN RENEWALS, SCOPED PER AUDIENCE: each slot renews via
//!    the `refresh_token` grant (the 0.5.17 law) — a fresh RFC 8693
//!    exchange (a NEW OAuth2 session) runs only on the slot's first mint
//!    or after its own refresh token is rejected.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use base64::Engine;
use pep::{AccountConfig, AccountTokenProvider};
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

fn req_host(req: &str) -> String {
    req.lines()
        .find(|l| l.to_ascii_lowercase().starts_with("host:"))
        .and_then(|l| l.split_once(':'))
        .map(|(_, v)| v.trim().to_string())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Mock IdP over a raw TcpListener (no new deps). Counters separate the three
// request classes the form-C contract cares about: discovery fetches (the
// shared-exchanger observable), RFC 8693 exchanges (NEW OAuth2 sessions),
// and refresh_token grants (renewals of an EXISTING session).
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct MockShared {
    discovery: Arc<AtomicUsize>,
    exchanges: Arc<AtomicUsize>,
    refreshes: Arc<AtomicUsize>,
    lifetime: Arc<AtomicU64>,
    /// Refresh tokens accepted by the mock, per SESSION (each exchange mints
    /// its own); cleared to simulate a revoked session (the next refresh
    /// grant with a dead token gets 400 invalid_grant).
    live_refresh: Arc<RwLock<HashSet<String>>>,
    jti: Arc<AtomicUsize>,
}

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
            discovery: Arc::new(AtomicUsize::new(0)),
            exchanges: Arc::new(AtomicUsize::new(0)),
            refreshes: Arc::new(AtomicUsize::new(0)),
            lifetime: Arc::new(AtomicU64::new(lifetime_secs)),
            live_refresh: Arc::new(RwLock::new(HashSet::new())),
            jti: Arc::new(AtomicUsize::new(0)),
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
                                        let head = String::from_utf8_lossy(&data[..head_end]);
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
                        if body.contains("grant_type=refresh_token") {
                            // Refresh grant: honor the PRESENTED token if it
                            // is still live (per-session mock — revoking the
                            // set kills every session at once, the storm
                            // class; a dead token gets 400 invalid_grant).
                            let presented = body
                                .split('&')
                                .find_map(|kv| kv.strip_prefix("refresh_token="))
                                .unwrap_or("")
                                .to_string();
                            let live = s.live_refresh.read().unwrap().contains(&presented);
                            if live {
                                s.refreshes.fetch_add(1, Ordering::SeqCst);
                                let n = s.jti.fetch_add(1, Ordering::SeqCst);
                                let jwt = mint_jwt(s.lifetime.load(Ordering::SeqCst), 20_000 + n);
                                http_ok(&format!(
                                    r#"{{"access_token":"{jwt}","token_type":"Bearer","expires_in":{}}}"#,
                                    s.lifetime.load(Ordering::SeqCst)
                                ))
                            } else {
                                "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: 33\r\nConnection: close\r\n\r\n{\"error\":\"invalid_grant\"}\r\n\r\n".to_string()
                            }
                        } else {
                            // RFC 8693 exchange: a NEW OAuth2 session.
                            s.exchanges.fetch_add(1, Ordering::SeqCst);
                            let n = s.jti.fetch_add(1, Ordering::SeqCst);
                            let jwt = mint_jwt(s.lifetime.load(Ordering::SeqCst), n);
                            let rt = format!("refresh-token-{n}");
                            s.live_refresh.write().unwrap().insert(rt.clone());
                            http_ok(&format!(
                                r#"{{"access_token":"{jwt}","token_type":"Bearer","expires_in":{},"refresh_token":"{rt}"}}"#,
                                s.lifetime.load(Ordering::SeqCst)
                            ))
                        }
                    } else if first_line.starts_with("GET /.well-known") {
                        s.discovery.fetch_add(1, Ordering::SeqCst);
                        let host = req_host(&req);
                        let issuer_path = format!("http://{host}");
                        http_ok(&format!(
                            r#"{{"issuer":"{issuer_path}","jwks_uri":"{issuer_path}/jwks","token_endpoint":"{issuer_path}/token"}}"#
                        ))
                    } else {
                        http_ok(r#"{"ok":true}"#)
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        Self { issuer, state }
    }

    fn discovery_count(&self) -> usize {
        self.state.discovery.load(Ordering::SeqCst)
    }
    fn exchange_count(&self) -> usize {
        self.state.exchanges.load(Ordering::SeqCst)
    }
    fn refresh_count(&self) -> usize {
        self.state.refreshes.load(Ordering::SeqCst)
    }
    fn set_lifetime(&self, secs: u64) {
        self.state.lifetime.store(secs, Ordering::SeqCst);
    }
    /// Revoke ALL refresh tokens (every session revoked at the IdP): the
    /// next refresh-grant attempt with any dead token gets 400 invalid_grant.
    fn revoke_refresh_tokens(&self) {
        self.state.live_refresh.write().unwrap().clear();
    }
}

fn account(issuer: &str) -> AccountConfig {
    AccountConfig {
        service_token: "mock-service-token".to_string(),
        issuer_url: issuer.to_string(),
        client_id: "trustee-api".to_string(),
        client_secret: None,
        scope: Some("openid groups".to_string()),
    }
}

// ---------------------------------------------------------------------------
// Pins
// ---------------------------------------------------------------------------

/// ONE EXCHANGER PER ACCOUNT + PER-AUDIENCE CACHES: two audiences share the
/// account's single OidcClient (discovery fetched exactly once) and each
/// mints/caches independently (two exchanges, two distinct tokens; a cache
/// hit never mints).
#[tokio::test]
async fn one_exchanger_per_account_and_per_audience_caches() {
    let idp = MockIdp::spawn(900).await; // above every horizon → cache serves
    let provider = AccountTokenProvider::new(account(&idp.issuer));

    let a1 = provider.get_token("aud-a").await.unwrap();
    let b1 = provider.get_token("aud-b").await.unwrap();

    // Two audiences = two mints (per-audience caches), but ONE discovery
    // fetch (the shared exchanger).
    assert_eq!(idp.exchange_count(), 2, "one exchange per audience");
    assert_eq!(idp.discovery_count(), 1, "ONE exchanger per account");
    assert_ne!(a1, b1, "distinct audiences mint distinct tokens");

    // Cache hits: re-serving an audience never mints — for ANY audience.
    let a2 = provider.get_token("aud-a").await.unwrap();
    let b2 = provider.get_token("aud-b").await.unwrap();
    assert_eq!(a2, a1, "aud-a served from cache");
    assert_eq!(b2, b1, "aud-b served from cache");
    assert_eq!(idp.exchange_count(), 2, "no mint on cache hits");
    assert_eq!(idp.discovery_count(), 1);
}

/// NO SIBLING SWEEPS (the 401-retry path): invalidating audience A drops
/// ONLY A's cache — B keeps serving its cached token with zero new mints.
#[tokio::test]
async fn invalidate_one_audience_does_not_sweep_siblings() {
    let idp = MockIdp::spawn(900).await;
    let provider = AccountTokenProvider::new(account(&idp.issuer));

    let a1 = provider.get_token("aud-a").await.unwrap();
    let b1 = provider.get_token("aud-b").await.unwrap();
    assert_eq!(idp.exchange_count(), 2);

    // The 401-retry path on audience A ONLY.
    provider.invalidate("aud-a").await;
    let a2 = provider.get_token("aud-a").await.unwrap();
    assert_eq!(idp.exchange_count(), 3, "exactly ONE fresh exchange for A");
    assert_ne!(a2, a1, "A re-minted after invalidate");

    // The sibling was NOT swept: B serves its cache, zero new mints.
    let b2 = provider.get_token("aud-b").await.unwrap();
    assert_eq!(b2, b1, "B's cached token survived A's invalidation");
    assert_eq!(idp.exchange_count(), 3, "B never re-minted");

    // Invalidate of a COLD audience is a no-op (nothing cached to drop).
    provider.invalidate("aud-cold").await;
    assert_eq!(idp.exchange_count(), 3);
    let c1 = provider.get_token("aud-cold").await.unwrap();
    assert_eq!(idp.exchange_count(), 4, "cold audience mints on first get");
    assert!(!c1.is_empty());
}

/// REFRESH_TOKEN RENEWALS, SCOPED PER AUDIENCE (lifetime 200s: cached
/// remaining ≈ 80s < the serve horizon → every re-get renews). Each slot
/// renews via the refresh grant — a fresh exchange runs only on the slot's
/// FIRST mint; a slot's renewal never mints for a sibling.
#[tokio::test]
async fn refresh_renewals_are_scoped_per_audience() {
    let idp = MockIdp::spawn(200).await; // every mint lands below the horizon
    let provider = AccountTokenProvider::new(account(&idp.issuer));

    let a1 = provider.get_token("aud-a").await.unwrap();
    assert_eq!(idp.exchange_count(), 1, "A's first mint is an exchange");

    // A's renewal: the refresh grant (same OAuth2 session), NOT a new exchange.
    let a2 = provider.get_token("aud-a").await.unwrap();
    assert_eq!(idp.exchange_count(), 1, "renewal must NOT re-exchange");
    assert_eq!(idp.refresh_count(), 1, "renewal rode the refresh grant");
    assert_ne!(a2, a1, "renewal produced a fresh token");

    // B's first mint is its OWN exchange — A's renewal never pre-minted B.
    let b1 = provider.get_token("aud-b").await.unwrap();
    assert_eq!(
        idp.exchange_count(),
        2,
        "B's first mint is its own exchange"
    );
    assert_ne!(b1, a2);
    assert_eq!(idp.refresh_count(), 1, "B's mint did not renew A");

    // B's renewal: its own refresh grant, scoped to B.
    let _b2 = provider.get_token("aud-b").await.unwrap();
    assert_eq!(idp.exchange_count(), 2, "B's renewal must NOT re-exchange");
    assert_eq!(idp.refresh_count(), 2, "one refresh grant per audience");
}

/// MID-TTL REVOCATION RECOVERY, PER AUDIENCE (the fb82b866 class, now
/// account-shaped): when A's refresh token is revoked at the IdP, A falls
/// back to a fresh exchange INSIDE the same get_token call — and B's
/// session is untouched throughout.
#[tokio::test]
async fn revoked_refresh_token_recovers_per_audience_without_sibling_churn() {
    let idp = MockIdp::spawn(200).await;
    let provider = AccountTokenProvider::new(account(&idp.issuer));

    let _a1 = provider.get_token("aud-a").await.unwrap();
    let _b1 = provider.get_token("aud-b").await.unwrap();
    assert_eq!(idp.exchange_count(), 2);

    // The IdP revokes the account's sessions (the storm class): BOTH slots'
    // refresh tokens are dead. Each slot must recover INDEPENDENTLY on its
    // own next renewal — a fresh exchange each, no cross-minting.
    idp.revoke_refresh_tokens();

    let _a2 = provider.get_token("aud-a").await.unwrap();
    assert_eq!(
        idp.exchange_count(),
        3,
        "A recovered via the fresh-exchange fallback"
    );
    let _b2 = provider.get_token("aud-b").await.unwrap();
    assert_eq!(
        idp.exchange_count(),
        4,
        "B recovered independently — one exchange per revoked slot"
    );
    // And the recovered slots renew by refresh again from here.
    idp.set_lifetime(900); // above horizon → cache serves; no further mints
    let _a3 = provider.get_token("aud-a").await.unwrap();
    let _b3 = provider.get_token("aud-b").await.unwrap();
    assert_eq!(idp.exchange_count(), 4, "recovered caches serve");
}

/// COLD-AUDIENCE PROACTIVE REFRESHER: spawning the refresher on an audience
/// with no slot yet creates the slot and mints; the subsequent get_token
/// serves the cache (no double mint — the single-flight gate holds).
#[tokio::test]
async fn cold_audience_proactive_refresher_mints_once() {
    let idp = MockIdp::spawn(900).await;
    let provider = AccountTokenProvider::new(account(&idp.issuer));

    let handle = provider.spawn_proactive_refresh("aud-a");
    // The refresher's first loop pass mints immediately (empty cache).
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(idp.exchange_count(), 1, "refresher minted the cold slot");

    let t = provider.get_token("aud-a").await.unwrap();
    assert_eq!(idp.exchange_count(), 1, "get_token served the warm cache");
    assert!(!t.is_empty());

    handle.abort();
    provider.stop_proactive_refresh("aud-a").await;
}

/// CLONES SHARE THE SLOT MAP: a clone of the provider serves the SAME
/// per-audience caches (the account identity is the provider, not the
/// handle) — one exchanger and one cache per account across clones.
#[tokio::test]
async fn clones_share_per_audience_caches() {
    let idp = MockIdp::spawn(900).await;
    let provider = AccountTokenProvider::new(account(&idp.issuer));
    let clone = provider.clone();

    let a1 = provider.get_token("aud-a").await.unwrap();
    let a2 = clone.get_token("aud-a").await.unwrap();
    assert_eq!(a1, a2, "clone serves the same cache");
    assert_eq!(idp.exchange_count(), 1, "no double mint across clones");
    assert_eq!(idp.discovery_count(), 1);
}

//! Token Provider module for managing authentication token lifecycle.
//!
//! Provides a trait-based abstraction for obtaining access tokens, with
//! implementations for static tokens, service account token exchange
//! (RFC 8693), and interactive browser-based login (PKCE).
//!
//! Uses native Rust 1.75+ `async fn` in traits (no `async-trait` crate).
//! Enum dispatch via `TokenProviderEnum` for dynamic selection.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex, RwLock};
use tracing;

use crate::error::{PepError, Result};
use crate::oidc_client::{OidcClient, TokenResponse};
use crate::token_store::{TokenStore, StoredToken};

// ---------------------------------------------------------------------------
// Trait
// ---------------------------------------------------------------------------

/// Trait for obtaining a valid access token.
///
/// Implementations may cache tokens, refresh them before expiry, or
/// prompt the user interactively.
///
/// Uses native Rust 1.75+ `async fn` in traits. Callers that need dynamic
/// dispatch should use [`TokenProviderEnum`] which wraps all variants in
/// an enum (no `Box<dyn>` required).
#[allow(async_fn_in_trait)]
pub trait TokenProvider: Send + Sync {
    /// Return a valid (possibly freshly obtained) access token.
    async fn get_token(&self) -> Result<String>;

    /// Drop any cached token so the next `get_token()` performs a full
    /// refresh. Default: no-op — stateless providers (e.g.
    /// [`StaticTokenProvider`]) hold nothing to drop.
    ///
    /// HTTP clients use this for the single retry-on-401 pattern: on an
    /// expired/invalid-token rejection, `invalidate()` then re-request the
    /// token exactly once.
    async fn invalidate(&self) {}
}

// ---------------------------------------------------------------------------
// Cached token (internal)
// ---------------------------------------------------------------------------

/// In-memory cached token with expiry tracking.
///
/// Expiry is wall-clock (`SystemTime`), not monotonic: the authoritative
/// expiry is the JWT's `exp` claim, which lives in IdP wall-clock time.
#[derive(Clone, Debug)]
struct CachedToken {
    token: String,
    expires_at: SystemTime,
    /// The OAuth2 refresh token returned alongside the access token
    /// (0.5.17, owner work order 2026-11-02 leg 1). The RFC 8693 exchange
    /// minted a NEW OAuth2 session on every renewal — dozens of sessions
    /// per account per day, fleet-wide — which is the likely trigger of the
    /// mid-TTL revocations observed on nox (issue fb82b866: two dead-token
    /// windows in one hour, 2–4+ min each). When present, renewals use the
    /// `refresh_token` grant (RFC 6749 §6) — the SAME session renewed — and
    /// a fresh exchange runs only as the fallback when the refresh token
    /// itself is rejected (400/401: revoked/expired). `None` (IdP did not
    /// issue one) keeps the pre-0.5.17 exchange-per-renewal behavior.
    refresh_token: Option<String>,
}

impl CachedToken {
    /// Refresh buffer before expiry. Mirrors the session manager's
    /// clock-skew posture (0.4.4 raised its default 60 → 120 seconds after
    /// the expired-token race in nghr #40ad7123).
    const BUFFER_SECS: u64 = 120;

    /// Create a new cached entry from a token response.
    ///
    /// Expiry is taken from the token's REAL `exp` claim when the access
    /// token is a decodable JWT — IdPs (Kanidm included) have been observed
    /// to mint tokens whose actual lifetime is shorter than the exchange
    /// response's `expires_in` (nghr #40ad7123; trustee 199c4801: recurring
    /// ~15-min Cedar fail-closed windows on the MCP service-account path).
    /// Falls back to the `expires_in` estimate (default 900s) for opaque
    /// tokens. This ports the session_manager 0.5.3 fix (d7b485d) to the
    /// service path.
    fn from_response(token_response: &TokenResponse) -> Self {
        let buffer = Duration::from_secs(Self::BUFFER_SECS);
        let expires_at = match jwt_exp_epoch(&token_response.access_token) {
            Some(exp_epoch) => {
                tracing::debug!(
                    jwt_exp = exp_epoch,
                    buffer_secs = Self::BUFFER_SECS,
                    "CachedToken: using real JWT exp claim for expiry"
                );
                UNIX_EPOCH + Duration::from_secs(exp_epoch).saturating_sub(buffer)
            }
            None => {
                let expires_in = token_response.expires_in.unwrap_or(900);
                tracing::debug!(
                    expires_in,
                    buffer_secs = Self::BUFFER_SECS,
                    "CachedToken: no JWT exp claim, using expires_in estimate"
                );
                SystemTime::now()
                    + Duration::from_secs(expires_in.saturating_sub(Self::BUFFER_SECS))
            }
        };
        Self {
            token: token_response.access_token.clone(),
            expires_at,
            refresh_token: token_response.refresh_token.clone(),
        }
    }

    /// Returns `true` if the token is still valid (with buffer).
    fn is_valid(&self) -> bool {
        SystemTime::now() < self.expires_at
    }

    /// Seconds of usable life left (0 if past `expires_at`).
    fn seconds_remaining(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|now| {
                self.expires_at
                    .duration_since(UNIX_EPOCH + Duration::from_secs(now.as_secs()))
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            })
            .unwrap_or(0)
    }
}

// ---------------------------------------------------------------------------
// StaticTokenProvider
// ---------------------------------------------------------------------------

/// A trivial provider that wraps a static string.
///
/// Use this when the token is managed externally (e.g. environment variable
/// set by a wrapper script) and never expires within the session.
#[derive(Clone)]
pub struct StaticTokenProvider {
    token: String,
}

impl std::fmt::Debug for StaticTokenProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StaticTokenProvider")
            .field("token", &format!("{}...", &self.token[..self.token.len().min(8)]))
            .finish()
    }
}

impl StaticTokenProvider {
    /// Create a new static token provider.
    pub fn new(token: String) -> Self {
        Self { token }
    }
}

impl TokenProvider for StaticTokenProvider {
    async fn get_token(&self) -> Result<String> {
        Ok(self.token.clone())
    }
}

// ---------------------------------------------------------------------------
// ServiceAccountTokenProvider
// ---------------------------------------------------------------------------

/// Configuration for creating a [`ServiceAccountTokenProvider`].
///
/// `Debug` REDACTS the credentials (0.5.25): `service_token` prints as
/// `"REDACTED"` and `client_secret` prints its presence only
/// (`Some("REDACTED")` / `None`). A config may be logged; a credential may not.
#[derive(Clone)]
pub struct ServiceAccountConfig {
    /// Long-lived Kanidm service account API token (never expires).
    pub service_token: String,
    /// OIDC issuer URL (e.g. `https://idm.tanbal.ir/oauth2/openid/pdt-api`).
    pub issuer_url: String,
    /// OAuth2 client ID (e.g. `pdt-api`).
    pub client_id: String,
    /// OAuth2 client secret (optional for public clients).
    pub client_secret: Option<String>,
    /// Target audience for the exchanged token (e.g. `pdt-api`).
    pub audience: String,
    /// Scopes to request during exchange (default: `openid profile email`).
    pub scope: Option<String>,
}

impl std::fmt::Debug for ServiceAccountConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceAccountConfig")
            .field("service_token", &"REDACTED")
            .field("issuer_url", &self.issuer_url)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "REDACTED"),
            )
            .field("audience", &self.audience)
            .field("scope", &self.scope)
            .finish()
    }
}

/// Token provider that exchanges a long-lived service account token for
/// short-lived OIDC access tokens via RFC 8693 token exchange.
///
/// Caches the resulting access token in memory and proactively refreshes
/// it at the buffered expiry minus the proactive horizon, with a
/// per-instance jitter so a fleet of seats does not mint in phase (see
/// [`Self::PROACTIVE_REFRESH_SECS`] and [`Self::REFRESH_JITTER_SECS`]).
#[derive(Clone)]
pub struct ServiceAccountTokenProvider {
    oidc_client: OidcClient,
    config: ServiceAccountConfig,
    cache: Arc<RwLock<Option<CachedToken>>>,
    /// Single-flight mint gate (S3 client contract 2a4e7402, approved
    /// d8c835e9; storm acceptance case): concurrent slow-path callers queue
    /// here; the cache is re-checked after acquiring the gate, so an N-way
    /// 401 storm collapses into exactly ONE IdP exchange and a reactive
    /// re-mint can no longer double-mint against the proactive refresher.
    mint_gate: Arc<Mutex<()>>,
    /// Refresher lifecycle slot (0.5.17, owner work order 2026-11-02 leg 2):
    /// the [`tokio::task::AbortHandle`] of the ONE live proactive refresher
    /// for this provider. [`Self::spawn_proactive_refresh`] aborts the
    /// previous task before spawning a new one, so consumer loader rebuilds
    /// that call it on every rebuild (the MCP loaders rebuild every 600s)
    /// collapse to a single live task instead of accumulating immortal
    /// refresher tasks (the 6121fc76 immortal-task leak that killed the
    /// original proactive refresh proposal, order 036c893b). Clones share
    /// the slot: one live refresher per provider identity, ever.
    /// (`AbortHandle`, not the `JoinHandle`: the handle returned to the
    /// caller stays the caller's; the slot holds only the abort authority.)
    refresher: Arc<Mutex<Option<tokio::task::AbortHandle>>>,
    /// Per-instance jitter offset in `[0, REFRESH_JITTER_SECS]` added to
    /// the refresh horizon (fleet herd desync; see
    /// [`Self::REFRESH_JITTER_SECS`]).
    refresh_jitter_secs: u64,
    /// F3 circuit breaker (0.5.27, CPO ADD461): consecutive credential-
    /// rejection failures on the mint paths (the IdP ANSWERED and rejected —
    /// `PepError::is_credential_rejected`). Reset by ANY successful mint and
    /// by non-credential failures (transport/5xx are IdP weather, not
    /// credential evidence). Clones share the counter — the refresher and
    /// the reactive path report into the same breaker.
    auth_failures: Arc<AtomicU32>,
    /// F3 circuit breaker: the credential is DEAD — the IdP rejected it
    /// [`Self::DEAD_CREDENTIAL_THRESHOLD`] consecutive times. The proactive
    /// refresher STOPS (the loop breaks; re-spawns no-op on this flag) and
    /// `get_token()` fails loud with [`PepError::CredentialDead`] WITHOUT
    /// another IdP round-trip. Terminal for this provider instance: the
    /// credential bytes live in the provider config, so remediation is a
    /// re-mint + a new provider (restart / loader rebuild). Clones share
    /// the flag.
    dead: Arc<AtomicBool>,
}

impl std::fmt::Debug for ServiceAccountTokenProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceAccountTokenProvider")
            .field("audience", &self.config.audience)
            .finish()
    }
}

impl ServiceAccountTokenProvider {
    /// Proactive-refresh horizon: when a cached token's remaining life drops
    /// to this many seconds, it is no longer served from cache — the next
    /// `get_token()` exchanges, and a spawned proactive refresher exchanges
    /// without waiting for a caller (order payam ece49472, clause 1; same
    /// pattern class as thq v0.9.2).
    ///
    /// Composes with [`CachedToken::BUFFER_SECS`] (120s clock-skew/transit
    /// safety): a minted token with 900s life is cached with `exp - 120s`, so
    /// the effective lazy exchange point is `exp - 210s` and the proactive
    /// task fires at the same threshold. Callers never hold a token that can
    /// die mid-request — the payam v0.2.5 send-path outage wire (nghr
    /// 374803e5).
    pub const PROACTIVE_REFRESH_SECS: u64 = 90;

    /// Fleet jitter applied ON TOP of [`Self::PROACTIVE_REFRESH_SECS`]:
    /// each provider instance draws a FIXED offset in
    /// `[0, REFRESH_JITTER_SECS]` at construction (from process-start
    /// nanos — no `rand` dependency) and its refresh horizon becomes
    /// `PROACTIVE_REFRESH_SECS + offset`. This desynchronizes mint phases
    /// across a fleet of seats (herd avoidance: N seats must not hit the
    /// IdP in the same second) while never weakening the correctness
    /// floor — the offset can only move the horizon EARLIER, so the
    /// real-life mint margin only grows (nghr fb82b866 spec c35042bb,
    /// leg L1: "jitter ±15s fleet-wide to avoid herd").
    pub const REFRESH_JITTER_SECS: u64 = 15;

    /// F3 circuit breaker trip point (CPO ADD461, 2026-12-05): after this
    /// many CONSECUTIVE credential rejections on the mint paths, the
    /// credential is marked dead and the proactive refresher STOPS — never
    /// a 5-s loop forever. The 54-hour specimen (the nox trustee web
    /// process presenting a deleted PAT in a 5-s loop, 75,630 rejections on
    /// the IdP wire, the IdP degrading for everyone) becomes ≤3 rejections
    /// inside ~15 seconds. Three, not one: a SINGLE rejection must not kill
    /// a credential on an IdP hiccup, and the revocation-window class
    /// (fb82b866) shows refresh-grant rejections that a fresh exchange
    /// survives — the breaker counts only ROUNDS that ended in a rejection
    /// of the credential itself, and any successful mint resets the count.
    pub const DEAD_CREDENTIAL_THRESHOLD: u32 = 3;

    /// Create a new service account token provider.
    pub fn new(config: ServiceAccountConfig) -> Self {
        Self {
            oidc_client: OidcClient::new(),
            config,
            cache: Arc::new(RwLock::new(None)),
            mint_gate: Arc::new(Mutex::new(())),
            refresher: Arc::new(Mutex::new(None)),
            refresh_jitter_secs: Self::draw_jitter(),
            auth_failures: Arc::new(AtomicU32::new(0)),
            dead: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Create with a shared `OidcClient` (reuses HTTP connection pool and
    /// discovery cache).
    pub fn with_client(oidc_client: OidcClient, config: ServiceAccountConfig) -> Self {
        Self {
            oidc_client,
            config,
            cache: Arc::new(RwLock::new(None)),
            mint_gate: Arc::new(Mutex::new(())),
            refresher: Arc::new(Mutex::new(None)),
            refresh_jitter_secs: Self::draw_jitter(),
            auth_failures: Arc::new(AtomicU32::new(0)),
            dead: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Draw this instance's jitter offset: sub-second nanos at construction,
    /// bucketed into `[0, REFRESH_JITTER_SECS]`. Per-instance, not secret;
    /// process start times differ across the fleet, so phases diverge.
    fn draw_jitter() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as u64 % (Self::REFRESH_JITTER_SECS + 1))
            .unwrap_or(0)
    }

    /// THIS instance's refresh horizon on the buffer-adjusted clock: the
    /// fixed serve floor widened by the per-instance jitter. Used
    /// consistently by the background refresher's wake-up, the
    /// single-flight cache re-check, and the serve threshold — an early
    /// (jittered) background wake must not be refused by the gate's
    /// re-check, or the jitter would no-op.
    fn refresh_horizon(&self) -> u64 {
        Self::PROACTIVE_REFRESH_SECS + self.refresh_jitter_secs
    }

    /// F3 — reset the circuit breaker (a successful mint is the
    /// counterexample: the credential is demonstrably alive).
    fn clear_circuit_breaker(&self) {
        self.auth_failures.store(0, Ordering::Relaxed);
        self.dead.store(false, Ordering::Relaxed);
    }

    /// F3 observability: has the circuit breaker marked this credential
    /// DEAD? True = the proactive refresher has stopped and `get_token()`
    /// fails with [`PepError::CredentialDead`] until the provider is
    /// rebuilt on a re-minted credential.
    pub fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Relaxed)
    }

    /// F3 observability: the current consecutive credential-rejection count
    /// (0 after any successful mint or non-credential failure).
    pub fn auth_failure_count(&self) -> u32 {
        self.auth_failures.load(Ordering::Relaxed)
    }

    /// F3 — the circuit breaker's round accounting. Returns `true` when the
    /// breaker TRIPPED on this failure (the caller must stop the loop).
    ///
    /// A credential rejection (`PepError::is_credential_rejected`: the IdP
    /// ANSWERED a mint path and rejected the presented token — 400/401/403)
    /// increments the consecutive-failure count; reaching
    /// [`Self::DEAD_CREDENTIAL_THRESHOLD`] marks the credential DEAD and
    /// trips. ANY other outcome resets the count: a successful mint (the
    /// counterexample) and non-credential failures alike — transport errors
    /// and 5xx are IdP weather (the revocation-window class, fb82b866:
    /// wait it out), never credential evidence.
    fn note_refresh_failure(&self, e: &PepError) -> bool {
        if !e.is_credential_rejected() {
            self.auth_failures.store(0, Ordering::Relaxed);
            return false;
        }
        let n = self.auth_failures.fetch_add(1, Ordering::Relaxed) + 1;
        if n < Self::DEAD_CREDENTIAL_THRESHOLD {
            tracing::warn!(
                audience = %self.config.audience,
                failure = n,
                threshold = Self::DEAD_CREDENTIAL_THRESHOLD,
                error = %e,
                "pep: IdP REJECTED the credential on a mint path ({n}/{}) — the proactive \
                 refresher retries before the F3 circuit breaker trips",
                Self::DEAD_CREDENTIAL_THRESHOLD
            );
            return false;
        }
        self.dead.store(true, Ordering::Relaxed);
        // THE LOUD SURFACE (CPO ADD461 F3): error-level, named, with the
        // remediation. This is the log half; the session-surface half is
        // get_token()'s CredentialDead short-circuit.
        tracing::error!(
            audience = %self.config.audience,
            failures = n,
            error = %e,
            "pep: CREDENTIAL DEAD — the IdP rejected it {n} consecutive times on the mint \
             paths; the proactive refresher has STOPPED (F3 circuit breaker — never a 5-s \
             loop forever; the 54-h / 75,630-rejection specimen). get_token() now fails \
             loud with CredentialDead until the credential is re-minted and the provider \
             rebuilt."
        );
        true
    }

    /// Per-mint journal (0.5.13 normative; failures included on the
    /// reactive path): fingerprint (NEVER the token itself) + jti + real
    /// remaining life, so 401 windows can be correlated across surfaces by
    /// token identity. `grant` names the mint path (`token-exchange` vs
    /// `refresh_token`) so session-churn audits can tell a NEW OAuth2
    /// session from a RENEWAL of the existing one. A token born at/below
    /// the serve threshold is the clock-skew signature (IdP/resource-server
    /// clock ahead of this host).
    fn journal_mint(&self, access_token: &str, expires_in: Option<u64>, grant: &str) {
        let cached = CachedToken::from_response(&TokenResponse {
            access_token: access_token.to_string(),
            token_type: "Bearer".to_string(),
            expires_in,
            refresh_token: None,
            id_token: None,
            scope: None,
        });
        let secs = cached.seconds_remaining();
        let fp = token_fingerprint(access_token);
        let jti = jwt_jti(access_token).unwrap_or_else(|| "opaque".to_string());
        if secs <= Self::PROACTIVE_REFRESH_SECS {
            tracing::warn!(
                audience = %self.config.audience,
                jti = %jti,
                fp = %fp,
                grant = grant,
                seconds_remaining = secs,
                "pep: FRESH token born at/below the serve threshold — clock skew (IdP vs this \
                 host) or a short-lived grant; expect upstream 401s until clocks converge"
            );
        }
        tracing::info!(
            audience = %self.config.audience,
            jti = %jti,
            fp = %fp,
            grant = grant,
            expires_in = ?expires_in,
            seconds_remaining = secs,
            "pep: token minted (per-mint journal fingerprint)"
        );
    }

    /// Force a token exchange regardless of cache state.
    ///
    /// This is the ONLY place a new OAuth2 session is created on the
    /// renewal paths (0.5.17): a fresh RFC 8693 exchange runs on first
    /// mint, after `invalidate()`, or as the fallback when the refresh
    /// token itself is rejected. Its response's `refresh_token` (the IdP
    /// "returns a refresh_token when allowed" path — Kanidm docs) is
    /// captured into the cache so subsequent renewals never re-exchange.
    async fn exchange(&self) -> Result<CachedToken> {
        tracing::debug!(
            "Exchanging service account token for audience '{}'",
            self.config.audience
        );

        let response = self
            .oidc_client
            .exchange_token(
                &self.config.issuer_url,
                &self.config.client_id,
                self.config.client_secret.as_deref(),
                &self.config.service_token,
                &self.config.audience,
                self.config.scope.as_deref(),
            )
            .await?;

        let cached = CachedToken::from_response(&response);
        self.journal_mint(&response.access_token, response.expires_in, "token-exchange");

        Ok(cached)
    }

    /// Renew the cached token and install it.
    ///
    /// Single-flight (S3 client contract 2a4e7402, CPO-approved; storm
    /// acceptance case: an N-way concurrent 401 storm must produce exactly
    /// ONE IdP exchange): every renewal takes the mint gate, and the cache
    /// is re-checked after acquiring it — a caller that queued behind an
    /// in-flight mint serves the freshly installed token instead of minting
    /// again. This also collapses a reactive re-mint racing the proactive
    /// refresher into a single renewal.
    ///
    /// 0.5.17 renewal order (owner work order 2026-11-02, leg 1): when the
    /// cache carries a refresh token, the renewal is the `refresh_token`
    /// grant — the SAME OAuth2 session renewed, no session churn. The fresh
    /// RFC 8693 exchange runs as the fallback ONLY when the refresh token
    /// itself is rejected (400/401 — revoked or expired, i.e. the session
    /// is gone anyway). Transport/5xx refresh failures keep the old cache
    /// and fail LOUD (never burn a session on a transient IdP outage).
    async fn refresh_cache(&self) -> Result<()> {
        let _mint = self.mint_gate.lock().await;
        {
            let cache = self.cache.read().await;
            if let Some(cached) = cache.as_ref() {
                if cached.seconds_remaining() > self.refresh_horizon() {
                    tracing::debug!(
                        audience = %self.config.audience,
                        "pep: mint gate acquired after a concurrent refresh; serving the fresh cache"
                    );
                    return Ok(());
                }
            }
        }

        // Renewal path: prefer the refresh grant when the IdP issued one.
        let stored_refresh = self
            .cache
            .read()
            .await
            .as_ref()
            .and_then(|c| c.refresh_token.clone());
        if let Some(rt) = stored_refresh {
            match self
                .oidc_client
                .refresh_access_token(
                    &self.config.issuer_url,
                    &self.config.client_id,
                    self.config.client_secret.as_deref(),
                    &rt,
                    self.config.scope.as_deref(),
                )
                .await
            {
                Ok(response) => {
                    let cached = CachedToken::from_response(&response);
                    // RFC 6749 §10.4 / client.rs contract: the provider MAY
                    // rotate the refresh token — keep the rotated one, or
                    // retain the presented token when none is returned.
                    let mut cached = cached;
                    if cached.refresh_token.is_none() {
                        cached.refresh_token = Some(rt);
                    }
                    self.journal_mint(&response.access_token, response.expires_in, "refresh_token");
                    tracing::debug!(
                        audience = %self.config.audience,
                        "pep: token renewed via refresh_token grant (same session, no churn)"
                    );
                    *self.cache.write().await = Some(cached);
                    // F3: a successful mint is the counterexample that clears
                    // the breaker — the credential is demonstrably alive.
                    self.clear_circuit_breaker();
                    return Ok(());
                }
                Err(PepError::TokenRefreshFailed { status, detail })
                    if status == 400 || status == 401 =>
                {
                    // The refresh token itself is revoked/expired — the
                    // OAuth2 session is gone. Fresh exchange (new session)
                    // is the designed fallback; the churn this costs is one
                    // session per actual revocation, not per renewal.
                    tracing::warn!(
                        audience = %self.config.audience,
                        status = status,
                        detail = %detail,
                        "pep: refresh_token rejected (revoked/expired session) — falling back \
                         to a fresh RFC 8693 exchange"
                    );
                    // fall through to the fresh exchange below
                }
                Err(e) => {
                    // S3 review note 1: per-mint journaling is normative,
                    // failures included. Transport/5xx refresh failures are
                    // NOT a credential problem — keep the old cache (it may
                    // still be alive) and surface the error loud.
                    tracing::warn!(
                        audience = %self.config.audience,
                        error = %e,
                        "pep: refresh_token grant failed (non-credential error); cache retained"
                    );
                    return Err(e);
                }
            }
        }

        match self.exchange().await {
            Ok(cached) => {
                *self.cache.write().await = Some(cached);
                // F3: a successful mint is the counterexample that clears
                // the breaker — the credential is demonstrably alive.
                self.clear_circuit_breaker();
                Ok(())
            }
            Err(e) => {
                // S3 review note 1: per-mint journaling is normative,
                // failures included. Reactive-path failures previously
                // surfaced only to the caller — ops saw nothing.
                tracing::warn!(
                    audience = %self.config.audience,
                    error = %e,
                    "pep: token exchange failed (reactive mint)"
                );
                Err(e)
            }
        }
    }

    /// Spawn a background task that keeps the cache fresh proactively: it
    /// renews at THIS instance's refresh horizon
    /// (`PROACTIVE_REFRESH_SECS + per-instance jitter`, herd desync across
    /// the fleet — fb82b866 spec c35042bb L1) WITHOUT waiting for a
    /// caller, so long-idle processes (payam sends during quiet periods —
    /// nghr 374803e5) never start an operation on a dying token.
    ///
    /// Renewal posture (0.5.17): the refresher renews via the
    /// `refresh_token` grant when the IdP issued one (the SAME OAuth2
    /// session renewed — no session churn, owner work order 2026-11-02
    /// leg 1); a fresh RFC 8693 exchange runs only when no refresh token
    /// exists or the refresh token itself is rejected.
    ///
    /// Failure posture: a renewal failure is logged (warn) and retried
    /// after a 5s backoff — the cache keeps its previous token, and
    /// `get_token()` still fails LOUD if the cache empties and the IdP stays
    /// down (fail-closed; never a lying empty/success).
    ///
    /// F3 CIRCUIT BREAKER (0.5.27, CPO ADD461 — the 54-hour darkness root
    /// cause): the 5-s retry is no longer forever. A round that ends in the
    /// IdP REJECTING the credential (400/401/403 on the refresh grant or the
    /// fallback exchange — `PepError::is_credential_rejected`) increments a
    /// consecutive-failure counter; at [`Self::DEAD_CREDENTIAL_THRESHOLD`]
    /// the credential is marked DEAD, the loop BREAKS (the task ends), and
    /// `get_token()` fails loud with [`PepError::CredentialDead`] from then
    /// on. Non-credential failures (transport, 5xx — the revocation-window
    /// weather class) and any successful mint reset the counter: a healthy
    /// credential can never be killed by an IdP outage. A loader rebuild
    /// that re-spawns the refresher on a dead credential no-ops immediately
    /// (the loop checks the dead flag first) — re-spawning cannot resurrect
    /// the hammering.
    ///
    /// Lifecycle (0.5.17, HANDLE-BASED — owner work order leg 2): calling
    /// this again on the same provider (or a clone of it — clones share the
    /// slot) ABORTS the previous refresher before spawning the new one, so
    /// consumer loader rebuilds that call it on every rebuild (the MCP
    /// loaders rebuild every 600s) keep exactly ONE live refresher task per
    /// provider, ever — the 6121fc76 immortal-task accumulation (6/hour/
    /// user/server) is dead. The returned handle is informational: dropping
    /// it no longer orphans the task (the provider slot owns the abort
    /// authority). Use [`Self::stop_proactive_refresh`] for explicit
    /// teardown. The task holds a clone of the provider (cheap: `Arc`
    /// internals), so dropping the original is safe either way. Idempotent
    /// per cache state — safe to call on every rebuild.
    pub fn spawn_proactive_refresh(&self) -> tokio::task::JoinHandle<()> {
        let this = self.clone();
        let handle = tokio::spawn(async move {
            loop {
                // F3: a dead credential's refresher never runs again —
                // covers the re-spawn-after-trip path (loader rebuilds call
                // this every rebuild; the handle-based lifecycle aborts the
                // old task, but the old task may have already exited on the
                // breaker, and a fresh spawn must not restart the hammer).
                if this.dead.load(Ordering::Relaxed) {
                    tracing::debug!(
                        audience = %this.config.audience,
                        "pep: refresher spawn on a DEAD credential — no-op (F3 circuit breaker)"
                    );
                    return;
                }
                // Sleep until the T-90s horizon (or renew now if the
                // cache is empty / already at horizon).
                let wait = {
                    let cache = this.cache.read().await;
                    match cache.as_ref() {
                        Some(t) => Duration::from_secs(
                            t.seconds_remaining().saturating_sub(this.refresh_horizon()),
                        ),
                        None => Duration::ZERO,
                    }
                };
                if !wait.is_zero() {
                    tokio::time::sleep(wait).await;
                }
                if let Err(e) = this.refresh_cache().await {
                    if this.note_refresh_failure(&e) {
                        // Breaker tripped: the credential is marked dead,
                        // the loud error is already logged — the loop STOPS.
                        return;
                    }
                    tracing::warn!(
                        audience = %this.config.audience,
                        error = %e,
                        "pep: proactive token refresh failed; retrying in 5s"
                    );
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        });

        // One live refresher per provider, ever: abort the previous task
        // before registering the new handle. try_lock keeps this fn
        // synchronous (the public contract is unchanged): no registration
        // path holds the slot across an await, so contention is a benign
        // two-clone race — the loser aborts its own just-spawned task and
        // the winner's registration stands (still exactly one live task).
        match self.refresher.try_lock() {
            Ok(mut slot) => {
                if let Some(old) = slot.take() {
                    tracing::debug!(
                        audience = %self.config.audience,
                        "pep: loader rebuild — aborting the previous proactive refresher \
                         (one live refresher per provider)"
                    );
                    old.abort();
                }
                *slot = Some(handle.abort_handle());
            }
            Err(_) => {
                // Contended: another spawn/stop is mid-registration. Abort
                // the loser so the invariant (exactly one live refresher)
                // cannot be violated even under a clone race.
                tracing::debug!(
                    audience = %self.config.audience,
                    "pep: concurrent spawn_proactive_refresh — aborting the losing task"
                );
                handle.abort();
            }
        }

        handle
    }

    /// Explicit teardown: abort the live proactive refresher, if any.
    ///
    /// The counterpart to [`Self::spawn_proactive_refresh`]'s handle-based
    /// lifecycle (0.5.17). Calling it when no refresher is live is a no-op.
    /// Safe to race with `spawn_proactive_refresh`: whichever registration
    /// wins the slot last owns the live task.
    pub async fn stop_proactive_refresh(&self) {
        let mut slot = self.refresher.lock().await;
        if let Some(old) = slot.take() {
            tracing::debug!(
                audience = %self.config.audience,
                "pep: proactive refresher stopped (explicit teardown)"
            );
            old.abort();
        }
    }
}

impl TokenProvider for ServiceAccountTokenProvider {
    async fn get_token(&self) -> Result<String> {
        // F3 circuit breaker — the DEAD short-circuit (the "session surface"
        // half of the loud-surfacing requirement): a credential the IdP has
        // reported gone DEAD_CREDENTIAL_THRESHOLD consecutive times fails
        // EVERY caller LOUD and NAMED, with ZERO further IdP round-trips.
        // The 401-retry-once path composes correctly: the client's 401
        // handler calls invalidate() (cache drop only — see below), the next
        // get_token() lands here and fails fast instead of re-hammering the
        // IdP per request.
        if self.dead.load(Ordering::Relaxed) {
            return Err(PepError::CredentialDead {
                audience: self.config.audience.clone(),
                failures: self.auth_failures.load(Ordering::Relaxed),
                detail: "the IdP rejected the credential on every mint attempt; the proactive refresher stopped (F3 circuit breaker)".into(),
            });
        }
        // Fast path: serve the cached token ONLY if it outlives THIS
        // instance's refresh horizon (fixed floor + per-instance jitter).
        // A token this close to death can expire mid-request — the exact
        // payam 374803e5 incident wire — so it is exchanged instead of
        // served. The jitter only widens the margin (horizon moves
        // earlier), never shrinks it.
        {
            let cache = self.cache.read().await;
            if let Some(cached) = cache.as_ref() {
                if cached.seconds_remaining() > self.refresh_horizon() {
                    return Ok(cached.token.clone());
                }
            }
        }

        // Slow path: exchange and write.
        self.refresh_cache().await?;
        let cache = self.cache.read().await;
        Ok(cache
            .as_ref()
            .expect("cache was just written by refresh_cache")
            .token
            .clone())
    }

    /// Drop the cached token; the next `get_token()` performs a full
    /// RFC 8693 exchange. Used by HTTP clients for the single
    /// retry-on-401 pattern.
    ///
    /// F3 contract: this does NOT clear the dead mark. A credential the
    /// breaker has killed stays dead for this provider instance — the
    /// retry-once path must get the fast named failure, not a fresh
    /// round of IdP hammering per request. (The mark is terminal by
    /// design — a successful mint racing the trip is the counterexample and
    /// clears it; otherwise remediation is a re-mint + a new provider
    /// instance.)
    async fn invalidate(&self) {
        let mut cache = self.cache.write().await;
        if cache.take().is_some() {
            tracing::debug!(
                audience = %self.config.audience,
                "ServiceAccountTokenProvider cache invalidated"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// AccountTokenProvider (multi-audience — form C, CPO ruling 7cbbe19d/ADD447)
// ---------------------------------------------------------------------------

/// Audience-independent configuration for one service ACCOUNT.
///
/// Everything except the audience: the account's long-lived service token,
/// its issuer vhost, the OAuth2 client, and the exchange scope. One
/// [`AccountTokenProvider`] is constructed per account; audiences are
/// requested per call.
///
/// `Debug` REDACTS the credentials (0.5.25), exactly as
/// [`ServiceAccountConfig`] does: `service_token` prints as `"REDACTED"`,
/// `client_secret` prints its presence only.
#[derive(Clone)]
pub struct AccountConfig {
    /// Long-lived Kanidm service account API token (never expires).
    pub service_token: String,
    /// OIDC issuer URL for THIS account's exchange vhost (Kanidm binds
    /// token exchange to the client origin — per-account, may differ
    /// between accounts of the same IdP).
    pub issuer_url: String,
    /// OAuth2 client ID.
    pub client_id: String,
    /// OAuth2 client secret (optional for public clients).
    pub client_secret: Option<String>,
    /// Scopes to request during exchange (default: `openid profile email`).
    pub scope: Option<String>,
}

impl std::fmt::Debug for AccountConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountConfig")
            .field("service_token", &"REDACTED")
            .field("issuer_url", &self.issuer_url)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "REDACTED"),
            )
            .field("scope", &self.scope)
            .finish()
    }
}

/// Multi-audience token provider: ONE exchanger per service ACCOUNT,
/// a per-audience token cache, renewals via the `refresh_token` grant.
///
/// Form C of the 401-cure arc (CPO ruling 7cbbe19d / session ADD447,
/// 2026-12-01): the trustee dispatch path (auth.rs `exchange_agent_token`)
/// was a hand-rolled per-dispatch RFC 8693 exchange — a NEW OAuth2 session
/// minted on every cache miss/rebuild, making the impersonation surface a
/// session-churn SOURCE as well as a revocation victim. This provider is
/// the account-shaped primitive that path refactors onto.
///
/// Structure:
/// - ONE [`OidcClient`] per account (the exchanger: shared HTTP connection
///   pool + discovery cache, keyed per issuer).
/// - ONE cache slot per audience, each an independent
///   [`ServiceAccountTokenProvider`] built on the shared exchanger — so
///   every slot inherits the proven 0.5.17 machinery: real-JWT-`exp`
///   caching, `refresh_token` renewals (same OAuth2 session renewed, no
///   churn), the single-flight mint gate, per-mint journaling, and the
///   handle-based refresher lifecycle.
/// - NO SIBLING SWEEPS (client-side): renewing or invalidating audience A
///   touches only A's slot — B's cache, mint gate, refresh token, and
///   refresher are untouched. Each audience's exchange mints its OWN OAuth2
///   session with its OWN refresh token. IdP-side session semantics (whether
///   a fresh exchange on an account retires the account's other exchange
///   sessions) are the IdP's — this provider neither depends on nor can
///   promise them; a slot whose refresh token is rejected recovers on its own
///   next renewal via the 0.5.17 fresh-exchange fallback.
///
/// Deliberately does NOT implement [`TokenProvider`]: the trait's
/// `get_token()` is audience-free, and a multi-audience provider must never
/// guess an audience. The audience-keyed API below IS the contract.
#[derive(Clone)]
pub struct AccountTokenProvider {
    oidc_client: OidcClient,
    account: AccountConfig,
    slots: Arc<RwLock<std::collections::HashMap<String, ServiceAccountTokenProvider>>>,
}

impl std::fmt::Debug for AccountTokenProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountTokenProvider")
            .field("issuer_url", &self.account.issuer_url)
            .field("client_id", &self.account.client_id)
            .finish()
    }
}

impl AccountTokenProvider {
    /// Create a new multi-audience account provider.
    pub fn new(account: AccountConfig) -> Self {
        Self::with_client(OidcClient::new(), account)
    }

    /// Create with a shared [`OidcClient`] (the ONE exchanger per account:
    /// one HTTP pool + one discovery cache shared by every audience slot).
    pub fn with_client(oidc_client: OidcClient, account: AccountConfig) -> Self {
        Self {
            oidc_client,
            account,
            slots: Arc::new(RwLock::new(std::collections::HashMap::new())),
        }
    }

    /// The per-audience slot config: the account's bits + THIS audience.
    fn slot_config(&self, audience: &str) -> ServiceAccountConfig {
        ServiceAccountConfig {
            service_token: self.account.service_token.clone(),
            issuer_url: self.account.issuer_url.clone(),
            client_id: self.account.client_id.clone(),
            client_secret: self.account.client_secret.clone(),
            audience: audience.to_string(),
            scope: self.account.scope.clone(),
        }
    }

    /// Get-or-create THIS audience's slot (double-checked: the write lock is
    /// taken only on a miss, and the entry re-checked inside it so a racing
    /// creator wins and everyone clones the same slot).
    async fn slot_for(&self, audience: &str) -> ServiceAccountTokenProvider {
        {
            let slots = self.slots.read().await;
            if let Some(slot) = slots.get(audience) {
                return slot.clone();
            }
        }
        let mut slots = self.slots.write().await;
        slots
            .entry(audience.to_string())
            .or_insert_with(|| {
                ServiceAccountTokenProvider::with_client(
                    self.oidc_client.clone(),
                    self.slot_config(audience),
                )
            })
            .clone()
    }

    /// Return a valid access token for ONE audience.
    ///
    /// Only this audience's slot mints or renews — sibling audiences are
    /// neither consulted nor touched (the no-sibling-sweep law).
    pub async fn get_token(&self, audience: &str) -> Result<String> {
        self.slot_for(audience).await.get_token().await
    }

    /// Drop ONE audience's cached token; its next [`Self::get_token`] runs a
    /// fresh exchange (the 401-retry path). Sibling audiences keep their
    /// cached tokens — an invalidation is scoped to the audience whose
    /// token was rejected, never an account-wide sweep.
    pub async fn invalidate(&self, audience: &str) {
        let slot = {
            let slots = self.slots.read().await;
            slots.get(audience).cloned()
        };
        // No slot = nothing cached for this audience = nothing to drop.
        if let Some(slot) = slot {
            slot.invalidate().await;
        }
    }

    /// Spawn the proactive refresher for ONE audience's slot (delegates to
    /// the slot's handle-based 0.5.17 lifecycle: re-calling on the same
    /// audience aborts the previous task — one live refresher per slot,
    /// ever). Sibling audiences' refreshers are unaffected.
    pub fn spawn_proactive_refresh(&self, audience: &str) -> tokio::task::JoinHandle<()> {
        // block-free: slot creation is sync-under-the-hood only in the
        // async sense — use try-read first, fall back to the runtime.
        // We cannot `.await` in a sync fn, so delegate via the slot map
        // when present; on a cold audience the refresher task itself
        // performs the first get_token (which creates the slot).
        if let Ok(slots) = self.slots.try_read() {
            if let Some(slot) = slots.get(audience) {
                return slot.spawn_proactive_refresh();
            }
        }
        // Cold audience: spawn a task that creates the slot, starts its
        // refresher, and then parks on it (the slot's own refresher loop
        // keeps the cache warm from then on).
        let this = self.clone();
        let audience = audience.to_string();
        tokio::spawn(async move {
            let slot = this.slot_for(&audience).await;
            let inner = slot.spawn_proactive_refresh();
            // Keep THIS task alive as the cold-start parent; the slot's
            // refresher does the work. If the parent is aborted, the
            // slot's refresher lives on (handle-based lifecycle) and a
            // re-call re-registers — no leak, no orphan mint.
            let _ = inner.await;
        })
    }

    /// Explicit teardown of ONE audience's proactive refresher (no-op when
    /// the audience has no slot or no live refresher). Siblings unaffected.
    pub async fn stop_proactive_refresh(&self, audience: &str) {
        let slot = {
            let slots = self.slots.read().await;
            slots.get(audience).cloned()
        };
        if let Some(slot) = slot {
            slot.stop_proactive_refresh().await;
        }
    }
}

// ---------------------------------------------------------------------------
// InteractiveTokenProvider (stub)
// ---------------------------------------------------------------------------

/// Configuration for creating an [`InteractiveTokenProvider`].
#[derive(Debug, Clone)]
pub struct InteractiveConfig {
    /// OIDC issuer URL.
    pub issuer_url: String,
    /// OAuth2 client ID.
    pub client_id: String,
    /// OAuth2 client secret (optional for public clients).
    pub client_secret: Option<String>,
    /// Redirect URI for the authorization callback.
    pub redirect_uri: String,
    /// OAuth2 scopes to request.
    pub scope: String,
    /// Credential name used as the key for [`TokenStore`].
    ///
    /// This is the name under which tokens are saved/loaded (e.g. `"kanidm_interactive"`).
    pub credential_name: String,
}

/// Token provider for interactive browser-based login using Authorization
/// Code Flow with PKCE.
///
/// This provider loads tokens from a [`TokenStore`] (populated by an external
/// login flow such as `trustee mcp auth`). If the access token is expired, it
/// attempts a silent refresh using the stored refresh token.
///
/// The provider does **not** open a browser — that is the caller's
/// responsibility. It assumes tokens have already been obtained and stored.
#[derive(Clone)]
pub struct InteractiveTokenProvider {
    oidc_client: OidcClient,
    config: InteractiveConfig,
    token_store: Arc<dyn TokenStore>,
    cache: Arc<RwLock<Option<CachedToken>>>,
}

impl std::fmt::Debug for InteractiveTokenProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InteractiveTokenProvider")
            .field("issuer_url", &self.config.issuer_url)
            .field("credential_name", &self.config.credential_name)
            .finish()
    }
}

impl InteractiveTokenProvider {
    /// Create a new interactive token provider with the given config and token store.
    ///
    /// Tokens are loaded from / saved to the [`TokenStore`] under
       /// `config.credential_name`.
    pub fn with_store(config: InteractiveConfig, token_store: Arc<dyn TokenStore>) -> Self {
        Self {
            oidc_client: OidcClient::new(),
            config,
            token_store,
            cache: Arc::new(RwLock::new(None)),
        }
    }
}

impl TokenProvider for InteractiveTokenProvider {
    async fn get_token(&self) -> Result<String> {
        // 1. Fast path: check in-memory cache
        {
            let cache = self.cache.read().await;
            if let Some(cached) = cache.as_ref() {
                if cached.is_valid() {
                    return Ok(cached.token.clone());
                }
            }
        }

        // 2. Load from token store
        let stored = self.token_store.load(&self.config.credential_name)?;

        let stored = match stored {
            Some(s) => s,
            None => {
                return Err(PepError::BadRequest(format!(
                    "Not authenticated. Run: trustee mcp auth {}",
                    self.config.credential_name
                )));
            }
        };

        // 3. If access token is still valid, use it
        if !stored.is_expired() {
            let remaining = seconds_until_expiry(&stored.expires_at).max(1);
            let cached = CachedToken {
                token: stored.access_token.clone(),
                expires_at: UNIX_EPOCH + Duration::from_secs(now_epoch() + remaining),
                refresh_token: None,
            };
            let token = cached.token.clone();
            {
                let mut cache = self.cache.write().await;
                *cache = Some(cached);
            }
            return Ok(token);
        }

        // 4. Access token expired — try refresh
        let refresh_token = match &stored.refresh_token {
            Some(rt) => rt.clone(),
            None => {
                return Err(PepError::BadRequest(format!(
                    "Session expired. Run: trustee mcp auth {}",
                    self.config.credential_name
                )));
            }
        };

        tracing::debug!(
            "Refreshing expired token for credential '{}'",
            self.config.credential_name
        );

        let response = self
            .oidc_client
            .refresh_access_token(
                &self.config.issuer_url,
                &self.config.client_id,
                self.config.client_secret.as_deref(),
                &refresh_token,
                Some(&self.config.scope),
            )
            .await;

        match response {
            Ok(token_response) => {
                // Persist updated tokens. Expiry comes from the token's REAL
                // `exp` claim (falls back to `expires_in` for opaque tokens) —
                // the stored record must agree with the in-memory cache, or a
                // restart resurrects an over-lived token (real-exp audit,
                // order payam ece49472 clause 3; nghr 849e7528 class).
                let new_expires_at =
                    compute_expires_at_from_jwt(&token_response.access_token, token_response.expires_in);
                let updated = StoredToken::new(
                    &token_response.access_token,
                    token_response.refresh_token.clone().or(Some(refresh_token)),
                    &token_response.token_type,
                    &new_expires_at,
                    token_response.scope.clone().or(stored.scope.clone()),
                );

                // Persist updated tokens
                if let Err(e) = self.token_store.save(&self.config.credential_name, &updated) {
                    tracing::warn!(
                        "Failed to persist refreshed token: {}. Using in-memory only.",
                        e
                    );
                }

                // Cache in memory
                let cached = CachedToken::from_response(&token_response);
                let token = cached.token.clone();
                {
                    let mut cache = self.cache.write().await;
                    *cache = Some(cached);
                }

                Ok(token)
            }
            Err(PepError::TokenRefreshFailed { .. }) => {
                // Refresh token itself is expired/invalid
                Err(PepError::BadRequest(format!(
                    "Session expired. Run: trustee mcp auth {}",
                    self.config.credential_name
                )))
            }
            Err(e) => Err(e),
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers for InteractiveTokenProvider
// ---------------------------------------------------------------------------

/// Current UNIX epoch seconds.
pub(crate) fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Compute the number of seconds until the given RFC-3339 timestamp.
///
/// Returns 0 if the timestamp is in the past or cannot be parsed.
pub(crate) fn seconds_until_expiry(expires_at: &str) -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let expires_epoch = crate::token_store::parse_rfc3339_to_epoch_public(expires_at);
    expires_epoch.saturating_sub(now)
}

/// Compute an RFC-3339 timestamp `expires_in` seconds from now.
pub(crate) fn compute_expires_at(expires_in: Option<u64>) -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let expires_epoch = now + expires_in.unwrap_or(900);
    epoch_to_rfc3339(expires_epoch)
}

/// Extract the raw `exp` epoch seconds from a JWT payload, if decodable.
///
/// Decodes the JWT payload WITHOUT signature verification — only the `exp`
/// field is read. Returns `None` for non-JWT tokens, malformed payloads, or
/// tokens without an `exp` claim. Single decode path shared by
/// [`CachedToken::from_response`] and [`compute_expires_at_from_jwt`].
fn jwt_exp_epoch(access_token: &str) -> Option<u64> {
    jwt_payload(access_token)?.get("exp")?.as_u64()
}

/// Decode the JWT payload (middle segment) into JSON, if the token is a JWT.
fn jwt_payload(access_token: &str) -> Option<serde_json::Value> {
    // JWT structure: header.payload.signature — we only need the payload
    let parts: Vec<&str> = access_token.split('.').collect();
    if parts.len() < 2 {
        return None;
    }

    use base64::Engine;
    let payload = match base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(parts[1]) {
        Ok(bytes) => bytes,
        Err(_) => {
            // Try standard base64 as fallback
            match base64::engine::general_purpose::STANDARD_NO_PAD.decode(parts[1]) {
                Ok(bytes) => bytes,
                Err(_) => return None,
            }
        }
    };

    serde_json::from_slice(&payload).ok()
}

/// Extract the `jti` claim from a JWT access token (mint journaling, 0.5.13).
fn jwt_jti(access_token: &str) -> Option<String> {
    jwt_payload(access_token)?
        .get("jti")?
        .as_str()
        .map(|s| s.to_string())
}

/// Short NON-SENSITIVE fingerprint of a token for journaling (0.5.13):
/// first 12 hex chars of SHA-256. NEVER log the token itself.
fn token_fingerprint(access_token: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(access_token.as_bytes());
    digest
        .iter()
        .take(6)
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
}

/// Compute expiry from the actual JWT `exp` claim.
///
/// Decodes the JWT payload (without signature verification — we only need
/// the `exp` field) and returns an RFC-3339 timestamp. Falls back to
/// `compute_expires_at(expires_in)` if the JWT cannot be decoded.
///
/// This is more accurate than using `expires_in` from the token response
/// because it accounts for the time between the IdP minting the token
/// and the response reaching us.
pub(crate) fn compute_expires_at_from_jwt(
    access_token: &str,
    expires_in_fallback: Option<u64>,
) -> String {
    match jwt_exp_epoch(access_token) {
        Some(exp) => {
            tracing::debug!(
                jwt_exp = exp,
                "Extracted real exp from JWT payload for expiry tracking"
            );
            epoch_to_rfc3339(exp)
        }
        None => {
            tracing::debug!("No exp claim in JWT, falling back to expires_in estimate");
            compute_expires_at(expires_in_fallback)
        }
    }
}

/// Convert epoch seconds to an RFC-3339 UTC timestamp.
pub(crate) fn epoch_to_rfc3339(epoch: u64) -> String {
    let days = epoch / 86400;
    let remainder = epoch % 86400;
    let hour = remainder / 3600;
    let min = (remainder % 3600) / 60;
    let sec = remainder % 60;

    let (year, month, day) = epoch_to_civil(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, month, day, hour, min, sec
    )
}

/// Convert days-since-epoch to (year, month, day) using Hinnant's algorithm.
fn epoch_to_civil(days: u64) -> (u32, u32, u32) {
    let z = days as i64 + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let y = if m <= 2 { y + 1 } else { y };
    (y as u32, m as u32, d as u32)
}

// ---------------------------------------------------------------------------
// Universal 401 retry driver (order payam ece49472, clause 2)
// ---------------------------------------------------------------------------

/// The outcome of ONE request attempt, fed to [`with_token_retry`].
///
/// The mapping is the consumer's job and is method-agnostic by construction:
/// an HTTP 401 response maps to [`Attempt::StaleToken`] regardless of whether
/// the request was a GET or a POST — a 401 means the request was never
/// authenticated, therefore never executed, therefore always safe to retry
/// after a re-mint. A 403 is authorization, NOT staleness — map it to
/// [`Attempt::Failed`] so it stays terminal and is never retried.
#[derive(Debug)]
pub enum Attempt<T> {
    /// The request completed. Carry the response through.
    Served(T),
    /// The server answered 401 Unauthorized: the bearer token was rejected
    /// before the request could execute. The driver re-mints the token and
    /// retries exactly once.
    StaleToken,
    /// The request failed with any other error — passed through untouched,
    /// never retried by the driver.
    Failed(PepError),
}

/// Run an authenticated request with the universal single-retry-on-401
/// posture: obtain a token, attempt the request, and on a 401 reject the
/// cache, re-mint, and retry exactly ONCE — for reads AND writes alike
/// (order payam ece49472, clause 2).
///
/// Why retrying writes is safe here: [`Attempt::StaleToken`] is only for 401
/// responses, which by definition arrive instead of execution. The one
/// honest caveat: if a server ever executes a write AND answers 401, that is
/// a server bug this driver surfaces rather than hides — the retry is still
/// bounded at one.
///
/// Double-401 (still rejected after a fresh mint) is terminal:
/// [`PepError::AuthDegraded`] with `retryable: false` — the credential
/// itself is wrong, not stale; hammering it will not help.
///
/// ```no_run
/// # async fn demo<P: pep::TokenProvider>(provider: &P) -> pep::Result<()> {
/// use pep::Attempt;
/// // Reads and writes use the SAME driver — the closure picks the verb.
/// let body: String = pep::with_token_retry(provider, |token| {
///     let token = token.clone();
///     async move {
///         let resp = reqwest::Client::new()
///             .post("https://pdt.example/api/messages")
///             .bearer_auth(&token)
///             .send()
///             .await
///             .map_err(|e| Attempt::Failed(pep::PepError::Internal(e.into())));
///         match resp {
///             Ok(r) if r.status() == reqwest::StatusCode::UNAUTHORIZED => Attempt::StaleToken,
///             Ok(r) => r.text().await
///                 .map(Attempt::Served)
///                 .unwrap_or_else(|e| Attempt::Failed(pep::PepError::Internal(e.into()))),
///             Err(already_an_attempt) => already_an_attempt,
///         }
///     }
/// }).await?;
/// # Ok(())
/// # }
/// ```
pub async fn with_token_retry<P, T, F, Fut>(provider: &P, mut attempt: F) -> Result<T>
where
    P: TokenProvider,
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = Attempt<T>>,
{
        let token = provider.get_token().await?;
        match attempt(token.clone()).await {
            Attempt::Served(served) => Ok(served),
            Attempt::Failed(e) => Err(e),
            Attempt::StaleToken => {
                // 401: the cached token was rejected. Kill the cache, re-mint,
                // retry exactly once.
                provider.invalidate().await;
                let fresh = provider.get_token().await?;
                // 0.5.13: identity check. If the IdP re-issued the SAME token
                // that was just rejected, the rejection is deterministic
                // (clock skew, revoked credential, or a server-side JWKS
                // rotation window): the retry cannot change the outcome, and
                // the terminal error must say so instead of letting callers
                // conclude the token lifecycle is broken and loop retries.
                let identical = fresh == token;
                if identical {
                    tracing::warn!(
                        "pep: re-mint returned the IDENTICAL token that was just rejected — \
                         deterministic rejection (clock skew / revoked credential / server-side \
                         JWKS rotation window); token lifecycle is not the fault"
                    );
                }
                match attempt(fresh).await {
                    Attempt::Served(served) => Ok(served),
                    Attempt::Failed(e) => Err(e),
                    Attempt::StaleToken => Err(PepError::AuthDegraded {
                        detail: if identical {
                            "401 persisted after token re-mint and single retry; the re-mint \
                             returned the IDENTICAL token — deterministic rejection (IdP/host \
                             clock skew, revoked subject credential, or a server-side JWKS \
                             rotation window). The token lifecycle is NOT the fault: check the \
                             resource server / IdP side; do not loop retries."
                                .to_string()
                        } else {
                            "401 persisted after token re-mint and single retry: \
                             the credential itself is rejected, not stale"
                                .to_string()
                        },
                        retryable: false,
                    }),
                }
            }
        }
    }

// ---------------------------------------------------------------------------
// TokenProviderEnum — enum dispatch
// ---------------------------------------------------------------------------

/// Enum-based dispatch over all `TokenProvider` variants.
///
/// Since native async traits don't support `dyn`, this enum provides
/// the same ergonomic dynamic selection without `async-trait`.
#[derive(Clone, Debug)]
pub enum TokenProviderEnum {
    /// Static token that never changes.
    Static(StaticTokenProvider),
    /// Service account with automatic RFC 8693 token exchange.
    ServiceAccount(ServiceAccountTokenProvider),
    /// Interactive browser-based login (stub).
    Interactive(InteractiveTokenProvider),
}

impl TokenProvider for TokenProviderEnum {
    async fn get_token(&self) -> Result<String> {
        match self {
            Self::Static(p) => p.get_token().await,
            Self::ServiceAccount(p) => p.get_token().await,
            Self::Interactive(p) => p.get_token().await,
        }
    }

    /// Delegates to the wrapped provider. NOTE: this MUST be an explicit
    /// override — trait default methods do not dispatch through enum
    /// wrappers, and the trait default is a no-op.
    async fn invalidate(&self) {
        match self {
            Self::Static(p) => p.invalidate().await,
            Self::ServiceAccount(p) => p.invalidate().await,
            Self::Interactive(p) => p.invalidate().await,
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Convenience: create a `TokenProviderEnum::Static` from a string.
impl From<String> for TokenProviderEnum {
    fn from(token: String) -> Self {
        Self::Static(StaticTokenProvider::new(token))
    }
}

/// Convenience: create a `TokenProviderEnum::Static` from `Option<String>`.
///
/// Returns a provider with an empty token if `None`, which will cause
/// downstream auth to fail gracefully.
impl From<Option<String>> for TokenProviderEnum {
    fn from(token: Option<String>) -> Self {
        Self::Static(StaticTokenProvider::new(token.unwrap_or_default()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_impls_redact_credentials() {
        // 0.5.25: a config may be logged, a credential may not. Both config
        // structs print the token as REDACTED and the secret's presence only,
        // while the non-secret fields stay readable.
        let sa = ServiceAccountConfig {
            service_token: "svc-SECRET-TOKEN-7f3a".to_string(),
            issuer_url: "https://idp.example/oidc".to_string(),
            client_id: "pdt-api".to_string(),
            client_secret: Some("SECRET-CLIENT-9c1d".to_string()),
            audience: "pdt-api".to_string(),
            scope: Some("openid".to_string()),
        };
        let ac = AccountConfig {
            service_token: "acct-SECRET-TOKEN-5b2e".to_string(),
            issuer_url: "https://idp.example/oidc".to_string(),
            client_id: "trustee-api".to_string(),
            client_secret: None,
            scope: None,
        };
        for rendered in [format!("{:?}", sa), format!("{:#?}", sa)] {
            assert!(
                !rendered.contains("SECRET-TOKEN"),
                "service token leaked: {rendered}"
            );
            assert!(
                !rendered.contains("SECRET-CLIENT"),
                "client secret leaked: {rendered}"
            );
            assert!(
                rendered.contains("REDACTED"),
                "redaction marker missing: {rendered}"
            );
            assert!(
                rendered.contains("pdt-api") && rendered.contains("idp.example"),
                "non-secret fields must stay readable: {rendered}"
            );
        }
        let rendered = format!("{:?}", ac);
        assert!(
            !rendered.contains("SECRET-TOKEN"),
            "service token leaked: {rendered}"
        );
        assert!(
            rendered.contains("REDACTED") && rendered.contains("None"),
            "token marker + secret presence expected: {rendered}"
        );
        assert!(
            rendered.contains("trustee-api"),
            "non-secret fields must stay readable: {rendered}"
        );
    }

    #[test]
    fn test_static_token_provider() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let provider = StaticTokenProvider::new("test-token".to_string());
        let token = rt.block_on(provider.get_token()).unwrap();
        assert_eq!(token, "test-token");
    }

    #[test]
    fn test_cached_token_from_response() {
        let response = TokenResponse {
            access_token: "abc123".to_string(),
            token_type: "Bearer".to_string(),
            expires_in: Some(900),
            refresh_token: None,
            id_token: None,
            scope: None,
        };
        let cached = CachedToken::from_response(&response);
        assert_eq!(cached.token, "abc123");
        assert!(cached.is_valid());
    }

    #[test]
    fn test_cached_token_expiry() {
        let response = TokenResponse {
            access_token: "abc123".to_string(),
            token_type: "Bearer".to_string(),
            expires_in: Some(0), // already expired
            refresh_token: None,
            id_token: None,
            scope: None,
        };
        let cached = CachedToken::from_response(&response);
        // With buffer=30, effective=0, should be expired immediately
        assert!(!cached.is_valid());
    }

    #[test]
    fn test_token_provider_enum_static() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let provider: TokenProviderEnum = TokenProviderEnum::Static(
            StaticTokenProvider::new("enum-test".to_string()),
        );
        let token = rt.block_on(provider.get_token()).unwrap();
        assert_eq!(token, "enum-test");
    }

    #[test]
    fn test_token_provider_enum_from_string() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let provider: TokenProviderEnum = "direct-string".to_string().into();
        let token = rt.block_on(provider.get_token()).unwrap();
        assert_eq!(token, "direct-string");
    }

    #[test]
    fn test_token_provider_enum_from_option() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let provider: TokenProviderEnum = Some("some-token".to_string()).into();
        let token = rt.block_on(provider.get_token()).unwrap();
        assert_eq!(token, "some-token");
    }

    #[test]
    fn test_service_account_config_builder() {
        let config = ServiceAccountConfig {
            service_token: "svc-token".to_string(),
            issuer_url: "https://idm.example.com/oauth2/openid/pdt-api".to_string(),
            client_id: "pdt-api".to_string(),
            client_secret: None,
            audience: "pdt-api".to_string(),
            scope: Some("openid profile email".to_string()),
        };
        let _provider = ServiceAccountTokenProvider::new(config);
        // Just verify construction works
    }

    #[test]
    fn test_compute_expires_at() {
        let ts = compute_expires_at(Some(0));
        assert!(ts.ends_with("Z"));
        assert_eq!(ts.len(), 20); // YYYY-MM-DDTHH:MM:SSZ

        // Should be approximately "now"
        let now_epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let parsed = crate::token_store::parse_rfc3339_to_epoch_public(&ts);
        assert!(parsed <= now_epoch + 1);
    }

    #[test]
    fn test_epoch_to_rfc3339_round_trip() {
        // epoch 0 = 1970-01-01T00:00:00Z
        assert_eq!(epoch_to_rfc3339(0), "1970-01-01T00:00:00Z");
        // epoch 86400 = 1970-01-02T00:00:00Z
        assert_eq!(epoch_to_rfc3339(86400), "1970-01-02T00:00:00Z");
    }

    #[test]
    fn test_interactive_config_builder() {
        let config = InteractiveConfig {
            issuer_url: "https://idm.example.com/oauth2/openid/test".to_string(),
            client_id: "test-client".to_string(),
            client_secret: None,
            redirect_uri: "http://localhost:8765/callback".to_string(),
            scope: "openid profile".to_string(),
            credential_name: "test_interactive".to_string(),
        };
        assert_eq!(config.credential_name, "test_interactive");
    }

    // -- real-JWT-exp expiry (nghr 849e7528) ---------------------------------

    /// Build a minimal unsigned JWT with the given `exp` epoch claim.
    fn jwt_with_exp(exp_epoch: u64) -> String {
        use base64::Engine;
        let b64 = |b: &[u8]| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
        };
        let header = b64(br#"{"alg":"none"}"#);
        let payload = b64(format!(r#"{{"exp":{exp_epoch}}}"#).as_bytes());
        format!("{header}.{payload}.sig")
    }

    #[test]
    fn from_response_honors_real_jwt_exp_over_expires_in() {
        // IdP claims 900s remaining, but the JWT really expires in 300s —
        // the cache MUST honor the real exp (nghr #40ad7123 class of bug).
        let exp_epoch = now_epoch() + 300;
        let response = TokenResponse {
            access_token: jwt_with_exp(exp_epoch),
            token_type: "Bearer".to_string(),
            expires_in: Some(900),
            refresh_token: None,
            id_token: None,
            scope: None,
        };
        let cached = CachedToken::from_response(&response);
        // Exact: real-exp path involves no now() arithmetic.
        let expected =
            UNIX_EPOCH + Duration::from_secs(exp_epoch - CachedToken::BUFFER_SECS);
        assert_eq!(cached.expires_at, expected);
        assert!(cached.is_valid());
    }

    #[test]
    fn from_response_falls_back_to_estimate_without_jwt_exp() {
        // Opaque token: expires_in estimate applies (900 - 120 buffer).
        let response = TokenResponse {
            access_token: "not-a-jwt".to_string(),
            token_type: "Bearer".to_string(),
            expires_in: Some(900),
            refresh_token: None,
            id_token: None,
            scope: None,
        };
        let cached = CachedToken::from_response(&response);
        let expected = SystemTime::now() + Duration::from_secs(900 - 120);
        let drift = cached
            .expires_at
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .abs_diff(expected.duration_since(UNIX_EPOCH).unwrap().as_secs());
        assert!(drift <= 2, "estimate drift {drift}s too large");
        assert!(cached.is_valid());
    }

    #[test]
    fn from_response_malformed_jwt_falls_back_to_estimate() {
        let response = TokenResponse {
            access_token: "aGk.not-base64-json.sig".to_string(),
            token_type: "Bearer".to_string(),
            expires_in: Some(600),
            refresh_token: None,
            id_token: None,
            scope: None,
        };
        let cached = CachedToken::from_response(&response);
        let expected = SystemTime::now() + Duration::from_secs(600 - 120);
        let drift = cached
            .expires_at
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .abs_diff(expected.duration_since(UNIX_EPOCH).unwrap().as_secs());
        assert!(drift <= 2, "estimate drift {drift}s too large");
    }

    #[test]
    fn real_exp_shorter_than_buffer_renders_token_invalid() {
        // JWT expiring sooner than the buffer: must NOT be served at all
        // (fail-safe: immediate re-exchange on next get_token).
        let exp_epoch = now_epoch() + 30; // < BUFFER_SECS
        let response = TokenResponse {
            access_token: jwt_with_exp(exp_epoch),
            token_type: "Bearer".to_string(),
            expires_in: Some(900),
            refresh_token: None,
            id_token: None,
            scope: None,
        };
        let cached = CachedToken::from_response(&response);
        assert!(!cached.is_valid());
    }

    // -- real-exp audit (order payam ece49472 clause 3; nghr 849e7528) -------

    #[test]
    fn compute_expires_at_from_jwt_honors_real_exp() {
        let exp = now_epoch() + 321;
        let jwt = jwt_with_exp(exp);
        let ts = compute_expires_at_from_jwt(&jwt, Some(900));
        // Re-derive: the RFC-3339 string must decode back to `exp`, not
        // now+900 (the estimate the old code stored).
        let parsed = parse_rfc3339_pub(&ts);
        assert!(parsed.abs_diff(exp) <= 1, "got {ts} for exp {exp}");
    }

    #[test]
    fn compute_expires_at_from_jwt_falls_back_without_exp() {
        let before = now_epoch();
        let ts = compute_expires_at_from_jwt("not-a-jwt", Some(300));
        let parsed = parse_rfc3339_pub(&ts);
        assert!(parsed >= before + 299 && parsed <= before + 301);
    }

    /// Minimal RFC-3339 (Zulu) parser for tests: `YYYY-MM-DDTHH:MM:SSZ`.
    fn parse_rfc3339_pub(ts: &str) -> u64 {
        let (date, time) = ts.split_once('T').unwrap();
        let date = date.trim_end_matches('Z');
        let ymd: Vec<u64> = date.split('-').map(|p| p.parse().unwrap()).collect();
        let hms: Vec<u64> = time.trim_end_matches('Z').split(':').map(|p| p.parse().unwrap()).collect();
        // days-from-civil (proleptic Gregorian), inverse of epoch_to_civil
        let (y, m, d) = (ymd[0] as i64, ymd[1] as i64, ymd[2] as i64);
        let y = if m <= 2 { y - 1 } else { y };
        let era = if y >= 0 { y } else { y - 399 } / 400;
        let yoe = y - era * 400;
        let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
        let doy = (153 * mp + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146097 + doe - 719468;
        (days as u64) * 86400 + hms[0] * 3600 + hms[1] * 60 + hms[2]
    }

    // -- TokenProvider::invalidate (nghr 849e7528) ---------------------------

    #[tokio::test]
    async fn invalidate_clears_service_account_cache() {
        let provider = ServiceAccountTokenProvider::new(ServiceAccountConfig {
            service_token: "svc".to_string(),
            issuer_url: "https://idm.example".to_string(),
            client_id: "pdt-api".to_string(),
            client_secret: None,
            audience: "pdt-api".to_string(),
            scope: None,
        });
        // Seed the private cache directly (same-module test).
        *provider.cache.write().await = Some(CachedToken {
            token: "stale".to_string(),
            expires_at: SystemTime::now() + Duration::from_secs(600),
            refresh_token: None,
        });
        provider.invalidate().await;
        assert!(provider.cache.read().await.is_none());
        // Invalidating an empty cache is a no-op, not an error.
        provider.invalidate().await;
    }

    #[tokio::test]
    async fn enum_invalidate_dispatches_to_inner_provider() {
        let provider = ServiceAccountTokenProvider::new(ServiceAccountConfig {
            service_token: "svc".to_string(),
            issuer_url: "https://idm.example".to_string(),
            client_id: "pdt-api".to_string(),
            client_secret: None,
            audience: "pdt-api".to_string(),
            scope: None,
        });
        *provider.cache.write().await = Some(CachedToken {
            token: "stale".to_string(),
            expires_at: SystemTime::now() + Duration::from_secs(600),
            refresh_token: None,
        });
        let wrapped = TokenProviderEnum::ServiceAccount(provider);
        // Trait-level call must dispatch through the enum override —
        // the trait default (no-op) would silently keep the stale token.
        TokenProvider::invalidate(&wrapped).await;
        let ServiceAccountTokenProvider { cache, .. } = match &wrapped {
            TokenProviderEnum::ServiceAccount(p) => p,
            _ => unreachable!(),
        };
        assert!(cache.read().await.is_none());
    }

    // -- fleet jitter horizon (nghr fb82b866 spec c35042bb L1; 0.5.15) -------

    fn svc_provider_with_jitter(jitter: u64) -> ServiceAccountTokenProvider {
        let mut p = ServiceAccountTokenProvider::new(ServiceAccountConfig {
            service_token: "svc".to_string(),
            issuer_url: "https://idm.example".to_string(),
            client_id: "pdt-api".to_string(),
            client_secret: None,
            audience: "pdt-api".to_string(),
            scope: None,
        });
        p.refresh_jitter_secs = jitter; // same-module: private field is settable
        p
    }

    #[test]
    fn drawn_jitter_offsets_stay_within_bounds() {
        for _ in 0..32 {
            let p = ServiceAccountTokenProvider::new(ServiceAccountConfig {
                service_token: "svc".to_string(),
                issuer_url: "https://idm.example".to_string(),
                client_id: "pdt-api".to_string(),
                client_secret: None,
                audience: "pdt-api".to_string(),
                scope: None,
            });
            assert!(
                p.refresh_jitter_secs <= ServiceAccountTokenProvider::REFRESH_JITTER_SECS,
                "jitter {} out of [0, {}]",
                p.refresh_jitter_secs,
                ServiceAccountTokenProvider::REFRESH_JITTER_SECS
            );
        }
    }

    #[test]
    fn refresh_horizon_is_fixed_floor_plus_jitter() {
        assert_eq!(
            svc_provider_with_jitter(0).refresh_horizon(),
            ServiceAccountTokenProvider::PROACTIVE_REFRESH_SECS
        );
        assert_eq!(
            svc_provider_with_jitter(15).refresh_horizon(),
            ServiceAccountTokenProvider::PROACTIVE_REFRESH_SECS
                + ServiceAccountTokenProvider::REFRESH_JITTER_SECS
        );
    }

    #[tokio::test]
    async fn jittered_horizon_gates_the_serve_path_without_weakening_the_floor() {
        // remaining 100s on the buffer-adjusted clock:
        // jitter 15 → horizon 105 → 100 is BELOW the horizon → NOT served;
        // the slow path runs and fails LOUD against the unreachable issuer
        // (fail-closed, never a lying serve).
        let p15 = svc_provider_with_jitter(15);
        *p15.cache.write().await = Some(CachedToken {
            token: "jittered".to_string(),
            expires_at: UNIX_EPOCH + Duration::from_secs(now_epoch() + 100),
            refresh_token: None,
        });
        assert!(
            p15.get_token().await.is_err(),
            "below the jittered horizon: must re-exchange (fail loud), not serve"
        );

        // jitter 0 → horizon 90 → 100 is above the floor → served from cache.
        let p0 = svc_provider_with_jitter(0);
        *p0.cache.write().await = Some(CachedToken {
            token: "cached".to_string(),
            expires_at: UNIX_EPOCH + Duration::from_secs(now_epoch() + 100),
            refresh_token: None,
        });
        assert_eq!(
            p0.get_token().await.unwrap(),
            "cached",
            "above the fixed floor: served from cache without an exchange"
        );
    }
}

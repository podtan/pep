//! THE SESSION SLOT REGISTRY — CPO RULING ADD597, cure (a) THE ROOT
//! (Bonyan's review word d3748c35, 2026-12-27; the W350/W351 field: one
//! refresh-token REJECTION per refresh MINT in the field — 340↔347↔295, then
//! 350↔354↔298 — the 1:1 signature of two providers renewing ONE OAuth2
//! session's rotating refresh token against each other).
//!
//! THE LAW: ONE LIVE OAUTH2 SESSION PER (CREDENTIAL, AUDIENCE) PER PROCESS.
//!
//! Before this module every [`crate::token_provider::ServiceAccountTokenProvider`]
//! instance minted FRESH `Arc`s for its cache, mint gate, refresher, breaker
//! and dead-mark — every slot PER INSTANCE — while the field builds TWO
//! providers on ONE (credential, audience) through TWO DIFFERENT
//! [`OidcClient`] instances in ONE process (the dispatch provider:
//! `AccountTokenProvider::with_client(auth.oidc_client.clone(), …)` in
//! trustee-api; the MCP loader's: `ServiceAccountTokenProvider::new(…)` in
//! abk — its own `OidcClient::new()`), behind two separate consumer-side
//! registries. A registry held per `OidcClient` instance, or per provider,
//! cures NOTHING in the field. Hence:
//!
//! - THE REGISTRY IS PROCESS-WIDE — a static here, in pep's oidc layer,
//!   reached through ANY `OidcClient`. The wire call stays on the VIEW's
//!   client (the view's HTTP pool + discovery cache are untouched); only the
//!   session state — the cached token, the live refresh token, the
//!   single-flight gate, the ONE refresher, the F3 breaker — is shared.
//! - THE KEY = sha256(issuer_url ‖ client_id ‖ client_secret ‖ service_token,
//!   0x00-separated) + audience — the credential identity is the WHOLE secret
//!   tuple (a different client is a different credential by definition), not
//!   the subject token alone. Scope is NOT in the key (the ruling's letter).
//!   The digest is a map key ONLY — never rendered: no `Debug` field, no log
//!   line (the redaction law). The slot's `Debug` prints the audience.
//! - THE SCOPE CONTRACT (the review's finding (3)): the field's two providers
//!   are DIFFERENT mint requests — `openid groups` (dispatch) vs
//!   `openid groups profile` (the MCP service-account credential). A shared
//!   slot mints ONE token for both, so the slot's requested scope is the
//!   UNION of its attached views' scopes (set semantics). A view is NEVER
//!   served a token narrower than it asked for: a wider view attaching
//!   forces a re-mint at the union before it is served (a fresh exchange —
//!   RFC 6749 §6 forbids widening through the refresh grant); a narrower
//!   view is served the superset. The consequence — the dispatch bearer
//!   gains `profile` — is RULED the DESIGNED consequence of a shared slot (CPO
//!   ADD598, (α) THE UNION ACCEPTED): a view's scope is a FLOOR on what it
//!   receives, never a ceiling on what its siblings asked for.
//! - THE F3 DEAD-MARK'S HOME IS THE SLOT (finding (4)): the slot's views
//!   share ONE breaker — a sibling must not hammer a credential the other
//!   declared dead — but it is NEVER lifted to the credential: a 400|401|403
//!   on ONE audience's mint path is evidence about THAT (credential,
//!   audience) grant. A dead slot is terminal for the process; a re-mint is
//!   new bytes = a new key = a fresh slot (a loader rebuild alone no longer
//!   revives — MORE faithful to F3's "re-spawning cannot resurrect the
//!   hammering"). `invalidate()` is the SLOT's cache drop: a 401 on the
//!   shared access token is a 401 for every view.
//! - ONE LIVE REFRESHER PER SLOT (finding (5)): spawning on ANY view arms the
//!   SLOT's refresher; a re-spawn while it is live is a NO-OP (the 0.5.17
//!   abort-previous was the per-instance cure for per-rebuild accumulation —
//!   the slot makes the collapse structural); stopping on ANY view stops the
//!   SLOT's refresher (slot-wide — the field's only stop caller is abk's
//!   rotation eviction, a DIFFERENT key). The task holds the slot, never a
//!   view; one jitter per slot.
//!
//! Lifetime: slots are immortal per process and bounded by the distinct
//! (credential, audience) pairs ever seen — the consumer-side registries
//! that rebuild providers every loader cycle now rebuild VIEWS on the same
//! slots, so nothing grows with rebuilds.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, RwLock as StdRwLock};
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::sync::{watch, Mutex, RwLock};
use tokio::task::AbortHandle;

use crate::error::{PepError, Result};
use crate::oidc_client::{OidcClient, TokenResponse};
use crate::token_provider::{
    jwt_jti, jwt_payload, token_fingerprint, CachedToken, ServiceAccountTokenProvider,
};

// ---------------------------------------------------------------------------
// The key
// ---------------------------------------------------------------------------

/// The registry key: the credential tuple's digest + the audience.
///
/// Deliberately NOT `Debug`: the digest is a map key only. The slot's own
/// `Debug` prints the audience, never this.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct SlotKey {
    credential: [u8; 32],
    audience: String,
}

impl SlotKey {
    /// sha256(issuer ‖ 0x00 ‖ client_id ‖ 0x00 ‖ secret-flag ‖ secret ‖ 0x00
    /// ‖ service_token) + audience. The secret flag keeps `None` and
    /// `Some("")` apart — they are different wires (no `Authorization`
    /// header vs a Basic header of `id:`), so they are different keys.
    pub(crate) fn new(
        issuer_url: &str,
        client_id: &str,
        client_secret: Option<&str>,
        service_token: &str,
        audience: &str,
    ) -> Self {
        let mut h = Sha256::new();
        h.update(issuer_url.as_bytes());
        h.update([0x00]);
        h.update(client_id.as_bytes());
        h.update([0x00]);
        match client_secret {
            Some(secret) => {
                h.update([0x01]);
                h.update(secret.as_bytes());
            }
            None => {
                h.update([0x00]);
            }
        }
        h.update([0x00]);
        h.update(service_token.as_bytes());
        Self {
            credential: h.finalize().into(),
            audience: audience.to_string(),
        }
    }
}

// ---------------------------------------------------------------------------
// The cached entry
// ---------------------------------------------------------------------------

/// What the slot caches: the token (with its live refresh token and the
/// scope the IdP GRANTED) and the union generation it was minted under.
#[derive(Clone)]
pub(crate) struct SlotEntry {
    pub(crate) cached: CachedToken,
    /// The slot's scope generation at mint time (bumped on every widen).
    /// An entry minted under an older generation may still serve a narrow
    /// view — the per-view superset check decides — but never a view whose
    /// scope the entry does not carry.
    pub(crate) union_gen: u64,
}

impl SlotEntry {
    /// Does this entry serve a view that requested `requested`?
    ///
    /// The superset contract, evaluated per VIEW: when the granted scope is
    /// known, the view's request must be a subset of it; when it is unknown
    /// (an IdP that echoes no scope on the wire nor in the JWT), the entry
    /// must come from the CURRENT generation (conservative: a widen forces
    /// the re-mint the contract demands). The horizon check is the caller's
    /// (`seconds_remaining` vs the slot's refresh horizon).
    fn serves(&self, requested: &BTreeSet<String>, current_gen: u64) -> bool {
        match &self.cached.granted_scope {
            Some(granted) => requested.is_subset(granted),
            None => self.union_gen == current_gen,
        }
    }
}

// ---------------------------------------------------------------------------
// The slot
// ---------------------------------------------------------------------------

/// ONE live OAuth2 session for ONE (credential, audience) in THIS process.
pub(crate) struct SessionSlot {
    pub(crate) audience: String,
    /// The client the SLOT's own refresher mints with: the client of the
    /// view that created the slot (the slot is reached through any client;
    /// views mint on their own).
    wire_client: OidcClient,
    issuer_url: String,
    client_id: String,
    client_secret: Option<String>,
    service_token: String,
    /// The slot's cache: the live access token + the live refresh token.
    pub(crate) cache: RwLock<Option<SlotEntry>>,
    /// Single-flight mint gate (S3 client contract 2a4e7402) — SLOT-wide.
    pub(crate) mint_gate: Mutex<()>,
    /// The UNION of the attached views' scopes (monotonic within the
    /// process: views are rebuilt, never detached; a narrower view is served
    /// the superset).
    scopes: StdRwLock<BTreeSet<String>>,
    /// Bumped on every widen — the generation an entry must be judged
    /// against when its granted scope is unknown.
    pub(crate) scope_gen: AtomicU64,
    /// The ONE refresher's registration (sync lock: never held across an
    /// await; the task itself is owned by the runtime).
    refresher: StdMutex<Option<RefresherState>>,
    /// F3 breaker: consecutive credential rejections — SLOT-wide.
    pub(crate) auth_failures: AtomicU32,
    /// F3 breaker: DEAD — terminal for the process (a re-mint is a new key).
    pub(crate) dead: AtomicBool,
    jitter: AtomicU64,
}

struct RefresherState {
    abort: AbortHandle,
    /// Flips to `true` when the live task ends (normal exit or abort) — the
    /// signal a NO-OP spawn's waiter completes on.
    ended: watch::Receiver<bool>,
}

/// Sets the `ended` signal when the refresher task leaves — on a normal
/// return AND on an abort (Drop runs under cancellation).
struct EndGuard(watch::Sender<bool>);

impl Drop for EndGuard {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

impl std::fmt::Debug for SessionSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The audience, the scope union and the breaker's state — never the
        // credential, never the digest, never a token.
        f.debug_struct("SessionSlot")
            .field("audience", &self.audience)
            .field("scope", &self.union_set())
            .field("dead", &self.is_dead())
            .field("auth_failures", &self.auth_failure_count())
            .field("refresher_live", &self.has_live_refresher())
            .finish()
    }
}

static REGISTRY: OnceLock<StdMutex<HashMap<SlotKey, Arc<SessionSlot>>>> = OnceLock::new();

/// Parse a space-separated OAuth scope string into its set.
pub(crate) fn parse_scope(scope: Option<&str>) -> BTreeSet<String> {
    scope
        .map(|s| s.split_whitespace().map(str::to_string).collect())
        .unwrap_or_default()
}

impl SessionSlot {
    /// Get-or-create the process-wide slot for ONE (credential, audience).
    /// The creating view's client becomes the slot's refresher wire client.
    pub(crate) fn acquire(
        issuer_url: &str,
        client_id: &str,
        client_secret: Option<&str>,
        service_token: &str,
        audience: &str,
        wire_client: OidcClient,
    ) -> Arc<Self> {
        let key = SlotKey::new(
            issuer_url,
            client_id,
            client_secret,
            service_token,
            audience,
        );
        let registry = REGISTRY.get_or_init(|| StdMutex::new(HashMap::new()));
        let mut map = registry.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(slot) = map.get(&key) {
            return slot.clone();
        }
        let slot = Arc::new(SessionSlot::new(
            issuer_url,
            client_id,
            client_secret,
            service_token,
            audience,
            wire_client,
        ));
        map.insert(key, slot.clone());
        slot
    }

    fn new(
        issuer_url: &str,
        client_id: &str,
        client_secret: Option<&str>,
        service_token: &str,
        audience: &str,
        wire_client: OidcClient,
    ) -> Self {
        let jitter = SystemTimeNanos::draw_jitter();
        tracing::debug!(
            audience = %audience,
            "pep: session slot opened — ONE live OAuth2 session per (credential, audience) per process (ADD597)"
        );
        Self {
            audience: audience.to_string(),
            wire_client,
            issuer_url: issuer_url.to_string(),
            client_id: client_id.to_string(),
            client_secret: client_secret.map(str::to_string),
            service_token: service_token.to_string(),
            cache: RwLock::new(None),
            mint_gate: Mutex::new(()),
            scopes: StdRwLock::new(BTreeSet::new()),
            scope_gen: AtomicU64::new(0),
            refresher: StdMutex::new(None),
            auth_failures: AtomicU32::new(0),
            dead: AtomicBool::new(false),
            jitter: AtomicU64::new(jitter),
        }
    }

    /// A view attaches with ITS requested scope. The union grows by set
    /// semantics; a widen bumps the generation so the next mint re-mints at
    /// the union before the wider view is served.
    pub(crate) fn attach_scope(&self, scope: Option<&str>) {
        let requested = parse_scope(scope);
        if requested.is_empty() {
            return;
        }
        let mut grew = false;
        {
            let mut union = self.scopes.write().unwrap_or_else(|p| p.into_inner());
            for s in &requested {
                if union.insert(s.clone()) {
                    grew = true;
                }
            }
        }
        if grew {
            let generation = self.scope_gen.fetch_add(1, Ordering::AcqRel) + 1;
            tracing::info!(
                audience = %self.audience,
                scope = %self.requested_scope_string().unwrap_or_default(),
                generation = generation,
                "pep: session slot scope is the UNION of its views' scopes — widened; the next \
                 mint re-mints at the union before the wider view is served (ADD597 (3))"
            );
        }
    }

    pub(crate) fn union_set(&self) -> BTreeSet<String> {
        self.scopes
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// The union as the wire's space-separated scope string (`None` when no
    /// view ever asked for a scope — the pre-existing wire shape).
    pub(crate) fn requested_scope_string(&self) -> Option<String> {
        let union = self.union_set();
        if union.is_empty() {
            None
        } else {
            Some(union.into_iter().collect::<Vec<_>>().join(" "))
        }
    }

    /// A view's requested scope becomes the slot's when the view is the only
    /// shape attached — the string form consumers log.
    pub(crate) fn current_generation(&self) -> u64 {
        self.scope_gen.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn set_refresh_jitter(&self, secs: u64) {
        self.jitter.store(secs, Ordering::Relaxed);
    }

    pub(crate) fn refresh_jitter(&self) -> u64 {
        self.jitter.load(Ordering::Relaxed)
    }

    /// This SLOT's refresh horizon on the buffer-adjusted clock: the fixed
    /// serve floor widened by the slot's jitter (one jitter per slot).
    pub(crate) fn refresh_horizon(&self) -> u64 {
        ServiceAccountTokenProvider::PROACTIVE_REFRESH_SECS + self.refresh_jitter()
    }

    pub(crate) fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Relaxed)
    }

    pub(crate) fn auth_failure_count(&self) -> u32 {
        self.auth_failures.load(Ordering::Relaxed)
    }

    /// The cached token IF it serves a view that requested `requested` and
    /// outlives the refresh horizon — the fast path of every view.
    pub(crate) async fn serveable(&self, requested: &BTreeSet<String>) -> Option<String> {
        let cache = self.cache.read().await;
        let entry = cache.as_ref()?;
        if entry.cached.seconds_remaining() <= self.refresh_horizon() {
            return None;
        }
        if !entry.serves(requested, self.current_generation()) {
            return None;
        }
        Some(entry.cached.token.clone())
    }

    /// The cached token IF it carries a grant that serves a view that
    /// requested `requested` — WITHOUT the horizon check: the slow path's
    /// post-mint read. The horizon is a trigger to RENEW, never a refusal to
    /// serve a token that was just minted (a token born below the horizon is
    /// the clock-skew / short-lived-grant class the mint journal already
    /// names — it is served, as it always was).
    pub(crate) async fn serve_fresh(&self, requested: &BTreeSet<String>) -> Option<String> {
        let cache = self.cache.read().await;
        let entry = cache.as_ref()?;
        if !entry.serves(requested, self.current_generation()) {
            return None;
        }
        Some(entry.cached.token.clone())
    }

    /// Drop the slot's cached token (and its refresh token); the next mint
    /// is a fresh exchange. SLOT-wide by contract: a 401 on the shared access
    /// token is a 401 for every view. Does NOT clear the dead mark (F3).
    pub(crate) async fn invalidate_cache(&self) {
        let mut cache = self.cache.write().await;
        if cache.take().is_some() {
            tracing::debug!(
                audience = %self.audience,
                "pep: session slot cache invalidated (every view of this (credential, audience))"
            );
        }
    }

    /// F3 — a successful mint is the counterexample: the credential is alive.
    fn clear_circuit_breaker(&self) {
        self.auth_failures.store(0, Ordering::Relaxed);
        self.dead.store(false, Ordering::Relaxed);
    }

    /// F3 — the breaker's round accounting; `true` when it TRIPPED. Carried
    /// from the per-instance breaker (0.5.27) unchanged in substance; the
    /// home is now the slot, so every view of the credential sees the mark.
    fn note_refresh_failure(&self, e: &PepError) -> bool {
        let threshold = ServiceAccountTokenProvider::DEAD_CREDENTIAL_THRESHOLD;
        if !e.is_credential_rejected() {
            self.auth_failures.store(0, Ordering::Relaxed);
            return false;
        }
        let n = self.auth_failures.fetch_add(1, Ordering::Relaxed) + 1;
        if n < threshold {
            tracing::warn!(
                audience = %self.audience,
                failure = n,
                threshold = threshold,
                error = %e,
                "pep: IdP REJECTED the credential on a mint path ({n}/{threshold}) — the slot's \
                 refresher retries before the F3 circuit breaker trips"
            );
            return false;
        }
        self.dead.store(true, Ordering::Relaxed);
        tracing::error!(
            audience = %self.audience,
            failures = n,
            error = %e,
            "pep: CREDENTIAL DEAD — the IdP rejected it {n} consecutive times on the mint paths \
             for this (credential, audience); the session slot's refresher has STOPPED (F3 circuit \
             breaker — never a 5-s loop forever; the 54-h / 75,630-rejection specimen). Every view \
             of this slot fails loud with CredentialDead until the credential is re-minted (new \
             bytes = a new slot)."
        );
        true
    }

    /// Per-mint journal (0.5.13 normative): fingerprint (NEVER the token),
    /// jti, grant, and the scope the slot asked for.
    fn journal_mint(
        &self,
        access_token: &str,
        expires_in: Option<u64>,
        grant: &str,
        scope: Option<&str>,
    ) {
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
        if secs <= ServiceAccountTokenProvider::PROACTIVE_REFRESH_SECS {
            tracing::warn!(
                audience = %self.audience,
                jti = %jti,
                fp = %fp,
                grant = grant,
                seconds_remaining = secs,
                "pep: FRESH token born at/below the serve threshold — clock skew (IdP vs this \
                 host) or a short-lived grant; expect upstream 401s until clocks converge"
            );
        }
        tracing::info!(
            audience = %self.audience,
            jti = %jti,
            fp = %fp,
            grant = grant,
            scope = scope.unwrap_or(""),
            expires_in = ?expires_in,
            seconds_remaining = secs,
            "pep: token minted (per-mint journal fingerprint)"
        );
    }

    /// A fresh RFC 8693 exchange — the ONLY place a new OAuth2 session is
    /// opened for this slot — at the slot's union scope, on the given client.
    async fn exchange(&self, client: &OidcClient) -> Result<CachedToken> {
        let scope = self.requested_scope_string();
        tracing::debug!(
            audience = %self.audience,
            "Exchanging service account token (the session slot's fresh exchange)"
        );
        let response = client
            .exchange_token(
                &self.issuer_url,
                &self.client_id,
                self.client_secret.as_deref(),
                &self.service_token,
                &self.audience,
                scope.as_deref(),
            )
            .await?;
        let cached = CachedToken::from_response(&response);
        self.journal_mint(
            &response.access_token,
            response.expires_in,
            "token-exchange",
            scope.as_deref(),
        );
        Ok(cached)
    }

    /// Renew the slot's session and install it — single-flight under the
    /// slot's gate (a queued caller serves the fresh cache).
    ///
    /// Renewal order (0.5.17 carried): the `refresh_token` grant when the
    /// slot holds a live refresh token — the SAME session renewed; a fresh
    /// exchange ONLY when there is none, when the refresh token is rejected
    /// (400/401 — revoked or expired), or when the cached grant is NARROWER
    /// than the slot's current union (RFC 6749 §6: the refresh grant cannot
    /// widen — the wider view's re-mint is a fresh exchange).
    ///
    /// THE SUPERSET CONTRACT: a minted token is installed only if it carries
    /// the union (when the IdP states what it granted); an IdP that grants
    /// narrower than asked is re-asked a bounded number of times and then
    /// fails LOUD — a view is never served a narrower token.
    pub(crate) async fn renew(&self, client: &OidcClient) -> Result<()> {
        let _mint = self.mint_gate.lock().await;
        // Re-check under the gate: a caller queued behind an in-flight mint
        // serves the freshly installed token instead of minting again.
        if self.serveable(&self.union_set()).await.is_some() {
            tracing::debug!(
                audience = %self.audience,
                "pep: slot mint gate acquired after a concurrent refresh; serving the fresh cache"
            );
            return Ok(());
        }

        let mut attempts: u32 = 0;
        loop {
            let union = self.union_set();
            let (stored_refresh, narrow) = {
                let cache = self.cache.read().await;
                match cache.as_ref() {
                    Some(entry) => (
                        entry.cached.refresh_token.clone(),
                        matches!(&entry.cached.granted_scope, Some(g) if !union.is_subset(g))
                            || (entry.cached.granted_scope.is_none()
                                && entry.union_gen != self.current_generation()),
                    ),
                    None => (None, false),
                }
            };

            let outcome: Result<CachedToken> = match (stored_refresh, narrow) {
                (Some(rt), false) => match client
                    .refresh_access_token(
                        &self.issuer_url,
                        &self.client_id,
                        self.client_secret.as_deref(),
                        &rt,
                        self.requested_scope_string().as_deref(),
                    )
                    .await
                {
                    Ok(response) => {
                        let mut cached = CachedToken::from_response(&response);
                        // RFC 6749 §10.4: the provider MAY rotate — keep the
                        // rotated one, or retain the presented token when none
                        // is returned.
                        if cached.refresh_token.is_none() {
                            cached.refresh_token = Some(rt);
                        }
                        self.journal_mint(
                            &response.access_token,
                            response.expires_in,
                            "refresh_token",
                            self.requested_scope_string().as_deref(),
                        );
                        tracing::debug!(
                            audience = %self.audience,
                            "pep: token renewed via refresh_token grant (the slot's ONE session, no churn)"
                        );
                        Ok(cached)
                    }
                    Err(PepError::TokenRefreshFailed { status, detail })
                        if status == 400 || status == 401 =>
                    {
                        // The refresh token itself is revoked/expired — the
                        // OAuth2 session is gone. Fresh exchange (new session)
                        // is the designed fallback; under the slot's ONE
                        // refresher this is the ACTUAL-revocation path, not
                        // the per-renewal rotation race it was (ADD597). The
                        // level stays `warn!` (CPO ADD598 — the W331 rider
                        // STANDS DOWN): after the cure a remaining WARN here
                        // is a TRUE revocation signal — a log level is a claim
                        // about an event's meaning, re-read, never inherited.
                        tracing::warn!(
                            audience = %self.audience,
                            status = status,
                            detail = %detail,
                            "pep: refresh_token rejected (revoked/expired session) — falling back \
                             to a fresh RFC 8693 exchange (the session slot's one refresher makes \
                             this the actual-revocation path, not a rotation race)"
                        );
                        self.exchange(client).await
                    }
                    Err(e) => {
                        // Transport/5xx are NOT credential evidence — keep the
                        // old cache (it may still be alive) and fail loud.
                        tracing::warn!(
                            audience = %self.audience,
                            error = %e,
                            "pep: refresh_token grant failed (non-credential error); cache retained"
                        );
                        return Err(e);
                    }
                },
                _ => self.exchange(client).await,
            };

            match outcome {
                Ok(cached) => {
                    let union = self.union_set();
                    let narrower = matches!(&cached.granted_scope, Some(g) if !union.is_subset(g));
                    if narrower {
                        attempts += 1;
                        if attempts >= 3 {
                            return Err(PepError::BadRequest(format!(
                                "the IdP granted a scope narrower than the session slot's union for \
                                 audience '{}' (requested {:?}, granted {:?}); a view is never served \
                                 a narrower token — failing loud after {attempts} mints (ADD597 (3))",
                                self.audience,
                                self.requested_scope_string(),
                                cached.granted_scope
                            )));
                        }
                        tracing::warn!(
                            audience = %self.audience,
                            requested = ?self.requested_scope_string(),
                            granted = ?cached.granted_scope,
                            attempt = attempts,
                            "pep: the IdP granted narrower than the slot's union — re-minting (a view \
                             is never served a narrower token)"
                        );
                        continue;
                    }
                    let generation = self.current_generation();
                    *self.cache.write().await = Some(SlotEntry {
                        cached,
                        union_gen: generation,
                    });
                    self.clear_circuit_breaker();
                    return Ok(());
                }
                Err(e) => {
                    tracing::warn!(
                        audience = %self.audience,
                        error = %e,
                        "pep: token exchange failed (reactive mint on the session slot)"
                    );
                    return Err(e);
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // The ONE refresher
    // -----------------------------------------------------------------------

    /// Arm the SLOT's refresher from any view. A re-spawn while it is live
    /// is a NO-OP: the returned handle completes when the live refresher
    /// ends (it does NOT abort it — the 0.5.17 abort-previous was the
    /// per-instance cure for per-rebuild accumulation; the slot makes the
    /// collapse structural). The arming caller gets the real task's handle.
    pub(crate) fn arm_refresher(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        if self.is_dead() {
            tracing::debug!(
                audience = %self.audience,
                "pep: refresher spawn on a DEAD session slot — no-op (F3 circuit breaker)"
            );
            return tokio::spawn(async {});
        }
        let mut guard = self.refresher.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(live) = guard.as_ref() {
            if !*live.ended.borrow() {
                tracing::debug!(
                    audience = %self.audience,
                    "pep: session slot refresher already live — re-spawn is a no-op (ONE refresher per slot)"
                );
                let mut ended = live.ended.clone();
                return tokio::spawn(async move {
                    let _ = ended.wait_for(|ended| *ended).await;
                });
            }
        }
        let (tx, rx) = watch::channel(false);
        let this = self.clone();
        let task = tokio::spawn(async move {
            let _end = EndGuard(tx);
            this.refresher_loop().await;
        });
        let abort = task.abort_handle();
        *guard = Some(RefresherState { abort, ended: rx });
        task
    }

    /// Stop the SLOT's refresher (slot-wide by contract — documented at the
    /// type). A no-op when none is live.
    pub(crate) fn stop_refresher(&self) {
        let mut guard = self.refresher.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(live) = guard.take() {
            tracing::debug!(
                audience = %self.audience,
                "pep: session slot refresher stopped (explicit teardown — every view of this slot)"
            );
            live.abort.abort();
        }
    }

    pub(crate) fn has_live_refresher(&self) -> bool {
        let guard = self.refresher.lock().unwrap_or_else(|p| p.into_inner());
        guard
            .as_ref()
            .map(|live| !*live.ended.borrow())
            .unwrap_or(false)
    }

    /// The loop: renew at the slot's horizon without waiting for a caller;
    /// renew NOW when the cache is empty, at the horizon, or no longer
    /// serves the union (a wider view attached). F3 bounds the retries.
    async fn refresher_loop(self: Arc<Self>) {
        loop {
            if self.is_dead() {
                tracing::debug!(
                    audience = %self.audience,
                    "pep: session slot refresher exits — the slot is DEAD (F3 circuit breaker)"
                );
                return;
            }
            let wait = {
                let cache = self.cache.read().await;
                match cache.as_ref() {
                    Some(entry) => {
                        let serves_union =
                            entry.serves(&self.union_set(), self.current_generation());
                        if !serves_union {
                            Duration::ZERO
                        } else {
                            Duration::from_secs(
                                entry
                                    .cached
                                    .seconds_remaining()
                                    .saturating_sub(self.refresh_horizon()),
                            )
                        }
                    }
                    None => Duration::ZERO,
                }
            };
            if !wait.is_zero() {
                tokio::time::sleep(wait).await;
            }
            if let Err(e) = self.renew(&self.wire_client).await {
                if self.note_refresh_failure(&e) {
                    // Breaker tripped: the loud error is logged — the loop STOPS.
                    return;
                }
                tracing::warn!(
                    audience = %self.audience,
                    error = %e,
                    "pep: proactive token refresh failed; retrying in 5s"
                );
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    }
}

/// The per-slot jitter draw (0.5.x fleet herd desync, carried): sub-second
/// nanos at construction bucketed into `[0, REFRESH_JITTER_SECS]`.
struct SystemTimeNanos;

impl SystemTimeNanos {
    fn draw_jitter() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| {
                d.subsec_nanos() as u64 % (ServiceAccountTokenProvider::REFRESH_JITTER_SECS + 1)
            })
            .unwrap_or(0)
    }
}

/// The granted scope of a minted token: the response's `scope` field when
/// the IdP states it, else the JWT's `scope` claim; `None` when neither is
/// present (the entry is then judged by generation only).
pub(crate) fn granted_scope_of(
    access_token: &str,
    response_scope: Option<&str>,
) -> Option<BTreeSet<String>> {
    if let Some(s) = response_scope
        .map(str::to_string)
        .filter(|s| !s.trim().is_empty())
    {
        return Some(parse_scope(Some(&s)));
    }
    let claim = jwt_payload(access_token)
        .and_then(|p| p.get("scope").and_then(|v| v.as_str()).map(str::to_string))?;
    let set = parse_scope(Some(&claim));
    if set.is_empty() {
        None
    } else {
        Some(set)
    }
}

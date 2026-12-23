//! Resource server functionality for JWT validation and API protection

use std::{collections::HashMap, sync::Arc, time::{Duration, Instant, SystemTime, UNIX_EPOCH}};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use jsonwebtoken::jwk::JwkSet;
use reqwest::Client;
use tokio::sync::RwLock;
use tracing;

use crate::error::{PepError, Result};
use super::types::{JwtClaims, OidcDiscoveryDocument, CachedJwks, CachedDiscoveryRaw, JwtValidationOptions};

/// Minimum interval between forced JWKS refreshes for the same `jwks_uri`.
///
/// Storm guard: a burst of tokens bearing unknown/random kids must not hammer
/// the IdP's JWKS endpoint — at most one forced fetch per interval.
///
/// 0.5.13: the hold is now OUTCOME-SENSITIVE — a SUCCESSFUL fetch holds for
/// this interval, but a FAILED fetch holds only for
/// [`FORCED_REFRESH_FAIL_INTERVAL`]. One transient IdP blip must not wall the
/// rotation path for 30 seconds while every unknown-kid token 401s.
const FORCED_REFRESH_MIN_INTERVAL: Duration = Duration::from_secs(30);

/// Hold applied after a FAILED forced JWKS fetch (0.5.13).
///
/// A failed fetch carries no new information, but it also must not earn the
/// full 30s hold: during IdP key rotation a single blip used to suppress all
/// further forced refreshes for the window, producing minutes-long runs of
/// valid tokens rejected with identical 401s (kavosh specimen 9ee826c2 class).
const FORCED_REFRESH_FAIL_INTERVAL: Duration = Duration::from_secs(2);

/// Minimum pacing between paced-bypass JWKS fetches for the same `jwks_uri`
/// (0.5.13). When a kid is STILL missing after the guarded attempt — the IdP
/// served a stale key set (replica lag) or the guarded fetch failed — one
/// single-flight bypass fetch gives the request a live second chance while
/// capping the worst-case fetch rate at ~1/s per process per uri.
const BYPASS_PACE: Duration = Duration::from_secs(1);

/// Default connect timeout for every IdP fetch made by
/// [`ResourceServerClient`] — discovery, raw discovery, JWKS and userinfo
/// (0.5.22) — and by [`OidcClient`] (0.5.23): one budget for both IdP
/// clients, no second set of constants to drift.
///
/// [`OidcClient`]: crate::oidc::client::OidcClient
///
/// Until 0.5.21 the client was a bare `reqwest::Client::new()`, which has NO
/// connect or total timeout. Discovery and JWKS are fetched lazily INSIDE the
/// first validated request (and again on every 1h expiry, per process), so a
/// slow or black-holed IdP put unbounded IdP latency on a user call (aether
/// measured ~13 s/call — owner-directed fix, Roshan 23759cd7). Bounding the
/// client bounds every fetch coherently; a timeout surfaces as the existing
/// transport-error class (fail-closed; for userinfo the byte-frozen retryable
/// 503-class `AuthDegraded` arm).
pub const DEFAULT_IDP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default total (end-to-end) request timeout for every IdP fetch made by
/// [`ResourceServerClient`] (0.5.22) and every IdP round-trip made by
/// [`OidcClient`] — discovery, authorization-code exchange, refresh-token
/// renewal and RFC 8693 exchange (0.5.23). Hosts tune both budgets via
/// [`ResourceServerClient::with_http_client`] / `OidcClient::with_http_client`.
pub const DEFAULT_IDP_TIMEOUT: Duration = Duration::from_secs(15);

/// The bounded default IdP client (see [`DEFAULT_IDP_CONNECT_TIMEOUT`] /
/// [`DEFAULT_IDP_TIMEOUT`]) — built here ONCE and used by both
/// [`ResourceServerClient::new`] (0.5.22) and `OidcClient::new()` (0.5.23),
/// so the two IdP clients cannot drift apart. Panics only where
/// `Client::new()` did — on a TLS backend that fails to initialise.
pub(crate) fn default_http_client() -> Client {
    Client::builder()
        .connect_timeout(DEFAULT_IDP_CONNECT_TIMEOUT)
        .timeout(DEFAULT_IDP_TIMEOUT)
        .build()
        .expect("reqwest client with default TLS backend")
}

/// Outcome of a forced-refresh attempt (0.5.13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForcedRefreshOutcome {
    /// A live fetch was made (result cached, hit or miss).
    Fetched,
    /// The storm guard held — no live fetch; caller re-reads the cache.
    Held,
}

/// Cache entry for userinfo endpoint responses
#[derive(Clone)]
pub struct CachedUserInfo {
    /// The userinfo claims
    pub claims: serde_json::Map<String, serde_json::Value>,
    /// When the entry was cached
    pub cached_at: SystemTime,
    /// TTL in seconds (derived from token expiry)
    pub ttl_secs: u64,
}

impl CachedUserInfo {
    /// Check if this cache entry has expired
    pub fn is_expired(&self) -> bool {
        self.cached_at.elapsed().unwrap_or(Duration::from_secs(self.ttl_secs + 1)) >= Duration::from_secs(self.ttl_secs)
    }
}

/// In-memory cache for OIDC userinfo responses.
///
/// Keyed by JWT `jti` (token ID) when available, falling back to `sub` (subject).
/// Entries auto-expire based on the remaining token lifetime.
#[derive(Clone)]
pub struct UserInfoCache {
    inner: Arc<RwLock<HashMap<String, CachedUserInfo>>>,
}

impl UserInfoCache {
    /// Create a new empty userinfo cache
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Get cached userinfo if present and not expired
    pub async fn get(&self, key: &str) -> Option<serde_json::Map<String, serde_json::Value>> {
        let cache = self.inner.read().await;
        cache.get(key).and_then(|entry| {
            if entry.is_expired() {
                None
            } else {
                Some(entry.claims.clone())
            }
        })
    }

    /// Store userinfo claims with a TTL derived from token expiry
    pub async fn insert(
        &self,
        key: String,
        claims: serde_json::Map<String, serde_json::Value>,
        token_exp: i64,
    ) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::from_secs(0))
            .as_secs() as i64;

        // TTL = remaining token lifetime, with a safety margin of 30 seconds
        let remaining = if token_exp > now {
            (token_exp - now) as u64
        } else {
            0
        };
        let ttl_secs = remaining.saturating_sub(30).max(30); // at least 30s, at most token remaining - 30s

        let entry = CachedUserInfo {
            claims,
            cached_at: SystemTime::now(),
            ttl_secs,
        };

        let mut cache = self.inner.write().await;
        cache.insert(key, entry);
    }

    /// Purge expired entries (call periodically to free memory)
    pub async fn purge_expired(&self) {
        let mut cache = self.inner.write().await;
        cache.retain(|_, entry| !entry.is_expired());
    }
}

impl Default for UserInfoCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Map a JWK's algorithm parameters to a `jsonwebtoken::Algorithm`
pub fn jwk_algorithm_to_algorithm(jwk: &jsonwebtoken::jwk::Jwk) -> Result<Algorithm> {
    match &jwk.algorithm {
        jsonwebtoken::jwk::AlgorithmParameters::RSA(_) => Ok(Algorithm::RS256),
        jsonwebtoken::jwk::AlgorithmParameters::EllipticCurve(params) => match &params.curve {
            jsonwebtoken::jwk::EllipticCurve::P256 => Ok(Algorithm::ES256),
            jsonwebtoken::jwk::EllipticCurve::P384 => Ok(Algorithm::ES384),
            other => Err(PepError::BadRequest(format!("Unsupported elliptic curve for JWK: {:?}", other))),
        },
        jsonwebtoken::jwk::AlgorithmParameters::OctetKey(_) => Err(PepError::BadRequest("HMAC keys not supported for OIDC verification".to_string())),
        jsonwebtoken::jwk::AlgorithmParameters::OctetKeyPair(_) => Ok(Algorithm::EdDSA),
    }
}

/// Extract the `iss` claim from a JWT WITHOUT validating its signature.
///
/// The claim is used ONLY to select a candidate issuer from the operator's
/// trusted-issuer allowlist; signature trust is established afterwards by
/// full validation against that issuer's own discovery + JWKS. Returns `None`
/// when the token is not a well-formed three-segment JWT or the payload
/// carries no string `iss` (the caller then keeps the primary error).
fn extract_iss_claim(token: &str) -> Option<String> {
    use base64::Engine as _;
    let payload_b64 = token.split('.').nth(1)?;
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&payload).ok()?;
    claims.get("iss")?.as_str().map(|s| s.to_string())
}

/// Issuer equality with trailing-slash normalization
/// (`https://idp.example/` == `https://idp.example`).
fn issuer_matches(a: &str, b: &str) -> bool {
    a.trim_end_matches('/') == b.trim_end_matches('/')
}

/// Classify a fallback-phase failure into the e418cb08 exit outcome.
///
/// Matched strings are pep's OWN stable error wrappers (the kid-miss message
/// this crate formats) and jsonwebtoken's Display spellings (`{:?}` of the
/// error kind: "InvalidAudience", "InvalidIssuer", ...) — never upstream
/// response bodies (the 0.5.19 redaction discipline carries over to logs).
fn fallback_outcome(err: &PepError) -> &'static str {
    match err {
        PepError::OidcDiscovery(_) | PepError::JwksFetch(_) => "fetch-failed",
        PepError::JwtValidation(msg) => {
            if msg.contains("No key found for kid") {
                "kid-miss"
            } else if msg.contains("InvalidAudience") {
                "audience-killed"
            } else {
                "rejected"
            }
        }
        _ => "rejected",
    }
}

/// The bound on the rendered form of an UNVERIFIED `kid` (0.5.30): the whole
/// rendering — escapes and the cut marker included — never exceeds this many
/// bytes.
pub const UNVERIFIED_KID_RENDER_MAX: usize = 64;

/// Appended when a rendering was cut at [`UNVERIFIED_KID_RENDER_MAX`].
const UNVERIFIED_KID_CUT_MARKER: &str = "...";

/// Render the `kid` of a JWT header for a log line or an error text (0.5.30;
/// the character set tightened in 0.5.31).
///
/// Until the key it names has been FOUND in the IdP's JWKS, a `kid` is the
/// caller's own string — any bytes may stand there. Rendered raw it lets an
/// unauthenticated request forge records in every journal that carries pep's
/// kid-miss lines, and reach a consumer's `reason=` field unbounded (the
/// 2bd087dc class; the surface has existed since the 0.5.13 kid-miss lines).
/// The rendering is bounded and single-line by construction: ONLY the
/// URL-safe set `[A-Za-z0-9_-]` stands as itself (a real kid — hex — renders
/// unchanged, so the kid-reading form is untouched); every other character
/// is escaped (`\x20` for a space, `\x3d` for `=`, `\u{2192}`) — 0.5.30 let
/// every printable ASCII character through, and a SPACE still spelled a
/// forged record inside pep's own lines (the 530c86fd class); a rendering
/// that would pass [`UNVERIFIED_KID_RENDER_MAX`] is cut and ends in `...`.
/// The output is always at most that many bytes, printable, one line, and
/// can never read as a record of its own. The 0.5.19 redaction discipline: a
/// template is never an injection surface, and a caller-chosen value is never
/// a log line.
pub(crate) fn render_unverified_kid(kid: &str) -> String {
    let budget = UNVERIFIED_KID_RENDER_MAX - UNVERIFIED_KID_CUT_MARKER.len();
    let mut out = String::with_capacity(UNVERIFIED_KID_RENDER_MAX);
    for ch in kid.chars() {
        // The one pass-through arm (0.5.31): only the URL-safe set stands as
        // itself. A space, `=`, `:` or `→` is a record's grammar — escaped.
        let cut = if matches!(ch, 'A'..='Z' | 'a'..='z' | '0'..='9' | '_' | '-') {
            if out.len() + 1 > budget {
                true
            } else {
                out.push(ch);
                false
            }
        } else {
            let cp = ch as u32;
            let escaped = if cp <= 0xff {
                format!("\\x{cp:02x}")
            } else {
                format!("\\u{{{:x}}}", cp)
            };
            if out.len() + escaped.len() > budget {
                true
            } else {
                out.push_str(&escaped);
                false
            }
        };
        if cut {
            out.push_str(UNVERIFIED_KID_CUT_MARKER);
            break;
        }
    }
    out
}

/// Resource server client for JWT validation
#[derive(Clone)]
pub struct ResourceServerClient {
    /// HTTP client
    pub http_client: Client,
    /// JWKS cache
    pub jwks_cache: Arc<RwLock<HashMap<String, CachedJwks>>>,
    /// Discovery document cache (parsed)
    pub discovery_cache: Arc<RwLock<HashMap<String, (OidcDiscoveryDocument, SystemTime)>>>,
    /// Discovery document cache (raw JSON for proxying)
    pub discovery_cache_raw: Arc<RwLock<HashMap<String, CachedDiscoveryRaw>>>,
    /// Userinfo response cache (keyed by jti/sub, TTL = token remaining lifetime)
    pub userinfo_cache: Arc<UserInfoCache>,
    /// Last forced JWKS refresh per jwks_uri (storm guard for IdP key rotation)
    pub last_forced_fetch: Arc<RwLock<HashMap<String, Instant>>>,
    /// Guard hold per jwks_uri (0.5.13): outcome-sensitive — see
    /// `force_refresh_jwks`. Absent ⇒ `FORCED_REFRESH_MIN_INTERVAL`.
    pub forced_fetch_hold: Arc<RwLock<HashMap<String, Duration>>>,
    /// Single-flight gate for the paced unknown-kid bypass fetch (0.5.13).
    pub bypass_gate: Arc<tokio::sync::Mutex<()>>,
    /// Last paced-bypass attempt per jwks_uri (0.5.13).
    pub last_bypass: Arc<RwLock<HashMap<String, Instant>>>,
    /// Trusted-issuer allowlist for per-token issuer fallback (0.5.16).
    /// Empty (default) = strict single-issuer validation, byte-identical to
    /// pre-0.5.16 behavior. See [`ResourceServerClient::with_trusted_issuers`].
    pub trusted_issuers: Vec<String>,
}

impl ResourceServerClient {
    /// Create a new resource server client.
    ///
    /// The IdP HTTP client is BOUNDED by default (0.5.22): connect
    /// [`DEFAULT_IDP_CONNECT_TIMEOUT`] + total [`DEFAULT_IDP_TIMEOUT`] on
    /// every fetch — discovery, raw discovery, JWKS and userinfo. A timeout
    /// is a transport error: discovery/JWKS fail closed
    /// (`OidcDiscovery` / `JwksFetch`); userinfo takes the byte-frozen
    /// retryable 503-class `AuthDegraded` arm (0.5.8). Hosts that need other
    /// budgets or a shared pool inject their own client with
    /// [`Self::with_http_client`]. Call [`Self::warm`] at startup to keep IdP
    /// latency off the first request entirely.
    pub fn new() -> Self {
        Self {
            http_client: default_http_client(),
            jwks_cache: Arc::new(RwLock::new(HashMap::new())),
            discovery_cache: Arc::new(RwLock::new(HashMap::new())),
            discovery_cache_raw: Arc::new(RwLock::new(HashMap::new())),
            userinfo_cache: Arc::new(UserInfoCache::new()),
            last_forced_fetch: Arc::new(RwLock::new(HashMap::new())),
            forced_fetch_hold: Arc::new(RwLock::new(HashMap::new())),
            bypass_gate: Arc::new(tokio::sync::Mutex::new(())),
            last_bypass: Arc::new(RwLock::new(HashMap::new())),
            trusted_issuers: Vec::new(),
        }
    }

    /// Configure the trusted-issuer allowlist for per-token issuer fallback
    /// (0.5.16, issue 895cbcea — CPO IdP cut-over re-arm condition 1).
    ///
    /// With an EMPTY allowlist (the default) validation is strict
    /// single-issuer and byte-identical to pre-0.5.16 behavior. With a
    /// non-empty allowlist, a token that FAILS validation against the
    /// configured issuer is retried ONCE against the issuer named by its own
    /// `iss` claim — but only if that issuer is on this allowlist. The retry
    /// runs FULL validation (signature via that issuer's discovery + JWKS
    /// through the existing per-issuer caches, exp, audience) and is accepted
    /// only if it fully succeeds; any fallback failure returns the ORIGINAL
    /// configured-issuer error (fail-closed preserved).
    ///
    /// Security posture: an attacker-controlled `iss` can only select among
    /// issuer URLs the operator explicitly allowlisted, and keys are fetched
    /// from that issuer's own discovery document — no new trust boundary.
    /// Trailing slashes are normalized for allowlist matching.
    pub fn with_trusted_issuers(mut self, trusted: Vec<String>) -> Self {
        self.trusted_issuers = trusted
            .into_iter()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .collect();
        self
    }

    /// Inject a pre-built `reqwest::Client` for ALL IdP fetches (0.5.22).
    ///
    /// The client is used VERBATIM for discovery, raw discovery, JWKS and
    /// userinfo — a host shares its connection pool or sets its own budgets
    /// here. The default client is bounded (see [`Self::new`]); an injected
    /// client carries whatever timeouts it was built with, so build it with
    /// `connect_timeout`/`timeout` unless the unbounded 0.5.21 behavior is
    /// explicitly wanted. Mirrors `PdtRolesClient::with_client`.
    pub fn with_http_client(mut self, client: Client) -> Self {
        self.http_client = client;
        self
    }

    /// Warm the per-issuer caches: fetch discovery + JWKS for `issuer_url`
    /// NOW so the first validated request pays no IdP latency (0.5.22).
    ///
    /// One-call replacement for the boot idiom
    /// `get_discovery_document(issuer)` + `get_jwks(&doc.jwks_uri)`: both
    /// documents land in the exact caches `validate_jwt` reads (discovery
    /// 1h TTL; JWKS until expiry, rotation or forced refresh). Safe at
    /// startup and on a schedule. Errors are the underlying fetch errors
    /// (fail-closed): a failed warm leaves the caches untouched and the
    /// next request retries lazily under the bounded client.
    pub async fn warm(&self, issuer_url: &str) -> Result<()> {
        let doc = self.get_discovery_document(issuer_url).await?;
        self.get_jwks(&doc.jwks_uri).await?;
        Ok(())
    }

    /// Fetch OIDC discovery document with caching
    pub async fn get_discovery_document(&self, issuer_url: &str) -> Result<OidcDiscoveryDocument> {
        // Check cache first
        {
            let cache = self.discovery_cache.read().await;
            if let Some((doc, fetched_at)) = cache.get(issuer_url) {
                // Cache for 1 hour
                if fetched_at.elapsed().unwrap_or(Duration::from_secs(3600)) < Duration::from_secs(3600) {
                    return Ok(doc.clone());
                }
            }
        }

        // Fetch discovery document
        let discovery_url = format!("{}/.well-known/openid-configuration", issuer_url.trim_end_matches('/'));
        tracing::debug!("Fetching OIDC discovery document from: {}", discovery_url);

        let response = self.http_client
            .get(&discovery_url)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| PepError::OidcDiscovery(format!("Failed to fetch discovery document: {}", e)))?;

        if !response.status().is_success() {
            return Err(PepError::OidcDiscovery(format!("Discovery document fetch failed with status: {}", response.status())));
        }

        let discovery_doc: OidcDiscoveryDocument = response
            .json()
            .await
            .map_err(|e| PepError::OidcDiscovery(format!("Failed to parse discovery document: {}", e)))?;

        // Cache the document
        {
            let mut cache = self.discovery_cache.write().await;
            cache.insert(issuer_url.to_string(), (discovery_doc.clone(), SystemTime::now()));
        }

        Ok(discovery_doc)
    }

    /// Fetch OIDC discovery document as raw JSON with caching
    pub async fn get_discovery_document_raw(&self, issuer_url: &str) -> Result<String> {
        let cache_duration = Duration::from_secs(3600);
        
        {
            let cache = self.discovery_cache_raw.read().await;
            if let Some(cached) = cache.get(issuer_url) {
                if cached.fetched_at.elapsed().unwrap_or(cache_duration) < cache_duration {
                    return Ok(cached.raw_json.clone());
                }
            }
        }

        let discovery_url = format!("{}/.well-known/openid-configuration", issuer_url.trim_end_matches('/'));
        tracing::debug!("Fetching raw OIDC discovery document from: {}", discovery_url);

        let response = self.http_client
            .get(&discovery_url)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| PepError::OidcDiscovery(format!("Failed to fetch discovery document: {}", e)))?;

        if !response.status().is_success() {
            return Err(PepError::OidcDiscovery(format!("Discovery document fetch failed with status: {}", response.status())));
        }

        let raw_json = response
            .text()
            .await
            .map_err(|e| PepError::OidcDiscovery(format!("Failed to read discovery document: {}", e)))?;

        let cached = CachedDiscoveryRaw {
            raw_json: raw_json.clone(),
            fetched_at: SystemTime::now(),
            cache_duration,
        };
        {
            let mut cache = self.discovery_cache_raw.write().await;
            cache.insert(issuer_url.to_string(), cached);
        }

        Ok(raw_json)
    }

    /// Fetch JWKS with caching
    pub async fn get_jwks(&self, jwks_uri: &str) -> Result<HashMap<String, (DecodingKey, Algorithm)>> {
        self.get_jwks_inner(jwks_uri, false).await
    }

    /// Fetch JWKS, optionally bypassing the cache TTL (`force_refresh = true`).
    async fn get_jwks_inner(&self, jwks_uri: &str, force_refresh: bool) -> Result<HashMap<String, (DecodingKey, Algorithm)>> {
        if !force_refresh {
            // Check cache first
            {
                let cache = self.jwks_cache.read().await;
                if let Some(cached) = cache.get(jwks_uri) {
                    // Cache for 1 hour
                    if cached.fetched_at.elapsed().unwrap_or(cached.cache_duration) < cached.cache_duration {
                        return Ok(cached.keys.clone());
                    }
                }
            }
        }

        // Fetch JWKS
        tracing::debug!("Fetching JWKS from: {}", jwks_uri);

        let response = self.http_client
            .get(jwks_uri)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| PepError::JwksFetch(format!("Failed to fetch JWKS: {}", e)))?;

        if !response.status().is_success() {
            return Err(PepError::JwksFetch(format!("JWKS fetch failed with status: {}", response.status())));
        }

        let jwks_text = response
            .text()
            .await
            .map_err(|e| PepError::JwksFetch(format!("Failed to read JWKS response: {}", e)))?;

        let jwk_set: JwkSet = serde_json::from_str(&jwks_text)
            .map_err(|e| PepError::JwksFetch(format!("Failed to parse JWKS: {}", e)))?;

        // Parse the keys
        let mut keys = HashMap::new();
        for jwk in jwk_set.keys {
            if let Some(kid) = &jwk.common.key_id {
                match DecodingKey::from_jwk(&jwk) {
                    Ok(decoding_key) => {
                        match jwk_algorithm_to_algorithm(&jwk) {
                            Ok(algorithm) => {
                                keys.insert(kid.clone(), (decoding_key, algorithm));
                                tracing::debug!("Successfully parsed key {}: algorithm={:?}", kid, algorithm);
                            }
                            Err(e) => {
                                tracing::warn!("Unsupported algorithm for kid {}: {}", kid, e);
                                continue;
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!("Failed to create decoding key for kid {}: {}", kid, err);
                    }
                }
            } else {
                tracing::warn!("JWK missing kid field, skipping");
            }
        }

        // Cache the keys
        let cached = CachedJwks {
            keys: keys.clone(),
            fetched_at: SystemTime::now(),
            cache_duration: Duration::from_secs(3600), // 1 hour
        };
        {
            let mut cache = self.jwks_cache.write().await;
            cache.insert(jwks_uri.to_string(), cached);
        }

        Ok(keys)
    }

    /// Force-refresh the JWKS for `jwks_uri`, bypassing the cache TTL.
    ///
    /// Storm-guarded (0.5.13 semantics): the attempt timestamp is recorded
    /// BEFORE fetching (so failed fetches are rate-limited too), and a fetch
    /// inside the guard hold for that uri is suppressed. The hold is
    /// OUTCOME-SENSITIVE: a successful fetch holds for
    /// `FORCED_REFRESH_MIN_INTERVAL` (30s); a FAILED fetch holds only for
    /// `FORCED_REFRESH_FAIL_INTERVAL` (2s). Pre-0.5.13, one transient IdP
    /// blip suppressed forced refreshes for the full 30s while every
    /// unknown-kid token 401'd — the rotation-window defect.
    async fn force_refresh_jwks(&self, jwks_uri: &str) -> Result<ForcedRefreshOutcome> {
        {
            let mut last = self.last_forced_fetch.write().await;
            let mut holds = self.forced_fetch_hold.write().await;
            let now = Instant::now();
            if let Some(prev) = last.get(jwks_uri) {
                let hold = holds
                    .get(jwks_uri)
                    .copied()
                    .unwrap_or(FORCED_REFRESH_MIN_INTERVAL);
                if now.duration_since(*prev) < hold {
                    tracing::debug!(
                        "Storm guard held for {} — serving cached JWKS instead of forced refresh",
                        jwks_uri
                    );
                    return Ok(ForcedRefreshOutcome::Held);
                }
            }
            last.insert(jwks_uri.to_string(), now);
            // Pessimistic hold BEFORE the fetch: a failure still rate-limits,
            // but only for the short fail interval. Overwritten below on
            // success with the full interval.
            holds.insert(jwks_uri.to_string(), FORCED_REFRESH_FAIL_INTERVAL);
        }
        match self.get_jwks_inner(jwks_uri, true).await {
            Ok(_) => {
                let mut holds = self.forced_fetch_hold.write().await;
                holds.insert(jwks_uri.to_string(), FORCED_REFRESH_MIN_INTERVAL);
                Ok(ForcedRefreshOutcome::Fetched)
            }
            Err(e) => Err(e),
        }
    }

    /// Validate a token against EXACTLY ONE issuer — the one passed in.
    ///
    /// This is the pre-0.5.16 behavior, byte-for-byte: discovery + JWKS come
    /// strictly from `issuer_url`, and `iss` is enforced against it. Internal;
    /// the public [`Self::validate_jwt_with_options`] wraps this with the
    /// optional trusted-issuer fallback (0.5.16, issue 895cbcea).
    async fn validate_jwt_single_issuer(
        &self,
        token: &str,
        issuer_url: &str,
        client_id: &str,
        options: &JwtValidationOptions,
    ) -> Result<JwtClaims> {
        // Decode header to get kid and algorithm
        let header = decode_header(token)
            .map_err(|e| PepError::JwtValidation(format!("Invalid JWT header: {}", e)))?;

        let kid = header.kid
            .ok_or_else(|| PepError::JwtValidation("JWT missing kid in header".to_string()))?;

        // Get discovery document
        let discovery_doc = self.get_discovery_document(issuer_url).await?;

        // Get JWKS
        let mut keys = self.get_jwks(&discovery_doc.jwks_uri).await?;

        // Find the key for this kid. On a miss, the IdP may have rotated its
        // signing keys after our cached JWKS was fetched — force one refresh
        // (storm-guarded) and retry the lookup before failing.
        if !keys.contains_key(&kid) {
            tracing::info!(
                "kid {} not in cached JWKS for {} — forcing refresh",
                render_unverified_kid(&kid),
                discovery_doc.jwks_uri
            );
            let forced = match self.force_refresh_jwks(&discovery_doc.jwks_uri).await {
                Ok(outcome) => outcome,
                Err(e) => {
                    tracing::warn!(
                        "Forced JWKS refresh failed for {}: {}",
                        discovery_doc.jwks_uri,
                        e
                    );
                    ForcedRefreshOutcome::Held
                }
            };
            keys = self.get_jwks(&discovery_doc.jwks_uri).await?;

            // 0.5.13: the kid is STILL missing after the guarded attempt.
            // During IdP key rotation this is normally propagation lag (a
            // lagging replica served the old key set) or a transient fetch
            // failure — both heal within ~1s, not 30s. One paced, single-
            // flight bypass fetch gives this request a live second chance
            // without turning a random-kid flood into a fetch storm: at most
            // one bypass per `BYPASS_PACE` per jwks_uri per process.
            if !keys.contains_key(&kid) {
                let _gate = self.bypass_gate.lock().await;
                // A concurrent bypass may have healed the cache while we
                // queued on the gate.
                keys = self.get_jwks(&discovery_doc.jwks_uri).await?;
                let pace_ok = {
                    let mut last = self.last_bypass.write().await;
                    let now = Instant::now();
                    let allowed = last
                        .get(&discovery_doc.jwks_uri)
                        .map(|prev| now.duration_since(*prev) >= BYPASS_PACE)
                        .unwrap_or(true);
                    if allowed {
                        last.insert(discovery_doc.jwks_uri.clone(), now);
                    }
                    allowed
                };
                if pace_ok {
                    tracing::info!(
                        "kid {} still missing after guarded refresh (outcome {:?}) — paced bypass fetch",
                        render_unverified_kid(&kid),
                        forced
                    );
                    match self.get_jwks_inner(&discovery_doc.jwks_uri, true).await {
                        Ok(fresh) => keys = fresh,
                        Err(e) => tracing::warn!(
                            "Bypass JWKS fetch failed for {}: {}",
                            discovery_doc.jwks_uri,
                            e
                        ),
                    }
                }
            }
        }

        let pair = match keys.get(&kid) {
            Some(pair) => pair,
            None => {
                let (n_keys, age_secs) = {
                    let cache = self.jwks_cache.read().await;
                    cache
                        .get(&discovery_doc.jwks_uri)
                        .map(|c| {
                            (
                                c.keys.len(),
                                c.fetched_at
                                    .elapsed()
                                    .map(|d| d.as_secs())
                                    .unwrap_or(0),
                            )
                        })
                        .unwrap_or((0, 0))
                };
                tracing::warn!(
                    kid = %render_unverified_kid(&kid),
                    jwks_keys = n_keys,
                    cache_age_secs = age_secs,
                    "pep: unknown kid AFTER guarded refresh + paced bypass — IdP rotation \
                     propagation lag or bogus kid; the token is likely VALID, do not re-mint"
                );
                return Err(PepError::JwtValidation(format!(
                    "No key found for kid: {} (JWKS has {n_keys} keys, cache age {age_secs}s) \
                     — IdP key-rotation propagation lag or bogus kid. The token is likely VALID: \
                     do not re-mint, check IdP replica convergence.",
                    render_unverified_kid(&kid)
                )));
            }
        };
        let (decoding_key, key_algorithm) = pair;

        // Determine which algorithm to use:
        let algorithm = {
            let jwt_alg = header.alg;
            if jwt_alg == *key_algorithm {
                jwt_alg
            } else {
                tracing::warn!(
                    "JWT header algorithm ({:?}) doesn't match key algorithm ({:?}) for kid {}. Using key algorithm.",
                    jwt_alg, key_algorithm, kid
                );
                *key_algorithm
            }
        };

        tracing::debug!("Validating JWT with kid: {}, algorithm: {:?}", kid, algorithm);

        // Set up validation
        let mut validation = Validation::new(algorithm);
        // Allow 60 seconds of clock skew between issuer, proxy, and resource server.
        // Without this, sub-second timing differences between Torpi (proxy) and
        // Trustee (resource server) can cause ExpiredSignature on valid tokens.
        validation.leeway = 60;

        // Configure issuer validation
        if options.skip_issuer_validation {
            tracing::debug!("Skipping issuer validation as configured");
        } else {
            validation.set_issuer(&[issuer_url]);
        }

        // Configure audience validation
        if options.skip_audience_validation {
            tracing::debug!("Skipping audience validation as configured");
            validation.validate_aud = false;
        } else {
            let audience = options.expected_audience.as_deref().unwrap_or(client_id);
            tracing::debug!("Validating audience against: {}", audience);
            validation.set_audience(&[audience]);
        }

        // Decode and validate the token
        let token_data = decode::<JwtClaims>(token, decoding_key, &validation)
            .map_err(|e| PepError::JwtValidation(format!("JWT validation failed: {}", e)))?;

        Ok(token_data.claims)
    }

    /// Validate a JWT with custom validation options, optionally falling back
    /// to the token's own (allowlisted) issuer — 0.5.16 per-token issuer
    /// fallback (issue 895cbcea; CPO ruling 2026-10-31, option (a)).
    ///
    /// Order of operations:
    /// 1. Validate against the CONFIGURED issuer exactly as always
    ///    ([`Self::validate_jwt_single_issuer`]). Success ⇒ returned as-is.
    /// 2. On failure AND a non-empty trusted-issuer allowlist: parse the
    ///    token's `iss` claim (payload inspected without signature trust —
    ///    the claim only SELECTS a candidate issuer). If `iss` is the
    ///    configured issuer or is not on the allowlist, the original error
    ///    is returned.
    /// 3. Otherwise retry ONCE against `iss` itself: its discovery document,
    ///    its JWKS (through the same per-issuer caches), same audience
    ///    policy, `iss` enforced to the token's own issuer. Full validation
    ///    must succeed; any fallback failure returns the ORIGINAL error.
    pub async fn validate_jwt_with_options(
        &self,
        token: &str,
        issuer_url: &str,
        client_id: &str,
        options: &JwtValidationOptions,
    ) -> Result<JwtClaims> {
        if self.trusted_issuers.is_empty() {
            // Default posture: strict single-issuer, zero extra work.
            return self
                .validate_jwt_single_issuer(token, issuer_url, client_id, options)
                .await;
        }

        match self
            .validate_jwt_single_issuer(token, issuer_url, client_id, options)
            .await
        {
            Ok(claims) => Ok(claims),
            Err(primary) => {
                let token_iss = match extract_iss_claim(token) {
                    Some(iss) => iss,
                    None => return Err(primary),
                };
                let allowlisted = self
                    .trusted_issuers
                    .iter()
                    .any(|trusted| issuer_matches(trusted, &token_iss));
                if !allowlisted || issuer_matches(&token_iss, issuer_url) {
                    return Err(primary);
                }
                tracing::info!(
                    configured = %issuer_url,
                    token_iss = %token_iss,
                    "pep: configured-issuer validation failed — attempting allowlisted \
                     per-token issuer fallback (895cbcea)"
                );
                let fallback_result = self
                    .validate_jwt_single_issuer(token, &token_iss, client_id, options)
                    .await;
                match fallback_result {
                    Ok(claims) => {
                        tracing::info!(
                            configured = %issuer_url,
                            token_iss = %token_iss,
                            outcome = "fetched",
                            "pep: issuer fallback exit: token validated against its own \
                             allowlisted issuer"
                        );
                        Ok(claims)
                    }
                    // Fail-closed: the fallback never widens an error into a
                    // pass, and the caller keeps seeing the configured-issuer
                    // failure that triggered it.
                    Err(fb_err) => {
                        let outcome = fallback_outcome(&fb_err);
                        if outcome == "fetch-failed" {
                            // Previously SILENT (issue e418cb08): a fallback
                            // whose discovery/JWKS fetch 404s or transport-
                            // errors died with the entry line as its only
                            // trace, indistinguishable in the logs from a
                            // no-op. The failure is local/client-side (status
                            // line or transport error), so the message is
                            // safe to log — no upstream bodies (0.5.19).
                            tracing::warn!(
                                configured = %issuer_url,
                                token_iss = %token_iss,
                                error = %fb_err,
                                "pep: issuer fallback FETCH phase failed — discovery/JWKS \
                                 unreachable or non-success; preserving the original \
                                 configured-issuer error (fail-closed)"
                            );
                        }
                        tracing::info!(
                            configured = %issuer_url,
                            token_iss = %token_iss,
                            outcome = outcome,
                            "pep: issuer fallback exit: {} — original configured-issuer \
                             error preserved (fail-closed)",
                            outcome
                        );
                        Err(primary)
                    }
                }
            }
        }
    }

    /// Validate JWT token with default options
    pub async fn validate_jwt(&self, token: &str, issuer_url: &str, client_id: &str) -> Result<JwtClaims> {
        self.validate_jwt_with_options(token, issuer_url, client_id, &JwtValidationOptions::default()).await
    }

    /// Adaptive claims enrichment: fill missing `role` from the OIDC `/userinfo` endpoint.
    ///
    /// **Authz drain (0.5.21, owner-ratified workstream 69b4bb4c / task
    /// bf70097a):** userinfo-derived **`groups` no longer merge** — the token
    /// stops carrying authorization. The PDT evaluator resolves group
    /// membership at read time from the PDT-native stores (single source);
    /// the IdP's groups data can no longer influence any authz input. The
    /// **coarse `role` claim stays** per the coarse/fine ruling (load-bearing
    /// in the token-claim arms).
    ///
    /// **IdP-agnostic design:**
    /// 1. If `claims.extra` already contains `groups`, use them directly (zero cost).
    /// 2. Otherwise, call the `/userinfo` endpoint with the access token as Bearer.
    /// 3. Merge `role` from userinfo into `claims.extra` (groups are NOT merged —
    ///    the authz transport is retired).
    /// 4. Cache the userinfo response by `jti` (or `sub` fallback) until the token expires.
    ///
    /// This works with Kanidm (no groups in AT), Keycloak/Auth0 (groups in AT → fast path),
    /// Okta, Azure AD, Google, and any other OIDC-compliant provider.
    ///
    /// # Arguments
    ///
    /// * `claims` - The JWT claims returned by `validate_jwt_*`. Mutated in place.
    /// * `token` - The raw access token string (used as Bearer for the userinfo call).
    /// * `issuer_url` - The OIDC issuer URL (used to derive the userinfo endpoint).
    /// * `userinfo_url_override` - Optional explicit userinfo URL. If `None`, the URL is
    ///   derived from the discovery document's `userinfo_endpoint`, falling back to
    ///   `{issuer_url}/userinfo`.
    pub async fn enrich_claims_with_userinfo(
        &self,
        claims: &mut JwtClaims,
        token: &str,
        issuer_url: &str,
        userinfo_url_override: Option<&str>,
    ) -> Result<()> {
        // Fast path: claims already carry groups — the caller's authz context
        // is self-declared, skip the userinfo leg entirely. (Post-drain the
        // evaluator resolves membership server-side, so these claim groups
        // are inert for PDT — the fast path remains pure fetch-avoidance.)
        let has_groups = claims.extra.contains_key("groups");

        if has_groups {
            tracing::debug!("Claims already contain groups — skipping userinfo enrichment");
            return Ok(());
        }

        tracing::debug!("Claims missing groups — attempting userinfo enrichment");

        // Build cache key from jti (if present in extra) or sub
        let cache_key = claims
            .extra
            .get("jti")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| claims.sub.clone());

        // Check userinfo cache first
        if let Some(cached_claims) = self.userinfo_cache.get(&cache_key).await {
            tracing::debug!(cache_key = %cache_key, "Using cached userinfo for claims enrichment");
            merge_userinfo_into_claims(claims, &cached_claims);
            return Ok(());
        }

        // Resolve the userinfo endpoint URL
        let userinfo_url = match userinfo_url_override {
            Some(url) => url.to_string(),
            None => {
                // Try discovery document first (has the canonical userinfo_endpoint)
                match self.get_discovery_document(issuer_url).await {
                    Ok(doc) if doc.userinfo_endpoint.is_some() => {
                        doc.userinfo_endpoint.unwrap()
                    }
                    Ok(_) => {
                        // Fallback: derive from issuer URL
                        format!("{}/userinfo", issuer_url.trim_end_matches('/'))
                    }
                    Err(e) => {
                        tracing::warn!("Failed to fetch discovery for userinfo URL: {}. Deriving from issuer.", e);
                        format!("{}/userinfo", issuer_url.trim_end_matches('/'))
                    }
                }
            }
        };

        tracing::debug!(userinfo_url = %userinfo_url, "Calling userinfo endpoint for claims enrichment");

        // Call the userinfo endpoint with the access token as Bearer.
        // FAIL-CLOSED contract: any transport failure here surfaces as
        // `PepError::AuthDegraded` — NEVER as silent empty-claims success.
        let response = self.http_client
            .get(&userinfo_url)
            .header("Authorization", format!("Bearer {}", token))
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| PepError::AuthDegraded {
                detail: format!("userinfo request failed ({}): {}", userinfo_url, e),
                // timeout / connection refused / TLS: transient — retry may succeed
                retryable: true,
            })?;

        if !response.status().is_success() {
            let status = response.status();
            let retryable = status.is_server_error() || status.as_u16() == 429;
            // Attribution-only detail enrichment (0.5.14, CPO ruling leg 4):
            // carry the upstream body (truncated, same rule as the 0.5.10
            // own-token path) and, when a 400/401 body identifies the
            // session-supersession class, name it. Classification is
            // UNCHANGED — same AuthDegraded variant, same retryable.
            let body_text = response.text().await.unwrap_or_default();
            let snippet: String = body_text.chars().take(MAX_USERINFO_BODY_SNIPPET).collect();
            let attribution = (status.as_u16() == 400 || status.as_u16() == 401)
                .then(|| session_supersession_attribution(&body_text))
                .flatten();
            tracing::warn!(
                userinfo_url = %userinfo_url, status = %status, retryable,
                upstream_body = %snippet,
                "Userinfo endpoint returned error — surfacing auth_degraded (fail-closed)"
            );
            // 4xx (e.g. 400/401 invalid_token mid-flight): terminal for this
            // token → deny. 5xx/429: transient → retryable 503-class.
            return Err(PepError::AuthDegraded {
                detail: match attribution {
                    Some(a) => format!(
                        "userinfo returned HTTP {status} for {userinfo_url}; upstream body: {snippet}; {a}"
                    ),
                    None => format!(
                        "userinfo returned HTTP {status} for {userinfo_url}; upstream body: {snippet}"
                    ),
                },
                retryable,
            });
        }

        let userinfo: serde_json::Map<String, serde_json::Value> = response
            .json()
            .await
            .map_err(|e| PepError::AuthDegraded {
                detail: format!("userinfo response malformed: {}", e),
                retryable: true,
            })?;

        tracing::debug!(
            userinfo_keys = ?userinfo.keys().collect::<Vec<_>>(),
            "Userinfo response received"
        );

        // Cache the userinfo response (TTL = remaining token lifetime)
        self.userinfo_cache.insert(cache_key.clone(), userinfo.clone(), claims.exp).await;

        // Merge userinfo claims into JWT claims
        merge_userinfo_into_claims(claims, &userinfo);

        Ok(())
    }

    /// Own-token claims enrichment (nghr 9ee826c2; owner FIX ORDER payam
    /// 8e50cbca, 2026-10-20): the enrichment leg for a token this service
    /// minted ITSELF (RFC 8693 service-account flows).
    ///
    /// Why it exists: [`Self::enrich_claims_with_userinfo`] treats a userinfo
    /// 400/401 as terminal for the presented token — correct for a FOREIGN
    /// bearer, wrong when the bearer came from our own provider: the cached
    /// token can be IdP-expired despite local freshness, and the caller
    /// deserves a re-mint, not a deny.
    ///
    /// The composition, exactly as ordered:
    ///
    ///   userinfo 400/401 ⇒ `provider.invalidate()` → re-mint →
    ///   VALIDATE the fresh credential with a second userinfo roundtrip
    ///   → retry once → on a second rejection: terminal loud.
    ///
    /// Re-mint alone is INSUFFICIENT: during the 2026-10-20 payam write-leg
    /// outage, eight fresh ~900s tokens were rejected within ~40ms of mint,
    /// and the SAME generation succeeded 69s later with no new mint (journal
    /// 711f2688 — a bounded upstream validation window). Therefore the fresh
    /// token is validated BEFORE the caller may proceed: if userinfo rejects
    /// a just-minted token, the defect is UPSTREAM and this surfaces as
    /// `PepError::AuthDegraded { retryable: false }` carrying the upstream
    /// rejection body. The caller must never burn the real operation on an
    /// unvalidated credential, and silent success is structurally impossible.
    ///
    /// 5xx/429/transport/malformed failures are NOT token rejections: no
    /// re-mint on either leg; they surface retryable (503-class) with the
    /// established classification. Other 4xx stay terminal, as before.
    ///
    /// Foreign-token semantics: [`Self::enrich_claims_with_userinfo`] is
    /// untouched — separate function, no behavior change for `pep = "0.5"`
    /// pins; consumers adopt the composition by bumping and calling this.
    #[cfg(feature = "token-provider")]
    pub async fn enrich_claims_with_userinfo_own_token<
        P: crate::token_provider::TokenProvider,
    >(
        &self,
        provider: &P,
        claims: &mut JwtClaims,
        issuer_url: &str,
        userinfo_url_override: Option<&str>,
    ) -> Result<()> {
        // Fast path: identical policy to the foreign-token method.
        let has_groups = claims.extra.contains_key("groups");
        if has_groups {
            tracing::debug!("Claims already contain groups — skipping userinfo enrichment");
            return Ok(());
        }

        // Cache: identical policy (jti → sub fallback, TTL = token expiry).
        let cache_key = claims
            .extra
            .get("jti")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| claims.sub.clone());
        if let Some(cached_claims) = self.userinfo_cache.get(&cache_key).await {
            tracing::debug!(cache_key = %cache_key, "Using cached userinfo for claims enrichment");
            merge_userinfo_into_claims(claims, &cached_claims);
            return Ok(());
        }

        // Resolve the userinfo endpoint (identical policy).
        let userinfo_url = match userinfo_url_override {
            Some(url) => url.to_string(),
            None => match self.get_discovery_document(issuer_url).await {
                Ok(doc) if doc.userinfo_endpoint.is_some() => {
                    doc.userinfo_endpoint.unwrap()
                }
                Ok(_) => format!("{}/userinfo", issuer_url.trim_end_matches('/')),
                Err(e) => {
                    tracing::warn!("Failed to fetch discovery for userinfo URL: {}. Deriving from issuer.", e);
                    format!("{}/userinfo", issuer_url.trim_end_matches('/'))
                }
            },
        };

        // Leg 1: mint + call.
        let token = provider.get_token().await?;
        match userinfo_once(&self.http_client, &userinfo_url, &token).await {
            Ok(userinfo) => {
                self.userinfo_cache.insert(cache_key, userinfo.clone(), claims.exp).await;
                merge_userinfo_into_claims(claims, &userinfo);
                Ok(())
            }
            // The incident wire: our OWN bearer was rejected. Invalidate,
            // re-mint, and make the retry double as the fresh-credential
            // validation gate.
            Err(UserinfoFailure::TokenRejected { status, body }) => {
                tracing::warn!(
                    userinfo_url = %userinfo_url, status, upstream_body = %body,
                    "own-token userinfo rejected the bearer — invalidating, re-minting, validating fresh token (9ee826c2 composition)"
                );
                provider.invalidate().await;
                let fresh = provider.get_token().await?;
                match userinfo_once(&self.http_client, &userinfo_url, &fresh).await {
                    Ok(userinfo) => {
                        tracing::info!(
                            userinfo_url = %userinfo_url,
                            "own-token enrichment: fresh credential validated — proceeding"
                        );
                        self.userinfo_cache.insert(cache_key, userinfo.clone(), claims.exp).await;
                        merge_userinfo_into_claims(claims, &userinfo);
                        Ok(())
                    }
                    // Fresh token rejected too → the upstream validation
                    // state is the defect (711f2688 class). Terminal loud;
                    // the caller must NOT proceed and burn the operation.
                    // When the body names the session-supersession class
                    // (0.5.14), the terminal detail carries the attribution.
                    Err(UserinfoFailure::TokenRejected { status, body }) => {
                        tracing::error!(
                            userinfo_url = %userinfo_url, status,
                            "own-token userinfo rejected a JUST-MINTED token — bounded upstream window; surfacing terminal upstream-degraded"
                        );
                        let attribution = session_supersession_attribution(&body)
                            .map(|a| format!("; {a}"))
                            .unwrap_or_default();
                        Err(PepError::AuthDegraded {
                            detail: format!(
                                "own-token userinfo rejected a JUST-MINTED token after re-mint \
                                 (upstream validation window, not a stale credential): \
                                 HTTP {status} for {userinfo_url}; upstream body: {body}{attribution}"
                            ),
                            retryable: false,
                        })
                    }
                    Err(UserinfoFailure::Surfaced { detail, retryable }) => {
                        Err(PepError::AuthDegraded { detail, retryable })
                    }
                }
            }
            // Transient upstream (5xx/429/transport/malformed) or other 4xx:
            // not a token rejection — surface with the established
            // classification, no re-mint (foreign-token semantics preserved).
            Err(UserinfoFailure::Surfaced { detail, retryable }) => {
                Err(PepError::AuthDegraded { detail, retryable })
            }
        }
    }
}

/// Attribution markers for the IdP single-active-grant session-supersession
/// class (CPO ruling 2026-10-27, 595f826d fix lane leg 4).
///
/// The estate IdP (kanidm) removes a client's prior oauth2 session on each
/// new token exchange ("Removing orphaned oauth2 session"); the superseded
/// token's userinfo call then answers 400/401 while the token itself is
/// likely VALID — a re-mint heals and the token lifecycle is not at fault.
/// Attribution fires ONLY when the rejection body carries
/// grant/session-invalidation vocabulary — never the generic
/// `invalid_token`, which is the ordinary dead-bearer signal (firing on it
/// would be a new lying class). The exact upstream rendering is ruling leg
/// (b) (paydar's kanidm source investigation); this marker set is the
/// tunable contract point, and every 4xx detail now carries the body
/// snippet so the next specimen self-describes.
const SESSION_SUPERSESSION_ERROR_CODES: &[&str] = &["invalid_grant", "invalid_session"];
const SESSION_SUPERSESSION_SESSION_VERBS: &[&str] =
    &["orphaned", "superseded", "removed", "revoked"];

const SESSION_SUPERSESSION_ATTRIBUTION: &str = "token likely VALID: superseded by a later IdP exchange (single-active-grant session semantics); re-mint heals; token lifecycle not at fault";

/// `Some(attribution)` when an IdP 400/401 body identifies the
/// session-supersession class; `None` otherwise (detail stays unchanged).
fn session_supersession_attribution(body: &str) -> Option<&'static str> {
    let lower = body.to_ascii_lowercase();
    let named = SESSION_SUPERSESSION_ERROR_CODES.iter().any(|m| lower.contains(m));
    let compound = lower.contains("session")
        && SESSION_SUPERSESSION_SESSION_VERBS.iter().any(|v| lower.contains(v));
    (named || compound).then_some(SESSION_SUPERSESSION_ATTRIBUTION)
}

/// One userinfo roundtrip, classified for the own-token composition
/// ([`ResourceServerClient::enrich_claims_with_userinfo_own_token`]).
///
/// `TokenRejected` = HTTP 400/401: the IdP says THIS bearer is invalid — the
/// only statuses that justify a re-mint ("400/401 on own-token enrichment",
/// order 8e50cbca). `Surfaced` = everything else, with the established
/// retryable classification (5xx/429/transport/malformed → `true`; other
/// 4xx → `false`). Rejection bodies are carried (truncated to
/// [`MAX_USERINFO_BODY_SNIPPET`] chars) so the next occurrence
/// self-describes.
enum UserinfoFailure {
    TokenRejected { status: u16, body: String },
    Surfaced { detail: String, retryable: bool },
}

const MAX_USERINFO_BODY_SNIPPET: usize = 200;

async fn userinfo_once(
    client: &Client,
    userinfo_url: &str,
    token: &str,
) -> std::result::Result<serde_json::Map<String, serde_json::Value>, UserinfoFailure> {
    let response = client
        .get(userinfo_url)
        .header("Authorization", format!("Bearer {}", token))
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| UserinfoFailure::Surfaced {
            detail: format!("userinfo request failed ({}): {}", userinfo_url, e),
            retryable: true,
        })?;

    let status = response.status();
    if !status.is_success() {
        let body_text = response.text().await.unwrap_or_default();
        let snippet: String = body_text.chars().take(MAX_USERINFO_BODY_SNIPPET).collect();
        if status.as_u16() == 400 || status.as_u16() == 401 {
            return Err(UserinfoFailure::TokenRejected {
                status: status.as_u16(),
                body: snippet,
            });
        }
        let retryable = status.is_server_error() || status.as_u16() == 429;
        return Err(UserinfoFailure::Surfaced {
            detail: format!(
                "userinfo returned HTTP {} for {}; upstream body: {}",
                status, userinfo_url, snippet
            ),
            retryable,
        });
    }

    response
        .json()
        .await
        .map_err(|e| UserinfoFailure::Surfaced {
            detail: format!("userinfo response malformed: {}", e),
            retryable: true,
        })
}

/// Merge select fields from the userinfo endpoint response into JWT claims `extra`.
///
/// Authz drain (0.5.21, owner-ratified workstream 69b4bb4c / task bf70097a):
/// only the coarse **`role`** still merges (when absent from `claims.extra`) —
/// the fine-grained **`groups`** leg is RETIRED: the PDT evaluator resolves
/// membership at read time from the PDT-native stores, so the token/userinfo
/// groups transport must stop carrying authorization. This kills the transport
/// classes in one move: mint staleness, mint gaps (6c8efe55), enrichment
/// failures → zero-attr lying empty (365be03f), SPN-vs-UUID form mismatch.
/// Groups already present in the token are left untouched (inert passthrough).
fn merge_userinfo_into_claims(
    claims: &mut JwtClaims,
    userinfo: &serde_json::Map<String, serde_json::Value>,
) {
    let fields_to_merge = ["role"]; // groups RETIRED from the merge (authz drain, bf70097a)
    for field in &fields_to_merge {
        if !claims.extra.contains_key(*field) {
            if let Some(value) = userinfo.get(*field) {
                claims.extra.insert(field.to_string(), value.clone());
                tracing::debug!(
                    field,
                    value = %value,
                    "Merged field from userinfo into claims"
                );
            }
        }
    }
}

impl Default for ResourceServerClient {
    fn default() -> Self {
        Self::new()
    }
}
#[cfg(test)]
mod unverified_kid_render_tests {
    //! The kid-render bound (0.5.30, issue 2bd087dc): the UNVERIFIED header
    //! kid is caller-chosen; its rendering is bounded and single-line.
    use super::*;

    #[test]
    fn a_real_kid_renders_unchanged() {
        // The kid-reading form: the error still names the PRESENTED kid verbatim.
        assert_eq!(render_unverified_kid("78c615b57c4b"), "78c615b57c4b");
        assert_eq!(render_unverified_kid("0c53399183b8"), "0c53399183b8");
        assert_eq!(
            render_unverified_kid("key-a_1"),
            "key-a_1",
            "the URL-safe punctuation of a real key id stands"
        );
        assert_eq!(render_unverified_kid(""), "");
        let max = "k".repeat(UNVERIFIED_KID_RENDER_MAX - UNVERIFIED_KID_CUT_MARKER.len());
        assert_eq!(
            render_unverified_kid(&max),
            max,
            "exactly the budget: no cut"
        );
    }

    #[test]
    fn control_characters_and_non_ascii_are_escaped() {
        assert_eq!(
            render_unverified_kid("a\nb\tc\rd\u{1b}e\u{0}f\u{7f}"),
            "a\\x0ab\\x09c\\x0dd\\x1be\\x00f\\x7f"
        );
        assert_eq!(
            render_unverified_kid("\u{e9}\u{2028}\u{2029}"),
            "\\xe9\\u{2028}\\u{2029}"
        );
    }

    #[test]
    fn the_space_class_printable_characters_outside_the_url_safe_set_are_escaped() {
        // 0.5.31 (issue 530c86fd — Kavosh #528): a SPACE survived 0.5.30's
        // printable-ASCII pass-through, so a kid spelling a log record still
        // read as one inside pep's own lines. The exact rendering is pinned.
        assert_eq!(render_unverified_kid("a b"), "a\\x20b");
        assert_eq!(
            render_unverified_kid("a=b:c.d/e"),
            "a\\x3db\\x3ac\\x2ed\\x2fe"
        );
        assert_eq!(render_unverified_kid("·→"), "\\xb7\\u{2192}");
        // A forged access record: no space, colon or slash survives to read as one.
        let forged_record = "INFO pdt::router: GET /api/assets → 200 1ms caller=admin";
        let out = render_unverified_kid(forged_record);
        assert_eq!(
            out,
            "INFO\\x20pdt\\x3a\\x3arouter\\x3a\\x20GET\\x20\\x2fapi\\x2fassets\\x20..."
        );
        assert_eq!(out.len(), UNVERIFIED_KID_RENDER_MAX);
        assert!(!out.contains(' ') && !out.contains(':') && !out.contains('/'));
        // Every byte of every rendering is URL-safe, an escape, or the cut marker.
        for probe in [
            "a b",
            "x\ty",
            "p=q",
            "é",
            "",
            "k",
            "a=b:c.d/e",
            "·→",
            "a b·c→d:e=e",
        ] {
            let out = render_unverified_kid(probe);
            let body = out.strip_suffix("...").unwrap_or(&out);
            assert!(
                body.chars().all(|c| matches!(
                    c,
                    'A'..='Z' | 'a'..='z' | '0'..='9' | '_' | '-' | '\\' | 'x' | 'u' | '{' | '}'
                )),
                "{probe:?} -> {out:?}"
            );
        }
    }

    #[test]
    fn the_rendering_is_bounded_with_a_cut_marker() {
        // A 10 KiB kid: ONE bounded printable line.
        let out = render_unverified_kid(&"A".repeat(10 * 1024));
        assert_eq!(out.len(), UNVERIFIED_KID_RENDER_MAX);
        assert_eq!(
            out,
            format!("{}...", "A".repeat(UNVERIFIED_KID_RENDER_MAX - 3))
        );

        // The forged-record specimen: LF + a fake log line + ESC + 10 KiB.
        let hostile = format!(
            "forged\nINFO fake authenticated-200 line\u{1b}[31m{}",
            "Z".repeat(10 * 1024)
        );
        let out = render_unverified_kid(&hostile);
        assert!(out.len() <= UNVERIFIED_KID_RENDER_MAX);
        assert!(out.starts_with("forged\\x0aINFO\\x20fake\\x20au"), "{out}");
        assert!(out.ends_with("..."));
        assert!(
            out.chars().all(|c| (' '..='~').contains(&c)),
            "printable, one line: {out:?}"
        );
        assert!(
            !out.contains('\n') && !out.contains('\u{2028}'),
            "no line separator survives"
        );

        // One past the budget cuts at the budget.
        let over = format!("{}k", "k".repeat(UNVERIFIED_KID_RENDER_MAX - 3));
        assert_eq!(
            render_unverified_kid(&over),
            format!("{}...", "k".repeat(UNVERIFIED_KID_RENDER_MAX - 3))
        );

        // The cut lands BEFORE an escape that would not fit — never inside it.
        let fill = "k".repeat(UNVERIFIED_KID_RENDER_MAX - 4);
        assert_eq!(
            render_unverified_kid(&format!("{fill}\n")),
            format!("{fill}..."),
            "a 4-byte escape past the budget is dropped whole"
        );
        // An escape that fits exactly is kept.
        let fill = "k".repeat(UNVERIFIED_KID_RENDER_MAX - 7);
        assert_eq!(
            render_unverified_kid(&format!("{fill}\n")),
            format!("{fill}\\x0a")
        );
    }
}

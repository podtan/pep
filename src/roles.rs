//! PDT-backed roles resolver — drop the groups-claim dependency.
//!
//! Task 4c57b9c5 (workstream ffe7f9cc, IdP decouple). Kanidm 1.11.0's
//! service-account claim projection is broken upstream (nghr 6c8efe55:
//! `groups`/`role` arrive null at emission despite matching scopes), so no
//! authorization decision may depend on a token `groups` claim anymore.
//! Roles are PDT *data*, keyed by the token's stable `sub` (spec of record
//! PDT 2fea489c; binding consumer contract on the beb8041d thread):
//!
//! - **One query, sub-keyed**: `GET {base}/api/roles/{sub}` returns both
//!   role families (workspace membership + user global role) in a single
//!   answer — TTL-cache-friendly.
//! - **Roles are OPAQUE STRINGS**: this resolver never inspects, validates,
//!   or enumerates role content. Vocabulary changes on the PDT side cannot
//!   break the crate.
//! - **Empty ≠ unreachable**: a known *or* unknown sub with zero roles
//!   answers `200` with least-privilege defaults (empty membership, no
//!   global role) — that is an authoritative "authorize nothing", NOT an
//!   error. Only transport failure / timeout / 5xx is
//!   [`PdtRolesError::Unreachable`] — the consumer MUST deny (fail closed)
//!   on that arm, never fail open.
//! - **TTL-honest**: the answer carries no time-of-check data; freshness
//!   is this crate's short-TTL cache (default 30s), keyed by `sub` so the
//!   whole answer caches atomically.
//! - **The effective authz mode rides the answer** (0.5.28, spec c8ad40e3):
//!   PDT ≥ v0.3.53 serves `authz_mode` (`idp|pdt|merge`, resolved per
//!   workspace); this crate parses it into [`AuthzMode`] and never assumes
//!   a mode the wire did not state. [`effective_groups`] is the pure
//!   reference merge semantics a consumer applies to the two sources.
//!
//! The input is the validated token's `sub` string alone. Nothing in this
//! module reads a `groups` claim — the contract is "a service-account token
//! with NO groups claim authorizes correctly from PDT roles alone"
//! (pinned by `tests/pdt_roles.rs`).
//!
//! ```no_run
//! # async fn demo() -> Result<(), pep::PepError> {
//! use pep::roles::{PdtRolesClient, PdtRolesError};
//!
//! let pdt = PdtRolesClient::new("http://pdt.internal:8080");
//!
//! // `sub` comes from the VALIDATED JWT (pep validated it against the
//! // configured issuer — pluggable IdP, not hard-wired to tanbal's).
//! # let sub = "8f0b…";
//! match pdt.resolve_roles(sub).await {
//!     Ok(roles) => {
//!         // Feed `roles` to your policy layer (Cedar attrs, role gates…).
//!         // Empty membership / no global role = least privilege: deny-all.
//!     }
//!     Err(e) if e.is_unreachable() => {
//!         // PDT down / timeout / 5xx → DENY. Never fail open.
//!     }
//!     Err(_) => {
//!         // Malformed sub (never validated) → DENY.
//!     }
//! }
//! # Ok(())
//! # }
//! ```

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use tracing;

// ---------------------------------------------------------------------------
// Answers (opaque strings throughout)
// ---------------------------------------------------------------------------

/// A workspace-membership row from PDT. `role` is an **opaque string** —
/// the resolver never inspects its content (rider point: opaque roles).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct WorkspaceMembership {
    pub workspace_id: String,
    pub role: String,
}

/// The full PDT roles answer for one `sub`: global role (if any) plus
/// workspace memberships. Least-privilege defaults (empty membership, no
/// global role) mean "authorize nothing" — that is data, not an error.
///
/// `authz_mode` is the EFFECTIVE authz mode PDT resolved for this answer
/// (0.5.28, spec c8ad40e3 §3 — served by PDT ≥ v0.3.53). `None` means the
/// wire carried none (an older PDT): this crate never assumes a mode — the
/// deployment default is PDT's config value (spec §2). An UNKNOWN value
/// fails the whole answer (fail closed — see [`PdtRolesClient`]).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct PdtRoles {
    pub sub: String,
    #[serde(default)]
    pub global_role: Option<String>,
    #[serde(default)]
    pub membership: Vec<WorkspaceMembership>,
    /// The effective [`AuthzMode`] this answer was resolved under, as PDT
    /// served it; `None` when the wire carried no mode.
    #[serde(default)]
    pub authz_mode: Option<AuthzMode>,
}

impl PdtRoles {
    /// Least-privilege empty answer: no global role, no memberships, no
    /// mode.
    ///
    /// Used when PDT authoritatively answers "this principal has no roles"
    /// (200 with defaults, or a 404 from a non-conforming PDT — journaled).
    pub fn least_privilege(sub: impl Into<String>) -> Self {
        Self {
            sub: sub.into(),
            global_role: None,
            membership: Vec::new(),
            authz_mode: None,
        }
    }

    /// True when the answer carries no authority at all (consumer will deny
    /// everything policy-gated). Diagnostics helper — never load-bearing.
    pub fn is_empty_authority(&self) -> bool {
        self.global_role.is_none() && self.membership.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Authz mode selector (0.5.28, spec c8ad40e3 §1) — the pure contract
// ---------------------------------------------------------------------------

/// Which identity source feeds authorization — a PERMANENT admin choice,
/// resolved PER WORKSPACE by PDT and served on the roles wire as
/// `authz_mode` (spec c8ad40e3 §2–3; PDT ≥ v0.3.53).
///
/// - [`AuthzMode::IdpOnly`] — the token's `groups` claim is the whole
///   authorization input.
/// - [`AuthzMode::PdtOnly`] — PDT-native memberships only. The token still
///   AUTHENTICATES (`sub`/`iss`/`exp`); it contributes NOTHING to authz.
/// - [`AuthzMode::Merge`] — both sources, unioned.
///
/// Pure data with NO default: the deployment default for an untagged
/// workspace is PDT's config value, never baked into this crate. The wire
/// form is exactly the three contract strings `"idp"` | `"pdt"` |
/// `"merge"`; any other string fails to parse, and a roles answer naming
/// an unknown mode fails CLOSED (the resolver's `Unreachable` arm).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AuthzMode {
    #[serde(rename = "idp")]
    IdpOnly,
    #[serde(rename = "pdt")]
    PdtOnly,
    #[serde(rename = "merge")]
    Merge,
}

impl AuthzMode {
    /// The roles-wire contract string: `"idp"` | `"pdt"` | `"merge"`.
    pub const fn as_str(self) -> &'static str {
        match self {
            AuthzMode::IdpOnly => "idp",
            AuthzMode::PdtOnly => "pdt",
            AuthzMode::Merge => "merge",
        }
    }

    /// Parse a roles-wire `authz_mode` string. `None` for anything but the
    /// three contract strings (never a guess, never a default).
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "idp" => Some(AuthzMode::IdpOnly),
            "pdt" => Some(AuthzMode::PdtOnly),
            "merge" => Some(AuthzMode::Merge),
            _ => None,
        }
    }
}

impl std::fmt::Display for AuthzMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The effective group set under `mode` — the reference merge semantics of
/// spec c8ad40e3 §1. Pure and total:
///
/// - [`AuthzMode::IdpOnly`] → `token_groups` only.
/// - [`AuthzMode::PdtOnly`] → `native_memberships` only; the token source
///   is never read, so a token group can NEVER reach the result — the
///   `idm_all_accounts@…` band and every other platform-wide group become
///   unmatchable by construction.
/// - [`AuthzMode::Merge`] → the union of both.
///
/// Every mode yields a DEDUPLICATED, SORTED set — deterministic entity
/// bytes whichever source feeds it. Duplicates inside one source collapse;
/// argument order never matters.
///
/// ```
/// use pep::roles::{AuthzMode, effective_groups};
///
/// let token = ["plt-agents@idp.tanbal.ir", "ws-a-admins@idp.tanbal.ir"];
/// let native = ["ws-a-admins", "ws-b"];
///
/// assert_eq!(
///     effective_groups(AuthzMode::IdpOnly, token, native),
///     ["plt-agents@idp.tanbal.ir", "ws-a-admins@idp.tanbal.ir"]
/// );
/// assert_eq!(effective_groups(AuthzMode::PdtOnly, token, native), ["ws-a-admins", "ws-b"]);
/// assert_eq!(
///     effective_groups(AuthzMode::Merge, token, native),
///     ["plt-agents@idp.tanbal.ir", "ws-a-admins", "ws-a-admins@idp.tanbal.ir", "ws-b"]
/// );
/// ```
pub fn effective_groups<I, J>(
    mode: AuthzMode,
    token_groups: I,
    native_memberships: J,
) -> Vec<String>
where
    I: IntoIterator,
    I::Item: AsRef<str>,
    J: IntoIterator,
    J::Item: AsRef<str>,
{
    let (take_token, take_native) = match mode {
        AuthzMode::IdpOnly => (true, false),
        AuthzMode::PdtOnly => (false, true),
        AuthzMode::Merge => (true, true),
    };
    let mut out: Vec<String> = Vec::new();
    if take_token {
        out.extend(token_groups.into_iter().map(|g| g.as_ref().to_string()));
    }
    if take_native {
        out.extend(
            native_memberships
                .into_iter()
                .map(|g| g.as_ref().to_string()),
        );
    }
    out.sort();
    out.dedup();
    out
}

// ---------------------------------------------------------------------------
// Errors — fail-closed by construction
// ---------------------------------------------------------------------------

/// Resolver failure. Every variant means **DENY**: consumers must treat any
/// `Err` as "no authorization data available" (fail closed), never as
/// "proceed without roles".
#[derive(Debug, Clone)]
pub enum PdtRolesError {
    /// PDT unreachable (transport failure, timeout, 5xx, or any non-200
    /// response). Retryable in principle — but the caller MUST deny while
    /// it lasts. This is the "unreachable" arm of the empty≠unreachable
    /// contract; it is deliberately NOT collapsed into an empty answer.
    Unreachable { detail: String },
    /// The `sub` is not a safe path segment (empty, or contains characters
    /// outside the stable-sub allowlist). The request was never sent.
    InvalidSub { detail: String },
}

impl PdtRolesError {
    /// True for the transport/unreachable arm (deny, may retry later).
    pub fn is_unreachable(&self) -> bool {
        matches!(self, PdtRolesError::Unreachable { .. })
    }
}

impl std::fmt::Display for PdtRolesError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PdtRolesError::Unreachable { detail } => write!(f, "PDT roles unreachable (fail closed): {detail}"),
            PdtRolesError::InvalidSub { detail } => write!(f, "invalid sub for PDT roles lookup: {detail}"),
        }
    }
}

impl std::error::Error for PdtRolesError {}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/// Default cache TTL. Short by contract ("short-TTL cache"); roles change
/// rarely but authority changes must propagate promptly. Callers tune via
/// [`PdtRolesClient::with_ttl`].
pub const DEFAULT_ROLES_TTL: Duration = Duration::from_secs(30);

/// Request timeout. A hung PDT is an unreachable PDT (deny), not a stalled
/// request path.
pub const DEFAULT_ROLES_TIMEOUT: Duration = Duration::from_secs(5);

/// Sub allowlist: PDT stable subs are UUIDs / agent service ids — plain
/// ASCII ids. Anything outside this set never reaches the wire (loud
/// `InvalidSub`, deny) rather than being URL-guessed.
fn sub_is_safe(sub: &str) -> bool {
    !sub.is_empty()
        && sub.len() <= 256
        && sub.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

#[derive(Clone)]
struct CachedRoles {
    roles: PdtRoles,
    fetched_at: Instant,
}

/// PDT roles resolver with a per-`sub` short-TTL cache.
///
/// Cloneable (shared cache + HTTP pool). One sub-keyed query returns both
/// role families; the whole answer caches atomically per the binding
/// contract.
#[derive(Clone)]
pub struct PdtRolesClient {
    base_url: String,
    http: reqwest::Client,
    ttl: Duration,
    cache: Arc<RwLock<HashMap<String, CachedRoles>>>,
}

impl std::fmt::Debug for PdtRolesClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PdtRolesClient")
            .field("base_url", &self.base_url)
            .field("ttl", &self.ttl)
            .finish_non_exhaustive()
    }
}

impl PdtRolesClient {
    /// Resolver for a PDT base URL, e.g. `"http://pdt.internal:8080"`.
    /// Query path: `GET {base}/api/roles/{sub}` (spec 2fea489c).
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            http: reqwest::Client::builder()
                .timeout(DEFAULT_ROLES_TIMEOUT)
                .build()
                .expect("reqwest client with default TLS backend"),
            ttl: DEFAULT_ROLES_TTL,
            cache: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Override the cache TTL (short-TTL cache contract; 30s default).
    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    /// Inject a pre-built `reqwest::Client` (shared connection pool).
    pub fn with_client(mut self, http: reqwest::Client) -> Self {
        self.http = http;
        self
    }

    /// Resolve PDT roles for a validated `sub` — both role families in one
    /// sub-keyed query, served from the TTL cache when fresh.
    ///
    /// - `Ok(roles)` with empty membership + no global role = least
    ///   privilege (authorize nothing). That is an authoritative empty,
    ///   NOT an error.
    /// - `Err(Unreachable)` = PDT down / timeout / 5xx / non-200 → DENY.
    /// - `Err(InvalidSub)` = sub failed the allowlist → DENY.
    pub async fn resolve_roles(&self, sub: &str) -> Result<PdtRoles, PdtRolesError> {
        if !sub_is_safe(sub) {
            return Err(PdtRolesError::InvalidSub {
                detail: format!(
                    "sub must be non-empty ASCII [A-Za-z0-9._-] (len ≤ 256); got len {}",
                    sub.len()
                ),
            });
        }

        // TTL cache: serve when fresh (whole answer cached atomically).
        {
            let cache = self.cache.read().await;
            if let Some(hit) = cache.get(sub) {
                if hit.fetched_at.elapsed() < self.ttl {
                    return Ok(hit.roles.clone());
                }
            }
        }

        let roles = self.fetch(sub).await?;

        // Store (single-writer per key is fine: last fetch wins within TTL).
        {
            let mut cache = self.cache.write().await;
            cache.insert(sub.to_string(), CachedRoles { roles: roles.clone(), fetched_at: Instant::now() });
        }
        Ok(roles)
    }

    /// Drop the cached answer for `sub` (e.g. after an explicit
    /// role-revocation signal). Next resolve does a full fetch.
    pub async fn invalidate(&self, sub: &str) {
        self.cache.write().await.remove(sub);
    }

    async fn fetch(&self, sub: &str) -> Result<PdtRoles, PdtRolesError> {
        let url = format!("{}/api/roles/{}", self.base_url, sub);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| PdtRolesError::Unreachable { detail: format!("transport: {e}") })?;

        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            // Non-conforming / older PDT answering 404 for a known-or-unknown
            // zero-role principal. Authoritative "no roles" shape → least
            // privilege (deny-by-empty), journaled so ops sees the contract
            // drift. NOT Unreachable: retrying cannot change this answer.
            tracing::warn!(
                sub,
                url = %url,
                "pdt_roles: 404 from PDT — treating as least-privilege empty (expected 200-with-defaults per spec 2fea489c)"
            );
            return Ok(PdtRoles::least_privilege(sub));
        }
        if !status.is_success() {
            return Err(PdtRolesError::Unreachable {
                detail: format!("PDT answered HTTP {}", status.as_u16()),
            });
        }

        let roles: PdtRoles = resp.json().await.map_err(|e| PdtRolesError::Unreachable {
            detail: format!("PDT 200 body did not parse as the roles contract: {e}"),
        })?;

        if roles.sub != sub {
            // Contract: the answer is keyed by the requested sub. A mismatch
            // is a misbehaving PDT — refuse to bind another principal's
            // authority (fail closed, loud).
            return Err(PdtRolesError::Unreachable {
                detail: format!(
                "PDT answer sub mismatch: requested {sub}, answer carries {}",
                roles.sub
                ),
            });
        }
        // The effective mode rides the answer (the roles wire contract); name
        // it on every FRESH fetch at debug (cache hits are silent).
        let mode_wire = roles.authz_mode.map(AuthzMode::as_str).unwrap_or("absent");
        tracing::debug!(sub, authz_mode = mode_wire, "pdt_roles: answer fetched");
        Ok(roles)
    }
}

// ---------------------------------------------------------------------------
// Unit tests (wire tests with a mock PDT live in tests/pdt_roles.rs)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn least_privilege_default_is_empty_authority() {
        let roles = PdtRoles::least_privilege("svc-1");
        assert_eq!(roles.sub, "svc-1");
        assert!(roles.global_role.is_none());
        assert!(roles.membership.is_empty());
        assert!(roles.is_empty_authority());
    }

    #[test]
    fn deserialization_applies_least_privilege_defaults() {
        // 200-with-defaults shape: no membership key, null global_role.
        let roles: PdtRoles = serde_json::from_str(r#"{"sub":"svc-1","global_role":null}"#)
            .expect("defaults must deserialize");
        assert!(roles.is_empty_authority());

        // Full shape parses with opaque strings untouched.
        let roles: PdtRoles = serde_json::from_str(
            r#"{"sub":"u1","global_role":"admin","membership":[{"workspace_id":"ws-a","role":"ws_admin"}]}"#,
        )
        .expect("full contract parses");
        assert_eq!(roles.global_role.as_deref(), Some("admin"));
        assert_eq!(roles.membership.len(), 1);
        assert_eq!(roles.membership[0].role, "ws_admin");
    }

    #[test]
    fn sub_allowlist_rejects_path_escape_and_empty() {
        assert!(sub_is_safe("8f0b6c1e-2d3a-4b5c-9e0f-1a2b3c4d5e6f"));
        assert!(sub_is_safe("agent.service_1"));
        assert!(!sub_is_safe(""));
        assert!(!sub_is_safe("../etc/passwd"));
        assert!(!sub_is_safe("a b"));
        assert!(!sub_is_safe("a/b"));
        assert!(!sub_is_safe("a%2Fb"));
    }

    #[test]
    fn error_classifiers() {
        let e = PdtRolesError::Unreachable { detail: "x".into() };
        assert!(e.is_unreachable());
        let e = PdtRolesError::InvalidSub { detail: "x".into() };
        assert!(!e.is_unreachable());
    }
}

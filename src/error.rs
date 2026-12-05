//! Error types for PEP operations

/// PEP-specific error type
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PepError {
    #[error("Configuration error: {0}")]
    Config(String),

    #[error("OIDC discovery error: {0}")]
    OidcDiscovery(String),

    #[error("JWKS fetch error: {0}")]
    JwksFetch(String),

    #[error("JWT validation error: {0}")]
    JwtValidation(String),

    #[error("Invalid request: {0}")]
    BadRequest(String),

    #[error("Authentication required")]
    AuthenticationRequired,

    #[error("Authorization failed: {0}")]
    AuthorizationFailed(String),

    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("Token refresh failed: {status} {detail}")]
    TokenRefreshFailed { status: u16, detail: String },

    /// The RFC 8693 token-exchange endpoint answered with a non-success
    /// status (0.5.27, F3 circuit breaker). The refresh grant already had a
    /// status-carrying variant; the exchange path folded the status into a
    /// string, which made "the IdP REJECTED the credential" (4xx — counts
    /// toward the breaker) indistinguishable from "the IdP is degraded"
    /// (5xx/transport — must never count). Carries the status + the
    /// redacted body class, same redaction contract as the refresh variant.
    #[error("Token exchange failed: {status} {detail}")]
    TokenExchangeFailed { status: u16, detail: String },

    /// The credential is DEAD (0.5.27, F3 circuit breaker): the IdP rejected
    /// it [`crate::token_provider::ServiceAccountTokenProvider::DEAD_CREDENTIAL_THRESHOLD`]
    /// consecutive refresh ROUNDS on the mint paths (revoked/deleted PAT,
    /// expired session — the SessionExpired / "grace window has passed"
    /// class). The count is per ROUND, not per request: one refresh round
    /// that pairs a rejected refresh with a rejected fallback exchange counts
    /// ONCE. The proactive refresher has STOPPED (never a 5-s loop forever —
    /// the 54-h / 75,630-rejection specimen, CPO ADD461 F3); every
    /// `get_token()` on this provider instance fails LOUD with this error
    /// WITHOUT another IdP round-trip. Terminal for this provider instance by
    /// design — absent a successful mint racing the trip, which is the
    /// counterexample and clears the mark: the credential bytes live in the
    /// provider config, so remediation is a re-mint + a new provider (process
    /// restart / loader rebuild), not a silent retry.
    #[error("credential dead (audience {audience}): the IdP rejected it {failures} consecutive times ({detail}) — the proactive refresher stopped; remint/rebind the credential and rebuild the provider")]
    CredentialDead {
        audience: String,
        failures: u32,
        detail: String,
    },

    #[error("Userinfo endpoint error: {0}")]
    Userinfo(String),

    /// Authorization-critical upstream failure: the token itself validated,
    /// but the claims needed for an authorization decision (groups/role via
    /// the userinfo endpoint) could NOT be obtained.
    ///
    /// This is deliberately distinguishable from "userinfo returned no
    /// groups": enforcement layers MUST fail closed on it — map `retryable`
    /// failures to a retryable 503-class degraded response, and non-retryable
    /// failures to deny. Silently proceeding with empty claims produced the
    /// lying-empty incident class (F1/F3/365be03f, October 2026).
    #[error("auth degraded (retryable={retryable}): {detail}")]
    AuthDegraded {
        detail: String,
        retryable: bool,
    },

    #[error("Internal error: {0}")]
    Internal(#[from] anyhow::Error),
}

impl PepError {
    /// True when this error means an authorization dependency failed and the
    /// request must not proceed with empty claims (fail-closed signal).
    pub fn is_auth_degraded(&self) -> bool {
        matches!(self, PepError::AuthDegraded { .. })
    }

    /// For auth-degraded failures: whether a retry may succeed (transient
    /// upstream problem → 503-class) or the failure is terminal for this
    /// token (e.g. userinfo rejected the token → deny).
    pub fn retryable(&self) -> bool {
        match self {
            PepError::AuthDegraded { retryable, .. } => *retryable,
            _ => false,
        }
    }

    /// True when this error is the IdP ANSWERING a mint path (refresh grant
    /// or RFC 8693 exchange) with a REJECTION of the presented credential —
    /// 400/401/403 from the token endpoint (0.5.27, F3 circuit breaker).
    /// This is credential evidence: the IdP saw the token and said gone.
    /// Deliberately NOT credential evidence: transport errors (the request
    /// never reached a handler) and 5xx (the IdP is degraded — the
    /// revocation-window class, fb82b866: wait it out, never kill a healthy
    /// credential for an IdP outage).
    pub fn is_credential_rejected(&self) -> bool {
        match self {
            PepError::TokenRefreshFailed { status, .. }
            | PepError::TokenExchangeFailed { status, .. } => {
                matches!(status, 400 | 401 | 403)
            }
            _ => false,
        }
    }
}

pub type Result<T> = std::result::Result<T, PepError>;

/// HTTP response for errors
#[cfg(feature = "oidc-resource-server")]
impl PepError {
    pub fn status_code(&self) -> http::StatusCode {
        use http::StatusCode;
        match self {
            PepError::BadRequest(_) => StatusCode::BAD_REQUEST,
            // 0.5.27 (F3): the RFC 8693 exchange path rendered 400 as
            // `BadRequest` through 0.5.25 — preserved byte-for-byte (the
            // publish word holds existing status-code mappings untouched);
            // the IdP's status rides the structured `status` field, not the
            // rendering. `CredentialDead` is NEW and falls to the default arm.
            PepError::TokenExchangeFailed { .. } => StatusCode::BAD_REQUEST,
            PepError::AuthenticationRequired => StatusCode::UNAUTHORIZED,
            PepError::AuthorizationFailed(_) => StatusCode::FORBIDDEN,
            PepError::JwtValidation(_) => StatusCode::UNAUTHORIZED,
            PepError::OidcDiscovery(_) | PepError::JwksFetch(_) | PepError::Userinfo(_) => StatusCode::BAD_GATEWAY,
            PepError::AuthDegraded { retryable, .. } => {
                if *retryable {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::UNAUTHORIZED
                }
            }
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}
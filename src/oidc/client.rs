//! OIDC client functionality for web applications

use std::{collections::HashMap, sync::Arc, time::{Duration, SystemTime}};
use reqwest::Client;
use serde::Deserialize;
use tokio::sync::RwLock;
use tracing;
use base64::Engine;

use crate::error::{PepError, Result};
use super::types::{OidcClientConfig, OidcDiscoveryDocument, DevConfig};

/// Redact an upstream token-endpoint error body before embedding it in a
/// [`PepError`] (issue b18adfd1 — kanidm 422 malformed-form class, CPO triage
/// 2026-11-02, pep leg). Upstream error bodies are NEVER embedded verbatim:
/// a real specimen echoed the caller's own credential-bearing form data back
/// in the body, and exchange errors land verbatim in service logs — the
/// echo-amplifier class. Diagnostic value is preserved: the HTTP status is
/// reported by the caller, and when the body parses as JSON the OAuth2
/// `error` code (RFC 6749 §5.2 — a short fixed-vocabulary token) is
/// surfaced. Free-text fields (`error_description`, unknown keys) and
/// non-JSON bodies are omitted entirely — they are exactly where a body
/// echo would live.
pub(crate) fn redact_error_body(status: u16, body: &str) -> String {
    match serde_json::from_str::<serde_json::Value>(body) {
        Ok(v) => match v.get("error").and_then(|e| e.as_str()) {
            Some(error_code) => {
                // The §5.2 vocabulary is short, but cap defensively at 64
                // chars (char-boundary safe) so a hostile IdP cannot smuggle
                // payload through the one field we do surface.
                let code: String = error_code.chars().take(64).collect();
                format!("status {status}: error={code}")
            }
            None => format!("status {status}: <JSON body omitted>"),
        },
        Err(_) => format!(
            "status {status}: <{}-byte non-JSON body omitted>",
            body.len()
        ),
    }
}

/// OIDC token response
#[derive(Debug, Deserialize)]
pub struct TokenResponse {
    /// Access token
    pub access_token: String,
    /// Token type (usually "Bearer")
    pub token_type: String,
    /// Token expiration in seconds
    pub expires_in: Option<u64>,
    /// Refresh token
    pub refresh_token: Option<String>,
    /// ID token
    pub id_token: Option<String>,
    /// Granted scope
    pub scope: Option<String>,
}

/// OIDC client for handling authentication flows
///
/// Every IdP round-trip this client makes — discovery, the
/// authorization-code exchange ([`Self::exchange_code_for_tokens`]),
/// refresh-token renewal ([`Self::refresh_access_token`]) and the RFC 8693
/// exchange ([`Self::exchange_token`]) — rides ONE `reqwest::Client` that
/// [`Self::new`] bounds by default (0.5.23): connect
/// [`DEFAULT_IDP_CONNECT_TIMEOUT`] + total [`DEFAULT_IDP_TIMEOUT`], the same
/// budgets as `ResourceServerClient`. Until 0.5.22 it was a bare
/// `Client::new()` with no timeout at all, so a slow or black-holed IdP hung
/// the caller indefinitely (trustee's per-request MCP web-login handlers and
/// the token-provider mint paths of trustee / fame / pdt — the same defect
/// class 0.5.22 closed on the resource-server client). A timeout surfaces as
/// the existing transport-error class of each call (`OidcDiscovery` for
/// discovery, `BadRequest` for the token-endpoint legs) — fail-closed, never
/// a hang. Hosts that need other budgets or a shared pool inject their own
/// client with [`Self::with_http_client`].
///
/// [`DEFAULT_IDP_CONNECT_TIMEOUT`]: crate::oidc::resource_server::DEFAULT_IDP_CONNECT_TIMEOUT
/// [`DEFAULT_IDP_TIMEOUT`]: crate::oidc::resource_server::DEFAULT_IDP_TIMEOUT
#[derive(Clone)]
pub struct OidcClient {
    /// HTTP client
    http_client: Client,
    /// Discovery document cache
    discovery_cache: Arc<RwLock<HashMap<String, (OidcDiscoveryDocument, SystemTime)>>>,
}

impl OidcClient {
    /// Create a new OIDC client.
    ///
    /// The IdP HTTP client is BOUNDED by default (0.5.23): connect
    /// [`DEFAULT_IDP_CONNECT_TIMEOUT`] + total [`DEFAULT_IDP_TIMEOUT`] on
    /// every discovery fetch and every token-endpoint request. See the type
    /// documentation; inject a host client with [`Self::with_http_client`]
    /// for other budgets or a shared pool.
    ///
    /// [`DEFAULT_IDP_CONNECT_TIMEOUT`]: crate::oidc::resource_server::DEFAULT_IDP_CONNECT_TIMEOUT
    /// [`DEFAULT_IDP_TIMEOUT`]: crate::oidc::resource_server::DEFAULT_IDP_TIMEOUT
    pub fn new() -> Self {
        Self {
            http_client: super::resource_server::default_http_client(),
            discovery_cache: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Inject a pre-built `reqwest::Client` for ALL IdP round-trips (0.5.23).
    ///
    /// The client is used VERBATIM for discovery and every token-endpoint
    /// request — a host shares its connection pool or sets its own budgets
    /// here. The default client is bounded (see [`Self::new`]); an injected
    /// client carries whatever timeouts it was built with, so build it with
    /// `connect_timeout`/`timeout` unless the unbounded 0.5.22 behavior is
    /// explicitly wanted. Mirrors `ResourceServerClient::with_http_client`
    /// and `PdtRolesClient::with_client`.
    pub fn with_http_client(mut self, client: Client) -> Self {
        self.http_client = client;
        self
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

    /// Build authorization URL for OIDC login
    pub async fn build_authorization_url(
        &self,
        config: &OidcClientConfig,
        state: &str,
        code_challenge: Option<&str>,
    ) -> Result<String> {
        let discovery = self.get_discovery_document(&config.issuer_url).await?;

        let auth_endpoint = discovery.authorization_endpoint
            .ok_or_else(|| PepError::BadRequest("No authorization endpoint in discovery document".to_string()))?;

        let mut url = format!(
            "{}?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}",
            auth_endpoint,
            urlencoding::encode(&config.client_id),
            urlencoding::encode(&config.redirect_uri),
            urlencoding::encode(&config.scope),
            urlencoding::encode(state)
        );

        // Add PKCE code challenge if provided
        if let Some(challenge) = code_challenge {
            url.push_str(&format!("&code_challenge={}&code_challenge_method={}",
                                urlencoding::encode(challenge),
                                urlencoding::encode(&config.code_challenge_method)));
        }

        Ok(url)
    }

    /// Exchange authorization code for tokens
    pub async fn exchange_code_for_tokens(
        &self,
        config: &OidcClientConfig,
        code: &str,
        code_verifier: Option<&str>,
    ) -> Result<TokenResponse> {
        let discovery = self.get_discovery_document(&config.issuer_url).await?;

        let token_endpoint = discovery.token_endpoint
            .ok_or_else(|| PepError::BadRequest("No token endpoint in discovery document".to_string()))?;

        let mut params = HashMap::new();
        params.insert("grant_type", "authorization_code".to_string());
        params.insert("client_id", config.client_id.clone());
        params.insert("code", code.to_string());
        params.insert("redirect_uri", config.redirect_uri.clone());

        if let Some(verifier) = code_verifier {
            params.insert("code_verifier", verifier.to_string());
        }

        let mut request = self.http_client
            .post(&token_endpoint)
            .header("Content-Type", "application/x-www-form-urlencoded");

        // Add basic auth if client secret is provided
        if let Some(secret) = &config.client_secret {
            use base64::engine::general_purpose::STANDARD;
            let credentials = STANDARD.encode(format!("{}:{}", config.client_id, secret));
            request = request.header("Authorization", format!("Basic {}", credentials));
        } else {
            // For public clients, include client_id in body
            params.insert("client_id", config.client_id.clone());
        }

        let response = request
            .form(&params)
            .send()
            .await
            .map_err(|e| PepError::BadRequest(format!("Token exchange failed: {}", e)))?;

        if !response.status().is_success() {
            let status = response.status().as_u16();
            let error_text = response.text().await.unwrap_or_default();
            return Err(PepError::BadRequest(format!(
                "Token exchange failed: {}",
                redact_error_body(status, &error_text)
            )));
        }

        let token_response: TokenResponse = response
            .json()
            .await
            .map_err(|e| PepError::BadRequest(format!("Failed to parse token response: {}", e)))?;

        Ok(token_response)
    }

    /// Generate PKCE code challenge
    pub fn generate_code_challenge(verifier: &str) -> String {
        use sha2::{Digest, Sha256};
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let mut hasher = Sha256::new();
        hasher.update(verifier.as_bytes());
        let hash = hasher.finalize();
        URL_SAFE_NO_PAD.encode(hash)
    }

    /// Generate random PKCE code verifier
    pub fn generate_code_verifier() -> String {
        use rand::{distributions::Alphanumeric, Rng};
        rand::thread_rng()
            .sample_iter(&Alphanumeric)
            .take(64)
            .map(char::from)
            .collect()
    }

    /// Generate random state parameter
    pub fn generate_state() -> String {
        use uuid::Uuid;
        Uuid::new_v4().to_string()
    }

    /// Exchange a refresh token for a new access token.
    ///
    /// Uses the OAuth2 refresh token grant (RFC 6749 §6).
    ///
    /// The provider may rotate the refresh token — always check the
    /// `refresh_token` field in the returned [`TokenResponse`] and update
    /// your storage if it differs from the one you sent.
    pub async fn refresh_access_token(
        &self,
        issuer_url: &str,
        client_id: &str,
        client_secret: Option<&str>,
        refresh_token: &str,
        scope: Option<&str>,
    ) -> Result<TokenResponse> {
        let discovery = self.get_discovery_document(issuer_url).await?;
        let endpoint = discovery.token_endpoint
            .ok_or_else(|| PepError::BadRequest("No token endpoint in discovery document".to_string()))?;

        let mut params = HashMap::new();
        params.insert("grant_type", "refresh_token".to_string());
        params.insert("refresh_token", refresh_token.to_string());
        params.insert("client_id", client_id.to_string());
        if let Some(scope) = scope {
            params.insert("scope", scope.to_string());
        }

        let mut req = self.http_client
            .post(&endpoint)
            .header("Content-Type", "application/x-www-form-urlencoded");

        if let Some(secret) = client_secret {
            use base64::engine::general_purpose::STANDARD;
            let creds = STANDARD.encode(format!("{}:{}", client_id, secret));
            req = req.header("Authorization", format!("Basic {}", creds));
        }

        let resp = req
            .form(&params)
            .send()
            .await
            .map_err(|e| PepError::BadRequest(format!("Token refresh request failed: {}", e)))?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(PepError::TokenRefreshFailed {
                status,
                detail: redact_error_body(status, &body),
            });
        }

        resp.json::<TokenResponse>()
            .await
            .map_err(|e| PepError::BadRequest(format!("Failed to parse token refresh response: {}", e)))
    }

    /// Exchange a token for a new token scoped to a different audience (RFC 8693).
    ///
    /// Sends a `urn:ietf:params:oauth:grant-type:token-exchange` request to the
    /// token endpoint, trading `subject_token` for an access token scoped to
    /// `audience`.  `client_id` / `client_secret` are used for client auth.
    pub async fn exchange_token(
        &self,
        issuer_url: &str,
        client_id: &str,
        client_secret: Option<&str>,
        subject_token: &str,
        audience: &str,
        scope: Option<&str>,
    ) -> Result<TokenResponse> {
        let discovery = self.get_discovery_document(issuer_url).await?;
        let endpoint = discovery.token_endpoint
            .ok_or_else(|| PepError::BadRequest("No token endpoint in discovery document".to_string()))?;

        let mut params = HashMap::new();
        params.insert("grant_type",      "urn:ietf:params:oauth:grant-type:token-exchange".to_string());
        params.insert("client_id",       client_id.to_string());
        params.insert("subject_token",   subject_token.to_string());
        params.insert("subject_token_type", "urn:ietf:params:oauth:token-type:access_token".to_string());
        params.insert("audience",        audience.to_string());
        if let Some(scope) = scope {
            params.insert("scope", scope.to_string());
        }

        let mut req = self.http_client
            .post(&endpoint)
            .header("Content-Type", "application/x-www-form-urlencoded");

        if let Some(secret) = client_secret {
            use base64::engine::general_purpose::STANDARD;
            let creds = STANDARD.encode(format!("{}:{}", client_id, secret));
            req = req.header("Authorization", format!("Basic {}", creds));
        }

        let resp = req
            .form(&params)
            .send()
            .await
            .map_err(|e| PepError::BadRequest(format!("Token exchange request failed: {}", e)))?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            // 0.5.27 (F3 circuit breaker): the exchange path now carries the
            // status STRUCTURED (the refresh grant always did). The old
            // string-folded BadRequest made a 4xx credential rejection
            // indistinguishable from a 5xx IdP degradation at the consumer —
            // the distinction the breaker's classifier needs.
            return Err(PepError::TokenExchangeFailed {
                status,
                detail: redact_error_body(status, &body),
            });
        }

        resp.json::<TokenResponse>()
            .await
            .map_err(|e| PepError::BadRequest(format!("Failed to parse token exchange response: {}", e)))
    }
}

impl Default for OidcClient {
    fn default() -> Self {
        Self::new()
    }
}

/// Development mode authentication helper
pub struct DevAuthHelper;

impl DevAuthHelper {
    /// Create mock session data for development
    pub fn create_dev_session(dev_config: &DevConfig) -> HashMap<String, String> {
        let mut session_data = HashMap::new();
        session_data.insert("sub".to_string(), "dev-user".to_string());
        session_data.insert("iss".to_string(), "dev".to_string());
        session_data.insert("aud".to_string(), "dev-client".to_string());

        if let Some(email) = &dev_config.local_dev_email {
            session_data.insert("email".to_string(), email.clone());
        }

        if let Some(name) = &dev_config.local_dev_name {
            session_data.insert("name".to_string(), name.clone());
            session_data.insert("preferred_username".to_string(), name.clone());
        }

        if let Some(username) = &dev_config.local_dev_username {
            session_data.insert("preferred_username".to_string(), username.clone());
        }

        session_data
    }
}
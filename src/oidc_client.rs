//! OIDC client functionality
//!
//! This module provides OIDC client functionality for web applications,
//! including authorization flows, token exchange, and PKCE support.

pub use crate::oidc::client::*;
pub use crate::oidc::types::{OidcClientConfig, DevConfig};
pub use crate::oidc::pkce_cookie::{PkceCookieManager, PkceSession};
/// The default IdP budgets `OidcClient::new()` is built with (0.5.23) — the
/// same constants `ResourceServerClient` uses; re-exported here so a host of
/// THIS client finds them where it looks.
pub use crate::oidc::resource_server::{DEFAULT_IDP_CONNECT_TIMEOUT, DEFAULT_IDP_TIMEOUT};
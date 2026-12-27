# PEP - Policy Enforcement Point

[![Crates.io](https://img.shields.io/crates/v/pep.svg)](https://crates.io/crates/pep)
[![Documentation](https://docs.rs/pep/badge.svg)](https://docs.rs/pep)
[![License](https://img.shields.io/crates/l/pep.svg)](LICENSE)

A Rust library providing OIDC (OpenID Connect) authentication and authorization functionality for both client-side web applications and resource server API protection.

## Features

- **`oidc-client`**: OIDC client functionality for web applications
  - Authorization code flow with PKCE
  - Token exchange
  - OIDC discovery document handling
  - State and nonce generation

- **`oidc-resource-server`**: JWT validation for API protection
  - JWT token validation with JWKS
  - Configurable validation options (skip issuer/audience validation)
  - Automatic key rotation handling
  - Caching for performance

- **`axum`** (optional): Axum web framework integration
  - `JwtClaimsExtractor` for easy claims extraction in handlers
  - `extract_bearer_token` utility for Authorization header parsing

- **Development Mode**: Built-in support for local development
  - `DevConfig.create_dev_claims()` for mock JWT claims

## Installation

Add this to your `Cargo.toml`:

```toml
[dependencies]
# Full OIDC support (client + resource server)
pep = { version = "0.5", features = ["oidc"] }

# Or enable specific features
pep = { version = "0.5", features = ["oidc-resource-server"] }

# With Axum integration (requires axum 0.8+)
pep = { version = "0.5", features = ["oidc-resource-server", "axum"] }

# With configuration file parsing support
pep = { version = "0.5", features = ["oidc", "config"] }

# With RFC 9728 Protected Resource Metadata
pep = { version = "0.5", features = ["rfc9728"] }

# Full-featured
pep = { version = "0.5", features = ["oidc", "axum", "config", "rfc9728"] }
```

## Versioning & Pin Support

**Pin `pep = "0.5"`.** The 0.5 line is patch-compatible: security fixes and
behavioral hardening ship as patch releases (0.5.x) and pinned consumers adopt
them with a plain `cargo update` — no code changes, no coordinated cutover.
Additive API surface has been ruled patch-class when it does not break existing
call sites (see CHANGELOG rulings for 0.5.8 through 0.5.32). `PepError` is
`#[non_exhaustive]`: never exhaustive-match on it. Breaking changes, if ever
needed, bump the minor line (0.6) — never inside 0.5.x.

This statement is the standing contract that retires the two-pep-skew class
(trustee 199c4801: divergent pep versions in one tree because pin guidance was
absent or stale). Keep this section current with every release ruling.

## Usage

### Resource Server (JWT Validation)

```rust
use pep::oidc_resource_server::ResourceServerClient;
use pep::JwtValidationOptions;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = ResourceServerClient::new();

    let validation_options = JwtValidationOptions {
        skip_issuer_validation: false,
        skip_audience_validation: false,
        expected_audience: None, // Uses client_id by default
    };

    // Validate JWT token
    let claims = client.validate_jwt_with_options(
        "jwt-token-here",
        "https://your-oidc-provider.com",
        "your-client-id",
        &validation_options,
    ).await?;

    println!("User ID: {}", claims.sub);
    println!("Email: {:?}", claims.email);

    Ok(())
}
```

#### Per-token issuer fallback (optional, 0.5.16)

For IdP cut-overs, allow the OLD issuer's tokens to keep validating against a
client configured for the NEW issuer. Default (no allowlist) = strict
single-issuer, unchanged:

```rust
let client = pep::oidc_resource_server::ResourceServerClient::new()
    .with_trusted_issuers(vec!["https://idp.tanbal.ir".to_string()]);
// TOML equivalent: [oidc] trusted_issuers = ["https://idp.tanbal.ir"]
//   applied via ResourceServerClient::new().with_trusted_issuers(cfg.trusted_issuers())
```

A token failing against the configured issuer is retried ONCE against its own
`iss` — only if allowlisted; full validation must succeed, else the original
error is returned (fail-closed).

#### IdP timeouts and warm-up (0.5.22)

The IdP client is bounded by default: connect 5 s + total 15 s on every
discovery / JWKS / userinfo fetch. Tune the budgets or share a pool with
`with_http_client` (your `reqwest::Client`, used verbatim), and keep IdP
latency off the first request with `warm`:

```rust
let client = ResourceServerClient::new()
    .with_http_client(host_client); // optional
client.warm(&issuer_url).await?;    // discovery + JWKS into the caches validate reads
```

#### The kid-miss lines are bounded (0.5.30) and render only URL-safe characters (0.5.31)

When a bearer's header `kid` is not in the fetched JWKS, pep logs the miss
(an INFO at the storm-guarded refresh, an INFO at the paced bypass, a WARN
after both) and returns `PepError::JwtValidation` whose text names the kid and
the fetched set's key count. That `kid` is the CALLER's string until a key is
found for it, so it is never rendered raw: one helper renders it as at most
64 bytes on one line, with ONLY `[A-Za-z0-9_-]` standing as itself (a real kid
renders unchanged; every other character — a space, `=`, `:`, a control
character — is escaped, so a kid can never spell a log record of its own; a
longer value is cut and ends in `...`). If your
service surfaces pep's error text in its own access records, that text is
bounded by construction — bound your own fields as well (issues 2bd087dc and
530c86fd).

### OIDC Client (Web Authentication Flow)

```rust
use pep::oidc_client::OidcClient;
use pep::OidcClientConfig;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = OidcClientConfig {
        issuer_url: "https://your-oidc-provider.com".to_string(),
        client_id: "your-client-id".to_string(),
        client_secret: Some("your-client-secret".to_string()),
        redirect_uri: "https://your-app.com/callback".to_string(),
        scope: "openid email profile".to_string(),
        code_challenge_method: "S256".to_string(),
    };

    let client = OidcClient::new();

    // Generate PKCE values
    let code_verifier = OidcClient::generate_code_verifier();
    let code_challenge = OidcClient::generate_code_challenge(&code_verifier);
    let state = OidcClient::generate_state();

    // Build authorization URL
    let auth_url = client.build_authorization_url(&config, &state, Some(&code_challenge)).await?;

    // Redirect user to auth_url...
    // After user returns with code:
    let token_response = client.exchange_code_for_tokens(
        &config, 
        "auth-code", 
        Some(&code_verifier)
    ).await?;

    println!("Access token: {}", token_response.access_token);

    Ok(())
}
```

#### IdP timeouts (0.5.23)

`OidcClient` is bounded by default with the SAME budgets as
`ResourceServerClient` — connect 5 s + total 15 s
(`pep::oidc_client::DEFAULT_IDP_CONNECT_TIMEOUT` / `DEFAULT_IDP_TIMEOUT`) — on
every discovery fetch and every token-endpoint request (code exchange, refresh,
RFC 8693 exchange). A timed-out call fails closed with its existing error class
instead of hanging. Tune the budgets or share a pool with `with_http_client`
(your `reqwest::Client`, used verbatim):

```rust
let client = OidcClient::new()
    .with_http_client(host_client); // optional
```

#### Multi-audience account provider (0.5.24, feature `token-provider`)

ONE exchanger per service account, one token cache per audience. Every
audience slot is an independent `ServiceAccountTokenProvider` on a shared
`OidcClient` (one pool, per-issuer discovery cache), so renewals ride the
`refresh_token` grant and a fresh RFC 8693 exchange runs only on a slot's
first mint or after its own refresh token is rejected:

```rust
let provider = AccountTokenProvider::with_client(oidc_client.clone(), AccountConfig {
    service_token,                          // the account's long-lived service token
    issuer_url,                            // THIS account's exchange issuer (Kanidm binds exchange to the origin)
    client_id,
    client_secret: None,                   // public client
    scope: Some("openid groups".into()),
});
let token = provider.get_token("pdt-api").await?; // audience-keyed — deliberately not `TokenProvider`
provider.invalidate("pdt-api").await;          // the 401-retry path: drops ONLY this audience's slot
provider.spawn_proactive_refresh("pdt-api");    // one refresher per audience; stop_proactive_refresh(audience)
```

Invalidating or renewing one audience never touches a sibling's cache, mint
gate, refresh token or refresher (client-side). Clones share the slot map —
one provider, one cache, per account.

#### The refresher circuit breaker (0.5.27, feature `token-provider`)

The proactive refresher is no longer a forever loop. A credential the IdP
keeps REJECTING (400/401/403 on the refresh grant or the fallback exchange —
a revoked/deleted service token, an expired session) is counted per refresh
round; at `ServiceAccountTokenProvider::DEAD_CREDENTIAL_THRESHOLD` (3)
consecutive rounds the credential is marked dead, the refresher stops, and
every `get_token()` fails loud with the NAMED `PepError::CredentialDead` —
no further IdP round-trips:

```rust
match provider.get_token().await {
    Err(PepError::CredentialDead { audience, failures, .. }) => {
        // The IdP rejected the credential on every mint attempt; the refresher stopped.
        // Remediation: re-mint/rebind the credential and REBUILD the provider —
        // invalidate() does not revive it; re-spawning the refresher is a no-op.
    }
    other => { /* ... */ }
}
if provider.is_dead() { /* fail your health check loud */ }
```

IdP weather (transport errors, 5xx, 429 — the revocation-window class) never
counts: it resets the counter, so a healthy credential cannot be killed by an
IdP outage. Any successful mint clears the mark. The 401 retry-once path
composes: `invalidate()` drops the cache, and the next `get_token()` on a dead
credential fails fast instead of re-hammering. Each audience slot of an
`AccountTokenProvider` carries its own breaker.

#### The authz mode selector (0.5.28, feature `token-provider`)

Which identity source feeds authorization is a per-workspace admin choice
that PDT resolves and serves on the roles wire (`authz_mode`: `idp` · `pdt` ·
`merge`; PDT ≥ v0.3.53). pep carries it as `AuthzMode` and provides the pure
merge semantics — `effective_groups`:

```rust
use pep::roles::{AuthzMode, effective_groups};

// `roles` = the PdtRoles answer (GET /api/roles/{sub}); it carries the effective
// mode PDT resolved for the workspace. `None` = an older PDT served no mode:
// apply YOUR deployment default — pep deliberately has none.
let mode: AuthzMode = roles.authz_mode.expect("a deployment default from your config");

let token_groups: Vec<String> = /* the validated token's `groups` claim, if any */;
let native: Vec<String> = roles.membership.iter().map(|m| m.workspace_id.clone()).collect();

let effective = effective_groups(mode, &token_groups, &native); // deduped + sorted
```

Under `PdtOnly` the token groups are never read — a token group cannot reach
the effective set by construction (`idm_all_accounts@…` and the other
platform-wide bands become unmatchable). Under `IdpOnly` the native set is
never read; under `Merge` both are unioned. Every result is deduplicated and
sorted, so entity bytes are deterministic whichever source feeds them. An
unknown `authz_mode` value on the wire fails the roles answer closed (deny).

#### The membership fragments (0.5.29, feature `cedar`)

pep is the fleet's shared policy library: shared concepts live here ONCE, in
their generic form — parameterized, zero internal names — and each service
composes them from pep + its own private policy file, pinning the pep version
(the CPO's policy-plane ruling, nghr `f4ad7e59`). The first fragment is the
**membership contract** (the workspace-share law, ADD556): membership on a
workspace carries View on that workspace's own contents.

```rust
use pep::cedar::fragments::{
    membership_permit, member_workspaces_expr, MEMBER_WORKSPACES_ATTR, MEMBER_WORKSPACES_KEY,
    WORKSPACE_ATTR, WORKSPACE_KEY,
};
use pep::cedar::{ResourceInfo, build_principal_entity_with};

// 1. Your schema — the attribute lines INSIDE your own entity blocks:
let schema = format!(
    "entity User = {{\n    role?: String,\n    {MEMBER_WORKSPACES_ATTR},\n}};\n\
     entity Asset = {{\n    visibility?: String,\n    {WORKSPACE_ATTR},\n}};\n\
     action View, Edit appliesTo {{ principal: [User], resource: [Asset] }};"
);
// 2. Your policy file — the permit, your View action id as the one parameter:
let permit = membership_permit("View")?; // pdt v0.3.58's text, byte-exact
// 3. Your entities — the seat set YOU resolve at read time (never from claims):
let mut extra = std::collections::HashMap::new();
extra.insert(MEMBER_WORKSPACES_KEY.to_string(), member_workspaces_expr(&seats));
let caller = build_principal_entity_with(&claims, extra)?;
let asset = ResourceInfo::new("Asset", id).with_attribute(WORKSPACE_KEY, workspace);
```

View-only; exact per-workspace match (a member of W sees W's children, never
across); inert when the resource is untagged, the caller has no seat set, or
the set is empty — fail closed. The action id is validated: a non-Cedar
identifier is refused, never rendered. Edit/Delete stay your own arms.

#### The session slot: one live OAuth2 session per (credential, audience) (0.5.32, feature `token-provider`)

Every `ServiceAccountTokenProvider` is now a VIEW on a process-wide slot keyed
by its whole credential tuple (issuer, client id, client secret, service
token — hashed, never rendered) plus the audience. Two providers built for the
SAME service account and audience — on two different `OidcClient`s, in two
layers of one process — share ONE cached session, ONE refresh token and ONE
proactive refresher; before 0.5.32 each provider renewed the same rotating
refresh token against the other (CPO RULING ADD597). The call sites are
unchanged: `new`/`with_client`, `get_token`, `invalidate`,
`spawn_proactive_refresh`, `stop_proactive_refresh` keep their signatures.

```rust
// Two doors on ONE (credential, audience) — ONE session, ONE refresher.
let dispatch = ServiceAccountTokenProvider::with_client(auth.oidc_client.clone(), cfg_dispatch);
let loader = ServiceAccountTokenProvider::new(cfg_loader); // its own OidcClient
dispatch.spawn_proactive_refresh();
loader.spawn_proactive_refresh(); // a NO-OP while the slot's refresher is live
assert_eq!(dispatch.slot_scope(), loader.slot_scope()); // the UNION of the views' scopes
assert!(dispatch.refresher_is_live());
```

What to know: (1) THE SCOPE CONTRACT — a view is never served a token narrower
than it asked for; when two views of one slot ask for different scopes the slot
mints the UNION (a view's scope is a floor, never a ceiling — CPO ADD598); a
wider view attaching forces ONE re-mint at the union; (2) the F3 breaker's dead
mark lives on the SLOT — every view sees it, and a dead slot is terminal for
the process (re-mint the credential: new bytes = a new slot); (3)
`stop_proactive_refresh()` stops the SLOT's refresher (every view); (4)
`invalidate()` drops the SLOT's cache (every view — a 401 on the shared access
token is a 401 for all). The new observability: `refresher_is_live()` and
`slot_scope()`.

### Axum Integration

When using the `axum` feature with Axum 0.8+:

```rust
use axum::{routing::get, Router};
use pep::axum::{JwtClaimsExtractor, extract_bearer_token};

async fn protected_handler(claims: JwtClaimsExtractor) -> String {
    format!("Hello, {}!", claims.sub)
}

let app = Router::new()
    .route("/protected", get(protected_handler));
```

### Development Mode

Create mock JWT claims for local development without a real OIDC provider:

```rust
use pep::DevConfig;

// Create dev config
let dev_config = DevConfig {
    local_dev_mode: true,
    local_dev_email: Some("dev@localhost".to_string()),
    local_dev_name: Some("Dev User".to_string()),
    local_dev_username: Some("devuser".to_string()),
};

// Generate mock claims
let claims = dev_config.create_dev_claims();

// Or use the convenience constructor
let dev = DevConfig::enabled();
let claims = dev.create_dev_claims();

assert_eq!(claims.iss, "dev");
assert_eq!(claims.email, Some("dev@localhost".to_string()));
```

## Feature Flags

| Feature | Description |
|---------|-------------|
| `oidc` | Enables both `oidc-client` and `oidc-resource-server` |
| `oidc-client` | OIDC client for web authentication flows |
| `oidc-resource-server` | JWT validation for API protection |
| `axum` | Axum 0.8+ integration (extractors, utilities) |
| `config` | TOML configuration file parsing support |
| `rfc9728` | RFC 9728 Protected Resource Metadata support |

## RFC 9728: Protected Resource Metadata

PEP supports [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728) for publishing OAuth 2.0 Protected Resource Metadata. This allows resource servers to advertise their authentication requirements at a well-known endpoint.

### Basic Usage

```rust
use pep::{PrmConfig, prm_route};
use axum::Router;

let prm_config = PrmConfig {
    resource: "https://api.example.com".to_string(),
    authorization_servers: vec!["https://idm.example.com".to_string()],
    scopes_supported: vec!["openid".to_string(), "profile".to_string()],
    bearer_methods_supported: vec!["header".to_string()],
    ..Default::default()
};

let app = Router::new()
    .route("/.well-known/oauth-protected-resource", prm_route())
    .with_state(prm_config);
```

### Configuration

Add to your `config.toml`:

```toml
[prm]
resource = "https://aether.tanbal.com"
authorization_servers = ["https://idm.tanbal.com"]
jwks_uri = "https://idm.tanbal.com/oauth2/openid/aether-api/public_key.jwk"
scopes_supported = ["openid", "profile", "email"]
bearer_methods_supported = ["header"]
resource_name = "Aether MCP Server"
resource_documentation = "https://aether.tanbal.com/docs"
```

### Example Response

When clients request `GET /.well-known/oauth-protected-resource`, they receive:

```json
{
  "resource": "https://aether.tanbal.com",
  "authorization_servers": ["https://idm.tanbal.com"],
  "jwks_uri": "https://idm.tanbal.com/oauth2/openid/aether-api/public_key.jwk",
  "scopes_supported": ["openid", "profile", "email"],
  "bearer_methods_supported": ["header"],
  "resource_name": "Aether MCP Server",
  "resource_documentation": "https://aether.tanbal.com/docs"
}
```

### MCP Client Auto-Discovery

MCP clients (like VS Code) can use PRM to automatically discover authentication requirements:

1. Client connects to `https://aether.tanbal.com/sse`
2. Client fetches `https://aether.tanbal.com/.well-known/oauth-protected-resource`
3. PRM tells client to use `https://idm.tanbal.com` as the authorization server
4. Client initiates OAuth flow with discovered configuration

This enables zero-configuration authentication for MCP clients.

## JWT Claims Structure

The `JwtClaims` struct provides access to standard OIDC claims:

```rust
pub struct JwtClaims {
    pub sub: String,                          // Subject (user ID)
    pub iss: String,                          // Issuer
    pub aud: Option<String>,                  // Audience
    pub exp: i64,                             // Expiration time
    pub iat: Option<i64>,                     // Issued at
    pub email: Option<String>,                // Email address
    pub name: Option<String>,                 // Full name
    pub preferred_username: Option<String>,   // Username
    pub extra: HashMap<String, Value>,        // Additional claims
}
```

## Error Handling

PEP uses a custom `PepError` type with HTTP status code support:

```rust
use pep::{PepError, Result};

fn handle_error(error: PepError) {
    let status = error.status_code(); // Returns http::StatusCode
    eprintln!("Error ({}): {}", status, error);
}
```

## Configuration

PEP can be configured using OIDC and Development settings. The `config` feature provides utilities for loading configuration from TOML files.

### Configuration File Format

Create a `config.toml` file:

```toml
# OIDC configuration for authentication and resource server protection
[oidc]
provider = "kanidm"
issuer_url = "https://idm.example.com"
client_id = "your-client-id"
client_secret = "your-client-secret"
redirect_url = "https://your-app.com/auth/callback"
code_challenge_method = "S256"
scope = "openid email profile offline_access"

# Local development configuration
[dev]
local_dev_mode = false  # Set to true to bypass real OIDC and use mock claims
local_dev_email = "developer@example.com"
local_dev_name = "Local Developer"
local_dev_username = "developer"
```

### Loading Configuration (requires `config` feature)

```rust
use pep::config::load_config;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Load configuration from file
    let config = load_config("config.toml")?;
    
    // Get OIDC configuration
    let oidc_config = config.oidc_config()?;
    
    // Convert to internal types for use with OIDC client
    let client_config = oidc_config.to_oidc_client_config();
    let resource_config = oidc_config.to_resource_server_config();
    
    // Use with OIDC client
    let client = pep::oidc_client::OidcClient::new();
    
    // Use with resource server
    let resource_client = pep::oidc_resource_server::ResourceServerClient::new();
    
    Ok(())
}
```

A sample configuration file is available at [config-sample.toml](config-sample.toml).

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.

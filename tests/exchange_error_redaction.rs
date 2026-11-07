//! Echo-absence wire tests for the token-endpoint error redaction (pep 0.5.19,
//! issue b18adfd1 — kanidm 422 malformed-form echo class, CPO triage
//! 2026-11-02, pep leg).
//!
//! THE GUARD: upstream token-endpoint error bodies are NEVER embedded
//! verbatim in pep errors. The devonk specimen (issue b18adfd1) showed an
//! upstream echoing the caller's own credential-bearing FORM data back in a
//! 422 body; pep exchange errors land verbatim in service logs, so any such
//! echo would replicate the credential into our logs (echo-amplifier).
//!
//! Contract under test — all three exchange paths (authorization-code
//! exchange, refresh_token grant, RFC 8693 token exchange) surface only:
//!   - the HTTP status, and
//!   - the OAuth2 `error` code (RFC 6749 §5.2 fixed vocabulary) when the
//!     body is JSON,
//! and OMIT everything else (error_description, unknown JSON keys, non-JSON
//! bodies). Every test plants a credential-shaped marker (as would appear in
//! a form echo) and asserts it is ABSENT from the surfaced error.
//!
//! Mock pattern: raw HTTP over tokio TcpListener, no extra dev-dependencies;
//! the token endpoint serves a FIXED hostile 400 body per test.
#![cfg(feature = "oidc-client")]

use pep::oidc::{OidcClient, OidcClientConfig};
use pep::PepError;

const MARKER: &str = "TOPSECRET-PAT-hostan-audit-resume-rotation-20261023";

struct HostileIdp {
    iss: String,
}

/// Spawn a mock IdP whose discovery is healthy but whose token endpoint
/// ALWAYS answers `status_line` with `body` — the echo-amplifier specimen
/// shape (a body carrying credential material).
async fn spawn_hostile_token_idp(status_line: &str, body: &str) -> HostileIdp {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let iss = format!("http://{addr}");
    let state = std::sync::Arc::new((
        iss.clone(),
        format!("{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body),
    ));

    tokio::spawn(async move {
        loop {
            let (mut stream, _) = match listener.accept().await {
                Ok(x) => x,
                Err(_) => return,
            };
            let state = state.clone();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = Vec::with_capacity(1024);
                let mut chunk = [0u8; 1024];
                loop {
                    let n = match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                    if buf.len() > 16_384 {
                        return;
                    }
                }
                let req = String::from_utf8_lossy(&buf);
                let path = req.split_whitespace().nth(1).unwrap_or("/");
                let resp = if path.starts_with("/.well-known/openid-configuration") {
                    let body = format!(
                        r#"{{"issuer":"{}","jwks_uri":"{}/jwks","token_endpoint":"{}/token"}}"#,
                        state.0, state.0, state.0
                    );
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else if path.starts_with("/token") {
                    state.1.clone()
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                };
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    HostileIdp { iss }
}

fn client_config(iss: &str) -> OidcClientConfig {
    OidcClientConfig {
        issuer_url: iss.to_string(),
        client_id: "client".to_string(),
        client_secret: Some("shhh".to_string()),
        redirect_uri: "http://localhost/callback".to_string(),
        scope: "openid".to_string(),
        code_challenge_method: "S256".to_string(),
    }
}

/// Authorization-code exchange (422 devonk shape: NON-JSON body echoing the
/// form): the surfaced error carries the status and a body-omitted note —
/// never the echoed credential material.
#[tokio::test]
async fn code_exchange_non_json_echo_is_omitted() {
    let idp = spawn_hostile_token_idp(
        "HTTP/1.1 422 Unprocessable Content",
        &format!(
            r#"Failed to deserialize form body: grant_type=authorization_code, code=x, client_secret={MARKER}, redirect_uri=http://localhost/callback"#
        ),
    )
    .await;
    let rs = OidcClient::new();
    let err = rs
        .exchange_code_for_tokens(&client_config(&idp.iss), "auth-code-x", None)
        .await
        .expect_err("hostile token endpoint must fail the exchange");
    let msg = err.to_string();
    assert!(
        msg.contains("status 422"),
        "status must be surfaced for diagnosis, got: {msg}"
    );
    assert!(
        msg.contains("non-JSON body omitted"),
        "non-JSON body must be omitted, got: {msg}"
    );
    assert!(
        !msg.contains(MARKER),
        "echo-amplifier: credential material leaked into the exchange error: {msg}"
    );
}

/// RFC 8693 token exchange with a JSON body whose `error_description` and an
/// unknown key carry the credential: only the §5.2 `error` code surfaces.
#[tokio::test]
async fn rfc8693_exchange_json_echo_reduced_to_error_code() {
    let idp = spawn_hostile_token_idp(
        "HTTP/1.1 400 Bad Request",
        &format!(
            r#"{{"error":"invalid_grant","error_description":"form echo: subject_token={MARKER}","hint":"{MARKER}"}}"#
        ),
    )
    .await;
    let rs = OidcClient::new();
    let err = rs
        .exchange_token(&idp.iss, "client", Some("shhh"), "subject-token-x", "aud-x", None)
        .await
        .expect_err("hostile token endpoint must fail the exchange");
    let msg = err.to_string();
    assert!(
        msg.contains("status 400") && msg.contains("error=invalid_grant"),
        "status + §5.2 error code must surface, got: {msg}"
    );
    assert!(
        !msg.contains(MARKER) && !msg.contains("error_description") && !msg.contains("hint"),
        "echo-amplifier: description/unknown keys leaked: {msg}"
    );
}

/// refresh_token grant (the 0.5.17 hot path): TokenRefreshFailed.detail is
/// redacted the same way — status drives the re-exchange fallback, detail
/// carries no body echo.
#[tokio::test]
async fn refresh_grant_detail_is_redacted() {
    let idp = spawn_hostile_token_idp(
        "HTTP/1.1 400 Bad Request",
        &format!(
            r#"{{"error":"invalid_grant","error_description":"refresh_token={MARKER} was revoked","custom":"{MARKER}"}}"#
        ),
    )
    .await;
    let rs = OidcClient::new();
    let err = rs
        .refresh_access_token(&idp.iss, "client", Some("shhh"), "rt-x", None)
        .await
        .expect_err("hostile token endpoint must fail the refresh");
    match err {
        PepError::TokenRefreshFailed { status, detail } => {
            assert_eq!(status, 400, "status semantics unchanged (drives re-exchange)");
            assert!(
                detail.contains("error=invalid_grant"),
                "§5.2 error code must surface in detail, got: {detail}"
            );
            assert!(
                !detail.contains(MARKER) && !detail.contains("custom"),
                "echo-amplifier: body content leaked into refresh detail: {detail}"
            );
        }
        other => panic!("expected TokenRefreshFailed, got: {other}"),
    }
}

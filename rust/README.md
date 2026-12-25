# Authdog MCP Rust SDK

Rust SDK for adding [Authdog](https://authdog.com) authentication to
[Model Context Protocol (MCP)](https://modelcontextprotocol.io) servers.

It provides a bearer-token verifier that checks an incoming access token, locally
against your Authdog issuer's keys or through Authdog's API, and returns the
resolved identity.

## Installation

The crate is not on crates.io yet. Install it from Git:

```toml
[dependencies]
authdog-mcp = { git = "https://github.com/authdog/mcp-sdk" }
```

TLS uses rustls, so no system OpenSSL is needed.

## Usage

The SDK is async and built on `tokio`.

```rust
use authdog_mcp::{AuthdogVerifier, VerifierConfig};
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let verifier = AuthdogVerifier::new(VerifierConfig {
        base_url: "https://api.authdog.com".to_string(),
        timeout: Duration::from_secs(10), // defaults to 10s via VerifierConfig::default()
        ..VerifierConfig::default()
    });

    match verifier.verify_token("incoming-access-token").await {
        Ok(auth) => {
            println!("subject: {}", auth.subject);
            println!("username: {}", auth.username);
            if let Some(email) = &auth.email {
                println!("email: {}", email);
            }
            if let Some(expires_at) = auth.expires_at {
                println!("expires at: {}", expires_at);
            }
        }
        Err(e) => {
            // 401 -> "Unauthorized ..."; other failures -> "HTTP error ..." / "Request failed ..."
            eprintln!("verification failed: {}", e);
        }
    }

    Ok(())
}
```

`VerifierConfig` implements `Default` (base URL `https://api.authdog.com`, 10s
timeout), so you can write:

```rust
let verifier = AuthdogVerifier::new(VerifierConfig::default());
```

## Wiring into an MCP server

The official Rust MCP SDK, [`rmcp`](https://github.com/modelcontextprotocol/rust-sdk),
serves streamable HTTP as a `tower::Service` and defines no bearer-token hook.
The adapter is therefore a small `tower::Layer`, `AuthdogLayer`, that verifies
the `Authorization: Bearer` token before `rmcp` sees the request and attaches an
`AuthIdentity` (token, subject, client id, scopes, expiry, username, email) to
the request extensions, where a tool handler reads it from
`http::request::Parts`. It is behind the `mcp-adapter` Cargo feature (off by
default; it pulls in `axum` and `tower` — your application brings its own
`rmcp`):
`authdog-mcp = { git = "https://github.com/authdog/mcp-sdk", features = ["mcp-adapter"] }`.

```rust
use authdog_mcp::mcp::AuthdogLayer;
use authdog_mcp::{AuthdogVerifier, VerifierConfig};
use rmcp::transport::streamable_http_server::{
    session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
};
use std::sync::Arc;

let verifier = Arc::new(AuthdogVerifier::new(VerifierConfig::default()));

// `MyServer` is your rmcp `ServerHandler`.
let mcp: StreamableHttpService<MyServer, LocalSessionManager> = StreamableHttpService::new(
    || Ok(MyServer),
    Default::default(),
    StreamableHttpServerConfig::default(),
);

let auth = AuthdogLayer::new(verifier)
    .required_scopes(["tools:call"])
    .resource_metadata_url("https://mcp.example.com/.well-known/oauth-protected-resource");

let app = axum::Router::new().nest_service("/mcp", mcp).layer(auth);
// In a tool handler: `Extension<http::request::Parts>`, then
// `parts.extensions.get::<authdog_mcp::mcp::AuthIdentity>()`.
```

Errors become HTTP answers before `rmcp` runs: a missing or malformed header is
401 `Bearer`; a rejected token is 401 `error="invalid_token"`; a missing
required scope is 403 `error="insufficient_scope"` with `scope`; an API error
(verification could not complete) is 503 with no challenge. `resource_metadata`
is added to the challenges when configured, and the token never appears in a
response. Construct the `AuthdogVerifier` once (it holds a pooled HTTP client)
and share it across requests.

## API Reference

### `VerifierConfig`

Build it with struct-update syntax (`..VerifierConfig::default()`); the struct
gained fields in this release.

| Field                | Type                      | Default                    | Description |
| -------------------- | ------------------------- | -------------------------- | ----------- |
| `base_url`           | `String`                  | `https://api.authdog.com`  | Base URL of the Authdog API. |
| `timeout`            | `Duration`                | 10 s                       | Per request. |
| `mode`               | `VerifierMode`            | `Auto`                     | `Userinfo`, `Jwt` or `Auto`. |
| `issuer`             | `Option<String>`          | none                       | Expected `iss`; enables local verification. |
| `audience`           | `Option<String>`          | none                       | Expected `aud`; unchecked when unset. |
| `jwks_uri`           | `Option<String>`          | discovered                 | Skips OIDC discovery when set. |
| `algorithms`         | `Vec<String>`             | RS256, ES256, EdDSA        | `none` and HMAC are never accepted, even if listed. |
| `clock_skew`         | `Duration`                | 60 s                       | Tolerance for `exp` and `nbf`. |
| `now`                | `Option<Clock>`           | system clock               | Injectable clock (also for caches and `expires_at`). |
| `max_retries`        | `u32`                     | 0                          | Retries for timeout, 502, 503, 504 only. |
| `retry_base_delay`   | `Duration`                | 100 ms                     | Doubles per attempt with jitter. |
| `jwks_cache_ttl`     | `Duration`                | 300 s                      | A failed refresh keeps cached keys (max 24 h). |
| `jwks_cooldown`      | `Duration`                | 30 s                       | Minimum gap between JWKS fetches caused by stale cache or unknown `kid`. |
| `userinfo_cache_ttl` | `Duration`                | zero (off)                 | Caches successes only, never past token expiry, at most 1000 entries. |
| `introspection`      | `Option<IntrospectionConfig>` | none                   | Opt-in RFC 7662 for opaque tokens (`endpoint`, `client_id`, `client_secret`). |

`AuthdogVerifier::new` panics on an invalid configuration; use
`AuthdogVerifier::try_new` to get an `InvalidArgumentError` instead (mode `Jwt`
without `issuer`, or no asymmetric algorithm).

Verification order: empty token is rejected; with `issuer` set, a JWT-shaped
token is verified locally (a failure is final, never retried against
userinfo); then introspection (opaque tokens); then userinfo.

### `AuthdogVerifier`

#### `fn new(config: VerifierConfig) -> Self`

Creates a verifier with a pooled HTTP client.

#### `async fn verify_token(&self, access_token: &str) -> Result<AuthInfo, AuthdogError>`

Verifies the token locally when `issuer` is set and it is a JWT, otherwise by
introspection (if configured) or `GET {base_url}/v1/userinfo`.

- The token is rejected -> `Err` of kind `Authentication`.
- Verification could not be completed -> `Err` of kind `Api`.
- Success -> the mapped `AuthInfo`.

### `AuthInfo`

```rust
pub struct AuthInfo {
    pub token: String,                          // the verified access token
    pub subject: String,                        // user.id
    pub username: String,                       // user.userName
    pub email: Option<String>,                  // first non-empty email
    pub scopes: Vec<String>,                    // `scope`/`scp` claim; empty on the userinfo path
    pub expires_at: Option<DateTime<Utc>>,      // token `exp`, or now + session.remainingSeconds
    pub user: Option<User>,                     // raw user object; None for JWT/introspection
    pub claims: Option<serde_json::Map<String, serde_json::Value>>, // JWT claims / introspection body
}
```

### Helpers

- `require_scopes(&granted, &required)` (also `AuthInfo::require_scopes`):
  returns an insufficient-scope error listing missing scopes in required order,
  deduplicated; exact, case-sensitive.
- `build_challenge(kind, &scopes, resource_metadata_url)` returns a `Challenge`
  (`status`, `header`) for `ChallengeKind::{MissingToken, InvalidToken,
  InsufficientScope}`; `"missing_token".parse::<ChallengeKind>()` etc. fail
  with `InvalidArgumentError` for unknown kinds.
- `challenge_for_error(&err, resource_metadata_url)` maps an `AuthdogError` to
  401 `invalid_token`, 403 `insufficient_scope`, or 503 with no challenge.
- `build_protected_resource_metadata(resource, &servers, &scopes, name)`
  builds the RFC 9728 document (serializes in contract key order).

## Error Handling

- `AuthenticationError` -- the token was rejected.
- `APIError` -- verification could not be completed.
- `AuthdogError` -- base error type; both of the above convert into it via
  `From`, and `verify_token` returns it. Call `kind()` (`ErrorKind::Authentication`
  or `ErrorKind::Api`) or `is_authentication()` to tell a rejected token from a
  transport or upstream failure.
- `InsufficientScopeError` -- the token lacks required scopes (HTTP 403). It
  converts into `AuthdogError` with `ErrorKind::InsufficientScope`; read
  `missing_scopes()` and `required_scopes()`.
- `InvalidArgumentError` -- a caller-supplied argument or configuration is invalid.

## Dependencies

- `reqwest` -- HTTP client
- `serde` / `serde_json` -- serialization/deserialization
- `jsonwebtoken` -- JWS signature verification (RS256/ES256/EdDSA); `sha2`, `base64` -- cache keys and encodings
- `tokio` -- async runtime
- `chrono` -- timestamps for `AuthInfo::expires_at`

## Development

```bash
# Build the project
cargo build

# Run tests
cargo test

# Format code
cargo fmt

# Lint code
cargo clippy
```

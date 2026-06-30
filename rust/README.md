# Authdog MCP Rust SDK

Rust SDK for adding [Authdog](https://authdog.com) authentication to
[Model Context Protocol (MCP)](https://modelcontextprotocol.io) servers.

It provides a bearer-token verifier that checks an incoming access token against
an Authdog userinfo endpoint and returns the resolved identity.

## Installation

Add this to your `Cargo.toml`:

```toml
[dependencies]
authdog-mcp = "0.1.0"
```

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

An MCP server that speaks HTTP receives the caller's bearer token in the
`Authorization` header. Verify it on each request and use the returned
`AuthInfo` to authorize the call:

```rust
use authdog_mcp::{AuthdogError, AuthInfo, AuthdogVerifier, VerifierConfig};

/// Pull the bearer token out of the `Authorization` header and verify it.
/// Call this at the start of your MCP request handler (or in middleware).
async fn authenticate(
    verifier: &AuthdogVerifier,
    authorization_header: Option<&str>,
) -> Result<AuthInfo, AuthdogError> {
    let token = authorization_header
        .and_then(|h| h.strip_prefix("Bearer "))
        .ok_or_else(|| AuthdogError::new("missing bearer token".to_string()))?;

    // On success, `auth.subject` / `auth.scopes` identify the caller; on a 401
    // the verifier returns an authentication error you can map to an MCP
    // "unauthorized" response.
    verifier.verify_token(token).await
}
```

Construct the `AuthdogVerifier` once (it holds a pooled HTTP client) and share
it across requests, e.g. behind `Arc`.

## API Reference

### `VerifierConfig`

| Field      | Type       | Description                                      |
| ---------- | ---------- | ------------------------------------------------ |
| `base_url` | `String`   | Base URL of the Authdog API.                     |
| `timeout`  | `Duration` | Request timeout (default: 10 seconds).           |

### `AuthdogVerifier`

#### `fn new(config: VerifierConfig) -> Self`

Creates a verifier with a pooled HTTP client.

#### `async fn verify_token(&self, access_token: &str) -> Result<AuthInfo, AuthdogError>`

Performs `GET {base_url}/v1/userinfo` with `Authorization: Bearer <access_token>`
and a `User-Agent: authdog-mcp-rust-sdk/0.1.0` header.

- HTTP 401 -> `Err` wrapping an `AuthenticationError`.
- Other non-2xx responses and transport failures -> `Err` wrapping an `APIError`.
- Success -> the mapped `AuthInfo`.

### `AuthInfo`

```rust
pub struct AuthInfo {
    pub token: String,                          // the verified access token
    pub subject: String,                        // user.id
    pub username: String,                       // user.userName
    pub email: Option<String>,                  // first user.emails[].value
    pub scopes: Vec<String>,                    // empty (not exposed by userinfo yet)
    pub expires_at: Option<DateTime<Utc>>,      // now + session.remainingSeconds
    pub user: User,                             // full raw user object
}
```

## Error Handling

- `AuthenticationError` -- authentication failed (HTTP 401).
- `APIError` -- the request failed for any other reason.
- `AuthdogError` -- base error type; both of the above convert into it via
  `From`, and `verify_token` returns it.

## Dependencies

- `reqwest` -- HTTP client
- `serde` / `serde_json` -- serialization/deserialization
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

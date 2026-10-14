# Authdog MCP Python SDK

Authdog bearer-token verifier for Model Context Protocol (MCP) servers.

It validates incoming MCP access tokens against an Authdog userinfo endpoint
and resolves them to a verified identity (`AuthInfo`).

## Installation

```bash
pip install authdog-mcp
```

## Usage

### Verifying a token

```python
from authdog_mcp import AuthdogVerifier, AuthenticationError, APIError

verifier = AuthdogVerifier(base_url="https://api.authdog.com")

try:
    info = verifier.verify_token("incoming-access-token")
    print(f"Subject:  {info.subject}")
    print(f"Username: {info.username}")
    print(f"Email:    {info.email}")
    print(f"Expires:  {info.expires_at}")
except AuthenticationError as e:
    print(f"Authentication failed: {e}")
except APIError as e:
    print(f"API error: {e}")
```

### Wiring into an MCP server

The [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk) lets a
server authenticate requests through a `TokenVerifier`. `AuthdogTokenVerifier`
adapts an `AuthdogVerifier` to that protocol, so the SDK's own bearer-auth
middleware answers the client correctly.

```python
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer

from authdog_mcp import AuthdogVerifier
from authdog_mcp.mcp import AuthdogTokenVerifier

RESOURCE = "https://mcp.example.com/mcp"

verifier = AuthdogVerifier(base_url="https://api.authdog.com")

server = MCPServer(
    "my-server",
    token_verifier=AuthdogTokenVerifier(verifier, resource=RESOURCE),
    auth=AuthSettings(
        issuer_url="https://api.authdog.com",
        resource_server_url=RESOURCE,
        required_scopes=["mcp:tools"],
        validate_token_resource=True,
    ),
)
```

The adapter needs the optional extra: `pip install "authdog-mcp[mcp]"` (Python
3.10+; the core package never imports `mcp`). Tested against `mcp` 2.3.0; on
`mcp` 1.x the server class is `FastMCP` (untested here).
Error mapping: a rejected token returns `None`, so the SDK answers 401 with
`WWW-Authenticate: Bearer error="invalid_token"` (and `resource_metadata`); a
missing or malformed `Authorization` header is also 401; 403
`insufficient_scope` comes from the SDK itself via `required_scopes`; an
`APIError` (verification could not be completed) is raised and surfaces as 500,
never 401. The MCP SDK has no 503 and no token appears in any error. The
blocking verifier runs in a worker thread, off the event loop.

## API Reference

### AuthdogVerifier

#### `__init__(base_url: str, timeout: float = 10.0)`

- `base_url`: The base URL of the Authdog API
- `timeout`: Request timeout in seconds (default: `10.0`)

#### `verify_token(access_token: str) -> AuthInfo`

Performs `GET {base_url}/v1/userinfo` with an
`Authorization: Bearer <access_token>` header.

- Returns an `AuthInfo` on success.
- Raises `AuthenticationError` on HTTP 401 (invalid or expired token).
- Raises `APIError` on any other non-2xx response or transport error.

#### Keyword options

All optional, keyword-only. Defaults follow the shared configuration contract.

| Option                    | Default                   | Meaning                                                                 |
| ------------------------- | ------------------------- | ----------------------------------------------------------------------- |
| `mode`                    | `"auto"`                  | `"userinfo"`, `"jwt"` or `"auto"`                                       |
| `issuer`                  | `None`                    | Expected `iss`; enables local JWT verification                          |
| `audience`                | `None`                    | Expected `aud`; not checked when unset                                  |
| `jwks_uri`                | discovered                | Skips OIDC discovery when set                                           |
| `algorithms`              | RS256, ES256, EdDSA       | `none` and HMAC are never accepted, even if listed                      |
| `clock_skew_seconds`      | `60`                      | Tolerance for `exp` and `nbf`                                           |
| `now`                     | system clock              | Injectable clock returning an aware `datetime`                          |
| `max_retries`             | `0`                       | Retries for timeouts, 502, 503, 504 (never 401)                         |
| `retry_base_delay_ms`     | `100`                     | Backoff base, doubled per attempt with jitter                           |
| `jwks_cache_seconds`      | `300`                     | JWKS refresh age; a failed refresh keeps cached keys (max 24 h)         |
| `jwks_cooldown_seconds`   | `30`                      | Minimum gap between JWKS refreshes                                      |
| `userinfo_cache_seconds`  | `0` (off)                 | Caches userinfo successes only, keyed by SHA-256 of the token           |
| `introspection`           | `None`                    | `IntrospectionConfig(client_id, client_secret, endpoint=None)` (RFC 7662) |

`mode="jwt"` without `issuer`, or an `algorithms` list with no asymmetric
algorithm, raises `ValueError` at construction. Order: local JWT verification
(a JWT-shaped token that fails is never retried against userinfo), then
introspection for opaque tokens, then userinfo.

### Helpers

- `require_scopes(granted, required)`: raises `InsufficientScopeError`
  (`missing_scopes`, `required_scopes`) unless every required scope is granted.
  `granted` is an `AuthInfo` or an iterable of scopes.
- `build_challenge(kind, scopes=None, resource_metadata_url=None)`: returns
  `Challenge(status, header)` for `missing_token`, `invalid_token` or
  `insufficient_scope`; `ValueError` for an unknown kind.
- `challenge_for_error(error, resource_metadata_url=None)`: maps
  `AuthenticationError` to 401, `InsufficientScopeError` to 403 and `APIError`
  to 503 (no header); `None` for other errors.
- `build_protected_resource_metadata(resource, authorization_servers=None,
  scopes_supported=None, resource_name=None)`: RFC 9728 document as a `dict`.

### AuthInfo

| Field         | Type                  | Description                                         |
| ------------- | --------------------- | --------------------------------------------------- |
| `token`       | `str`                 | The verified access token                           |
| `subject`     | `str`                 | Stable user id (`user.id`)                          |
| `username`    | `str`                 | User name (`user.userName`)                         |
| `email`       | `Optional[str]`       | First email value, if any                           |
| `scopes`      | `List[str]`           | Token scopes (`scope`/`scp` claim; empty for userinfo) |
| `expires_at`  | `Optional[datetime]`  | UTC expiry from `session.remainingSeconds`, or None |
| `user`        | `Optional[dict]`      | Raw userinfo `user` object; `None` for JWT/introspection |
| `claims`      | `Optional[dict]`      | Token claims (JWT or introspection); `None` for userinfo |

## Exceptions

- `AuthdogError`: Base exception for all Authdog MCP SDK errors
- `AuthenticationError`: Raised when authentication fails (401 responses)
- `APIError`: Raised when API requests fail
- `InsufficientScopeError`: Raised by `require_scopes` (HTTP 403); has `missing_scopes` and `required_scopes`

## Development

```bash
# Install development dependencies
pip install -e ".[dev]"

# Run tests
pytest

# Format code
black authdog_mcp/
isort authdog_mcp/

# Type checking
mypy authdog_mcp/
```

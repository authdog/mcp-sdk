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
server authenticate requests through a `TokenVerifier`. `AuthdogVerifier`
plugs straight into that concept: `verify_token` returns the verified identity,
which you adapt to the MCP SDK's expected access-token shape.

```python
from mcp.server.auth.provider import AccessToken, TokenVerifier
from authdog_mcp import AuthdogVerifier, AuthdogError

authdog = AuthdogVerifier(base_url="https://api.authdog.com")


class AuthdogTokenVerifier(TokenVerifier):
    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            info = authdog.verify_token(token)
        except AuthdogError:
            return None  # invalid token or upstream failure -> unauthenticated

        return AccessToken(
            token=info.token,
            client_id=info.subject,
            scopes=info.scopes,
            expires_at=(
                int(info.expires_at.timestamp()) if info.expires_at else None
            ),
        )


# Pass the verifier to your FastMCP / MCP server's auth configuration.
```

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

### AuthInfo

| Field         | Type                  | Description                                         |
| ------------- | --------------------- | --------------------------------------------------- |
| `token`       | `str`                 | The verified access token                           |
| `subject`     | `str`                 | Stable user id (`user.id`)                          |
| `username`    | `str`                 | User name (`user.userName`)                         |
| `email`       | `Optional[str]`       | First email value, if any                           |
| `scopes`      | `List[str]`           | Token scopes (currently empty — userinfo has none)  |
| `expires_at`  | `Optional[datetime]`  | UTC expiry from `session.remainingSeconds`, or None |
| `user`        | `dict`                | The raw user object from the userinfo response      |

## Exceptions

- `AuthdogError`: Base exception for all Authdog MCP SDK errors
- `AuthenticationError`: Raised when authentication fails (401 responses)
- `APIError`: Raised when API requests fail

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

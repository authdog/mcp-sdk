# Authdog MCP Go SDK

Go SDK for adding [Authdog](https://authdog.com) authentication to [Model Context Protocol](https://modelcontextprotocol.io) servers.

It verifies the bearer access token presented by an MCP client, resolves the authenticated user, and returns a structured `AuthInfo` (subject, username, email, scopes, expiry) that your server attaches to the request context to authorize tool and resource calls.

## Installation

```bash
go get github.com/authdog/mcp-sdk/go
```

No version is tagged yet, so this resolves to the latest commit on `main`. The
`mcpadapter` module requires the first tagged release; until then, use it from a
clone with `replace` directives, as [`examples/go`](../examples/go/go.mod) does.

## Usage

### Verifying a token

```go
package main

import (
    "context"
    "fmt"
    "log"
    "time"

    authdogmcp "github.com/authdog/mcp-sdk/go"
)

func main() {
    verifier := authdogmcp.NewVerifier(authdogmcp.VerifierConfig{
        BaseURL: "https://api.authdog.com",
        Timeout: 10 * time.Second, // optional, defaults to 10 seconds
    })

    ctx := context.Background()
    info, err := verifier.VerifyToken(ctx, "the-bearer-access-token")
    if err != nil {
        if authdogmcp.IsAuthenticationError(err) {
            log.Printf("token rejected: %v", err)
        } else if authdogmcp.IsAPIError(err) {
            log.Printf("verification failed: %v", err)
        } else {
            log.Printf("unexpected error: %v", err)
        }
        return
    }

    fmt.Printf("subject:  %s\n", info.Subject)
    fmt.Printf("username: %s\n", info.Username)
    fmt.Printf("email:    %s\n", info.Email)
    if info.ExpiresAt != nil {
        fmt.Printf("expires:  %s\n", info.ExpiresAt.Format(time.RFC3339))
    }
}
```

### Wiring the Verifier into an MCP server's auth middleware

The official MCP Go SDK (`github.com/modelcontextprotocol/go-sdk`, tested with
v1.8.0) authenticates Streamable HTTP requests with `auth.RequireBearerToken`.
The `mcpadapter` package adapts a `*authdogmcp.Verifier` to that hook, so a
rejected token answers 401 with a `WWW-Authenticate` challenge, and tool
handlers read the verified identity from `req.Extra.TokenInfo`.

```go
package main

import (
    "context"
    "net/http"

    authdogmcp "github.com/authdog/mcp-sdk/go"
    "github.com/authdog/mcp-sdk/go/mcpadapter"
    "github.com/modelcontextprotocol/go-sdk/mcp"
)

type whoamiOut struct {
    User  string `json:"user"`
    Email string `json:"email"`
}

func main() {
    verifier := authdogmcp.NewVerifier(authdogmcp.VerifierConfig{
        BaseURL: "https://api.authdog.com",
    })

    server := mcp.NewServer(&mcp.Implementation{Name: "my-server", Version: "1.0.0"}, nil)
    mcp.AddTool(server, &mcp.Tool{Name: "whoami"},
        func(ctx context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, whoamiOut, error) {
            info := req.Extra.TokenInfo // set by the adapter
            email, _ := info.Extra["email"].(string)
            return nil, whoamiOut{User: info.UserID, Email: email}, nil
        })

    mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil)

    protected := mcpadapter.RequireBearerToken(verifier, mcpadapter.Options{
        ResourceMetadataURL:    "https://mcp.example.com/.well-known/oauth-protected-resource",
        Resource:               "https://mcp.example.com/mcp",
        Scopes:                 []string{"mcp:tools"}, // enforced by the SDK: 403 when missing
        AllowMissingExpiration: true,                  // userinfo tokens may carry no expiry
    })(mcpHandler)

    http.Handle("/mcp", protected)
    _ = http.ListenAndServe(":8080", nil)
}
```

`mcpadapter` is a separate Go module (`github.com/authdog/mcp-sdk/go/mcpadapter`)
because the official SDK requires Go 1.25 and several extra dependencies; the
core module stays on Go 1.21 with only `golang-jwt`. Import the adapter only if
you use the official SDK.

Error mapping (the SDK middleware turns the adapter's errors into HTTP):

| Verifier outcome | HTTP answer |
| --- | --- |
| `AuthInfo` | request proceeds; `TokenInfo` has `UserID`, `Scopes`, `Expiration` and `Extra` (`subject`, `client_id`, `username`, `email`, `resource`, `token`) |
| `*AuthenticationError` | 401 (wraps `auth.ErrInvalidToken`), `WWW-Authenticate: Bearer resource_metadata="..."` |
| missing or malformed `Authorization` header | 401 with the same challenge |
| scopes in `Options.Scopes` not granted | 403, challenge carries `scope="..."` |
| `*APIError` or other error | 500 (`ErrVerificationUnavailable`; the SDK has no 503), no challenge |

The SDK writes its own challenge: it has no `error="invalid_token"` or
`error="insufficient_scope"` parameter and no insufficient-scope error type, so
an `*InsufficientScopeError` returned by the verifier surfaces as 500; use
`Options.Scopes` for 403. The SDK has no expected-resource check, so `Resource`
is only reported in `TokenInfo.Extra["resource"]` (set `Audience` on the
verifier to enforce `aud`). Without `AllowMissingExpiration` the SDK answers 401
for tokens with no expiry. Error messages never contain the token.

## API Reference

### `NewVerifier(cfg VerifierConfig) *Verifier`

Creates a new verifier.

**Config Options:**
- `BaseURL` (string): Base URL of the Authdog API (e.g. `https://api.authdog.com`). Required.
- `Timeout` (time.Duration): Per-request timeout. Defaults to 10 seconds when zero.

### `(*Verifier) VerifyToken(ctx context.Context, accessToken string) (*AuthInfo, error)`

Verifies a bearer access token: locally when `Issuer` is set and the token is a
JWT, otherwise by introspection (if configured) or `GET {BaseURL}/v1/userinfo`.
On success it returns the resolved `*AuthInfo`.

- The token is rejected → returns `*AuthenticationError`.
- Verification could not be completed → returns `*APIError`.

### `AuthInfo`

```go
type AuthInfo struct {
    Token     string     // the verified bearer token
    Subject   string     // User.ID
    Username  string     // User.UserName
    Email     string     // first User.Emails value, or ""
    Scopes    []string   // from the scope/scp claim (JWT, introspection); empty for userinfo
    ExpiresAt *time.Time // exp claim, or now + Session.RemainingSeconds, or nil if absent
    User      User       // full user record from userinfo; zero value for JWT/introspection
    Claims    map[string]any // verified JWT claims or introspection response; nil for userinfo
}
```

### Verification modes and options

`New(cfg) (*Verifier, error)` is like `NewVerifier` but returns an error for an
invalid configuration (`NewVerifier` panics). The additional `VerifierConfig`
fields, all optional:

| Field | Default | Meaning |
| --- | --- | --- |
| `Mode` | `ModeAuto` | `ModeUserinfo`, `ModeJWT`, or `ModeAuto` |
| `Issuer` | none | Expected `iss`; enables local verification. Required for `ModeJWT` |
| `Audience` | none | Expected `aud`; not checked when empty |
| `JWKSURI` | discovered | Skips `{Issuer}/.well-known/openid-configuration` discovery |
| `Algorithms` | RS256, ES256, EdDSA | `none` and HMAC are never accepted, even if listed |
| `ClockSkew` | 60 s | Tolerance for `exp` and `nbf` (negative means none) |
| `Now` | `time.Now` | Injectable clock, also used for caches and `ExpiresAt` |
| `MaxRetries` | 0 | Retries for timeouts, 502, 503, 504 (never 401 or other statuses) |
| `RetryBaseDelay` | 100 ms | Doubles per attempt with jitter |
| `JWKSCacheTTL` | 300 s | A failed refresh keeps the cached keys (at most 24 h) |
| `JWKSCooldown` | 30 s | Minimum gap between JWKS fetches caused by a stale cache or unknown `kid` |
| `UserinfoCacheTTL` | 0 (off) | Caches successes only, keyed by SHA-256 of the token, never past its expiry, 1000 entries max |
| `Introspection` | none | `&IntrospectionConfig{Endpoint, ClientID, ClientSecret}`; opt-in RFC 7662 for opaque tokens (endpoint defaults to `{Issuer}/introspect`) |

Verification order: empty token (rejected, no request); with an `Issuer` set,
a JWT-shaped token is verified locally against the issuer's JWKS and a failure
is final (it is never retried against userinfo); then introspection of opaque
tokens, when configured; then the userinfo endpoint.

```go
verifier, err := authdogmcp.New(authdogmcp.VerifierConfig{
    BaseURL:  "https://api.authdog.com",
    Issuer:   "https://auth.example.com/oidc/env1",
    Audience: "https://mcp.example.com",
})
```

### Scope checks and challenges

```go
if err := authdogmcp.RequireScopes(info.Scopes, []string{"read", "write"}); err != nil {
    var se *authdogmcp.InsufficientScopeError
    if errors.As(err, &se) {
        _ = se.MissingScopes // in required order, deduplicated
    }
}

// Maps a verification error to a status and WWW-Authenticate value:
// authentication error -> 401 invalid_token, insufficient scope -> 403,
// API error -> 503 with no challenge.
c, ok := authdogmcp.ChallengeForError(err, "https://mcp.example.com/.well-known/oauth-protected-resource")

c, err := authdogmcp.BuildChallenge(authdogmcp.ChallengeInsufficientScope, []string{"read"}, "")

// RFC 9728 document; JSON key order follows the contract.
doc, err := authdogmcp.BuildProtectedResourceMetadata(
    "https://mcp.example.com", []string{"https://auth.example.com/oidc/env1"}, []string{"read"}, "Example MCP")
```

## Error Handling

The SDK provides structured error handling:

- `AuthenticationError`: the token was rejected.
- `APIError`: verification could not be completed.
- `InsufficientScopeError`: returned by `RequireScopes`; carries `MissingScopes` and `RequiredScopes` (maps to HTTP 403).
- `AuthdogError`: base error type for the SDK.

All checks work through wrapped errors (`errors.As`). No error message contains the bearer token.

```go
if authdogmcp.IsAuthenticationError(err) {
    // handle invalid/expired token
} else if authdogmcp.IsAPIError(err) {
    // handle backend/transport error
} else if authdogmcp.IsAuthdogError(err) {
    // handle general SDK error
}
```

## Development

```bash
# Run tests
go test ./...

# Build
go build ./...

# Format code
go fmt ./...

# Lint code
golangci-lint run
```

## Dependencies

The only external dependency is [`github.com/golang-jwt/jwt/v5`](https://github.com/golang-jwt/jwt), used for JWS signature and claim validation; JWKS parsing and everything else use the Go standard library.

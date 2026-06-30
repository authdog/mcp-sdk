# Authdog MCP Go SDK

Go SDK for adding [Authdog](https://authdog.com) authentication to [Model Context Protocol](https://modelcontextprotocol.io) servers.

It verifies the bearer access token presented by an MCP client, resolves the authenticated user, and returns a structured `AuthInfo` (subject, username, email, scopes, expiry) that your server attaches to the request context to authorize tool and resource calls.

## Installation

```bash
go get github.com/authdog/mcp-sdk/go
```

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

MCP servers that speak Streamable HTTP receive the access token in the
`Authorization: Bearer ...` header. Verify it once in middleware and put the
resulting `*AuthInfo` on the request context so your tool and resource handlers
can authorize against the verified identity.

```go
package main

import (
    "context"
    "net/http"
    "strings"

    authdogmcp "github.com/authdog/mcp-sdk/go"
)

type ctxKey struct{}

// AuthInfoFromContext returns the verified identity attached by the middleware.
func AuthInfoFromContext(ctx context.Context) (*authdogmcp.AuthInfo, bool) {
    info, ok := ctx.Value(ctxKey{}).(*authdogmcp.AuthInfo)
    return info, ok
}

// RequireAuth verifies the bearer token on each request and attaches the
// resolved AuthInfo to the context before invoking the MCP handler.
func RequireAuth(verifier *authdogmcp.Verifier, next http.Handler) http.Handler {
    return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
        if token == "" {
            w.Header().Set("WWW-Authenticate", "Bearer")
            http.Error(w, "missing bearer token", http.StatusUnauthorized)
            return
        }

        info, err := verifier.VerifyToken(r.Context(), token)
        if err != nil {
            if authdogmcp.IsAuthenticationError(err) {
                w.Header().Set("WWW-Authenticate", "Bearer")
                http.Error(w, "invalid token", http.StatusUnauthorized)
                return
            }
            http.Error(w, "auth backend error", http.StatusBadGateway)
            return
        }

        // Attach the verified identity; handlers read it via AuthInfoFromContext.
        ctx := context.WithValue(r.Context(), ctxKey{}, info)
        next.ServeHTTP(w, r.WithContext(ctx))
    })
}

func main() {
    verifier := authdogmcp.NewVerifier(authdogmcp.VerifierConfig{
        BaseURL: "https://api.authdog.com",
    })

    // mcpHandler is your MCP server's Streamable HTTP handler.
    var mcpHandler http.Handler = http.NewServeMux()

    http.Handle("/mcp", RequireAuth(verifier, mcpHandler))
    _ = http.ListenAndServe(":8080", nil)
}
```

## API Reference

### `NewVerifier(cfg VerifierConfig) *Verifier`

Creates a new verifier.

**Config Options:**
- `BaseURL` (string): Base URL of the Authdog API (e.g. `https://api.authdog.com`).
- `Timeout` (time.Duration): Per-request timeout. Defaults to 10 seconds when zero.

### `(*Verifier) VerifyToken(ctx context.Context, accessToken string) (*AuthInfo, error)`

Verifies a bearer access token by calling `GET {BaseURL}/v1/userinfo` with an
`Authorization: Bearer <accessToken>` header. On success it returns the resolved
`*AuthInfo`.

- HTTP 401 → returns `*AuthenticationError`.
- Any other non-2xx response or transport-level failure → returns `*APIError`.

### `AuthInfo`

```go
type AuthInfo struct {
    Token     string     // the verified bearer token
    Subject   string     // User.ID
    Username  string     // User.UserName
    Email     string     // first User.Emails value, or ""
    Scopes    []string   // currently empty (userinfo does not return scopes yet)
    ExpiresAt *time.Time // now + Session.RemainingSeconds, or nil if absent
    User      User       // full user record from the userinfo endpoint
}
```

## Error Handling

The SDK provides structured error handling:

- `AuthenticationError`: token rejected (HTTP 401 responses).
- `APIError`: other non-2xx responses or transport-level failures.
- `AuthdogError`: base error type for the SDK.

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

This SDK has no external dependencies and uses only the Go standard library.

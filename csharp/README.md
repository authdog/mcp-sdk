# Authdog MCP C# SDK

Authdog bearer-token verifier for [Model Context Protocol (MCP)](https://modelcontextprotocol.io) servers.

It verifies the bearer access token an MCP client presents against Authdog's
userinfo endpoint and resolves it into an `AuthInfo` identity you attach to the
request context to authorize tool and resource calls.

## Installation

```bash
dotnet add package Authdog.Mcp.Sdk
```

## Requirements

- .NET 8.0 or higher

## Quick Start

```csharp
using Authdog.Mcp.Sdk;
using Authdog.Mcp.Sdk.Exceptions;

var verifier = new AuthdogVerifier(new AuthdogVerifierOptions
{
    BaseUrl = "https://api.authdog.com",
    // Timeout = TimeSpan.FromSeconds(10), // default
});

try
{
    var authInfo = await verifier.VerifyTokenAsync("the-bearer-access-token");

    Console.WriteLine($"Subject:  {authInfo.Subject}");
    Console.WriteLine($"Username: {authInfo.Username}");
    Console.WriteLine($"Email:    {authInfo.Email}");
    Console.WriteLine($"Expires:  {authInfo.ExpiresAt}");
}
catch (AuthenticationException ex)
{
    // HTTP 401 - the token is invalid or expired
    Console.WriteLine($"Authentication failed: {ex.Message}");
}
catch (ApiException ex)
{
    // Any other non-2xx response or transport-level failure
    Console.WriteLine($"API error: {ex.Message}");
}
```

## Configuration

`AuthdogVerifierOptions`:

| Property  | Type       | Default | Description                                        |
| --------- | ---------- | ------- | -------------------------------------------------- |
| `BaseUrl` | `string`   | —       | Base URL of the Authdog API.                       |
| `Timeout` | `TimeSpan` | `10s`   | Per-request timeout for the userinfo call.         |

The constructor also accepts an optional `HttpClient` for testability or to
share a pooled client:

```csharp
var verifier = new AuthdogVerifier(
    new AuthdogVerifierOptions { BaseUrl = "https://api.authdog.com" },
    httpClient);
```

## Wiring into an MCP server

The official C# MCP SDK (`ModelContextProtocol.AspNetCore`, `MapMcp()`) leaves
authentication to standard ASP.NET Core authentication and authorization. The
`Authdog.Mcp.Sdk.AspNetCore` package adds an `AuthdogBearer` authentication
scheme backed by `AuthdogVerifier`: protect the MCP endpoint with
`RequireAuthorization()` and the handler answers with the right status and
`WWW-Authenticate` challenge. The verified identity is the `ClaimsPrincipal`
(`sub`, `client_id`, one `scope` claim per scope, `username`, `email`), and the
full `AuthInfo` is available from `HttpContext.GetAuthdogAuthInfo()`.

```csharp
using Authdog.Mcp.Sdk;
using Authdog.Mcp.Sdk.AspNetCore;

var builder = WebApplication.CreateBuilder(args);

var verifier = new AuthdogVerifier(new AuthdogVerifierOptions
{
    BaseUrl = "https://api.authdog.com",
});

builder.Services.AddAuthentication(AuthdogBearerDefaults.AuthenticationScheme)
    .AddAuthdogBearer(options =>
    {
        options.Verifier = verifier;
        options.Resource = "https://mcp.example.com/mcp";
        options.ResourceMetadataUrl = "https://mcp.example.com/.well-known/oauth-protected-resource";
    });
builder.Services.AddAuthorization(o =>
    o.AddPolicy("write", p => p.RequireAuthenticatedUser().RequireAuthdogScope("mcp:write")));

builder.Services.AddMcpServer().WithHttpTransport().WithTools<MyTools>();

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapMcp("/mcp").RequireAuthorization();
app.Run();
```

Layout: the core `Authdog.Mcp.Sdk` package has no ASP.NET Core or MCP
dependency. The adapter is the separate project `Authdog.Mcp.Sdk.AspNetCore`
(a framework reference to `Microsoft.AspNetCore.App` and a project reference to
the core); it does not depend on the `ModelContextProtocol` packages either, it
only plugs into ASP.NET Core authentication, so it works with any endpoint.

Error mapping:

| Verifier outcome | HTTP answer |
| --- | --- |
| `AuthInfo` | request proceeds, `HttpContext.User` is set |
| `AuthenticationException` | 401, `WWW-Authenticate: Bearer error="invalid_token"` (plus `resource_metadata`) |
| missing or malformed `Authorization` header | 401, `Bearer` challenge |
| `InsufficientScopeException`, or `RequiredScopes` / `RequireAuthdogScope` not met | 403, `error="insufficient_scope"` (plus `scope` when `RequiredScopes` is set) |
| `ApiException` | 503, no challenge |

Tokens are never written to logs or responses. The test project runs the real
`ModelContextProtocol.AspNetCore` `MapMcp()` endpoint behind
`RequireAuthorization()`.

## Local JWT verification, introspection and helpers

Set `Issuer` to verify JWT access tokens locally against the issuer's JWKS
(no call to Authdog per request). With `Mode = VerificationMode.Auto` (the
default) a JWT-shaped token is verified locally, and a failure is final: it is
never retried against userinfo. Opaque tokens use introspection (if configured)
or userinfo. Without an `Issuer` the behavior is exactly that of 0.1.0.

```csharp
var verifier = new AuthdogVerifier(new AuthdogVerifierOptions
{
    BaseUrl = "https://api.authdog.com",
    Issuer = "https://auth.example.com/oidc/env1",
    Audience = "https://mcp.example.com", // optional
    MaxRetries = 2,                        // optional, off by default
    UserinfoCacheTtl = TimeSpan.FromSeconds(30), // optional, off by default
});
```

Additional `AuthdogVerifierOptions` (all optional):

| Property           | Default                | Description                                                                 |
| ------------------ | ---------------------- | --------------------------------------------------------------------------- |
| `Mode`             | `Auto`                 | `Auto`, `Userinfo` or `Jwt`. `Jwt` requires `Issuer` (else `ArgumentException`). |
| `Issuer`           | none                   | Expected `iss`; enables local verification.                                 |
| `Audience`         | none                   | Expected `aud`; not checked when unset.                                     |
| `JwksUri`          | discovered             | Skips OIDC discovery (`{Issuer}/.well-known/openid-configuration`).         |
| `Algorithms`       | RS256, ES256, EdDSA    | `none` and HMAC are never accepted, even if listed.                         |
| `ClockSkew`        | 60 s                   | Tolerance for `exp` and `nbf`.                                              |
| `TimeProvider`     | system                 | Injectable clock (validity, caches, `ExpiresAt`).                           |
| `MaxRetries`       | 0                      | Retries for timeouts, 502, 503, 504. Never 401 or other statuses.           |
| `RetryBaseDelay`   | 100 ms                 | Doubles per attempt with jitter.                                            |
| `JwksCacheTtl`     | 300 s                  | Stale keys are refreshed; a failed refresh keeps the cached keys (max 24 h). |
| `JwksCooldown`     | 30 s                   | Minimum gap between JWKS fetches caused by staleness or an unknown `kid`.   |
| `UserinfoCacheTtl` | 0 (off)                | Caches successes only, never past the token's expiry, at most 1000 entries. |
| `Introspection`    | none                   | RFC 7662 `{ Endpoint?, ClientId, ClientSecret }` for opaque tokens.         |

Notes:

- Locally verified and introspected tokens have `AuthInfo.User == null`; read
  `AuthInfo.Claims` instead. This is a breaking change before 1.0.
- Supported algorithms are RS256/384/512, PS256/384/512 and ES256/384/512,
  implemented with `System.Security.Cryptography` (no extra dependency). EdDSA
  is not available in the .NET base class library, so EdDSA tokens are rejected
  as authentication errors.
- `VerifyTokenAsync` accepts a `CancellationToken`.

### Helpers

```csharp
// Throws InsufficientScopeException (MissingScopes, RequiredScopes) when a scope is missing.
Scopes.Require(authInfo, new[] { "read", "write" });

// WWW-Authenticate challenges (RFC 6750 / RFC 9728).
ChallengeResult challenge = Challenge.Build(
    ChallengeKind.InsufficientScope,
    new[] { "read" },
    "https://mcp.example.com/.well-known/oauth-protected-resource");
// challenge.Status == 403, challenge.Header == Bearer error="insufficient_scope", scope="read", resource_metadata="..."

// Map a verification error to 401 / 403 / 503 (null for foreign exceptions).
ChallengeResult? response = Challenge.ForError(exception, metadataUrl);

// RFC 9728 protected resource metadata document (System.Text.Json.Nodes.JsonObject, ordered).
JsonObject metadata = ProtectedResourceMetadata.Build(
    "https://mcp.example.com",
    new[] { "https://auth.example.com/oidc/env1" },
    new[] { "read", "write" },
    "Example MCP");
```

## API Reference

### `AuthdogVerifier`

```csharp
public AuthdogVerifier(AuthdogVerifierOptions options, HttpClient? httpClient = null)

public Task<AuthInfo> VerifyTokenAsync(string accessToken, CancellationToken cancellationToken = default)
```

`VerifyTokenAsync` issues `GET {BaseUrl}/v1/userinfo` with
`Authorization: Bearer <accessToken>` and a `authdog-mcp-csharp-sdk/0.1.0`
User-Agent.

- **Returns** `AuthInfo` on success (HTTP 2xx).
- **Throws** `AuthenticationException` on HTTP 401.
- **Throws** `ApiException` on any other non-2xx response or transport failure.

### `AuthInfo`

| Member      | Type                      | Description                                                            |
| ----------- | ------------------------- | ---------------------------------------------------------------------- |
| `Token`     | `string`                  | The raw bearer access token that was verified.                         |
| `Subject`   | `string`                  | Stable user identifier (`User.Id`).                                    |
| `Username`  | `string`                  | The user's username (`User.UserName`).                                |
| `Email`     | `string?`                 | First email value, or `null` if none.                                 |
| `Scopes`    | `IReadOnlyList<string>`   | Granted OAuth scopes (from `scope`/`scp` for JWT and introspection; empty for userinfo). |
| `ExpiresAt` | `DateTimeOffset?`         | Session expiry (`now + Session.RemainingSeconds`), or `null`.         |
| `User`      | `User?`                   | The full user record from the userinfo endpoint; `null` for locally verified or introspected tokens. |
| `Claims`    | `IReadOnlyDictionary<string, JsonElement>?` | Token claims for locally verified or introspected tokens; `null` for userinfo. |

## Error Handling

- `AuthdogException` — base class for all SDK errors.
- `AuthenticationException` — thrown on HTTP 401 (invalid or expired token).
- `ApiException` — thrown on other non-2xx responses, network errors, or timeouts.
- `InsufficientScopeException` — thrown by `Scopes.Require`; lists the missing scopes (maps to HTTP 403).

## Development

```bash
dotnet restore
dotnet build
dotnet test
```

## License

MIT License - see [LICENSE](../LICENSE) for details.

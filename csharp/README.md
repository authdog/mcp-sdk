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

`VerifyTokenAsync` is designed to back the authentication step of an MCP server
that speaks HTTP. Verify the incoming `Authorization: Bearer <token>` header and
attach the resulting `AuthInfo` to the request before dispatching MCP calls:

```csharp
using Authdog.Mcp.Sdk;
using Authdog.Mcp.Sdk.Exceptions;
using Authdog.Mcp.Sdk.Types;

var verifier = new AuthdogVerifier(new AuthdogVerifierOptions
{
    BaseUrl = "https://api.authdog.com",
});

// ASP.NET Core middleware fronting your MCP (Streamable HTTP) endpoint.
app.Use(async (context, next) =>
{
    var header = context.Request.Headers.Authorization.ToString();
    if (!header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
    {
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        return;
    }

    var token = header["Bearer ".Length..].Trim();

    try
    {
        AuthInfo authInfo = await verifier.VerifyTokenAsync(token);

        // Make the verified identity available to your MCP tool/resource handlers.
        context.Items["AuthInfo"] = authInfo;
        await next();
    }
    catch (AuthenticationException)
    {
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
    }
    catch (ApiException)
    {
        context.Response.StatusCode = StatusCodes.Status502BadGateway;
    }
});
```

Inside an MCP tool handler, read `context.Items["AuthInfo"]` to authorize the
call (for example, gate a tool on `authInfo.Subject` or `authInfo.Scopes`).

## API Reference

### `AuthdogVerifier`

```csharp
public AuthdogVerifier(AuthdogVerifierOptions options, HttpClient? httpClient = null)

public Task<AuthInfo> VerifyTokenAsync(string accessToken)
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
| `Scopes`    | `IReadOnlyList<string>`   | Granted OAuth scopes (currently always empty).                         |
| `ExpiresAt` | `DateTimeOffset?`         | Session expiry (`now + Session.RemainingSeconds`), or `null`.         |
| `User`      | `User`                    | The full user record from the userinfo endpoint.                       |

## Error Handling

- `AuthdogException` — base class for all SDK errors.
- `AuthenticationException` — thrown on HTTP 401 (invalid or expired token).
- `ApiException` — thrown on other non-2xx responses, network errors, or timeouts.

## Development

```bash
dotnet restore
dotnet build
dotnet test
```

## License

MIT License - see [LICENSE](../LICENSE) for details.

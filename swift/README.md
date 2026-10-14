# Authdog MCP Swift SDK

Authdog bearer-token verification for [Model Context Protocol](https://modelcontextprotocol.io)
servers, written in Swift.

`AuthdogVerifier` validates an MCP client's access token against the Authdog
`/v1/userinfo` endpoint and returns a structured `AuthInfo` describing the
authenticated identity.

## Requirements

- iOS 13.0+ / macOS 10.15+ / watchOS 6.0+ / tvOS 13.0+
- Swift 5.9+

## Installation

### Swift Package Manager

Add the dependency to your `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/authdog/mcp-sdk.git", from: "0.1.0")
]
```

Then add `AuthdogMCP` to your target's dependencies:

```swift
.target(
    name: "MyMCPServer",
    dependencies: [
        .product(name: "AuthdogMCP", package: "mcp-sdk")
    ]
)
```

## Usage

```swift
import AuthdogMCP

let verifier = AuthdogVerifier(
    config: AuthdogVerifierConfig(baseURL: "https://api.authdog.com")
)

do {
    let auth = try await verifier.verifyToken("the-bearer-token")
    print("Authenticated subject: \(auth.subject)")
    print("Username: \(auth.username)")
    print("Email: \(auth.email ?? "n/a")")
    print("Expires at: \(auth.expiresAt.map(String.init(describing:)) ?? "n/a")")
} catch AuthdogError.authentication(let message) {
    print("Token rejected: \(message)")        // HTTP 401
} catch AuthdogError.api(let message) {
    print("Verification failed: \(message)")    // other non-2xx / transport
}
```

### Configuration

```swift
var config = AuthdogVerifierConfig(baseURL: "https://api.authdog.com")
config.timeout = 30   // seconds (default: 10)

let verifier = AuthdogVerifier(config: config)
```

## `AuthInfo`

`verifyToken(_:)` maps the Authdog userinfo response onto a token-agnostic
identity record:

| Field        | Source                                            |
|--------------|---------------------------------------------------|
| `token`      | the access token that was verified                |
| `subject`    | `user.id`                                          |
| `username`   | `user.userName`                                    |
| `email`      | first value in `user.emails`, else `nil`           |
| `scopes`     | `[]` (Authdog userinfo does not return scopes)     |
| `expiresAt`  | now + `session.remainingSeconds`                   |
| `user`       | the full decoded `User` record                     |

## Wiring into an MCP server's auth

The official MCP Swift SDK (`modelcontextprotocol/swift-sdk`, pinned 0.12.1) has no
built-in token verification. Its HTTP server transports
(`StatelessHTTPServerTransport`, `StatefulHTTPServerTransport`) are framework-neutral:
you pass them an `HTTPRequest` and send back the `HTTPResponse`. They run a
*synchronous* `HTTPRequestValidator` pipeline (and a `BearerTokenValidator` whose
token check is a synchronous closure), which cannot await the verifier's network
calls. So the adapter runs first, async, and short-circuits with the SDK's own
`HTTPResponse`; it does not replace the SDK's validators or transport.

```swift
import AuthdogMCP
import AuthdogMCPOfficialSDK   // brings AuthdogMCPServerAdapter and MCP
import MCP

let authenticator = AuthdogBearerAuthenticator(
    verifier: AuthdogVerifier(config: AuthdogVerifierConfig(baseURL: "https://api.authdog.com")),
    options: AuthdogBearerOptions(
        requiredScopes: ["mcp:tools"],
        resourceMetadataURL: "https://mcp.example.com/.well-known/oauth-protected-resource"))

let transport = StatelessHTTPServerTransport()
try await server.start(transport: transport)

// In your HTTP framework's handler (Vapor, Hummingbird, NIO, ...):
let response = await authenticator.handle(httpRequest) { await transport.handleRequest($0) }
// Authenticated requests reach the transport; others get 401/403/503 with
// WWW-Authenticate set. Send `response` back in your framework's type.
```

Targets: `AuthdogMCP` (core, no MCP or server dependency),
`AuthdogMCPServerAdapter` (neutral: `AuthdogBearerAuthenticator.authenticate(authorizationHeader:)`
returns `.authenticated(AuthdogIdentity)` or `.rejected(AuthResponse)`; use it from any
framework's middleware, no official SDK needed) and `AuthdogMCPOfficialSDK` (the
bridge to the SDK's `HTTPRequest`/`HTTPResponse`, depends on `MCP`). No server
framework is a dependency.

Error mapping: missing or malformed `Authorization` header is 401 `Bearer`; a rejected
token is 401 `error="invalid_token"`; a missing scope is 403
`error="insufficient_scope"` with `scope`; a verification that could not be completed is
503 with no challenge. `resource_metadata` is added when configured. The identity has
token, subject, client id (`client_id`, else `azp`, else subject), scopes, expiry,
username and email. Tokens never appear in responses.

## Local JWT verification and more

With an `issuer`, JWT-shaped tokens are verified locally against the issuer's
JWKS (RS256, ES256, EdDSA; `none` and HMAC are never accepted). A token that fails
local verification is rejected and never retried against userinfo.

```swift
let verifier = AuthdogVerifier(config: AuthdogVerifierConfig(
    baseURL: "https://api.authdog.com",
    mode: .auto,                       // .userinfo | .jwt | .auto
    issuer: "https://auth.example.com/oidc/env1",
    audience: "https://mcp.example.com",
    maxRetries: 2,                     // timeouts, 502, 503, 504 only
    userinfoCacheSeconds: 30,
    introspection: IntrospectionConfig(clientId: "id", clientSecret: "secret")
))

let auth = try await verifier.verifyToken(token)
try requireScopes(auth, ["read"])      // throws AuthdogError.insufficientScope
```

On a locally verified or introspected token `AuthInfo.user` is `nil` and
`AuthInfo.claims` holds the claims. Defaults: clock skew 60 s, JWKS cache 300 s,
JWKS cooldown 30 s, retries off, userinfo cache off.

### Challenges and resource metadata

```swift
let challenge = buildChallenge(kind: .invalidToken,
                               resourceMetadataURL: "https://mcp.example.com/.well-known/oauth-protected-resource")
// challenge.status == 401, challenge.header == "Bearer error=\"invalid_token\", resource_metadata=\"...\""

let response = challengeForError(error)   // 401 / 403 / 503 (no challenge for API errors)
let metadata = try buildProtectedResourceMetadata(
    resource: "https://mcp.example.com",
    authorizationServers: ["https://auth.example.com/oidc/env1"])
let json = metadata.json()                 // RFC 9728 document, key order fixed
```

## Building and Testing

```bash
swift build
swift test
```

## License

MIT License - see [LICENSE](../LICENSE) for details.

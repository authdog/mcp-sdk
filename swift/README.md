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

Use the verifier inside your transport's authorization hook. Extract the bearer
token from the incoming request, verify it, and reject the connection on failure:

```swift
import AuthdogMCP

let verifier = AuthdogVerifier(
    config: AuthdogVerifierConfig(baseURL: "https://api.authdog.com")
)

/// Authenticate an incoming MCP request's `Authorization` header.
/// Returns the verified identity, or throws to reject the request.
func authenticate(authorizationHeader: String?) async throws -> AuthInfo {
    guard let header = authorizationHeader,
          header.hasPrefix("Bearer ") else {
        throw AuthdogError.authentication("Missing bearer token")
    }
    let token = String(header.dropFirst("Bearer ".count))

    // Throws AuthdogError.authentication (401) or AuthdogError.api (other).
    let auth = try await verifier.verifyToken(token)

    // Attach `auth` to your per-connection context so tools can read
    // auth.subject / auth.scopes when handling requests.
    return auth
}
```

## Building and Testing

```bash
swift build
swift test
```

## License

MIT License - see [LICENSE](../LICENSE) for details.

# Authdog MCP Kotlin SDK

Kotlin SDK for verifying [Authdog](https://authdog.com) bearer tokens in
[Model Context Protocol (MCP)](https://modelcontextprotocol.io) servers.

Given an incoming MCP bearer token, `AuthdogVerifier` calls the Authdog
`/v1/userinfo` endpoint and returns a normalized `AuthInfo` describing the
authenticated principal.

## Installation

### Gradle (Kotlin DSL)

```kotlin
dependencies {
    implementation("com.authdog:authdog-mcp-sdk:0.1.0")
}
```

### Gradle (Groovy)

```groovy
dependencies {
    implementation 'com.authdog:authdog-mcp-sdk:0.1.0'
}
```

### Maven

```xml
<dependency>
    <groupId>com.authdog</groupId>
    <artifactId>authdog-mcp-sdk</artifactId>
    <version>0.1.0</version>
</dependency>
```

## Usage

`verifyToken` is a coroutine `suspend` function.

```kotlin
import com.authdog.mcp.*
import kotlinx.coroutines.runBlocking

fun main() = runBlocking {
    val verifier = AuthdogVerifier(
        AuthdogVerifierConfig(
            baseUrl = "https://api.authdog.com",
            timeoutMillis = 10_000 // optional, defaults to 10000
        )
    )

    try {
        val info: AuthInfo = verifier.verifyToken("incoming-bearer-token")
        println("Authenticated subject: ${info.subject}")
        println("Username: ${info.username}")
        println("Email: ${info.email ?: "(none)"}")
        println("Expires at: ${info.expiresAt}")
    } catch (e: AuthenticationException) {
        // Invalid or expired token (HTTP 401)
        println("Authentication failed: ${e.message}")
    } catch (e: ApiException) {
        // Other non-2xx response or transport failure
        println("Verification error: ${e.message}")
    }
}
```

### `AuthInfo`

`verifyToken` maps the userinfo response into:

```kotlin
data class AuthInfo(
    val token: String,        // the verified access token
    val subject: String,      // user.id
    val username: String,     // user.userName
    val email: String?,       // first email value, or null
    val scopes: List<String>, // currently always empty
    val expiresAt: Instant?,  // now + session.remainingSeconds
    val user: User            // full user record
)
```

## Wiring into an MCP server

The official Kotlin MCP SDK (`io.modelcontextprotocol:kotlin-sdk`, server side
on Ktor) defines no bearer-token hook, so the adapter is a Ktor plugin: it
authenticates before the MCP route runs and exposes the identity as an
`AuthdogPrincipal` (token, subject, client id, scopes, expiry, username, email).
It lives in the separate `kotlin/adapter` module (`com.authdog:authdog-mcp-sdk-ktor`),
so the core artifact has no Ktor or MCP SDK dependency. Tested against
`kotlin-sdk` 0.15.0 and Ktor 3.5.1 (the adapter module builds with Kotlin 2.4;
the core stays on 1.9.10). Run its tests with `./gradlew -p adapter test`.

Errors map to HTTP as follows: missing or malformed `Authorization` header is
401 `Bearer`; a rejected token is 401 `error="invalid_token"`; insufficient
scope is 403 `error="insufficient_scope"` with `scope`; a verification that
could not complete (`ApiException`) is 503. `resource_metadata` is added when
configured, and the token never appears in a response or log.

```kotlin
import com.authdog.mcp.*
import com.authdog.mcp.ktor.*
import io.modelcontextprotocol.kotlin.sdk.server.*

val verifier = AuthdogVerifier(AuthdogVerifierConfig(baseUrl = "https://api.authdog.com"))

fun Application.module() {
    install(AuthdogMcpAuth) {
        this.verifier = verifier
        requiredScopes = listOf("mcp:tools")
        resourceMetadataUrl = "https://mcp.example.com/.well-known/oauth-protected-resource"
        protectedPaths = listOf("/mcp")
    }
    mcpStreamableHttp {
        val who = call.authdogPrincipal // verified caller for this connection
        Server(Implementation("my-server", "1.0.0"), ServerOptions(ServerCapabilities(tools = ServerCapabilities.Tools(listChanged = false)))).apply {
            addTool("whoami", "Who is calling") { CallToolResult(listOf(TextContent("sub=${who?.subject}"))) }
        }
    }
}
```

For routes you wrap yourself (such as the SDK's `Route.mcp { }`), register
`authdogBearer("authdog", verifier) { ... }` inside Ktor's `Authentication`
plugin and use `authenticate("authdog") { }`; the same error mapping applies
and `call.principal<AuthdogPrincipal>()` returns the identity.

## Local JWT verification, introspection and helpers

When an `issuer` is configured, JWT-shaped tokens are verified locally against the
issuer's JWKS (signature, `iss`, `aud`, `exp`, `nbf`, `sub`). Opaque tokens use RFC 7662
introspection if configured, otherwise `/v1/userinfo`. A JWT that fails local verification is
rejected and never retried against userinfo. With no `issuer`, behavior is unchanged.

```kotlin
val verifier = AuthdogVerifier(
    AuthdogVerifierConfig(
        baseUrl = "https://api.authdog.com",
        issuer = "https://auth.example.com/oidc/env1",
        audience = "https://mcp.example.com",
        introspection = IntrospectionConfig(clientId = "id", clientSecret = "secret"), // optional
    )
)
```

| Option | Default | Meaning |
| --- | --- | --- |
| `mode` | `AUTO` | `USERINFO`, `JWT` (requires `issuer`) or `AUTO` |
| `issuer` / `audience` | none | Expected `iss` / `aud`; `issuer` enables local verification |
| `jwksUri` | discovered | Skips `/.well-known/openid-configuration` discovery |
| `algorithms` | RS256, ES256, EdDSA | `none` and HMAC are never accepted; at least one asymmetric algorithm is required |
| `clockSkewSeconds` | 60 | Tolerance for `exp` and `nbf` |
| `clock` | system | Injectable clock (`() -> Instant`) |
| `maxRetries` / `retryBaseDelayMillis` | 0 / 100 | Retry timeouts, 502, 503, 504 only |
| `jwksCacheSeconds` / `jwksCooldownSeconds` | 300 / 30 | JWKS cache age; refresh gap for stale or unknown `kid` |
| `userinfoCacheSeconds` | 0 (off) | Cache successful userinfo results (max 1000 entries) |

For locally verified or introspected tokens `AuthInfo.user` is `null` (pre-1.0 breaking change:
it used to be non-null) and `AuthInfo.claims` holds the token claims. `scopes` and `expiresAt`
come from the token.

Libraries: [nimbus-jose-jwt](https://connect2id.com/products/nimbus-jose-jwt) parses JWKs and
verifies RSA and ECDSA signatures; EdDSA (Ed25519) uses the JDK's built-in provider (JDK 15+),
so no extra crypto dependency is needed.

### Helpers

```kotlin
requireScopes(info.scopes, listOf("read", "write"))   // throws InsufficientScopeException
val challenge = buildChallenge(ChallengeKind.INSUFFICIENT_SCOPE, listOf("read"), "https://mcp.example.com/.well-known/oauth-protected-resource")
// challenge.status == 403, challenge.header == Bearer error="insufficient_scope", scope="read", resource_metadata="..."
val response = challengeForError(exception)            // 401 / 403 / 503 mapping, or null
val metadata = buildProtectedResourceMetadata("https://mcp.example.com", listOf("https://auth.example.com/oidc/env1"))
```

## Error Handling

- `AuthenticationException`: token is invalid or expired (HTTP 401).
- `ApiException`: any other non-2xx response or transport error.
- `InsufficientScopeException`: a verified token lacks required scopes (HTTP 403); carries `missingScopes` and `requiredScopes`.
- `AuthdogException`: base type for all of the above.

## Dependencies

- Kotlin 1.9.10+
- Kotlinx Serialization
- Kotlinx Coroutines
- nimbus-jose-jwt (JWK parsing, RSA/ECDSA verification)
- Java HTTP Client (built-in)

## Development

```bash
# Build the project
./gradlew build

# Run tests
./gradlew test

# Publish to local Maven repository
./gradlew publishToMavenLocal
```

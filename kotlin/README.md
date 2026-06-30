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

Verify the bearer token from the request's `Authorization` header before
dispatching a tool call. The exact hook depends on your MCP server transport;
the pattern is the same — extract the token, verify it, attach the resulting
`AuthInfo` to your request context.

```kotlin
import com.authdog.mcp.*

class McpAuth(private val verifier: AuthdogVerifier) {

    /**
     * Authenticate an incoming MCP request.
     *
     * @param authorizationHeader the raw `Authorization` header value
     * @return the verified principal
     * @throws AuthenticationException if the header is missing or the token is invalid
     */
    suspend fun authenticate(authorizationHeader: String?): AuthInfo {
        val token = authorizationHeader
            ?.takeIf { it.startsWith("Bearer ", ignoreCase = true) }
            ?.substring(7)
            ?.trim()
            ?: throw AuthenticationException("Missing or malformed Authorization header")

        return verifier.verifyToken(token)
    }
}

// During server setup:
val verifier = AuthdogVerifier(AuthdogVerifierConfig(baseUrl = "https://api.authdog.com"))
val auth = McpAuth(verifier)

// In your request handler (a coroutine):
// val info = auth.authenticate(request.header("Authorization"))
// // ... proceed with info.subject / info.scopes ...
```

## Error Handling

- `AuthenticationException`: token is invalid or expired (HTTP 401).
- `ApiException`: any other non-2xx response or transport error.
- `AuthdogException`: base type for both of the above.

## Dependencies

- Kotlin 1.9.10+
- Kotlinx Serialization
- Kotlinx Coroutines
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

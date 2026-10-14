# Authdog MCP Java SDK

Authdog bearer-token verification for [Model Context Protocol (MCP)](https://modelcontextprotocol.io)
servers. Use it to authenticate the bearer tokens that MCP clients present and
resolve them to an immutable `AuthInfo` you can attach to your server's auth
context.

## Installation

### Maven

Add the following dependency to your `pom.xml`:

```xml
<dependency>
    <groupId>com.authdog</groupId>
    <artifactId>authdog-mcp-sdk</artifactId>
    <version>0.1.0</version>
</dependency>
```

### Gradle

```gradle
implementation 'com.authdog:authdog-mcp-sdk:0.1.0'
```

## Requirements

- Java 11 or higher
- OkHttp HTTP client
- Jackson JSON library

## Quick Start

```java
import com.authdog.mcp.AuthdogVerifier;
import com.authdog.mcp.AuthInfo;
import com.authdog.mcp.exceptions.AuthenticationException;
import com.authdog.mcp.exceptions.ApiException;

public class Example {
    public static void main(String[] args) {
        try (AuthdogVerifier verifier =
                new AuthdogVerifier("https://api.authdog.com")) {
            AuthInfo auth = verifier.verifyToken("the-bearer-token");
            System.out.println("Subject:  " + auth.getSubject());
            System.out.println("Username: " + auth.getUsername());
            System.out.println("Email:    " + auth.getEmail());
            System.out.println("Expires:  " + auth.getExpiresAt());
        } catch (AuthenticationException e) {
            System.err.println("Invalid or expired token: " + e.getMessage());
        } catch (ApiException e) {
            System.err.println("Verification failed: " + e.getMessage());
        }
    }
}
```

## Configuration

### Default timeout (10s)

```java
AuthdogVerifier verifier = new AuthdogVerifier("https://api.authdog.com");
```

### Custom timeout

```java
// timeout in milliseconds
AuthdogVerifier verifier = new AuthdogVerifier("https://api.authdog.com", 30000);
```

## API Reference

### AuthdogVerifier

```java
// Default 10-second timeout
public AuthdogVerifier(String baseUrl)

// Custom timeout in milliseconds
public AuthdogVerifier(String baseUrl, int timeoutMs)
```

#### verifyToken

```java
public AuthInfo verifyToken(String accessToken)
    throws AuthenticationException, ApiException
```

Performs `GET {baseUrl}/v1/userinfo` with an `Authorization: Bearer <token>`
header and maps the response to an `AuthInfo`.

**Throws:**
- `AuthenticationException` — HTTP 401 (invalid or expired token)
- `ApiException` — any other non-2xx response or transport failure

#### close

```java
public void close()
```

Releases the underlying HTTP client. Implements `AutoCloseable`.

### AuthInfo

Immutable result of a successful verification.

| Accessor          | Type           | Source / mapping                                |
| ----------------- | -------------- | ----------------------------------------------- |
| `getToken()`      | `String`       | the verified access token                       |
| `getSubject()`    | `String`       | `user.id`                                        |
| `getUsername()`   | `String`       | `user.userName`                                  |
| `getEmail()`      | `String`       | first `user.emails[].value`, or `null`           |
| `getScopes()`     | `List<String>` | empty list                                       |
| `getExpiresAt()`  | `Instant`      | `now + session.remainingSeconds`, or `null`      |
| `getUser()`       | `User`         | the full user record                             |

## Error Handling

The SDK provides structured error handling:

- `AuthenticationException` — thrown on HTTP 401.
- `ApiException` — thrown on other non-2xx responses, transport errors, and
  unparseable responses.
- `AuthdogException` — base class for both of the above.

```java
try {
    AuthInfo auth = verifier.verifyToken(token);
} catch (AuthenticationException e) {
    // 401 - reject the request
} catch (ApiException e) {
    // upstream / transport failure
}
```

## Wiring into an MCP server

The official MCP Java SDK (`io.modelcontextprotocol.sdk:mcp`) has no
bearer-token hook on its servlet transports, so the adapter is a standard
`jakarta.servlet.Filter` that authenticates before the MCP transport servlet
and hands the identity to your tool handlers through the SDK's transport
context:

```java
import com.authdog.mcp.AuthdogVerifier;
import com.authdog.mcp.adapter.AuthdogMcpContext;
import com.authdog.mcp.adapter.AuthdogMcpFilter;
import io.modelcontextprotocol.server.transport.HttpServletStreamableServerTransportProvider;
import jakarta.servlet.DispatcherType;
import java.util.EnumSet;
import java.util.List;

AuthdogVerifier verifier = new AuthdogVerifier("https://api.authdog.com");

HttpServletStreamableServerTransportProvider transport =
        HttpServletStreamableServerTransportProvider.builder()
                .contextExtractor(AuthdogMcpContext.extractor())
                .build();

AuthdogMcpFilter filter = new AuthdogMcpFilter(
        verifier::verifyToken,
        List.of("tools:call"),                       // required scopes
        "https://mcp.example.com/.well-known/oauth-protected-resource",
        "https://mcp.example.com");                  // RFC 8707 resource

// Register the filter on the MCP endpoint, ahead of the transport servlet.
context.addFilter(filter, "/mcp", EnumSet.of(DispatcherType.REQUEST));
context.addServlet(transport, "/mcp");
```

Inside an MCP tool handler you then have the verified identity:

```java
McpAuthInfo auth = AuthdogMcpContext.authInfo(exchange.transportContext());
// token, subject, clientId, scopes, expiresAt, username, email, resource
log.info("MCP call from subject={} client={}",
        auth.getSubject(), auth.getClientId());
```

Outside the SDK's transport context the same object is the request attribute
`AuthdogMcpFilter.ATTRIBUTE` (`AuthdogMcpFilter.authInfo(request)`).

Error mapping (no token is ever echoed in a response):

| Outcome | Answer |
| --- | --- |
| missing or malformed `Authorization` | 401, `WWW-Authenticate: Bearer` |
| token rejected | 401, `Bearer error="invalid_token"` |
| missing required scope | 403, `error="insufficient_scope"`, `scope="..."` |
| verification could not be completed (`ApiException`) | 503, no challenge |
| anything unexpected | 500 |

`resource_metadata` is added to the challenges when you pass the URL.

Dependency layout: the adapter is a separate artifact,
`com.authdog:authdog-mcp-sdk-java-sdk-adapter` (source in `adapter/`), so the
core `authdog-mcp-sdk` (Java 11) never depends on the MCP SDK or the servlet
API. The adapter needs Java 17 (the official SDK's minimum) and declares
`jakarta.servlet-api` 6.1 and `io.modelcontextprotocol.sdk:mcp` 2.0.1 as
`provided`: supply both yourself. The SDK uses Jackson 3, which needs
`jackson-annotations` 2.20+, so pin it above the core's Jackson 2.16 if your
build resolves the older one. Build and test it with `mvn -q install` in
this directory, then `mvn -q verify` in `adapter/`.

## Local JWT verification, introspection and helpers

Set an issuer to verify JWT access tokens locally against the issuer's JWKS
instead of calling userinfo on every request:

```java
AuthdogVerifier verifier = new AuthdogVerifier(
        AuthdogVerifierOptions.builder("https://api.authdog.com")
                .issuer("https://auth.example.com/oidc/env1")
                .audience("https://mcp.example.com")
                .build());
```

| Option | Default | Meaning |
| --- | --- | --- |
| `mode` | `AUTO` | `USERINFO`, `JWT` (needs an issuer) or `AUTO` |
| `issuer` / `audience` / `jwksUri` | none / none / discovered | Expected `iss`, `aud`; JWKS discovery is skipped when `jwksUri` is set |
| `algorithms` | RS256, ES256, EdDSA | `none` and HMAC are never accepted |
| `clockSkew` | 60 s | For `exp` and `nbf` |
| `clock` | system | Injectable `java.time.Clock` (tokens, caches, `expiresAt`) |
| `maxRetries` / `retryBaseDelay` | 0 / 100 ms | Retries timeouts, 502, 503, 504 only |
| `jwksCacheTtl` / `jwksCooldown` | 300 s / 30 s | Stale keys are kept if a refresh fails (max 24 h) |
| `userinfoCacheTtl` | off | Successes only, keyed by a SHA-256 of the token |
| `introspection` | none | `IntrospectionConfig(endpoint, clientId, clientSecret)` (RFC 7662) for opaque tokens |

A JWT-shaped token that fails local verification is rejected with
`AuthenticationException` and never retried against userinfo. For locally
verified or introspected tokens `AuthInfo.getUser()` is `null`; use
`getClaims()`.

Helpers: `Scopes.requireScopes(granted, required)` throws
`InsufficientScopeException`; `Challenge.build(...)` and
`Challenge.forError(...)` produce the status and `WWW-Authenticate` value;
`ProtectedResourceMetadata.build(...)` produces the RFC 9728 document.

Local verification uses `nimbus-jose-jwt` for JWS and JWK handling and the
RSA/ECDSA verifiers. EdDSA (Ed25519) is verified with the JDK and needs
Java 15 or newer; on older runtimes EdDSA tokens are rejected.

## Building and Testing

```bash
mvn clean compile   # build
mvn test            # run tests
mvn clean package   # package the jar
```

## License

MIT License - see [LICENSE](../LICENSE) for details.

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

Most Java MCP server frameworks let you supply a token verifier callback that
turns an incoming bearer token into an authenticated principal (and rejects it
otherwise). Adapt `AuthdogVerifier` to that hook:

```java
import com.authdog.mcp.AuthdogVerifier;
import com.authdog.mcp.AuthInfo;
import com.authdog.mcp.exceptions.AuthenticationException;
import com.authdog.mcp.exceptions.ApiException;

/**
 * Bridges Authdog token verification into an MCP server's auth layer.
 * Share a single verifier instance across requests.
 */
public class AuthdogMcpAuth {

    private final AuthdogVerifier verifier =
            new AuthdogVerifier("https://api.authdog.com");

    /**
     * Verify the bearer token from an incoming MCP request.
     *
     * @param bearerToken token extracted from the Authorization header
     * @return the authenticated principal
     * @throws SecurityException if the token is missing, invalid, or expired
     */
    public AuthInfo authenticate(String bearerToken) {
        if (bearerToken == null || bearerToken.isBlank()) {
            throw new SecurityException("Missing bearer token");
        }
        try {
            return verifier.verifyToken(bearerToken);
        } catch (AuthenticationException e) {
            // 401 -> refuse the connection / tool call
            throw new SecurityException("Unauthorized", e);
        } catch (ApiException e) {
            // upstream failure -> surface as a server error
            throw new IllegalStateException("Auth backend error", e);
        }
    }
}
```

Inside an MCP tool/request handler you then have the verified identity:

```java
AuthInfo auth = mcpAuth.authenticate(request.authorizationBearerToken());
// e.g. enforce per-tool access or audit by subject
log.info("MCP request from subject={} ({})",
        auth.getSubject(), auth.getUsername());
```

## Building and Testing

```bash
mvn clean compile   # build
mvn test            # run tests
mvn clean package   # package the jar
```

## License

MIT License - see [LICENSE](../LICENSE) for details.

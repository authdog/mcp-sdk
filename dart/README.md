# Authdog MCP Dart SDK

Authdog bearer-token verifier for Model Context Protocol (MCP) servers.

It validates incoming MCP access tokens against an Authdog userinfo endpoint
and resolves them to a verified identity (`AuthInfo`).

## Installation

```yaml
# pubspec.yaml
dependencies:
  authdog_mcp: ^0.1.0
```

```bash
dart pub get
```

## Usage

### Verifying a token

```dart
import 'package:authdog_mcp/authdog_mcp.dart';

Future<void> main() async {
  final verifier = AuthdogVerifier(baseUrl: 'https://api.authdog.com');

  try {
    final info = await verifier.verifyToken('incoming-access-token');
    print('Subject:  ${info.subject}');
    print('Username: ${info.username}');
    print('Email:    ${info.email}');
    print('Expires:  ${info.expiresAt}');
  } on AuthenticationException catch (e) {
    print('Authentication failed: $e');
  } on ApiException catch (e) {
    print('API error: $e');
  } finally {
    verifier.close();
  }
}
```

### Wiring into an MCP server

Neither Dart MCP package (`dart_mcp`, `mcp_dart`) defines an HTTP bearer-auth
hook, so the adapter is a [`shelf`](https://pub.dev/packages/shelf) middleware
that authenticates the request before your MCP handler and puts the verified
`AuthInfo` in `request.context`. It lives in a separate library,
`package:authdog_mcp/shelf.dart`, which `authdog_mcp.dart` does not export.
Dart has no optional dependencies, so `shelf` is a regular dependency of this
package (small and pure Dart); it is only loaded when you import that library.

```dart
import 'package:authdog_mcp/authdog_mcp.dart';
import 'package:authdog_mcp/shelf.dart';
import 'package:shelf/shelf.dart';

Handler protect(AuthdogVerifier verifier, Handler mcpHandler) {
  return const Pipeline()
      .addMiddleware(authdogAuth(
        verifier.verifyToken,
        requiredScopes: ['mcp:tools'],
        resourceMetadataUrl:
            'https://mcp.example.com/.well-known/oauth-protected-resource',
      ))
      .addHandler((request) {
    final info = authInfoOf(request)!; // verified identity
    return mcpHandler(request);
  });
}
```

Responses: a missing or malformed `Authorization` header is 401 with
`WWW-Authenticate: Bearer`; a rejected token is 401 `error="invalid_token"`;
missing scopes are 403 `error="insufficient_scope"` listing the required
scopes; an `ApiException` (verification could not be completed) is 503 with no
challenge. `resource_metadata` is added to every challenge when configured. The
bearer token never appears in a response body.

## API Reference

### `AuthdogVerifier`

#### `AuthdogVerifier({required String baseUrl, ...})`

- `baseUrl`: The base URL of the Authdog API (a trailing slash is stripped).
- `timeout`: Per-request timeout (default: 10 seconds).
- `client`: Optional injected `http.Client` (useful for testing). When omitted,
  an internal client is created — release it with `close()`.
- `mode`: `VerifierMode.auto` (default), `jwt` or `userinfo`.
- `issuer`, `audience`, `jwksUri`, `algorithms`, `clockSkew`, `now`,
  `maxRetries`, `retryBaseDelay`, `jwksCacheTtl`, `jwksCooldown`,
  `userinfoCacheTtl`, `introspection`: see
  [Local verification, introspection and caching](#local-verification-introspection-and-caching).

#### `Future<AuthInfo> verifyToken(String accessToken)`

Performs `GET {baseUrl}/v1/userinfo` with an
`Authorization: Bearer <accessToken>` header.

- Returns an `AuthInfo` on success.
- Throws `AuthenticationException` on HTTP 401 (invalid or expired token).
- Throws `ApiException` on any other non-2xx response, a malformed body, or a
  transport error.

#### `void close()`

Releases the underlying HTTP client when the verifier owns it.

### `AuthInfo`

| Field        | Type                  | Description                                         |
| ------------ | --------------------- | --------------------------------------------------- |
| `token`      | `String`              | The verified access token                           |
| `subject`    | `String`              | Stable user id (`user.id`)                          |
| `username`   | `String`              | User name (`user.userName`)                         |
| `email`      | `String?`             | First email value, if any                           |
| `scopes`     | `List<String>`        | Token scopes (empty for userinfo results)           |
| `expiresAt`  | `DateTime?`           | UTC expiry (session or token `exp`), or null        |
| `user`       | `Map<String, dynamic>?`| Raw userinfo user object; null for JWT/introspection |
| `claims`     | `Map<String, dynamic>?`| Verified JWT claims or introspection response; null for userinfo |

## Exceptions

- `AuthdogException`: Base exception for all Authdog MCP SDK errors.
- `AuthenticationException`: Raised when authentication fails (HTTP 401).
- `ApiException`: Raised when API requests otherwise fail.
- `InsufficientScopeException`: Raised by `requireScopes`; carries
  `missingScopes` and `requiredScopes` (maps to HTTP 403).

## Local verification, introspection and caching

Set an `issuer` to verify JWT access tokens locally against the issuer's JWKS
(discovered from `{issuer}/.well-known/openid-configuration`, or given with
`jwksUri`). In the default `VerifierMode.auto`, JWT-shaped tokens are verified
locally and every other token goes through introspection (if configured) or
userinfo. A JWT that fails local verification is rejected and never retried
against userinfo. Without an `issuer`, behavior is identical to 0.1.0.

```dart
final verifier = AuthdogVerifier(
  baseUrl: 'https://api.authdog.com',
  issuer: 'https://auth.example.com/oidc/env1',
  audience: 'https://mcp.example.com',
  maxRetries: 2,
  userinfoCacheTtl: const Duration(seconds: 30),
  introspection: const IntrospectionOptions(
    clientId: 'client-id',
    clientSecret: 'client-secret',
  ),
);
```

| Option             | Default             | Meaning                                        |
| ------------------ | ------------------- | ---------------------------------------------- |
| `mode`             | `auto`              | `userinfo`, `jwt` or `auto`                    |
| `algorithms`       | RS256, ES256, EdDSA | Allowlist; `none` and HMAC are never accepted  |
| `clockSkew`        | 60 s                | Tolerance for `exp` and `nbf`                  |
| `now`              | system clock        | Injectable `DateTime Function()`               |
| `maxRetries`       | 0                   | Retries for timeouts, 502, 503, 504            |
| `retryBaseDelay`   | 100 ms              | Doubles per attempt, with jitter               |
| `jwksCacheTtl`     | 300 s               | Refresh window; stale keys kept on failure     |
| `jwksCooldown`     | 30 s                | Minimum gap between JWKS refresh attempts      |
| `userinfoCacheTtl` | off                 | Caches successful userinfo results             |

Supported JWT algorithms: RS256/384/512, ES256/384 and EdDSA (Ed25519).
Constructing with `mode: VerifierMode.jwt` and no `issuer`, or with no
supported asymmetric algorithm, throws `ArgumentError`.

## Scopes, challenges and resource metadata

```dart
requireScopes(info.scopes, ['mcp:read']); // throws InsufficientScopeException

final challenge = challengeForError(error, resourceMetadataUrl: metadataUrl);
// challenge.status (401 / 403 / 503) and challenge.header (WWW-Authenticate)

final metadata = buildProtectedResourceMetadata(
  resource: 'https://mcp.example.com',
  authorizationServers: ['https://auth.example.com/oidc/env1'],
);
```

`buildChallenge(ChallengeKind.invalidToken, resourceMetadataUrl: url)` builds a
challenge directly.

## Development

```bash
dart pub get          # install dependencies
dart test             # run tests
dart analyze          # static analysis / lint
dart format .         # format code
```

Or via moon from the repository root:

```bash
moon run dart:test
moon run dart:lint
```

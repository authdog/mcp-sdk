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

`AuthdogVerifier.verifyToken` returns the verified identity, which you adapt to
your MCP transport's token-verification hook: resolve the `AuthInfo` and attach
it to the request context, or reject the request when an `AuthdogException` is
thrown.

```dart
Future<AuthInfo?> authenticate(String token) async {
  try {
    return await verifier.verifyToken(token);
  } on AuthdogException {
    return null; // invalid token or upstream failure -> unauthenticated
  }
}
```

## API Reference

### `AuthdogVerifier`

#### `AuthdogVerifier({required String baseUrl, Duration timeout = const Duration(seconds: 10), http.Client? client})`

- `baseUrl`: The base URL of the Authdog API (a trailing slash is stripped).
- `timeout`: Per-request timeout (default: 10 seconds).
- `client`: Optional injected `http.Client` (useful for testing). When omitted,
  an internal client is created — release it with `close()`.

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
| `scopes`     | `List<String>`        | Token scopes (currently empty — userinfo has none)  |
| `expiresAt`  | `DateTime?`           | UTC expiry from `session.remainingSeconds`, or null |
| `user`       | `Map<String, dynamic>`| The raw user object from the userinfo response      |

## Exceptions

- `AuthdogException`: Base exception for all Authdog MCP SDK errors.
- `AuthenticationException`: Raised when authentication fails (HTTP 401).
- `ApiException`: Raised when API requests otherwise fail.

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

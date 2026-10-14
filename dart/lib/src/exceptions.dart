/// Exception types for the Authdog MCP SDK.
///
/// These mirror the shared error hierarchy used across every Authdog MCP SDK:
/// a base error, an authentication failure (HTTP 401), and a generic API
/// failure. They implement [Exception] following Dart conventions.

/// Base exception for all Authdog MCP SDK errors.
class AuthdogException implements Exception {
  /// Creates an [AuthdogException] with a human-readable [message].
  AuthdogException(this.message);

  /// A human-readable description of what went wrong.
  final String message;

  @override
  String toString() => '$runtimeType: $message';
}

/// Raised when authentication fails — an invalid or expired bearer token,
/// returned for HTTP 401 responses from the userinfo endpoint.
class AuthenticationException extends AuthdogException {
  /// Creates an [AuthenticationException] with a human-readable [message].
  AuthenticationException(super.message);
}

/// Raised when an API request fails — a non-2xx response other than 401, a
/// malformed response body, or a transport-level error.
class ApiException extends AuthdogException {
  /// Creates an [ApiException] with a human-readable [message].
  ApiException(super.message);
}

/// Raised when a verified token lacks scopes a caller requires (maps to
/// HTTP 403).
class InsufficientScopeException extends AuthdogException {
  /// Creates an [InsufficientScopeException].
  ///
  /// [missingScopes] are the required scopes that were not granted, in the
  /// order they were required; [requiredScopes] is every required scope.
  InsufficientScopeException(this.missingScopes, this.requiredScopes)
      : super('Insufficient scope: missing ${missingScopes.join(' ')}');

  /// Scopes that were required but not granted, in required order.
  final List<String> missingScopes;

  /// Every scope that was required (deduplicated, in required order).
  final List<String> requiredScopes;
}

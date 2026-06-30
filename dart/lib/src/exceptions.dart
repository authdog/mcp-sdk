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

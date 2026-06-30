/// The verified identity resolved from a bearer access token.
///
/// This is the value an MCP server attaches to its request context to
/// authorize tool and resource calls.
class AuthInfo {
  /// Creates an [AuthInfo]. Only [token], [subject] and [username] are
  /// required; the remaining fields default to empty/null when the userinfo
  /// response does not carry them.
  const AuthInfo({
    required this.token,
    required this.subject,
    required this.username,
    this.email,
    this.scopes = const <String>[],
    this.expiresAt,
    this.user = const <String, dynamic>{},
  });

  /// The raw bearer access token that was verified.
  final String token;

  /// Stable identifier of the authenticated user (`user.id`).
  final String subject;

  /// The user's username (`user.userName`).
  final String username;

  /// The user's primary email address (first `user.emails` value), or `null`
  /// when none is present.
  final String? email;

  /// OAuth scopes granted to the token. The userinfo endpoint does not yet
  /// return scopes, so this is currently always empty.
  final List<String> scopes;

  /// Absolute UTC time at which the session expires, derived from
  /// `session.remainingSeconds`. `null` when the response carries no expiry.
  final DateTime? expiresAt;

  /// The full, raw user record returned by the userinfo endpoint.
  final Map<String, dynamic> user;
}

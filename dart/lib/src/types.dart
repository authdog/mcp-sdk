/// How [AuthdogVerifier] resolves a bearer token.
enum VerifierMode {
  /// Verify JWT-shaped tokens locally when an issuer is configured; send every
  /// other token through introspection (when configured) or userinfo.
  auto,

  /// Verify every token locally as a JWT. Requires an issuer.
  jwt,

  /// Always call the userinfo endpoint (the 0.1.0 behavior).
  userinfo,
}

/// Credentials and endpoint for opt-in RFC 7662 token introspection of opaque
/// tokens.
class IntrospectionOptions {
  /// Creates introspection settings. [endpoint] defaults to
  /// `{issuer}/introspect` when omitted.
  const IntrospectionOptions({
    required this.clientId,
    required this.clientSecret,
    this.endpoint,
  });

  /// Introspection endpoint URL, or `null` to use `{issuer}/introspect`.
  final String? endpoint;

  /// OAuth client id used for HTTP Basic authentication.
  final String clientId;

  /// OAuth client secret used for HTTP Basic authentication.
  final String clientSecret;
}

/// The verified identity resolved from a bearer access token.
///
/// This is the value an MCP server attaches to its request context to
/// authorize tool and resource calls.
class AuthInfo {
  /// Creates an [AuthInfo]. Only [token], [subject] and [username] are
  /// required; the remaining fields default to empty/null when the token or
  /// userinfo response does not carry them.
  const AuthInfo({
    required this.token,
    required this.subject,
    required this.username,
    this.email,
    this.scopes = const <String>[],
    this.expiresAt,
    this.user,
    this.claims,
  });

  /// The raw bearer access token that was verified.
  final String token;

  /// Stable identifier of the authenticated user (`user.id`, or `sub` for a
  /// locally verified or introspected token).
  final String subject;

  /// The user's username (`user.userName`; for JWT and introspection results
  /// `preferred_username`, else `username`, else the subject).
  final String username;

  /// The user's primary email address, or `null` when none is present.
  final String? email;

  /// OAuth scopes granted to the token. Always empty for userinfo results;
  /// populated from the `scope` / `scp` claim for JWT and introspection
  /// results.
  final List<String> scopes;

  /// Absolute UTC time at which the token or session expires, or `null` when
  /// unknown.
  final DateTime? expiresAt;

  /// The raw user record returned by the userinfo endpoint. `null` when the
  /// token was verified locally or by introspection (use [claims] instead).
  final Map<String, dynamic>? user;

  /// The verified JWT claims or the introspection response. `null` for
  /// userinfo results.
  final Map<String, dynamic>? claims;
}

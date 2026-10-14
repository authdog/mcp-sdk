import 'exceptions.dart';

/// The kind of failure a `WWW-Authenticate` challenge describes.
enum ChallengeKind {
  /// No credentials were presented (401, bare `Bearer`).
  missingToken,

  /// The token was rejected (401, `error="invalid_token"`).
  invalidToken,

  /// The token is valid but lacks scopes (403, `error="insufficient_scope"`).
  insufficientScope;

  /// Parses the wire name (`missing_token`, `invalid_token`,
  /// `insufficient_scope`). Throws [ArgumentError] for any other value.
  static ChallengeKind parse(String name) {
    switch (name) {
      case 'missing_token':
        return ChallengeKind.missingToken;
      case 'invalid_token':
        return ChallengeKind.invalidToken;
      case 'insufficient_scope':
        return ChallengeKind.insufficientScope;
      default:
        throw ArgumentError.value(name, 'kind', 'Unknown challenge kind');
    }
  }
}

/// An HTTP status and optional `WWW-Authenticate` header value.
class Challenge {
  /// Creates a [Challenge].
  const Challenge({required this.status, this.header});

  /// HTTP status code: 401, 403 or (from [challengeForError]) 503.
  final int status;

  /// Value for the `WWW-Authenticate` response header. `null` when the
  /// response must not carry a `Bearer` challenge (the 503 case).
  final String? header;

  @override
  bool operator ==(Object other) =>
      other is Challenge && other.status == status && other.header == header;

  @override
  int get hashCode => Object.hash(status, header);

  @override
  String toString() => 'Challenge($status, $header)';
}

String _quote(String value) {
  final escaped =
      value.replaceAllMapped(RegExp(r'[\\"]'), (m) => '\\${m[0]}');
  return '"$escaped"';
}

/// Builds the RFC 6750 / RFC 9728 `WWW-Authenticate` challenge for a failed
/// request: 401 when credentials are missing or rejected, 403 when the token
/// is valid but lacks scopes.
///
/// [scopes] is only used for [ChallengeKind.insufficientScope].
/// [resourceMetadataUrl] is appended last as `resource_metadata="..."`.
Challenge buildChallenge(
  ChallengeKind kind, {
  List<String>? scopes,
  String? resourceMetadataUrl,
}) {
  final params = <String>[];
  final status = kind == ChallengeKind.insufficientScope ? 403 : 401;
  if (kind == ChallengeKind.invalidToken) {
    params.add('error=${_quote('invalid_token')}');
  } else if (kind == ChallengeKind.insufficientScope) {
    params.add('error=${_quote('insufficient_scope')}');
    if (scopes != null && scopes.isNotEmpty) {
      params.add('scope=${_quote(scopes.join(' '))}');
    }
  }
  if (resourceMetadataUrl != null && resourceMetadataUrl.isNotEmpty) {
    params.add('resource_metadata=${_quote(resourceMetadataUrl)}');
  }
  return Challenge(
    status: status,
    header: params.isEmpty ? 'Bearer' : 'Bearer ${params.join(', ')}',
  );
}

/// Maps a verification error to an HTTP response.
///
/// An [AuthenticationException] is a 401 `invalid_token`, an
/// [InsufficientScopeException] a 403 naming the required scopes, and an
/// [ApiException] (the token could not be checked) a 503 with no `Bearer`
/// challenge, because the client did nothing wrong. Returns `null` for errors
/// this SDK does not own.
Challenge? challengeForError(Object error, {String? resourceMetadataUrl}) {
  if (error is InsufficientScopeException) {
    return buildChallenge(
      ChallengeKind.insufficientScope,
      scopes: error.requiredScopes,
      resourceMetadataUrl: resourceMetadataUrl,
    );
  }
  if (error is AuthenticationException) {
    return buildChallenge(
      ChallengeKind.invalidToken,
      resourceMetadataUrl: resourceMetadataUrl,
    );
  }
  if (error is ApiException) {
    return const Challenge(status: 503);
  }
  return null;
}

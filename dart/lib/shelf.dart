/// `shelf` middleware that authenticates MCP HTTP requests with an Authdog
/// verifier.
///
/// Import it explicitly (`package:authdog_mcp/shelf.dart`); it is not exported
/// from `package:authdog_mcp/authdog_mcp.dart`, so code that only verifies
/// tokens never loads `shelf`.
///
/// Neither Dart MCP package (`dart_mcp`, `mcp_dart`) defines an HTTP bearer
/// authentication hook, so this adapter sits in front of the MCP handler in a
/// `shelf` pipeline instead. It never re-implements verification.
library;

import 'package:shelf/shelf.dart';

import 'authdog_mcp.dart';

/// Resolves a bearer token to an [AuthInfo], or throws an [AuthdogException].
///
/// `AuthdogVerifier.verifyToken` has this shape; any function (for example a
/// test stub) does too.
typedef TokenVerifier = Future<AuthInfo> Function(String token);

/// `Request.context` key under which the verified [AuthInfo] is stored.
const String authdogAuthInfoContextKey = 'authdog.authInfo';

/// `Request.context` key under which the configured RFC 8707 resource
/// identifier is stored (only when `resource` was given).
const String authdogResourceContextKey = 'authdog.resource';

/// Returns the identity [authdogAuth] attached to [request], or `null` when the
/// request did not pass through the middleware.
AuthInfo? authInfoOf(Request request) {
  final value = request.context[authdogAuthInfoContextKey];
  return value is AuthInfo ? value : null;
}

/// The OAuth client id of [info]: the `client_id` claim, else `azp`, else the
/// subject.
String clientIdOf(AuthInfo info) {
  final claims = info.claims;
  if (claims != null) {
    final clientId = claims['client_id'];
    if (clientId is String && clientId.isNotEmpty) return clientId;
    final azp = claims['azp'];
    if (azp is String && azp.isNotEmpty) return azp;
  }
  return info.subject;
}

/// Creates a middleware that authenticates the request before the MCP handler.
///
/// Answers, without calling the inner handler:
///
/// * missing or malformed `Authorization` header: 401, `WWW-Authenticate: Bearer`
/// * token rejected: 401, `Bearer error="invalid_token"`
/// * token lacks a scope in [requiredScopes]: 403,
///   `error="insufficient_scope"` with `scope` listing the required scopes
/// * verification could not be completed (an [ApiException]): 503, no
///   challenge
///
/// `resource_metadata` is added to every challenge when [resourceMetadataUrl]
/// is set. On success the verified [AuthInfo] is available to the inner handler
/// through [authInfoOf] (and `request.context[authdogAuthInfoContextKey]`).
/// Responses never contain the bearer token. Exceptions this SDK does not own
/// are rethrown.
Middleware authdogAuth(
  TokenVerifier verify, {
  List<String> requiredScopes = const <String>[],
  String? resourceMetadataUrl,
  String? resource,
}) {
  return (Handler inner) {
    return (Request request) async {
      final token = _bearerToken(request.headers['authorization']);
      if (token == null) {
        return _challengeResponse(
          buildChallenge(
            ChallengeKind.missingToken,
            resourceMetadataUrl: resourceMetadataUrl,
          ),
          'Missing or malformed bearer token',
        );
      }

      final AuthInfo info;
      try {
        info = await verify(token);
        requireScopes(info.scopes, requiredScopes);
      } catch (error) {
        final challenge = challengeForError(
          error,
          resourceMetadataUrl: resourceMetadataUrl,
        );
        if (challenge == null) rethrow;
        return _challengeResponse(challenge, _messageFor(challenge.status));
      }

      return inner(
        request.change(
          context: <String, Object>{
            authdogAuthInfoContextKey: info,
            if (resource != null) authdogResourceContextKey: resource,
          },
        ),
      );
    };
  };
}

/// Extracts the token from `Bearer <token>` (scheme is case-insensitive), or
/// returns `null` when the header is absent or malformed.
String? _bearerToken(String? header) {
  if (header == null) return null;
  final match = RegExp(r'^bearer +(\S+)$', caseSensitive: false)
      .firstMatch(header.trim());
  return match?.group(1);
}

String _messageFor(int status) {
  switch (status) {
    case 401:
      return 'Invalid or expired token';
    case 403:
      return 'Insufficient scope';
    default:
      return 'Token verification is temporarily unavailable';
  }
}

Response _challengeResponse(Challenge challenge, String message) {
  final header = challenge.header;
  return Response(
    challenge.status,
    body: message,
    headers: <String, String>{
      'content-type': 'text/plain; charset=utf-8',
      if (header != null) 'www-authenticate': header,
    },
  );
}

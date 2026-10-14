import 'dart:convert';

import 'package:http/http.dart' as http;

import 'exceptions.dart';
import 'jwt.dart' show scopesFromClaims;
import 'types.dart';

/// RFC 7662 token introspection for opaque tokens.
///
/// `active` not true, a wrong issuer or audience, or a missing subject is a
/// rejected token ([AuthenticationException]). Everything else that goes
/// wrong, including the platform refusing our own client credentials, is an
/// [ApiException]: the token was not judged. Introspection is not retried.
Future<AuthInfo> introspectToken({
  required http.Client client,
  required IntrospectionOptions settings,
  required String? issuer,
  required String? audience,
  required Duration timeout,
  required String token,
}) async {
  final String endpoint;
  final explicit = settings.endpoint;
  if (explicit != null && explicit.isNotEmpty) {
    endpoint = explicit;
  } else if (issuer != null) {
    endpoint = '${_stripTrailingSlashes(issuer)}/introspect';
  } else {
    throw ApiException('Introspection needs an endpoint or an issuer');
  }

  final data = await _post(client, endpoint, settings, token, timeout);

  if (data['active'] != true) {
    throw AuthenticationException('Invalid or expired token');
  }
  final iss = data['iss'];
  if (issuer != null && iss != null && iss != issuer) {
    throw AuthenticationException('Invalid or expired token');
  }
  if (audience != null) {
    final aud = data['aud'];
    final List<Object?> audiences = aud is List
        ? aud
        : aud == null
            ? const <Object?>[]
            : <Object?>[aud];
    if (!audiences.contains(audience)) {
      throw AuthenticationException('Invalid or expired token');
    }
  }
  final sub = data['sub'];
  if (sub is! String || sub.isEmpty) {
    throw AuthenticationException('Invalid or expired token');
  }

  String? text(Object? value) =>
      value is String && value.isNotEmpty ? value : null;
  final exp = data['exp'];
  return AuthInfo(
    token: token,
    subject: sub,
    username: text(data['username']) ?? text(data['preferred_username']) ?? sub,
    email: text(data['email']),
    scopes: scopesFromClaims(data),
    expiresAt: exp is num
        ? DateTime.fromMillisecondsSinceEpoch((exp * 1000).round(), isUtc: true)
        : null,
    claims: data,
  );
}

Future<Map<String, dynamic>> _post(
  http.Client client,
  String endpoint,
  IntrospectionOptions settings,
  String token,
  Duration timeout,
) async {
  try {
    final credentials = base64.encode(
      utf8.encode('${settings.clientId}:${settings.clientSecret}'),
    );
    final response = await client
        .post(
          Uri.parse(endpoint),
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            'Accept': 'application/json',
            'Authorization': 'Basic $credentials',
          },
          body:
              'token=${Uri.encodeComponent(token)}&token_type_hint=access_token',
        )
        .timeout(timeout);
    if (response.statusCode < 200 || response.statusCode >= 300) {
      throw const FormatException('unexpected status');
    }
    final decoded = jsonDecode(response.body);
    if (decoded is! Map) throw const FormatException('invalid body');
    return Map<String, dynamic>.from(decoded);
  } catch (_) {
    throw ApiException(
      'Token introspection failed: the introspection endpoint did not return '
      'a usable response',
    );
  }
}

String _stripTrailingSlashes(String url) {
  var end = url.length;
  while (end > 0 && url[end - 1] == '/') {
    end--;
  }
  return url.substring(0, end);
}

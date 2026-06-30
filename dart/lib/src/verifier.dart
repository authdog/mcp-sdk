import 'dart:convert';

import 'package:http/http.dart' as http;

import 'exceptions.dart';
import 'types.dart';

/// User-Agent sent on every request to the Authdog userinfo endpoint.
const String userAgent = 'authdog-mcp-dart-sdk/0.1.0';

/// Verifies MCP bearer access tokens against the Authdog userinfo endpoint and
/// resolves them into an [AuthInfo] identity.
class AuthdogVerifier {
  /// Creates a verifier targeting the Authdog API at [baseUrl].
  ///
  /// A trailing slash on [baseUrl] is stripped. [timeout] is applied per
  /// request (default: 10 seconds). An [http.Client] may be injected for
  /// testing; when omitted, an internal client is created and should be
  /// released with [close].
  AuthdogVerifier({
    required String baseUrl,
    this.timeout = const Duration(seconds: 10),
    http.Client? client,
  })  : baseUrl = _stripTrailingSlash(baseUrl),
        _client = client ?? http.Client();

  /// Base URL of the Authdog API (e.g. `https://api.authdog.com`).
  final String baseUrl;

  /// Per-request timeout.
  final Duration timeout;

  final http.Client _client;

  static String _stripTrailingSlash(String url) =>
      url.endsWith('/') ? url.substring(0, url.length - 1) : url;

  /// Verifies a bearer access token by calling
  /// `GET {baseUrl}/v1/userinfo` with an `Authorization: Bearer` header.
  ///
  /// Returns the resolved [AuthInfo] on success.
  ///
  /// Throws [AuthenticationException] when the token is rejected (HTTP 401),
  /// and [ApiException] for any other non-2xx response, a malformed body, or a
  /// transport-level failure.
  Future<AuthInfo> verifyToken(String accessToken) async {
    final uri = Uri.parse('$baseUrl/v1/userinfo');

    http.Response response;
    try {
      response = await _client.get(
        uri,
        headers: {
          'Authorization': 'Bearer $accessToken',
          'User-Agent': userAgent,
        },
      ).timeout(timeout);
    } catch (e) {
      throw ApiException('Request failed: $e');
    }

    if (response.statusCode == 401) {
      throw AuthenticationException('Unauthorized - invalid or expired token');
    }

    if (response.statusCode < 200 || response.statusCode >= 300) {
      throw ApiException(
        'HTTP error ${response.statusCode}: ${response.body}',
      );
    }

    Map<String, dynamic> data;
    try {
      data = jsonDecode(response.body) as Map<String, dynamic>;
    } catch (e) {
      throw ApiException('Invalid JSON response: $e');
    }

    return _toAuthInfo(accessToken, data);
  }

  /// Releases the underlying HTTP client. Call this when the verifier owns its
  /// client (i.e. none was injected) and is no longer needed.
  void close() => _client.close();

  static AuthInfo _toAuthInfo(String accessToken, Map<String, dynamic> data) {
    final user = (data['user'] as Map<String, dynamic>?) ?? const {};

    String? email;
    final emails = user['emails'];
    if (emails is List) {
      for (final entry in emails) {
        if (entry is Map &&
            entry['value'] is String &&
            (entry['value'] as String).isNotEmpty) {
          email = entry['value'] as String;
          break;
        }
      }
    }

    DateTime? expiresAt;
    final session = data['session'];
    if (session is Map && session['remainingSeconds'] is num) {
      final remaining = (session['remainingSeconds'] as num).toInt();
      expiresAt = DateTime.now().toUtc().add(Duration(seconds: remaining));
    }

    return AuthInfo(
      token: accessToken,
      subject: (user['id'] as String?) ?? '',
      username: (user['userName'] as String?) ?? '',
      email: email,
      scopes: const [],
      expiresAt: expiresAt,
      user: Map<String, dynamic>.from(user),
    );
  }
}

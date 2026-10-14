import 'dart:convert';

import 'package:authdog_mcp/authdog_mcp.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

const baseUrl = 'https://api.authdog.com';
final userinfoUri = Uri.parse('$baseUrl/v1/userinfo');

final userinfoPayload = <String, dynamic>{
  'meta': {'code': 200, 'message': 'Success'},
  'session': {'remainingSeconds': 3600},
  'user': {
    'id': 'user-123',
    'externalId': 'external-1',
    'userName': 'jdoe',
    'displayName': 'Jane Doe',
    'emails': [
      {'value': 'jane@example.com', 'type': null}
    ],
    'provider': 'google-oauth20',
    'environmentId': 'env-1',
  },
};

/// Builds a verifier whose HTTP client is backed by [handler], so tests never
/// touch a live Authdog instance.
AuthdogVerifier verifierWith(
  Future<http.Response> Function(http.Request request) handler,
) {
  return AuthdogVerifier(baseUrl: baseUrl, client: MockClient(handler));
}

void main() {
  group('AuthdogVerifier', () {
    test('uses a 10 second timeout by default', () {
      final verifier = AuthdogVerifier(baseUrl: baseUrl);
      expect(verifier.baseUrl, baseUrl);
      expect(verifier.timeout, const Duration(seconds: 10));
    });

    test('strips a trailing slash from the base URL', () {
      final verifier = AuthdogVerifier(baseUrl: '$baseUrl/');
      expect(verifier.baseUrl, baseUrl);
    });

    test('accepts a custom timeout', () {
      final verifier =
          AuthdogVerifier(baseUrl: baseUrl, timeout: const Duration(seconds: 5));
      expect(verifier.timeout, const Duration(seconds: 5));
    });

    test('verifies a token and maps the identity', () async {
      late http.Request captured;
      final verifier = verifierWith((request) async {
        captured = request;
        return http.Response(
          jsonEncode(userinfoPayload),
          200,
          headers: {'content-type': 'application/json'},
        );
      });

      final info = await verifier.verifyToken('test-token');

      expect(info.token, 'test-token');
      expect(info.subject, 'user-123');
      expect(info.username, 'jdoe');
      expect(info.email, 'jane@example.com');
      expect(info.scopes, isEmpty);
      expect(info.user!['provider'], 'google-oauth20');
      expect(info.claims, isNull);

      // remainingSeconds maps to roughly an hour from now (UTC).
      expect(info.expiresAt, isNotNull);
      expect(info.expiresAt!.isUtc, isTrue);
      final delta = info.expiresAt!.difference(DateTime.now().toUtc());
      expect(delta.inSeconds, greaterThan(3500));
      expect(delta.inSeconds, lessThanOrEqualTo(3600));

      // Correct request was sent.
      expect(captured.method, 'GET');
      expect(captured.url, userinfoUri);
      expect(captured.headers['Authorization'], 'Bearer test-token');
      expect(captured.headers['User-Agent'], userAgent);
    });

    test('rejects mode jwt without an issuer at construction', () {
      expect(
        () => AuthdogVerifier(baseUrl: baseUrl, mode: VerifierMode.jwt),
        throwsArgumentError,
      );
    });

    test('rejects an algorithm list without an asymmetric algorithm', () {
      expect(
        () => AuthdogVerifier(
          baseUrl: baseUrl,
          issuer: 'https://issuer.example.test',
          algorithms: const ['HS256', 'none'],
        ),
        throwsArgumentError,
      );
    });

    test('an empty token is rejected without a request', () async {
      var calls = 0;
      final verifier = verifierWith((_) async {
        calls++;
        return http.Response('', 200);
      });

      await expectLater(
        verifier.verifyToken('   '),
        throwsA(isA<AuthenticationException>()),
      );
      expect(calls, 0);
    });

    test('maps a missing email to null', () async {
      final payload = {
        'session': {'remainingSeconds': 60},
        'user': {'id': 'u1', 'userName': 'noemail', 'emails': []},
      };
      final verifier =
          verifierWith((_) async => http.Response(jsonEncode(payload), 200));

      final info = await verifier.verifyToken('t');
      expect(info.email, isNull);
    });

    test('maps a missing session to a null expiry', () async {
      final payload = {
        'user': {
          'id': 'u1',
          'userName': 'nosession',
          'emails': [
            {'value': 'a@b.com'}
          ],
        },
      };
      final verifier =
          verifierWith((_) async => http.Response(jsonEncode(payload), 200));

      final info = await verifier.verifyToken('t');
      expect(info.expiresAt, isNull);
    });

    test('throws AuthenticationException on HTTP 401', () async {
      final verifier = verifierWith((_) async => http.Response('', 401));

      expect(
        () => verifier.verifyToken('invalid-token'),
        throwsA(
          isA<AuthenticationException>().having(
            (e) => e.message,
            'message',
            contains('Unauthorized - invalid or expired token'),
          ),
        ),
      );
    });

    test('throws ApiException on a server error', () async {
      final verifier = verifierWith(
        (_) async => http.Response(
          jsonEncode({'error': 'Failed to fetch user info'}),
          500,
        ),
      );

      expect(
        () => verifier.verifyToken('test-token'),
        throwsA(
          isA<ApiException>()
              .having((e) => e.message, 'message', contains('HTTP error 500')),
        ),
      );
    });

    test('throws ApiException on a transport error', () async {
      final verifier =
          verifierWith((_) async => throw http.ClientException('boom'));

      expect(
        () => verifier.verifyToken('test-token'),
        throwsA(
          isA<ApiException>()
              .having((e) => e.message, 'message', contains('Request failed')),
        ),
      );
    });

    test('throws ApiException on a malformed body', () async {
      final verifier =
          verifierWith((_) async => http.Response('not json', 200));

      expect(
        () => verifier.verifyToken('test-token'),
        throwsA(isA<ApiException>()),
      );
    });
  });
}

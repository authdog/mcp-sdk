import 'dart:convert';
import 'dart:io';

import 'package:authdog_mcp/authdog_mcp.dart';
import 'package:test/test.dart';

/// Runs the shared vectors in ../conformance against a real local HTTP server.
List<Map<String, dynamic>> loadVectors() {
  final dir = Directory('../conformance/vectors');
  final vectors = <Map<String, dynamic>>[];
  for (final file in dir.listSync().whereType<File>()) {
    if (!file.path.endsWith('.json')) continue;
    final doc = jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;
    vectors.addAll((doc['vectors'] as List).cast<Map<String, dynamic>>());
  }
  return vectors;
}

class Seen {
  Seen(this.method, this.uri, this.authorization);
  final String method;
  final String uri;
  final String? authorization;
}

void main() {
  final vectors = loadVectors();

  test('loads vectors', () => expect(vectors, isNotEmpty));

  for (final vector in vectors) {
    final id = vector['id'] as String;
    test('$id: ${vector['description']}', () async {
      final token = vector['token'] as String;
      final up = vector['upstream'] as Map<String, dynamic>;
      final config = (vector['config'] as Map<String, dynamic>?) ?? const {};
      final want = vector['expect'] as Map<String, dynamic>;
      final seen = <Seen>[];

      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      server.listen((request) async {
        seen.add(Seen(
          request.method,
          request.uri.toString(),
          request.headers.value('authorization'),
        ));
        if (up['drop'] == true) {
          final socket = await request.response.detachSocket();
          socket.destroy();
          return;
        }
        final delay = up['delayMs'] as int?;
        if (delay != null) {
          await Future<void>.delayed(Duration(milliseconds: delay));
        }
        final body = up.containsKey('rawBody')
            ? up['rawBody'] as String
            : jsonEncode(up['body'] ?? <String, dynamic>{});
        try {
          request.response
            ..statusCode = (up['status'] as int?) ?? 200
            ..headers.contentType = ContentType.json
            ..write(body);
          await request.response.close();
        } catch (_) {
          // client gave up (timeout vector)
        }
      });

      try {
        final base = 'http://127.0.0.1:${server.port}'
            '${(config['baseUrlSuffix'] as String?) ?? ''}';
        final timeoutMs = (config['timeoutMs'] as int?) ?? 10000;
        final verifier = AuthdogVerifier(
          baseUrl: base,
          timeout: Duration(milliseconds: timeoutMs),
        );

        AuthInfo? info;
        Object? failure;
        try {
          info = await verifier.verifyToken(token);
        } on AuthdogException catch (e) {
          failure = e;
        } finally {
          verifier.close();
        }

        switch (want['outcome'] as String) {
          case 'ok':
            expect(failure, isNull, reason: 'unexpected error');
            final a = (want['authInfo'] as Map<String, dynamic>?) ?? const {};
            expect(info!.token, token);
            if (a.containsKey('subject')) expect(info.subject, a['subject']);
            if (a.containsKey('username')) expect(info.username, a['username']);
            if (a.containsKey('email')) expect(info.email, a['email']);
            expect(info.scopes, isEmpty);
            if (a.containsKey('hasExpiresAt')) {
              expect(info.expiresAt != null, a['hasExpiresAt']);
            }
            if (a.containsKey('expiresInSecondsApprox')) {
              final delta =
                  info.expiresAt!.difference(DateTime.now().toUtc()).inSeconds;
              expect((delta - (a['expiresInSecondsApprox'] as int)).abs(),
                  lessThan(5));
            }
          case 'authentication_error':
            expect(failure, isA<AuthenticationException>());
          default:
            expect(failure, isA<ApiException>());
        }

        if (want.containsKey('requests')) {
          expect(seen.length, want['requests']);
        }
        final req = want['request'] as Map<String, dynamic>?;
        if (req != null && seen.isNotEmpty) {
          if (req.containsKey('method')) expect(seen.first.method, req['method']);
          if (req.containsKey('path')) expect(seen.first.uri, req['path']);
          if (req.containsKey('authorization')) {
            expect(seen.first.authorization, req['authorization']);
          }
        }
        if (failure != null &&
            (want['messageMustNotContainToken'] ?? true) == true &&
            token.trim().isNotEmpty) {
          expect(failure.toString(), isNot(contains(token)));
        }
      } finally {
        await server.close(force: true);
      }
    });
  }
}

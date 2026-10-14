import 'dart:convert';
import 'dart:io';

import 'package:authdog_mcp/authdog_mcp.dart';
import 'package:test/test.dart';

/// Runs the jwt tier in ../conformance/jwt against a real local HTTP server.
List<Map<String, dynamic>> loadVectors() {
  final dir = Directory('../conformance/jwt');
  final vectors = <Map<String, dynamic>>[];
  for (final file in dir.listSync().whereType<File>()) {
    if (!file.path.endsWith('.json')) continue;
    final doc = jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;
    vectors.addAll((doc['vectors'] as List).cast<Map<String, dynamic>>());
  }
  return vectors;
}

Future<void> reply(HttpRequest request, Map<String, dynamic> r) async {
  final delay = r['delayMs'] as int?;
  if (delay != null && delay > 0) {
    await Future<void>.delayed(Duration(milliseconds: delay));
  }
  final body = r.containsKey('rawBody')
      ? r['rawBody'] as String
      : jsonEncode(r['body'] ?? <String, dynamic>{});
  try {
    request.response
      ..statusCode = (r['status'] as int?) ?? 200
      ..headers.contentType = ContentType.json
      ..write(body);
    await request.response.close();
  } catch (_) {
    // client gave up (timeout)
  }
}

void main() {
  final vectors = loadVectors();
  late HttpServer server;
  Map<String, dynamic> current = <String, dynamic>{};
  var hits = <String, int>{};

  setUpAll(() async {
    server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    server.listen((request) async {
      final path = request.uri.path;
      final index = hits[path] ?? 0;
      hits[path] = index + 1;
      final body = await utf8.decoder.bind(request).join();

      final upstream = current['upstream'] as Map<String, dynamic>;
      final routes = upstream['routes'] as Map<String, dynamic>;
      final route = routes[path] as Map<String, dynamic>?;
      if (route == null) {
        return reply(request, {'status': 404});
      }
      final method = route['requireMethod'] as String?;
      if (method != null && request.method != method) {
        return reply(request, {'status': 405});
      }
      final auth = route['requireAuthorization'] as String?;
      if (auth != null && request.headers.value('authorization') != auth) {
        return reply(request, {'status': 401});
      }
      final wantBody = route['requireBody'] as String?;
      if (wantBody != null && body != wantBody) {
        return reply(request, {'status': 400});
      }
      final sequence = route['sequence'] as List<dynamic>?;
      if (sequence != null) {
        final i = index < sequence.length ? index : sequence.length - 1;
        return reply(request, sequence[i] as Map<String, dynamic>);
      }
      return reply(request, route);
    });
  });

  tearDownAll(() async {
    await server.close(force: true);
  });

  test('loads vectors', () => expect(vectors, isNotEmpty));

  void check(
    Map<String, dynamic> want,
    AuthInfo? info,
    Object? failure,
    String token,
  ) {
    switch (want['outcome'] as String) {
      case 'ok':
        expect(failure, isNull, reason: 'unexpected error: $failure');
        final a = (want['authInfo'] as Map<String, dynamic>?) ?? const {};
        if (a.containsKey('subject')) expect(info!.subject, a['subject']);
        if (a.containsKey('username')) expect(info!.username, a['username']);
        if (a.containsKey('email')) expect(info!.email, a['email']);
        if (a.containsKey('scopes')) expect(info!.scopes, a['scopes']);
        if (a.containsKey('hasExpiresAt')) {
          expect(info!.expiresAt != null, a['hasExpiresAt']);
        }
        if (a.containsKey('expiresAtEpoch')) {
          expect(
            info!.expiresAt!.millisecondsSinceEpoch ~/ 1000,
            a['expiresAtEpoch'],
          );
        }
      case 'authentication_error':
        expect(failure, isA<AuthenticationException>());
      default:
        expect(failure, isA<ApiException>());
    }
    if (failure != null && token.trim().isNotEmpty) {
      expect(failure.toString(), isNot(contains(token)));
    }
  }

  for (final vector in vectors) {
    test('${vector['id']}: ${vector['description']}', () async {
      current = vector;
      hits = <String, int>{};
      final base = 'http://127.0.0.1:${server.port}';
      final c = vector['config'] as Map<String, dynamic>;
      var clockMs =
          ((c['nowEpoch'] as int?) ?? DateTime.now().millisecondsSinceEpoch ~/ 1000) *
              1000;

      String? sub(Object? value) =>
          value is String ? value.replaceAll('{{base}}', base) : null;

      final intro = c['introspection'] as Map<String, dynamic>?;
      final verifier = AuthdogVerifier(
        baseUrl: base,
        mode: VerifierMode.values.byName((c['mode'] as String?) ?? 'auto'),
        issuer: c['issuer'] as String?,
        audience: c['audience'] as String?,
        jwksUri: sub(c['jwksUri']),
        clockSkew: Duration(seconds: (c['clockSkewSeconds'] as int?) ?? 60),
        maxRetries: (c['maxRetries'] as int?) ?? 0,
        retryBaseDelay:
            Duration(milliseconds: (c['retryBaseDelayMs'] as int?) ?? 100),
        jwksCacheTtl: Duration(seconds: (c['jwksCacheSeconds'] as int?) ?? 300),
        jwksCooldown: Duration(seconds: (c['jwksCooldownSeconds'] as int?) ?? 30),
        userinfoCacheTtl:
            Duration(seconds: (c['userinfoCacheSeconds'] as int?) ?? 0),
        introspection: intro == null
            ? null
            : IntrospectionOptions(
                endpoint: sub(intro['endpoint']),
                clientId: intro['clientId'] as String,
                clientSecret: intro['clientSecret'] as String,
              ),
        now: () => DateTime.fromMillisecondsSinceEpoch(clockMs, isUtc: true),
      );

      Future<void> run(String token, Map<String, dynamic> want) async {
        AuthInfo? info;
        Object? failure;
        try {
          info = await verifier.verifyToken(token);
        } on AuthdogException catch (e) {
          failure = e;
        }
        check(want, info, failure, token);
      }

      try {
        final steps = vector['steps'] as List<dynamic>?;
        final concurrent = vector['concurrent'] as int?;
        if (steps != null) {
          for (final raw in steps) {
            final step = raw as Map<String, dynamic>;
            clockMs += ((step['advanceSeconds'] as int?) ?? 0) * 1000;
            await run(
              (step['token'] as String?) ?? vector['token'] as String,
              step['expect'] as Map<String, dynamic>,
            );
          }
        } else if (concurrent != null) {
          await Future.wait(
            List<Future<void>>.generate(
              concurrent,
              (_) => run(
                vector['token'] as String,
                vector['expect'] as Map<String, dynamic>,
              ),
            ),
          );
        } else {
          await run(
            vector['token'] as String,
            vector['expect'] as Map<String, dynamic>,
          );
        }

        final after = vector['expectAfter'] as Map<String, dynamic>?;
        final expectInline = vector['expect'] as Map<String, dynamic>?;
        final wantHits = (after?['requestsTo'] ?? expectInline?['requestsTo'])
            as Map<String, dynamic>?;
        for (final entry in (wantHits ?? const <String, dynamic>{}).entries) {
          expect(hits[entry.key] ?? 0, entry.value,
              reason: 'requests to ${entry.key}');
        }
      } finally {
        verifier.close();
      }
    });
  }
}

import 'package:authdog_mcp/authdog_mcp.dart';
import 'package:authdog_mcp/shelf.dart';
import 'package:shelf/shelf.dart';
import 'package:test/test.dart';

const secretToken = 'tok-secret-123';
const metadataUrl = 'https://mcp.example.com/.well-known/oauth-protected-resource';

const info = AuthInfo(
  token: secretToken,
  subject: 'user-1',
  username: 'jdoe',
  email: 'jane@example.com',
  scopes: <String>['read', 'write'],
  claims: <String, dynamic>{'azp': 'client-9'},
);

Request requestWith(String? authorization) {
  return Request(
    'POST',
    Uri.parse('https://mcp.example.com/mcp'),
    headers: <String, String>{
      if (authorization != null) 'authorization': authorization,
    },
  );
}

/// Runs the middleware around an inner handler that records what it saw.
Future<({Response response, List<Request> seen})> run(
  Middleware middleware,
  String? authorization,
) async {
  final seen = <Request>[];
  final handler = middleware((Request request) {
    seen.add(request);
    return Response.ok('inner');
  });
  final response = await handler(requestWith(authorization));
  return (response: response, seen: seen);
}

Future<AuthInfo> Function(String) returning(AuthInfo value) =>
    (String token) async => value;

Future<AuthInfo> Function(String) throwing(Object error) =>
    (String token) async => throw error;

void main() {
  test('authenticated request reaches the handler with identity in context',
      () async {
    final result = await run(
      authdogAuth(
        returning(info),
        requiredScopes: <String>['read'],
        resource: 'https://mcp.example.com/mcp',
      ),
      'Bearer $secretToken',
    );
    expect(result.response.statusCode, 200);
    expect(result.seen, hasLength(1));
    final seen = result.seen.single;
    final identity = authInfoOf(seen);
    expect(identity, isNotNull);
    expect(identity!.subject, 'user-1');
    expect(identity.scopes, <String>['read', 'write']);
    expect(clientIdOf(identity), 'client-9');
    expect(seen.context[authdogResourceContextKey], 'https://mcp.example.com/mcp');
  });

  test('passes the parsed token to the verifier (scheme case-insensitive)',
      () async {
    String? received;
    final result = await run(
      authdogAuth((String token) async {
        received = token;
        return info;
      }),
      'bearer $secretToken',
    );
    expect(result.response.statusCode, 200);
    expect(received, secretToken);
  });

  test('clientIdOf falls back to the subject', () {
    const bare = AuthInfo(token: 't', subject: 'sub-1', username: 'u');
    expect(clientIdOf(bare), 'sub-1');
  });

  test('rejected token is 401 invalid_token with resource_metadata', () async {
    final result = await run(
      authdogAuth(
        throwing(AuthenticationException('bad')),
        resourceMetadataUrl: metadataUrl,
      ),
      'Bearer $secretToken',
    );
    expect(result.response.statusCode, 401);
    expect(
      result.response.headers['www-authenticate'],
      'Bearer error="invalid_token", resource_metadata="$metadataUrl"',
    );
    expect(result.seen, isEmpty);
    expect(await result.response.readAsString(), isNot(contains(secretToken)));
  });

  test('missing header is a bare Bearer 401', () async {
    final result = await run(authdogAuth(returning(info)), null);
    expect(result.response.statusCode, 401);
    expect(result.response.headers['www-authenticate'], 'Bearer');
    expect(result.seen, isEmpty);
  });

  test('missing header carries resource_metadata when configured', () async {
    final result = await run(
      authdogAuth(returning(info), resourceMetadataUrl: metadataUrl),
      null,
    );
    expect(
      result.response.headers['www-authenticate'],
      'Bearer resource_metadata="$metadataUrl"',
    );
  });

  test('malformed headers are 401 Bearer and never call the verifier',
      () async {
    var calls = 0;
    final middleware = authdogAuth((String token) async {
      calls++;
      return info;
    });
    for (final header in <String>[
      'Basic dXNlcjpwYXNz',
      'Bearer',
      'Bearer ',
      'Bearer two tokens',
      secretToken,
    ]) {
      final result = await run(middleware, header);
      expect(result.response.statusCode, 401, reason: header);
      expect(result.response.headers['www-authenticate'], 'Bearer',
          reason: header);
      expect(result.seen, isEmpty, reason: header);
    }
    expect(calls, 0);
  });

  test('insufficient scope is 403 listing the required scopes', () async {
    final result = await run(
      authdogAuth(
        returning(info),
        requiredScopes: <String>['read', 'admin'],
        resourceMetadataUrl: metadataUrl,
      ),
      'Bearer $secretToken',
    );
    expect(result.response.statusCode, 403);
    expect(
      result.response.headers['www-authenticate'],
      'Bearer error="insufficient_scope", scope="read admin", '
      'resource_metadata="$metadataUrl"',
    );
    expect(result.seen, isEmpty);
  });

  test('verifier throwing InsufficientScopeException is 403', () async {
    final result = await run(
      authdogAuth(
        throwing(InsufficientScopeException(<String>['x'], <String>['x'])),
      ),
      'Bearer $secretToken',
    );
    expect(result.response.statusCode, 403);
  });

  test('API error is 503 with no challenge and never authenticated', () async {
    final result = await run(
      authdogAuth(throwing(ApiException('upstream down'))),
      'Bearer $secretToken',
    );
    expect(result.response.statusCode, 503);
    expect(result.response.headers.containsKey('www-authenticate'), isFalse);
    expect(result.seen, isEmpty);
    expect(await result.response.readAsString(), isNot(contains(secretToken)));
  });

  test('unrelated errors are rethrown', () async {
    final handler = authdogAuth(throwing(StateError('boom')))(
      (Request request) => Response.ok('inner'),
    );
    await expectLater(
      handler(requestWith('Bearer $secretToken')),
      throwsA(isA<StateError>()),
    );
  });

  test('authInfoOf is null outside the middleware', () {
    expect(authInfoOf(requestWith(null)), isNull);
  });
}

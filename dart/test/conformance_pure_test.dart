import 'dart:convert';
import 'dart:io';

import 'package:authdog_mcp/authdog_mcp.dart';
import 'package:test/test.dart';

/// Runs the pure-function vectors in ../conformance/pure.
List<Map<String, dynamic>> loadVectors() {
  final dir = Directory('../conformance/pure');
  final vectors = <Map<String, dynamic>>[];
  for (final file in dir.listSync().whereType<File>()) {
    if (!file.path.endsWith('.json')) continue;
    final doc = jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;
    vectors.addAll((doc['vectors'] as List).cast<Map<String, dynamic>>());
  }
  return vectors;
}

List<String>? strings(Object? value) =>
    value == null ? null : List<String>.from(value as List);

void main() {
  final vectors = loadVectors();

  test('loads vectors', () => expect(vectors, isNotEmpty));

  for (final vector in vectors) {
    test('${vector['id']}: ${vector['description']}', () {
      final op = vector['op'] as String;
      final input = vector['input'] as Map<String, dynamic>;
      final want = vector['expect'] as Map<String, dynamic>;

      Object? run() {
        switch (op) {
          case 'requireScopes':
            requireScopes(
              strings(input['granted'])!,
              strings(input['required'])!,
            );
            return null;
          case 'challenge':
            return buildChallenge(
              ChallengeKind.parse(input['kind'] as String),
              scopes: strings(input['scopes']),
              resourceMetadataUrl: input['resourceMetadataUrl'] as String?,
            );
          case 'resourceMetadata':
            return buildProtectedResourceMetadata(
              resource: input['resource'] as String,
              authorizationServers: strings(input['authorizationServers']),
              scopesSupported: strings(input['scopesSupported']),
              resourceName: input['resourceName'] as String?,
            );
          default:
            throw StateError('unknown op $op');
        }
      }

      if (want['error'] == 'invalid_argument') {
        expect(run, throwsArgumentError);
      } else if (want['error'] == 'insufficient_scope') {
        expect(
          run,
          throwsA(
            isA<InsufficientScopeException>().having(
              (e) => e.missingScopes,
              'missingScopes',
              want['missing'],
            ),
          ),
        );
      } else if (op == 'requireScopes') {
        expect(run, returnsNormally);
      } else if (op == 'challenge') {
        final challenge = run() as Challenge;
        expect(challenge.status, want['status']);
        expect(challenge.header, want['header']);
      } else {
        final doc = run() as Map<String, Object>;
        final expected = want['document'] as Map<String, dynamic>;
        expect(doc, equals(expected));
        // Key order is part of the contract.
        expect(doc.keys.toList(), expected.keys.toList());
      }
    });
  }
}

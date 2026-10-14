import 'exceptions.dart';

/// Throws [InsufficientScopeException] unless every scope in [required] is in
/// [granted].
///
/// Comparison is exact and case sensitive; a longer granted scope never
/// satisfies a shorter one. Duplicates in [required] are reported once, and
/// missing scopes are listed in required order.
void requireScopes(Iterable<String> granted, Iterable<String> required) {
  final have = granted.toSet();
  final wanted = <String>[];
  for (final scope in required) {
    if (!wanted.contains(scope)) wanted.add(scope);
  }
  final missing = wanted.where((s) => !have.contains(s)).toList();
  if (missing.isNotEmpty) {
    throw InsufficientScopeException(missing, wanted);
  }
}

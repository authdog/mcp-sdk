import 'dart:convert';

import 'package:http/http.dart' as http;

import 'exceptions.dart';
import 'retry.dart';

/// A JSON Web Key as a decoded JSON object.
typedef Jwk = Map<String, dynamic>;

const int _maxStaleMs = 24 * 60 * 60 * 1000;

/// Keeps the issuer's signing keys.
///
/// - Concurrent callers share one in-flight fetch (no stampede).
/// - Keys are refreshed after [cacheTtl]; if the refresh fails the cached keys
///   keep being used (for at most a day), so an issuer outage does not take
///   verification down.
/// - A token naming an unknown `kid` triggers at most one refresh per
///   [cooldown], so a flood of bad tokens cannot hammer the issuer, while a
///   rotated key is picked up quickly.
/// - With no cached keys, a failed fetch is an [ApiException] (fail closed).
class JwksStore {
  /// Creates a store that fetches keys from [uri].
  JwksStore({
    required this.uri,
    required this.client,
    required this.timeout,
    required this.cacheTtl,
    required this.cooldown,
    required this.retry,
    required this.now,
  });

  /// JWKS document URL.
  final Uri uri;

  /// HTTP client used for the fetch.
  final http.Client client;

  /// Per-request timeout.
  final Duration timeout;

  /// How long fetched keys are considered fresh.
  final Duration cacheTtl;

  /// Minimum gap between fetch attempts caused by a stale cache or unknown kid.
  final Duration cooldown;

  /// Retry policy for the fetch.
  final RetryPolicy retry;

  /// Injectable clock.
  final DateTime Function() now;

  List<Jwk>? _keys;
  int _fetchedAt = 0;
  int? _lastAttempt;
  Future<void>? _inflight;

  int _nowMs() => now().millisecondsSinceEpoch;

  /// Returns the keys to try for a token whose header names [kid] (or `null`).
  Future<List<Jwk>> keysFor(String? kid) async {
    final at = _nowMs();
    final cached = _keys;
    if (cached == null) {
      await _refresh();
      return _keys ?? const <Jwk>[];
    }
    final stale = at - _fetchedAt >= cacheTtl.inMilliseconds;
    final unknownKid = kid != null && !cached.any((k) => k['kid'] == kid);
    if ((stale || unknownKid) && _cooldownElapsed(at)) {
      try {
        await _refresh();
      } on ApiException {
        if (at - _fetchedAt > _maxStaleMs) rethrow;
        // Otherwise keep serving the cached keys.
      }
    }
    return _keys ?? cached;
  }

  bool _cooldownElapsed(int at) {
    final last = _lastAttempt;
    return last == null || at - last >= cooldown.inMilliseconds;
  }

  Future<void> _refresh() {
    final existing = _inflight;
    if (existing != null) return existing;
    _lastAttempt = _nowMs();
    final future = _fetch().whenComplete(() {
      _inflight = null;
    });
    _inflight = future;
    return future;
  }

  Future<void> _fetch() async {
    try {
      final response = await sendWithRetry(
        () => client.get(uri).timeout(timeout),
        retry,
      );
      if (response.statusCode < 200 || response.statusCode >= 300) {
        throw const FormatException('unexpected status');
      }
      final data = jsonDecode(response.body);
      if (data is! Map || data['keys'] is! List) {
        throw const FormatException('invalid JWKS');
      }
      final keys = <Jwk>[];
      for (final entry in data['keys'] as List<dynamic>) {
        if (entry is Map) keys.add(Map<String, dynamic>.from(entry));
      }
      _keys = keys;
      _fetchedAt = _nowMs();
    } catch (_) {
      throw ApiException(
        'Token verification failed: could not reach the JWKS endpoint or it '
        'returned an invalid response',
      );
    }
  }
}

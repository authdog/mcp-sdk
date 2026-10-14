import 'dart:async';
import 'dart:math';

import 'package:http/http.dart' as http;

/// Opt-in retry settings for idempotent requests.
class RetryPolicy {
  /// Creates a [RetryPolicy]. [maxRetries] counts retries after the first
  /// attempt (default 0: retry is opt-in).
  const RetryPolicy({
    this.maxRetries = 0,
    this.baseDelay = const Duration(milliseconds: 100),
  });

  /// Retries after the first attempt.
  final int maxRetries;

  /// Base backoff; doubles on every attempt with jitter.
  final Duration baseDelay;
}

const Set<int> _retryableStatus = {502, 503, 504};

final Random _random = Random();

/// Runs an idempotent request, retrying transient failures (a timeout, or a
/// 502, 503 or 504 response) with bounded, jittered exponential backoff.
///
/// A 401 or any other status is never retried, and neither is a transport
/// error other than a timeout. After the last attempt the final response is
/// returned (or the final [TimeoutException] rethrown) for the caller to map.
Future<http.Response> sendWithRetry(
  Future<http.Response> Function() run,
  RetryPolicy policy,
) async {
  final max = policy.maxRetries < 0 ? 0 : policy.maxRetries;
  for (var attempt = 0;; attempt++) {
    http.Response response;
    try {
      response = await run();
    } on TimeoutException {
      if (attempt >= max) rethrow;
      await _backoff(policy, attempt);
      continue;
    }
    if (attempt < max && _retryableStatus.contains(response.statusCode)) {
      await _backoff(policy, attempt);
      continue;
    }
    return response;
  }
}

Future<void> _backoff(RetryPolicy policy, int attempt) {
  final factor = 1 << (attempt > 20 ? 20 : attempt);
  final millis = policy.baseDelay.inMilliseconds *
      factor *
      (0.5 + _random.nextDouble() / 2);
  return Future<void>.delayed(Duration(microseconds: (millis * 1000).round()));
}

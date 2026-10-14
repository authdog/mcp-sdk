import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:pointycastle/export.dart' as pc;

import 'exceptions.dart';
import 'introspection.dart';
import 'jwt.dart';
import 'retry.dart';
import 'types.dart';

/// User-Agent sent on every request to the Authdog userinfo endpoint.
const String userAgent = 'authdog-mcp-dart-sdk/0.1.0';

const int _maxUserinfoCacheEntries = 1000;

class _CacheEntry {
  _CacheEntry(this.info, this.validUntilMs);

  final AuthInfo info;
  final int validUntilMs;
}

/// Verifies MCP bearer access tokens and resolves them into an [AuthInfo]
/// identity.
///
/// Verification order:
///
/// 1. An empty or whitespace token is an [AuthenticationException]; no request
///    is made.
/// 2. With an [issuer] and a [mode] other than [VerifierMode.userinfo], a
///    token that is JWT-shaped (or any token in [VerifierMode.jwt]) is verified
///    locally against the issuer's JWKS. A failure is final: it is never
///    retried against userinfo.
/// 3. With [introspection] configured and a [mode] other than
///    [VerifierMode.userinfo], the token is introspected (RFC 7662).
/// 4. Otherwise the Authdog userinfo endpoint is called (with an optional
///    cache).
class AuthdogVerifier {
  /// Creates a verifier targeting the Authdog API at [baseUrl].
  ///
  /// A trailing slash on [baseUrl] is stripped. [timeout] is applied per
  /// request (default: 10 seconds). An [http.Client] may be injected for
  /// testing; when omitted, an internal client is created and should be
  /// released with [close].
  ///
  /// With no [issuer], [VerifierMode.auto] behaves exactly like 0.1.0
  /// (userinfo only).
  ///
  /// - [mode]: how tokens are resolved (default [VerifierMode.auto]).
  /// - [issuer]: expected `iss`; enables local verification.
  /// - [audience]: expected `aud`; not checked when `null`.
  /// - [jwksUri]: JWKS URL; discovered from
  ///   `{issuer}/.well-known/openid-configuration` when `null`.
  /// - [algorithms]: allowed JWT algorithms (default RS256, ES256, EdDSA).
  ///   `none`, HMAC and unsupported algorithms are dropped.
  /// - [clockSkew]: tolerance for `exp` and `nbf` (default 60 seconds).
  /// - [now]: injectable clock, also used for caches and `expiresAt`.
  /// - [maxRetries]: retries for idempotent requests (timeout, 502, 503, 504);
  ///   default 0.
  /// - [retryBaseDelay]: base backoff, doubling per attempt with jitter
  ///   (default 100 ms).
  /// - [jwksCacheTtl]: JWKS freshness window (default 300 seconds).
  /// - [jwksCooldown]: minimum gap between JWKS refresh attempts caused by a
  ///   stale cache or unknown `kid` (default 30 seconds).
  /// - [userinfoCacheTtl]: caches successful userinfo results for this long
  ///   (default off); never past the token's own `expiresAt`, at most 1000
  ///   entries.
  /// - [introspection]: opt-in RFC 7662 introspection for opaque tokens.
  ///
  /// Throws [ArgumentError] when [mode] is [VerifierMode.jwt] without an
  /// [issuer], or when [algorithms] has no supported asymmetric algorithm.
  AuthdogVerifier({
    required String baseUrl,
    this.timeout = const Duration(seconds: 10),
    http.Client? client,
    this.mode = VerifierMode.auto,
    this.issuer,
    this.audience,
    this.jwksUri,
    List<String>? algorithms,
    this.clockSkew = const Duration(seconds: 60),
    DateTime Function()? now,
    int maxRetries = 0,
    Duration retryBaseDelay = const Duration(milliseconds: 100),
    this.jwksCacheTtl = const Duration(seconds: 300),
    this.jwksCooldown = const Duration(seconds: 30),
    this.userinfoCacheTtl = Duration.zero,
    this.introspection,
  })  : baseUrl = _stripTrailingSlash(baseUrl),
        algorithms = _validate(mode, issuer, algorithms),
        _retry = RetryPolicy(maxRetries: maxRetries, baseDelay: retryBaseDelay),
        _now = now ?? DateTime.now,
        _client = client ?? http.Client();

  /// Base URL of the Authdog API (e.g. `https://api.authdog.com`).
  final String baseUrl;

  /// Per-request timeout.
  final Duration timeout;

  /// How tokens are resolved.
  final VerifierMode mode;

  /// Expected `iss` of locally verified tokens.
  final String? issuer;

  /// Expected `aud` of locally verified tokens, or `null` to skip the check.
  final String? audience;

  /// Explicit JWKS URL, or `null` to discover it from [issuer].
  final String? jwksUri;

  /// The effective JWT algorithm allowlist.
  final List<String> algorithms;

  /// Tolerance applied to `exp` and `nbf`.
  final Duration clockSkew;

  /// JWKS freshness window.
  final Duration jwksCacheTtl;

  /// Minimum gap between JWKS refresh attempts.
  final Duration jwksCooldown;

  /// How long successful userinfo results are cached ([Duration.zero]: off).
  final Duration userinfoCacheTtl;

  /// Opt-in RFC 7662 introspection settings.
  final IntrospectionOptions? introspection;

  final http.Client _client;
  final DateTime Function() _now;
  final RetryPolicy _retry;
  final Map<String, _CacheEntry> _userinfoCache = <String, _CacheEntry>{};

  late final JwtVerifier? _jwt = _createJwtVerifier();

  JwtVerifier? _createJwtVerifier() {
    final iss = issuer;
    if (iss == null || mode == VerifierMode.userinfo) return null;
    return JwtVerifier(
      client: _client,
      issuer: iss,
      audience: audience,
      jwksUri: jwksUri,
      algorithms: algorithms,
      clockSkew: clockSkew,
      now: _now,
      timeout: timeout,
      retry: _retry,
      jwksCacheTtl: jwksCacheTtl,
      jwksCooldown: jwksCooldown,
    );
  }

  static List<String> _validate(
    VerifierMode mode,
    String? issuer,
    List<String>? algorithms,
  ) {
    if (mode == VerifierMode.jwt && (issuer == null || issuer.isEmpty)) {
      throw ArgumentError.value(
        issuer,
        'issuer',
        'is required when mode is VerifierMode.jwt',
      );
    }
    return sanitizeJwtAlgorithms(algorithms);
  }

  static String _stripTrailingSlash(String url) {
    var end = url.length;
    while (end > 0 && url[end - 1] == '/') {
      end--;
    }
    return url.substring(0, end);
  }

  int _nowMs() => _now().millisecondsSinceEpoch;

  /// Verifies a bearer access token (see the class documentation for the
  /// order of checks).
  ///
  /// Returns the resolved [AuthInfo] on success.
  ///
  /// Throws [AuthenticationException] when the token is rejected, and
  /// [ApiException] when verification could not be completed (any non-2xx
  /// response other than 401, a malformed body, or a transport-level failure).
  Future<AuthInfo> verifyToken(String accessToken) async {
    if (accessToken.trim().isEmpty) {
      throw AuthenticationException('Access token must not be empty');
    }

    final jwt = _jwt;
    if (jwt != null &&
        (mode == VerifierMode.jwt || looksLikeJwt(accessToken))) {
      // A JWT-shaped token that fails local verification is rejected; it is
      // never retried against userinfo.
      return jwt.verify(accessToken);
    }

    final settings = introspection;
    if (settings != null && mode != VerifierMode.userinfo) {
      return introspectToken(
        client: _client,
        settings: settings,
        issuer: issuer,
        audience: audience,
        timeout: timeout,
        token: accessToken,
      );
    }

    return _verifyViaUserinfoCached(accessToken);
  }

  /// Releases the underlying HTTP client. Call this when the verifier owns its
  /// client (i.e. none was injected) and is no longer needed.
  void close() => _client.close();

  /// Optional, bounded cache of successful userinfo results (never failures).
  Future<AuthInfo> _verifyViaUserinfoCached(String accessToken) async {
    final ttlMs = userinfoCacheTtl.inMilliseconds;
    if (ttlMs <= 0) return _verifyViaUserinfo(accessToken);

    final key = _cacheKey(accessToken);
    final cached = _userinfoCache[key];
    if (cached != null && _nowMs() < cached.validUntilMs) {
      return cached.info;
    }
    _userinfoCache.remove(key);

    final info = await _verifyViaUserinfo(accessToken);
    final started = _nowMs();
    final expiresAt = info.expiresAt;
    final tokenEnd = expiresAt?.millisecondsSinceEpoch;
    var validUntil = started + ttlMs;
    if (tokenEnd != null && tokenEnd < validUntil) validUntil = tokenEnd;
    if (validUntil > started) {
      if (_userinfoCache.length >= _maxUserinfoCacheEntries) {
        _userinfoCache.remove(_userinfoCache.keys.first);
      }
      _userinfoCache[key] = _CacheEntry(info, validUntil);
    }
    return info;
  }

  static String _cacheKey(String token) {
    final digest = pc.SHA256Digest().process(
      Uint8List.fromList(utf8.encode(token)),
    );
    return digest.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
  }

  Future<AuthInfo> _verifyViaUserinfo(String accessToken) async {
    final uri = Uri.parse('$baseUrl/v1/userinfo');

    http.Response response;
    try {
      response = await sendWithRetry(
        () => _client.get(
          uri,
          headers: {
            'Authorization': 'Bearer $accessToken',
            'User-Agent': userAgent,
          },
        ).timeout(timeout),
        _retry,
      );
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
      final decoded = jsonDecode(response.body);
      if (decoded is! Map) throw const FormatException('not a JSON object');
      data = Map<String, dynamic>.from(decoded);
    } catch (e) {
      throw ApiException('Invalid JSON response: $e');
    }

    return _toAuthInfo(accessToken, data);
  }

  AuthInfo _toAuthInfo(String accessToken, Map<String, dynamic> data) {
    final rawUser = data['user'];
    if (rawUser is! Map ||
        rawUser['id'] is! String ||
        (rawUser['id'] as String).isEmpty) {
      throw ApiException(
        'Invalid response: missing user id in userinfo payload',
      );
    }
    final user = Map<String, dynamic>.from(rawUser);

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
      if (remaining > 0) {
        expiresAt = DateTime.fromMillisecondsSinceEpoch(
          _nowMs() + remaining * 1000,
          isUtc: true,
        );
      }
    }

    return AuthInfo(
      token: accessToken,
      subject: user['id'] as String,
      username: user['userName'] is String ? user['userName'] as String : '',
      email: email,
      scopes: const <String>[],
      expiresAt: expiresAt,
      user: user,
    );
  }
}

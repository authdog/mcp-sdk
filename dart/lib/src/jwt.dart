import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as ck;
import 'package:http/http.dart' as http;
import 'package:pointycastle/export.dart' as pc;

import 'exceptions.dart';
import 'jwks.dart';
import 'retry.dart';
import 'types.dart';

/// Algorithms this SDK can verify. `none`, HMAC and anything else are never
/// accepted, even when listed in the configuration.
const Set<String> supportedJwtAlgorithms = {
  'RS256',
  'RS384',
  'RS512',
  'ES256',
  'ES384',
  'EdDSA',
};

/// The default algorithm allowlist.
const List<String> defaultJwtAlgorithms = ['RS256', 'ES256', 'EdDSA'];

final RegExp _jwtShape =
    RegExp(r'^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$');

/// True when [token] has the three dot-separated segments of a compact JWS.
bool looksLikeJwt(String token) => _jwtShape.hasMatch(token);

/// Intersects [requested] with the supported asymmetric algorithms (dropping
/// `none`, HMAC and anything unsupported). Throws [ArgumentError] when nothing
/// is left.
List<String> sanitizeJwtAlgorithms(List<String>? requested) {
  final list = (requested ?? defaultJwtAlgorithms)
      .where(supportedJwtAlgorithms.contains)
      .toList();
  if (list.isEmpty) {
    throw ArgumentError.value(
      requested,
      'algorithms',
      'must contain at least one supported asymmetric algorithm '
          '(RS256, RS384, RS512, ES256, ES384, EdDSA)',
    );
  }
  return list;
}

/// Scopes from `scope` (space separated string or array) or `scp`.
List<String> scopesFromClaims(Map<String, dynamic> claims) {
  final raw = claims['scope'] ?? claims['scp'];
  if (raw is String) {
    return raw.split(RegExp(r'\s+')).where((s) => s.isNotEmpty).toList();
  }
  if (raw is List) {
    return raw.whereType<String>().where((s) => s.isNotEmpty).toList();
  }
  return <String>[];
}

String? _nonEmpty(Object? value) =>
    value is String && value.isNotEmpty ? value : null;

Uint8List _b64(String s) =>
    Uint8List.fromList(base64Url.decode(base64Url.normalize(s)));

BigInt _bigFromBytes(Uint8List bytes) {
  var result = BigInt.zero;
  for (final b in bytes) {
    result = (result << 8) | BigInt.from(b);
  }
  return result;
}

Map<String, dynamic>? _jsonObject(Uint8List bytes) {
  try {
    final value = jsonDecode(utf8.decode(bytes));
    return value is Map ? Map<String, dynamic>.from(value) : null;
  } on FormatException {
    return null;
  }
}

String? _headerKid(String token) {
  try {
    final header = _jsonObject(_b64(token.split('.').first));
    return _nonEmpty(header?['kid']);
  } on FormatException {
    return null;
  }
}

bool _verifyRsa(
  Jwk jwk,
  Uint8List input,
  Uint8List signature,
  pc.Digest digest,
  String digestInfoHex,
) {
  final nText = jwk['n'];
  final eText = jwk['e'];
  if (nText is! String || eText is! String) return false;
  final modulus = _bigFromBytes(_b64(nText));
  final exponent = _bigFromBytes(_b64(eText));
  if (modulus.bitLength < 2048) return false;
  if (signature.length != (modulus.bitLength + 7) ~/ 8) return false;
  final signer = pc.RSASigner(digest, digestInfoHex);
  signer.init(
    false,
    pc.PublicKeyParameter<pc.RSAPublicKey>(
      pc.RSAPublicKey(modulus, exponent),
    ),
  );
  return signer.verifySignature(input, pc.RSASignature(signature));
}

bool _verifyEc(
  Jwk jwk,
  Uint8List input,
  Uint8List signature,
  String curveName,
  pc.Digest digest,
) {
  final xText = jwk['x'];
  final yText = jwk['y'];
  if (jwk['crv'] != curveName || xText is! String || yText is! String) {
    return false;
  }
  final pc.ECDomainParameters params;
  final int size;
  if (curveName == 'P-256') {
    params = pc.ECCurve_secp256r1();
    size = 32;
  } else {
    params = pc.ECCurve_secp384r1();
    size = 48;
  }
  // JWS ECDSA signatures are the fixed-width concatenation r || s.
  if (signature.length != size * 2) return false;
  final point = params.curve.createPoint(
    _bigFromBytes(_b64(xText)),
    _bigFromBytes(_b64(yText)),
  );
  final signer = pc.ECDSASigner(digest);
  signer.init(
    false,
    pc.PublicKeyParameter<pc.ECPublicKey>(pc.ECPublicKey(point, params)),
  );
  final r = _bigFromBytes(Uint8List.sublistView(signature, 0, size));
  final s = _bigFromBytes(Uint8List.sublistView(signature, size));
  return signer.verifySignature(input, pc.ECSignature(r, s));
}

Future<bool> _verifyEd25519(
  Jwk jwk,
  Uint8List input,
  Uint8List signature,
) async {
  final xText = jwk['x'];
  if (jwk['crv'] != 'Ed25519' || xText is! String) return false;
  final publicKey = _b64(xText);
  if (publicKey.length != 32 || signature.length != 64) return false;
  return ck.Ed25519().verify(
    input,
    signature: ck.Signature(
      signature,
      publicKey: ck.SimplePublicKey(publicKey, type: ck.KeyPairType.ed25519),
    ),
  );
}

/// True when [jwk] may be used to verify a token signed with [alg].
bool _keyMatches(Jwk jwk, String alg) {
  final use = jwk['use'];
  if (use is String && use != 'sig') return false;
  final keyAlg = jwk['alg'];
  if (keyAlg is String && keyAlg != alg) return false;
  final kty = jwk['kty'];
  if (alg.startsWith('RS')) return kty == 'RSA';
  if (alg.startsWith('ES')) return kty == 'EC';
  return kty == 'OKP';
}

Future<bool> _verifySignature(
  String alg,
  Jwk jwk,
  Uint8List input,
  Uint8List signature,
) async {
  try {
    switch (alg) {
      case 'RS256':
        return _verifyRsa(
            jwk, input, signature, pc.SHA256Digest(), '0609608648016503040201');
      case 'RS384':
        return _verifyRsa(
            jwk, input, signature, pc.SHA384Digest(), '0609608648016503040202');
      case 'RS512':
        return _verifyRsa(
            jwk, input, signature, pc.SHA512Digest(), '0609608648016503040203');
      case 'ES256':
        return _verifyEc(jwk, input, signature, 'P-256', pc.SHA256Digest());
      case 'ES384':
        return _verifyEc(jwk, input, signature, 'P-384', pc.SHA384Digest());
      case 'EdDSA':
        return await _verifyEd25519(jwk, input, signature);
      default:
        return false;
    }
  } catch (_) {
    // Malformed key material or signature: the token is not verified.
    return false;
  }
}

/// Verifies access tokens locally: signature against the issuer's JWKS, then
/// `iss`, `aud`, `exp`, `nbf` and the presence of `sub` and `exp`.
///
/// Anything not positively verified is an error: a rejected token is an
/// [AuthenticationException], an unreachable or broken issuer is an
/// [ApiException]. Error messages never contain the token.
class JwtVerifier {
  /// Creates a verifier. [algorithms] must already be sanitized (see
  /// [sanitizeJwtAlgorithms]).
  JwtVerifier({
    required this.client,
    required this.issuer,
    required this.audience,
    required this.jwksUri,
    required this.algorithms,
    required this.clockSkew,
    required this.now,
    required this.timeout,
    required this.retry,
    required this.jwksCacheTtl,
    required this.jwksCooldown,
  });

  /// HTTP client for discovery and JWKS fetches.
  final http.Client client;

  /// Expected `iss`.
  final String issuer;

  /// Expected `aud`, or `null` to skip the audience check.
  final String? audience;

  /// Explicit JWKS URL, or `null` to discover it from the issuer.
  final String? jwksUri;

  /// Allowed signature algorithms.
  final List<String> algorithms;

  /// Tolerance applied to `exp` and `nbf`.
  final Duration clockSkew;

  /// Injectable clock.
  final DateTime Function() now;

  /// Per-request timeout.
  final Duration timeout;

  /// Retry policy for discovery and JWKS requests.
  final RetryPolicy retry;

  /// JWKS freshness window.
  final Duration jwksCacheTtl;

  /// Minimum gap between JWKS refresh attempts.
  final Duration jwksCooldown;

  JwksStore? _store;
  Future<JwksStore>? _discovering;

  /// Verifies [token] and returns the identity it carries.
  Future<AuthInfo> verify(String token) async {
    final store = await _getStore();
    final keys = await store.keysFor(_headerKid(token));
    final claims = await _verifyWithKeys(token, keys);
    if (claims == null) {
      throw AuthenticationException('Invalid or expired token');
    }
    return _toAuthInfo(token, claims);
  }

  Future<Map<String, dynamic>?> _verifyWithKeys(
    String token,
    List<Jwk> keys,
  ) async {
    if (!looksLikeJwt(token)) return null;
    final parts = token.split('.');
    final parsed = _parse(parts);
    if (parsed == null) return null;
    final header = parsed.header;
    final claims = parsed.claims;
    final signature = parsed.signature;
    final alg = header['alg'];
    if (alg is! String || !algorithms.contains(alg)) return null;
    if (header.containsKey('crit')) return null;
    final kid = header['kid'];

    final input = Uint8List.fromList(ascii.encode('${parts[0]}.${parts[1]}'));
    var verified = false;
    for (final jwk in keys) {
      if (kid is String && jwk['kid'] != kid) continue;
      if (!_keyMatches(jwk, alg)) continue;
      if (await _verifySignature(alg, jwk, input, signature)) {
        verified = true;
        break;
      }
    }
    if (!verified) return null;
    return _claimsValid(claims) ? claims : null;
  }

  static _ParsedJwt? _parse(List<String> parts) {
    try {
      final header = _jsonObject(_b64(parts[0]));
      final claims = _jsonObject(_b64(parts[1]));
      if (header == null || claims == null) return null;
      return _ParsedJwt(header, claims, _b64(parts[2]));
    } on FormatException {
      return null;
    }
  }

  bool _claimsValid(Map<String, dynamic> claims) {
    final exp = claims['exp'];
    if (exp is! num) return false;
    if (_nonEmpty(claims['sub']) == null) return false;
    final nowMs = now().millisecondsSinceEpoch;
    final skewMs = clockSkew.inMilliseconds;
    if (nowMs - skewMs >= exp * 1000) return false;
    final nbf = claims['nbf'];
    if (nbf != null) {
      if (nbf is! num) return false;
      if (nowMs + skewMs < nbf * 1000) return false;
    }
    if (claims['iss'] != issuer) return false;
    final wantedAudience = audience;
    if (wantedAudience != null) {
      final aud = claims['aud'];
      if (aud is String) {
        if (aud != wantedAudience) return false;
      } else if (aud is List) {
        if (!aud.contains(wantedAudience)) return false;
      } else {
        return false;
      }
    }
    return true;
  }

  Future<JwksStore> _getStore() {
    final existing = _store;
    if (existing != null) return Future<JwksStore>.value(existing);
    return _discovering ??= _buildStore();
  }

  Future<JwksStore> _buildStore() async {
    try {
      final store = await _createStore();
      _store = store;
      return store;
    } catch (_) {
      _discovering = null; // retry discovery on the next call
      rethrow;
    }
  }

  Future<JwksStore> _createStore() async {
    final resolved = jwksUri ?? await _discoverJwksUri();
    final Uri parsed;
    try {
      parsed = Uri.parse(resolved);
    } on FormatException {
      throw ApiException('OIDC discovery failed for the configured issuer');
    }
    return JwksStore(
      uri: parsed,
      client: client,
      timeout: timeout,
      cacheTtl: jwksCacheTtl,
      cooldown: jwksCooldown,
      retry: retry,
      now: now,
    );
  }

  Future<String> _discoverJwksUri() async {
    final base = _stripTrailingSlashes(issuer);
    try {
      final response = await sendWithRetry(
        () => client
            .get(Uri.parse('$base/.well-known/openid-configuration'))
            .timeout(timeout),
        retry,
      );
      if (response.statusCode < 200 || response.statusCode >= 300) {
        throw const FormatException('unexpected status');
      }
      final data = jsonDecode(response.body);
      if (data is! Map) throw const FormatException('invalid document');
      final jwks = data['jwks_uri'];
      if (jwks is! String) throw const FormatException('missing jwks_uri');
      final reported = data['issuer'];
      if (reported is String && _stripTrailingSlashes(reported) != base) {
        throw const FormatException('issuer mismatch');
      }
      return jwks;
    } catch (_) {
      throw ApiException('OIDC discovery failed for the configured issuer');
    }
  }

  AuthInfo _toAuthInfo(String token, Map<String, dynamic> claims) {
    final sub = claims['sub'] as String;
    final exp = claims['exp'] as num;
    return AuthInfo(
      token: token,
      subject: sub,
      username: _nonEmpty(claims['preferred_username']) ??
          _nonEmpty(claims['username']) ??
          sub,
      email: _nonEmpty(claims['email']),
      scopes: scopesFromClaims(claims),
      expiresAt: DateTime.fromMillisecondsSinceEpoch(
        (exp * 1000).round(),
        isUtc: true,
      ),
      claims: claims,
    );
  }
}

class _ParsedJwt {
  _ParsedJwt(this.header, this.claims, this.signature);

  final Map<String, dynamic> header;
  final Map<String, dynamic> claims;
  final Uint8List signature;
}

String _stripTrailingSlashes(String url) {
  var end = url.length;
  while (end > 0 && url[end - 1] == '/') {
    end--;
  }
  return url.substring(0, end);
}

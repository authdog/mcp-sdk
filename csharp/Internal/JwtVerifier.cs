using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Authdog.Mcp.Sdk.Exceptions;
using Authdog.Mcp.Sdk.Types;

namespace Authdog.Mcp.Sdk.Internal
{
    /// <summary>
    /// Verifies access tokens locally: signature against the issuer's JWKS, then
    /// <c>iss</c>, <c>aud</c>, <c>exp</c>, <c>nbf</c>. Anything not positively
    /// verified is an error: a rejected token is an <see cref="AuthenticationException"/>,
    /// an unreachable or broken issuer is an <see cref="ApiException"/>.
    ///
    /// The JOSE work is done with <c>System.Security.Cryptography</c> directly
    /// (RSA PKCS#1 / PSS and ECDSA), so there is no third-party dependency, the
    /// algorithm allowlist and the injected clock are enforced in one place, and
    /// no library can put the bearer token into an exception message. Supported
    /// algorithms: RS256/384/512, PS256/384/512, ES256/384/512. EdDSA is not
    /// available in the .NET base class library: an EdDSA token is rejected as
    /// an authentication error.
    /// </summary>
    internal sealed class JwtVerifier
    {
        public static readonly string[] DefaultAlgorithms = { "RS256", "ES256", "EdDSA" };

        private static readonly HashSet<string> Supported = new(StringComparer.Ordinal)
        {
            "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512",
        };

        private readonly AuthdogVerifierOptions _options;
        private readonly HttpExecutor _http;
        private readonly TimeProvider _time;
        private readonly HashSet<string> _algorithms;
        private readonly TimeSpan _skew;
        private readonly object _gate = new();
        private Task<JwksStore>? _store;

        public JwtVerifier(AuthdogVerifierOptions options, HttpExecutor http, TimeProvider time)
        {
            _options = options;
            _http = http;
            _time = time;
            _skew = options.ClockSkew < TimeSpan.Zero ? TimeSpan.Zero : options.ClockSkew;

            // HMAC and "none" are never acceptable for tokens signed by an issuer.
            _algorithms = new HashSet<string>(
                (options.Algorithms ?? DefaultAlgorithms)
                    .Where(a => !string.IsNullOrEmpty(a)
                        && !string.Equals(a, "none", StringComparison.OrdinalIgnoreCase)
                        && !a.StartsWith("HS", StringComparison.OrdinalIgnoreCase)),
                StringComparer.Ordinal);
            if (_algorithms.Count == 0)
                throw new ArgumentException("Algorithms has no asymmetric algorithm", nameof(options));
        }

        private static AuthenticationException Reject() => new("Invalid or expired token");

        public async Task<AuthInfo> VerifyAsync(string token, CancellationToken cancellationToken)
        {
            var parts = token.Split('.');
            if (parts.Length != 3 || parts[0].Length == 0 || parts[1].Length == 0 || parts[2].Length == 0)
                throw Reject();

            var headerBytes = JsonUtil.DecodeBase64Url(parts[0]);
            var signature = JsonUtil.DecodeBase64Url(parts[2]);
            if (headerBytes is null || signature is null || signature.Length == 0)
                throw Reject();

            string? alg = null;
            string? kid = null;
            try
            {
                using var header = JsonDocument.Parse(headerBytes);
                var root = header.RootElement;
                if (root.ValueKind != JsonValueKind.Object)
                    throw Reject();
                // A "crit" header names extensions we do not understand: fail closed.
                if (root.TryGetProperty("crit", out _))
                    throw Reject();
                alg = JsonUtil.GetString(root, "alg");
                kid = JsonUtil.GetString(root, "kid");
            }
            catch (JsonException)
            {
                throw Reject();
            }

            if (alg is null || !_algorithms.Contains(alg) || !Supported.Contains(alg))
                throw Reject();

            var store = await GetStoreAsync().WaitAsync(cancellationToken).ConfigureAwait(false);
            var keys = await store.KeysForAsync(kid, cancellationToken).ConfigureAwait(false);

            var signingInput = Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]);
            var verified = false;
            foreach (var jwk in keys)
            {
                if (kid is not null && !string.Equals(JsonUtil.GetString(jwk, "kid"), kid, StringComparison.Ordinal))
                    continue;
                if (VerifySignature(alg, jwk, signingInput, signature))
                {
                    verified = true;
                    break;
                }
            }

            if (!verified)
                throw Reject();

            var payloadBytes = JsonUtil.DecodeBase64Url(parts[1]);
            if (payloadBytes is null)
                throw Reject();

            Dictionary<string, JsonElement> claims;
            try
            {
                using var payload = JsonDocument.Parse(payloadBytes);
                if (payload.RootElement.ValueKind != JsonValueKind.Object)
                    throw Reject();
                claims = JsonUtil.CloneClaims(payload.RootElement);
            }
            catch (JsonException)
            {
                throw Reject();
            }

            return ToAuthInfo(token, claims);
        }

        private AuthInfo ToAuthInfo(string token, Dictionary<string, JsonElement> claims)
        {
            var nowSeconds = _time.GetUtcNow().ToUnixTimeMilliseconds() / 1000.0;
            var skewSeconds = _skew.TotalSeconds;

            // exp is required and must be a number.
            JsonElement expElement;
            double exp = 0;
            if (!claims.TryGetValue("exp", out expElement)
                || expElement.ValueKind != JsonValueKind.Number
                || !expElement.TryGetDouble(out exp)
                || double.IsNaN(exp)
                || double.IsInfinity(exp))
                throw Reject();
            if (nowSeconds - skewSeconds >= exp)
                throw Reject();
            if (exp > 253402300799d)
                throw Reject();

            if (claims.TryGetValue("nbf", out var nbfElement))
            {
                double nbf = 0;
                if (nbfElement.ValueKind != JsonValueKind.Number
                    || !nbfElement.TryGetDouble(out nbf)
                    || nbf > nowSeconds + skewSeconds)
                    throw Reject();
            }

            if (_options.Issuer is not null)
            {
                if (!claims.TryGetValue("iss", out var issElement)
                    || issElement.ValueKind != JsonValueKind.String
                    || !string.Equals(issElement.GetString(), _options.Issuer, StringComparison.Ordinal))
                    throw Reject();
            }

            if (!string.IsNullOrEmpty(_options.Audience) && !JsonUtil.AudienceContains(claims, _options.Audience))
                throw Reject();

            var subject = JsonUtil.NonEmpty(claims, "sub");
            if (subject is null)
                throw Reject();

            return new AuthInfo
            {
                Token = token,
                Subject = subject,
                Username = JsonUtil.NonEmpty(claims, "preferred_username")
                    ?? JsonUtil.NonEmpty(claims, "username")
                    ?? subject,
                Email = JsonUtil.NonEmpty(claims, "email"),
                Scopes = JsonUtil.ScopesFromClaims(claims),
                ExpiresAt = DateTimeOffset.FromUnixTimeSeconds((long)Math.Floor(exp)),
                User = null,
                Claims = claims,
            };
        }

        private static bool VerifySignature(string alg, JsonElement jwk, byte[] data, byte[] signature)
        {
            try
            {
                if (jwk.ValueKind != JsonValueKind.Object)
                    return false;

                var use = JsonUtil.GetString(jwk, "use");
                if (use is not null && use != "sig")
                    return false;
                var keyAlg = JsonUtil.GetString(jwk, "alg");
                if (keyAlg is not null && !string.Equals(keyAlg, alg, StringComparison.Ordinal))
                    return false;

                var kty = JsonUtil.GetString(jwk, "kty");
                var hash = alg.EndsWith("256", StringComparison.Ordinal) ? HashAlgorithmName.SHA256
                    : alg.EndsWith("384", StringComparison.Ordinal) ? HashAlgorithmName.SHA384
                    : HashAlgorithmName.SHA512;

                if (alg.StartsWith("RS", StringComparison.Ordinal) || alg.StartsWith("PS", StringComparison.Ordinal))
                {
                    if (kty != "RSA")
                        return false;
                    var n = TrimLeadingZeros(DecodeMember(jwk, "n"));
                    var e = TrimLeadingZeros(DecodeMember(jwk, "e"));
                    if (n is null || e is null || n.Length < 256 || e.Length == 0)
                        return false;

                    using var rsa = RSA.Create();
                    rsa.ImportParameters(new RSAParameters { Modulus = n, Exponent = e });
                    var padding = alg.StartsWith("PS", StringComparison.Ordinal)
                        ? RSASignaturePadding.Pss
                        : RSASignaturePadding.Pkcs1;
                    return rsa.VerifyData(data, signature, hash, padding);
                }

                if (alg.StartsWith("ES", StringComparison.Ordinal))
                {
                    if (kty != "EC")
                        return false;

                    ECCurve curve;
                    string crv;
                    int size;
                    if (alg == "ES256")
                    {
                        curve = ECCurve.NamedCurves.nistP256;
                        crv = "P-256";
                        size = 32;
                    }
                    else if (alg == "ES384")
                    {
                        curve = ECCurve.NamedCurves.nistP384;
                        crv = "P-384";
                        size = 48;
                    }
                    else
                    {
                        curve = ECCurve.NamedCurves.nistP521;
                        crv = "P-521";
                        size = 66;
                    }

                    if (JsonUtil.GetString(jwk, "crv") != crv)
                        return false;
                    var x = PadLeft(DecodeMember(jwk, "x"), size);
                    var y = PadLeft(DecodeMember(jwk, "y"), size);
                    if (x is null || y is null)
                        return false;

                    using var ecdsa = ECDsa.Create(new ECParameters
                    {
                        Curve = curve,
                        Q = new ECPoint { X = x, Y = y },
                    });
                    // Default signature format is IEEE P1363 (r || s), as JWS requires.
                    return ecdsa.VerifyData(data, signature, hash);
                }

                return false;
            }
            catch (Exception ex) when (ex is CryptographicException
                || ex is ArgumentException
                || ex is FormatException
                || ex is InvalidOperationException
                || ex is NotSupportedException)
            {
                return false;
            }
        }

        private static byte[]? DecodeMember(JsonElement jwk, string name)
        {
            var value = JsonUtil.GetString(jwk, name);
            return value is null ? null : JsonUtil.DecodeBase64Url(value);
        }

        private static byte[]? TrimLeadingZeros(byte[]? value)
        {
            if (value is null)
                return null;
            var index = 0;
            while (index < value.Length - 1 && value[index] == 0)
                index++;
            return index == 0 ? value : value.AsSpan(index).ToArray();
        }

        private static byte[]? PadLeft(byte[]? value, int size)
        {
            if (value is null || value.Length == 0 || value.Length > size)
                return null;
            if (value.Length == size)
                return value;
            var padded = new byte[size];
            Buffer.BlockCopy(value, 0, padded, size - value.Length, value.Length);
            return padded;
        }

        private Task<JwksStore> GetStoreAsync()
        {
            lock (_gate)
            {
                // A failed discovery is retried on the next call.
                _store ??= Task.Run<JwksStore>(DiscoverAsync);
                return _store;
            }
        }

        private async Task<JwksStore> DiscoverAsync()
        {
            try
            {
                var jwksUri = _options.JwksUri;
                if (string.IsNullOrEmpty(jwksUri))
                    jwksUri = await DiscoverJwksUriAsync().ConfigureAwait(false);

                return new JwksStore(jwksUri, _http, _time, _options.JwksCacheTtl, _options.JwksCooldown);
            }
            catch
            {
                lock (_gate)
                {
                    _store = null;
                }

                throw;
            }
        }

        private async Task<string> DiscoverJwksUriAsync()
        {
            var issuer = (_options.Issuer ?? string.Empty).TrimEnd('/');
            try
            {
                var result = await _http.SendAsync(
                    () =>
                    {
                        var request = new HttpRequestMessage(HttpMethod.Get, $"{issuer}/.well-known/openid-configuration");
                        request.Headers.TryAddWithoutValidation("Accept", "application/json");
                        return request;
                    },
                    true,
                    CancellationToken.None).ConfigureAwait(false);

                if (!result.IsSuccess)
                    throw new InvalidOperationException("discovery returned a non-success status");

                using var doc = JsonDocument.Parse(result.Body);
                var root = doc.RootElement;
                var jwksUri = JsonUtil.GetString(root, "jwks_uri");
                if (jwksUri is null)
                    throw new InvalidOperationException("missing jwks_uri");
                var reported = JsonUtil.GetString(root, "issuer");
                if (reported is not null && reported.TrimEnd('/') != issuer)
                    throw new InvalidOperationException("issuer mismatch");
                return jwksUri;
            }
            catch (Exception ex)
            {
                throw new ApiException("OIDC discovery failed for the configured issuer", ex);
            }
        }
    }
}

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Authdog.Mcp.Sdk.Exceptions;
using Authdog.Mcp.Sdk.Internal;
using Authdog.Mcp.Sdk.Types;

namespace Authdog.Mcp.Sdk
{
    /// <summary>
    /// Configuration for an <see cref="AuthdogVerifier"/>.
    /// </summary>
    public class AuthdogVerifierOptions
    {
        /// <summary>
        /// The base URL of the Authdog API (e.g. https://api.authdog.com).
        /// </summary>
        public string BaseUrl { get; set; } = string.Empty;

        /// <summary>
        /// The per-request timeout. Defaults to 10 seconds.
        /// </summary>
        public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(10);

        /// <summary>
        /// How tokens are verified. Defaults to <see cref="VerificationMode.Auto"/>.
        /// </summary>
        public VerificationMode Mode { get; set; } = VerificationMode.Auto;

        /// <summary>
        /// The expected <c>iss</c>. Setting it enables local JWT verification.
        /// Required when <see cref="Mode"/> is <see cref="VerificationMode.Jwt"/>.
        /// </summary>
        public string? Issuer { get; set; }

        /// <summary>
        /// The expected <c>aud</c>. Not checked when unset.
        /// </summary>
        public string? Audience { get; set; }

        /// <summary>
        /// The JWKS URL. When set, OIDC discovery is skipped.
        /// </summary>
        public string? JwksUri { get; set; }

        /// <summary>
        /// Accepted JWS algorithms. Defaults to RS256, ES256 and EdDSA. <c>none</c>
        /// and HMAC (<c>HS*</c>) are never accepted, even if listed. This SDK
        /// verifies RS/PS/ES algorithms; EdDSA tokens are rejected (the .NET base
        /// class library has no Ed25519).
        /// </summary>
        public IReadOnlyList<string>? Algorithms { get; set; }

        /// <summary>
        /// Tolerance for <c>exp</c> and <c>nbf</c>. Defaults to 60 seconds.
        /// </summary>
        public TimeSpan ClockSkew { get; set; } = TimeSpan.FromSeconds(60);

        /// <summary>
        /// The clock used for token validity, caches and <see cref="AuthInfo.ExpiresAt"/>.
        /// Defaults to the system clock; inject one in tests.
        /// </summary>
        public TimeProvider TimeProvider { get; set; } = TimeProvider.System;

        /// <summary>
        /// Retries (after the first attempt) for idempotent requests that time
        /// out or get 502, 503 or 504. Never retries 401 or other statuses.
        /// Defaults to 0 (off).
        /// </summary>
        public int MaxRetries { get; set; }

        /// <summary>
        /// Base backoff delay; doubles per attempt with jitter. Defaults to 100 ms.
        /// </summary>
        public TimeSpan RetryBaseDelay { get; set; } = TimeSpan.FromMilliseconds(100);

        /// <summary>
        /// How long fetched JWKS keys are used before a refresh. A failed refresh
        /// keeps the cached keys (for at most 24 hours). Defaults to 300 seconds.
        /// </summary>
        public TimeSpan JwksCacheTtl { get; set; } = TimeSpan.FromSeconds(300);

        /// <summary>
        /// Minimum gap between JWKS fetch attempts caused by a stale cache or an
        /// unknown <c>kid</c>. Defaults to 30 seconds.
        /// </summary>
        public TimeSpan JwksCooldown { get; set; } = TimeSpan.FromSeconds(30);

        /// <summary>
        /// How long successful userinfo results are cached, keyed by a SHA-256 of
        /// the token and never past the token's own expiry (at most 1000
        /// entries). Defaults to <see cref="TimeSpan.Zero"/> (off).
        /// </summary>
        public TimeSpan UserinfoCacheTtl { get; set; } = TimeSpan.Zero;

        /// <summary>
        /// Opt-in RFC 7662 introspection for opaque tokens.
        /// </summary>
        public IntrospectionOptions? Introspection { get; set; }
    }

    /// <summary>
    /// Verifies MCP bearer access tokens, locally against the issuer's JWKS, by
    /// RFC 7662 introspection, or against the Authdog userinfo endpoint, and
    /// resolves them into an <see cref="AuthInfo"/> identity.
    /// </summary>
    public class AuthdogVerifier
    {
        /// <summary>
        /// User-Agent sent on every request to the Authdog userinfo endpoint.
        /// </summary>
        private const string UserAgent = "authdog-mcp-csharp-sdk/0.1.0";

        private const int UserinfoCacheMaxEntries = 1000;

        private static readonly JsonSerializerOptions SerializerOptions = new()
        {
            PropertyNameCaseInsensitive = true,
        };

        private sealed class CacheEntry
        {
            public CacheEntry(AuthInfo info, long validUntilMs, long sequence)
            {
                Info = info;
                ValidUntilMs = validUntilMs;
                Sequence = sequence;
            }

            public AuthInfo Info { get; }

            public long ValidUntilMs { get; }

            public long Sequence { get; }
        }

        private readonly string _baseUrl;
        private readonly VerificationMode _mode;
        private readonly TimeProvider _time;
        private readonly TimeSpan _userinfoCacheTtl;
        private readonly HttpExecutor _http;
        private readonly JwtVerifier? _jwt;
        private readonly Introspector? _introspector;
        private readonly object _cacheGate = new();
        private readonly Dictionary<string, CacheEntry> _cache = new(StringComparer.Ordinal);
        private long _cacheSequence;

        /// <summary>
        /// Initialize the verifier.
        /// </summary>
        /// <param name="options">Verifier configuration.</param>
        /// <param name="httpClient">
        /// Optional custom <see cref="HttpClient"/> instance, primarily for
        /// testability. When omitted, a client is created using the configured
        /// timeout.
        /// </param>
        /// <exception cref="ArgumentException">
        /// <see cref="AuthdogVerifierOptions.Mode"/> is <see cref="VerificationMode.Jwt"/>
        /// without an issuer, or <see cref="AuthdogVerifierOptions.Algorithms"/> has
        /// no asymmetric algorithm.
        /// </exception>
        public AuthdogVerifier(AuthdogVerifierOptions options, HttpClient? httpClient = null)
        {
            if (options is null)
                throw new ArgumentNullException(nameof(options));

            _baseUrl = options.BaseUrl.TrimEnd('/');
            _mode = options.Mode;
            _time = options.TimeProvider ?? TimeProvider.System;
            _userinfoCacheTtl = options.UserinfoCacheTtl;

            if (_mode == VerificationMode.Jwt && string.IsNullOrEmpty(options.Issuer))
                throw new ArgumentException("Issuer is required when Mode is Jwt", nameof(options));

            _http = new HttpExecutor(
                httpClient ?? new HttpClient { Timeout = options.Timeout },
                options.Timeout,
                options.MaxRetries,
                options.RetryBaseDelay);

            if (!string.IsNullOrEmpty(options.Issuer) && _mode != VerificationMode.Userinfo)
                _jwt = new JwtVerifier(options, _http, _time);

            if (options.Introspection is not null)
                _introspector = new Introspector(options, options.Introspection, _http);
        }

        /// <summary>
        /// Verify an MCP bearer access token. In order: an empty token is
        /// rejected; with an issuer configured (and mode not userinfo) a JWT-shaped
        /// token, or any token in mode jwt, is verified locally and a failure is
        /// final; with introspection configured an opaque token is introspected;
        /// otherwise <c>GET {BaseUrl}/v1/userinfo</c> is called with an
        /// <c>Authorization: Bearer &lt;accessToken&gt;</c> header.
        /// </summary>
        /// <param name="accessToken">The bearer access token to verify.</param>
        /// <param name="cancellationToken">Cancels the underlying HTTP requests.</param>
        /// <returns>The resolved <see cref="AuthInfo"/> identity.</returns>
        /// <exception cref="AuthenticationException">When the token is rejected.</exception>
        /// <exception cref="ApiException">When verification could not be completed.</exception>
        public async Task<AuthInfo> VerifyTokenAsync(string accessToken, CancellationToken cancellationToken = default)
        {
            if (string.IsNullOrWhiteSpace(accessToken))
                throw new AuthenticationException("Access token must not be empty");

            if (_jwt is not null)
            {
                // A JWT-shaped token that fails local verification is rejected;
                // it is never retried against userinfo.
                if (_mode == VerificationMode.Jwt || JsonUtil.LooksLikeJwt(accessToken))
                    return await _jwt.VerifyAsync(accessToken, cancellationToken).ConfigureAwait(false);
            }

            if (_introspector is not null && _mode != VerificationMode.Userinfo)
                return await _introspector.IntrospectAsync(accessToken, cancellationToken).ConfigureAwait(false);

            return await VerifyViaUserinfoCachedAsync(accessToken, cancellationToken).ConfigureAwait(false);
        }

        private long NowMs() => _time.GetUtcNow().ToUnixTimeMilliseconds();

        /// <summary>
        /// Optional, bounded cache of successful userinfo results (never failures).
        /// </summary>
        private async Task<AuthInfo> VerifyViaUserinfoCachedAsync(string accessToken, CancellationToken cancellationToken)
        {
            if (_userinfoCacheTtl <= TimeSpan.Zero)
                return await VerifyViaUserinfoAsync(accessToken, cancellationToken).ConfigureAwait(false);

            var key = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(accessToken)));
            lock (_cacheGate)
            {
                if (_cache.TryGetValue(key, out var cached))
                {
                    if (NowMs() < cached.ValidUntilMs)
                        return cached.Info.Clone();
                    _cache.Remove(key);
                }
            }

            var info = await VerifyViaUserinfoAsync(accessToken, cancellationToken).ConfigureAwait(false);

            var now = NowMs();
            var validUntil = now + (long)_userinfoCacheTtl.TotalMilliseconds;
            if (info.ExpiresAt is not null)
                validUntil = Math.Min(validUntil, info.ExpiresAt.Value.ToUnixTimeMilliseconds());

            if (validUntil > now)
            {
                lock (_cacheGate)
                {
                    if (_cache.Count >= UserinfoCacheMaxEntries && !_cache.ContainsKey(key))
                        EvictOldest();
                    _cache[key] = new CacheEntry(info.Clone(), validUntil, ++_cacheSequence);
                }
            }

            return info;
        }

        private void EvictOldest()
        {
            string? oldestKey = null;
            var oldest = long.MaxValue;
            foreach (var pair in _cache)
            {
                if (pair.Value.Sequence < oldest)
                {
                    oldest = pair.Value.Sequence;
                    oldestKey = pair.Key;
                }
            }

            if (oldestKey is not null)
                _cache.Remove(oldestKey);
        }

        private async Task<AuthInfo> VerifyViaUserinfoAsync(string accessToken, CancellationToken cancellationToken)
        {
            var url = $"{_baseUrl}/v1/userinfo";
            var result = await _http.SendAsync(
                () =>
                {
                    var request = new HttpRequestMessage(HttpMethod.Get, url);
                    request.Headers.Add("User-Agent", UserAgent);
                    request.Headers.Add("Authorization", $"Bearer {accessToken}");
                    return request;
                },
                true,
                cancellationToken).ConfigureAwait(false);

            if (result.IsSuccess)
            {
                UserInfoResponse? userInfo;
                try
                {
                    userInfo = JsonSerializer.Deserialize<UserInfoResponse>(result.Body, SerializerOptions);
                }
                catch (JsonException ex)
                {
                    throw new ApiException($"Failed to parse response: {ex.Message}", ex);
                }

                if (userInfo?.User is null || string.IsNullOrEmpty(userInfo.User.Id))
                    throw new ApiException("Invalid response: missing user id in userinfo payload");

                return ToAuthInfo(accessToken, userInfo);
            }

            if (result.Status == HttpStatusCode.Unauthorized)
            {
                throw new AuthenticationException("Unauthorized - invalid or expired token");
            }

            throw new ApiException($"HTTP error {(int)result.Status}: {result.Body}");
        }

        /// <summary>
        /// Maps a userinfo response into the verified <see cref="AuthInfo"/> identity.
        /// </summary>
        private AuthInfo ToAuthInfo(string token, UserInfoResponse response)
        {
            var info = new AuthInfo
            {
                Token = token,
                Subject = response.User.Id,
                Username = response.User.UserName,
                Scopes = Array.Empty<string>(),
                User = response.User,
            };

            if (response.User.Emails is not null)
            {
                foreach (var email in response.User.Emails)
                {
                    if (!string.IsNullOrEmpty(email?.Value))
                    {
                        info.Email = email.Value;
                        break;
                    }
                }
            }

            if (response.Session is not null && response.Session.RemainingSeconds > 0)
            {
                info.ExpiresAt = _time.GetUtcNow().AddSeconds(response.Session.RemainingSeconds);
            }

            return info;
        }
    }
}

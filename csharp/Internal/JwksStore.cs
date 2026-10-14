using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Authdog.Mcp.Sdk.Exceptions;

namespace Authdog.Mcp.Sdk.Internal
{
    /// <summary>
    /// Keeps the issuer's signing keys.
    /// <list type="bullet">
    /// <item>Concurrent callers share one in-flight fetch (no stampede).</item>
    /// <item>Keys are refreshed after the cache TTL; if the refresh fails the cached keys keep being used (for at most a day).</item>
    /// <item>A token naming an unknown <c>kid</c> triggers at most one refresh per cooldown period.</item>
    /// <item>With no cached keys, a failed fetch is an <see cref="ApiException"/> (fail closed).</item>
    /// </list>
    /// </summary>
    internal sealed class JwksStore
    {
        private const long MaxStaleMs = 24L * 60 * 60 * 1000;

        private readonly string _jwksUri;
        private readonly HttpExecutor _http;
        private readonly TimeProvider _time;
        private readonly long _cacheMs;
        private readonly long _cooldownMs;
        private readonly object _gate = new();

        private IReadOnlyList<JsonElement>? _keys;
        private long _fetchedAt;
        private long? _lastAttempt;
        private Task? _inflight;

        public JwksStore(string jwksUri, HttpExecutor http, TimeProvider time, TimeSpan cacheTtl, TimeSpan cooldown)
        {
            _jwksUri = jwksUri;
            _http = http;
            _time = time;
            _cacheMs = (long)Math.Max(0, cacheTtl.TotalMilliseconds);
            _cooldownMs = (long)Math.Max(0, cooldown.TotalMilliseconds);
        }

        private long NowMs() => _time.GetUtcNow().ToUnixTimeMilliseconds();

        public async Task<IReadOnlyList<JsonElement>> KeysForAsync(string? kid, CancellationToken cancellationToken)
        {
            var now = NowMs();
            IReadOnlyList<JsonElement>? keys;
            long fetchedAt;
            bool cooldownElapsed;
            lock (_gate)
            {
                keys = _keys;
                fetchedAt = _fetchedAt;
                cooldownElapsed = _lastAttempt is null || now - _lastAttempt.Value >= _cooldownMs;
            }

            if (keys is null)
            {
                await RefreshAsync().WaitAsync(cancellationToken).ConfigureAwait(false);
                return Current();
            }

            var stale = now - fetchedAt >= _cacheMs;
            var unknownKid = kid is not null
                && !keys.Any(k => string.Equals(JsonUtil.GetString(k, "kid"), kid, StringComparison.Ordinal));
            if ((stale || unknownKid) && cooldownElapsed)
            {
                try
                {
                    await RefreshAsync().WaitAsync(cancellationToken).ConfigureAwait(false);
                }
                catch (ApiException)
                {
                    if (now - fetchedAt > MaxStaleMs)
                        throw;
                    // Otherwise keep serving the cached keys.
                }

                return Current();
            }

            return keys;
        }

        private IReadOnlyList<JsonElement> Current()
        {
            lock (_gate)
            {
                return _keys ?? throw new ApiException("Token verification failed: no signing keys are available");
            }
        }

        private Task RefreshAsync()
        {
            lock (_gate)
            {
                if (_inflight is null)
                {
                    _lastAttempt = NowMs();
                    _inflight = Task.Run(() => FetchAsync());
                }

                return _inflight;
            }
        }

        private async Task FetchAsync()
        {
            try
            {
                var result = await _http.SendAsync(
                    () =>
                    {
                        var request = new HttpRequestMessage(HttpMethod.Get, _jwksUri);
                        request.Headers.TryAddWithoutValidation("Accept", "application/json");
                        return request;
                    },
                    true,
                    CancellationToken.None).ConfigureAwait(false);

                if (!result.IsSuccess)
                    throw new InvalidOperationException("JWKS endpoint returned a non-success status");

                using var doc = JsonDocument.Parse(result.Body);
                var root = doc.RootElement;
                JsonElement keysElement = default;
                if (root.ValueKind != JsonValueKind.Object
                    || !root.TryGetProperty("keys", out keysElement)
                    || keysElement.ValueKind != JsonValueKind.Array)
                    throw new InvalidOperationException("invalid JWKS");

                var list = new List<JsonElement>();
                foreach (var key in keysElement.EnumerateArray())
                    list.Add(key.Clone());

                lock (_gate)
                {
                    _keys = list;
                    _fetchedAt = NowMs();
                }
            }
            catch (Exception ex)
            {
                throw new ApiException(
                    "Token verification failed: could not reach the JWKS endpoint or it returned an invalid response",
                    ex);
            }
            finally
            {
                lock (_gate)
                {
                    _inflight = null;
                }
            }
        }
    }
}

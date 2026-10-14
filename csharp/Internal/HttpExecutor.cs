using System;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Authdog.Mcp.Sdk.Exceptions;

namespace Authdog.Mcp.Sdk.Internal
{
    internal readonly record struct HttpResult(HttpStatusCode Status, string Body)
    {
        public bool IsSuccess => (int)Status >= 200 && (int)Status < 300;
    }

    /// <summary>
    /// Sends idempotent requests with a per-attempt timeout and opt-in retry of
    /// transient failures (timeouts, 502, 503, 504) with bounded, jittered
    /// exponential backoff. A 401 or any other status is never retried.
    /// Transport failures surface as <see cref="ApiException"/>; messages never
    /// include request headers or bodies.
    /// </summary>
    internal sealed class HttpExecutor
    {
        private readonly HttpClient _client;
        private readonly TimeSpan _timeout;
        private readonly int _maxRetries;
        private readonly TimeSpan _baseDelay;

        public HttpExecutor(HttpClient client, TimeSpan timeout, int maxRetries, TimeSpan baseDelay)
        {
            _client = client;
            _timeout = timeout;
            _maxRetries = Math.Max(0, maxRetries);
            _baseDelay = baseDelay < TimeSpan.Zero ? TimeSpan.Zero : baseDelay;
        }

        /// <param name="create">Creates a fresh request for every attempt.</param>
        /// <param name="allowRetry">When false the request is attempted exactly once.</param>
        public async Task<HttpResult> SendAsync(
            Func<HttpRequestMessage> create,
            bool allowRetry,
            CancellationToken cancellationToken)
        {
            var max = allowRetry ? _maxRetries : 0;
            for (var attempt = 0; ; attempt++)
            {
                ApiException? failure = null;
                var result = default(HttpResult);
                var retryable = false;
                try
                {
                    result = await SendOnceAsync(create(), cancellationToken).ConfigureAwait(false);
                    retryable = result.Status == HttpStatusCode.BadGateway
                        || result.Status == HttpStatusCode.ServiceUnavailable
                        || result.Status == HttpStatusCode.GatewayTimeout;
                }
                catch (HttpRequestException ex)
                {
                    failure = new ApiException($"Request failed: {ex.Message}", ex);
                }
                catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
                {
                    failure = new ApiException($"Request timeout: {ex.Message}", ex);
                    retryable = true;
                }

                if (attempt >= max || !retryable)
                {
                    if (failure is not null)
                        throw failure;
                    return result;
                }

                var factor = Math.Pow(2, Math.Min(attempt, 20));
                var jitter = 0.5 + Random.Shared.NextDouble() / 2;
                var delay = TimeSpan.FromMilliseconds(_baseDelay.TotalMilliseconds * factor * jitter);
                if (delay > TimeSpan.Zero)
                    await Task.Delay(delay, cancellationToken).ConfigureAwait(false);
            }
        }

        private async Task<HttpResult> SendOnceAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            using (request)
            using (var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                var ms = _timeout.TotalMilliseconds;
                if (ms > 0 && ms < int.MaxValue)
                    cts.CancelAfter(_timeout);

                using var response = await _client.SendAsync(request, cts.Token).ConfigureAwait(false);
                var body = await response.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
                return new HttpResult(response.StatusCode, body);
            }
        }
    }
}

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Authdog.Mcp.Sdk.Exceptions;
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
    }

    /// <summary>
    /// Verifies MCP bearer access tokens against the Authdog userinfo endpoint
    /// and resolves them into an <see cref="AuthInfo"/> identity.
    /// </summary>
    public class AuthdogVerifier
    {
        /// <summary>
        /// User-Agent sent on every request to the Authdog userinfo endpoint.
        /// </summary>
        private const string UserAgent = "authdog-mcp-csharp-sdk/0.1.0";

        private static readonly JsonSerializerOptions SerializerOptions = new()
        {
            PropertyNameCaseInsensitive = true,
        };

        private readonly HttpClient _httpClient;
        private readonly string _baseUrl;

        /// <summary>
        /// Initialize the verifier.
        /// </summary>
        /// <param name="options">Verifier configuration.</param>
        /// <param name="httpClient">
        /// Optional custom <see cref="HttpClient"/> instance, primarily for
        /// testability. When omitted, a client is created using the configured
        /// timeout.
        /// </param>
        public AuthdogVerifier(AuthdogVerifierOptions options, HttpClient? httpClient = null)
        {
            if (options is null)
                throw new ArgumentNullException(nameof(options));

            _baseUrl = options.BaseUrl.TrimEnd('/');
            _httpClient = httpClient ?? new HttpClient { Timeout = options.Timeout };
        }

        /// <summary>
        /// Verify an MCP bearer access token by calling
        /// <c>GET {BaseUrl}/v1/userinfo</c> with an
        /// <c>Authorization: Bearer &lt;accessToken&gt;</c> header. On success it
        /// returns the resolved <see cref="AuthInfo"/> identity.
        /// </summary>
        /// <param name="accessToken">The bearer access token to verify.</param>
        /// <returns>The resolved <see cref="AuthInfo"/> identity.</returns>
        /// <exception cref="AuthenticationException">When the token is rejected (HTTP 401).</exception>
        /// <exception cref="ApiException">For any other non-2xx response or transport-level failure.</exception>
        public async Task<AuthInfo> VerifyTokenAsync(string accessToken)
        {
            var request = new HttpRequestMessage(HttpMethod.Get, $"{_baseUrl}/v1/userinfo");
            request.Headers.Add("User-Agent", UserAgent);
            request.Headers.Add("Authorization", $"Bearer {accessToken}");

            HttpResponseMessage response;
            string content;
            try
            {
                response = await _httpClient.SendAsync(request).ConfigureAwait(false);
                content = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
            }
            catch (HttpRequestException ex)
            {
                throw new ApiException($"Request failed: {ex.Message}", ex);
            }
            catch (TaskCanceledException ex)
            {
                throw new ApiException($"Request timeout: {ex.Message}", ex);
            }

            if (response.IsSuccessStatusCode)
            {
                UserInfoResponse? userInfo;
                try
                {
                    userInfo = JsonSerializer.Deserialize<UserInfoResponse>(content, SerializerOptions);
                }
                catch (JsonException ex)
                {
                    throw new ApiException($"Failed to parse response: {ex.Message}", ex);
                }

                return ToAuthInfo(accessToken, userInfo ?? new UserInfoResponse());
            }

            if (response.StatusCode == HttpStatusCode.Unauthorized)
            {
                throw new AuthenticationException("Unauthorized - invalid or expired token");
            }

            throw new ApiException($"HTTP error {(int)response.StatusCode}: {content}");
        }

        /// <summary>
        /// Maps a userinfo response into the verified <see cref="AuthInfo"/> identity.
        /// </summary>
        private static AuthInfo ToAuthInfo(string token, UserInfoResponse response)
        {
            var info = new AuthInfo
            {
                Token = token,
                Subject = response.User.Id,
                Username = response.User.UserName,
                Scopes = Array.Empty<string>(),
                User = response.User,
            };

            if (response.User.Emails.Count > 0)
            {
                info.Email = response.User.Emails[0].Value;
            }

            if (response.Session.RemainingSeconds > 0)
            {
                info.ExpiresAt = DateTimeOffset.UtcNow.AddSeconds(response.Session.RemainingSeconds);
            }

            return info;
        }
    }
}

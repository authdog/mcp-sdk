using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Authdog.Mcp.Sdk.Exceptions;
using Authdog.Mcp.Sdk.Types;

namespace Authdog.Mcp.Sdk.Internal
{
    /// <summary>
    /// RFC 7662 token introspection for opaque tokens.
    /// <c>active</c> other than <c>true</c>, a wrong issuer or audience, or a
    /// missing subject is a rejected token (<see cref="AuthenticationException"/>).
    /// Everything else that goes wrong, including the platform refusing our own
    /// client credentials, is an <see cref="ApiException"/>: the token was not
    /// judged. Introspection is not retried.
    /// </summary>
    internal sealed class Introspector
    {
        private readonly AuthdogVerifierOptions _options;
        private readonly IntrospectionOptions _settings;
        private readonly HttpExecutor _http;

        public Introspector(AuthdogVerifierOptions options, IntrospectionOptions settings, HttpExecutor http)
        {
            _options = options;
            _settings = settings;
            _http = http;
        }

        public async Task<AuthInfo> IntrospectAsync(string token, CancellationToken cancellationToken)
        {
            var endpoint = _settings.Endpoint;
            if (string.IsNullOrEmpty(endpoint))
            {
                if (string.IsNullOrEmpty(_options.Issuer))
                    throw new ApiException("Introspection needs an endpoint or an issuer");
                endpoint = _options.Issuer.TrimEnd('/') + "/introspect";
            }

            var body = "token=" + Uri.EscapeDataString(token) + "&token_type_hint=access_token";
            var basic = Convert.ToBase64String(Encoding.UTF8.GetBytes(_settings.ClientId + ":" + _settings.ClientSecret));
            var target = endpoint;

            Dictionary<string, JsonElement> claims;
            try
            {
                var result = await _http.SendAsync(
                    () =>
                    {
                        var request = new HttpRequestMessage(HttpMethod.Post, target)
                        {
                            Content = new StringContent(body, Encoding.UTF8, "application/x-www-form-urlencoded"),
                        };
                        request.Headers.TryAddWithoutValidation("Accept", "application/json");
                        request.Headers.Authorization = new AuthenticationHeaderValue("Basic", basic);
                        return request;
                    },
                    false,
                    cancellationToken).ConfigureAwait(false);

                if (!result.IsSuccess)
                    throw new InvalidOperationException("introspection endpoint returned a non-success status");

                using var doc = JsonDocument.Parse(result.Body);
                if (doc.RootElement.ValueKind != JsonValueKind.Object)
                    throw new InvalidOperationException("invalid body");
                claims = JsonUtil.CloneClaims(doc.RootElement);
            }
            catch (Exception ex) when (!(ex is OperationCanceledException && cancellationToken.IsCancellationRequested))
            {
                throw new ApiException(
                    "Token introspection failed: the introspection endpoint did not return a usable response",
                    ex);
            }

            JsonElement active;
            if (!claims.TryGetValue("active", out active) || active.ValueKind != JsonValueKind.True)
                throw Reject();

            if (!string.IsNullOrEmpty(_options.Issuer) && claims.ContainsKey("iss"))
            {
                var iss = claims["iss"];
                if (iss.ValueKind != JsonValueKind.String
                    || !string.Equals(iss.GetString(), _options.Issuer, StringComparison.Ordinal))
                    throw Reject();
            }

            if (!string.IsNullOrEmpty(_options.Audience) && !JsonUtil.AudienceContains(claims, _options.Audience))
                throw Reject();

            var subject = JsonUtil.NonEmpty(claims, "sub");
            if (subject is null)
                throw Reject();

            DateTimeOffset? expiresAt = null;
            JsonElement exp;
            double expValue;
            if (claims.TryGetValue("exp", out exp)
                && exp.ValueKind == JsonValueKind.Number
                && exp.TryGetDouble(out expValue)
                && !double.IsNaN(expValue)
                && expValue >= 0
                && expValue <= 253402300799d)
            {
                expiresAt = DateTimeOffset.FromUnixTimeSeconds((long)Math.Floor(expValue));
            }

            return new AuthInfo
            {
                Token = token,
                Subject = subject,
                Username = JsonUtil.NonEmpty(claims, "username")
                    ?? JsonUtil.NonEmpty(claims, "preferred_username")
                    ?? subject,
                Email = JsonUtil.NonEmpty(claims, "email"),
                Scopes = JsonUtil.ScopesFromClaims(claims),
                ExpiresAt = expiresAt,
                User = null,
                Claims = claims,
            };
        }

        private static AuthenticationException Reject() => new("Invalid or expired token");
    }
}

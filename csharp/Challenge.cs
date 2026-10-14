using System;
using System.Collections.Generic;
using System.Linq;
using Authdog.Mcp.Sdk.Exceptions;

namespace Authdog.Mcp.Sdk
{
    /// <summary>
    /// The kind of failure a <c>WWW-Authenticate</c> challenge describes.
    /// </summary>
    public enum ChallengeKind
    {
        MissingToken,
        InvalidToken,
        InsufficientScope,
    }

    /// <summary>
    /// An HTTP status and the value of the <c>WWW-Authenticate</c> header for a
    /// failed request. <see cref="Header"/> is <c>null</c> when no challenge
    /// should be sent (503).
    /// </summary>
    public sealed record ChallengeResult(int Status, string? Header);

    /// <summary>
    /// Builds RFC 6750 / RFC 9728 <c>WWW-Authenticate</c> challenges.
    /// </summary>
    public static class Challenge
    {
        private static string Quote(string value) =>
            "\"" + value.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";

        /// <summary>
        /// Build the challenge for a failed request: 401 when credentials are
        /// missing or rejected, 403 when the token is valid but lacks scopes.
        /// </summary>
        /// <exception cref="ArgumentException">For an unknown <paramref name="kind"/>.</exception>
        public static ChallengeResult Build(
            ChallengeKind kind,
            IEnumerable<string>? scopes = null,
            string? resourceMetadataUrl = null)
        {
            var parameters = new List<string>();
            int status;
            switch (kind)
            {
                case ChallengeKind.MissingToken:
                    status = 401;
                    break;
                case ChallengeKind.InvalidToken:
                    status = 401;
                    parameters.Add("error=" + Quote("invalid_token"));
                    break;
                case ChallengeKind.InsufficientScope:
                    status = 403;
                    parameters.Add("error=" + Quote("insufficient_scope"));
                    if (scopes is not null)
                    {
                        var list = scopes.ToList();
                        if (list.Count > 0)
                            parameters.Add("scope=" + Quote(string.Join(" ", list)));
                    }
                    break;
                default:
                    throw new ArgumentException($"Unknown challenge kind: {(int)kind}", nameof(kind));
            }

            if (!string.IsNullOrEmpty(resourceMetadataUrl))
                parameters.Add("resource_metadata=" + Quote(resourceMetadataUrl));

            var header = parameters.Count > 0 ? "Bearer " + string.Join(", ", parameters) : "Bearer";
            return new ChallengeResult(status, header);
        }

        /// <summary>
        /// Map a verification error to an HTTP response. An authentication error
        /// is a 401 <c>invalid_token</c>, an insufficient scope error a 403, and
        /// an API error (the token could not be checked) a 503 with no
        /// <c>Bearer</c> challenge, because the client did nothing wrong.
        /// Returns <c>null</c> for errors this SDK does not own.
        /// </summary>
        public static ChallengeResult? ForError(Exception error, string? resourceMetadataUrl = null)
        {
            switch (error)
            {
                case InsufficientScopeException insufficient:
                    return Build(ChallengeKind.InsufficientScope, insufficient.RequiredScopes, resourceMetadataUrl);
                case AuthenticationException:
                    return Build(ChallengeKind.InvalidToken, null, resourceMetadataUrl);
                case ApiException:
                    return new ChallengeResult(503, null);
                default:
                    return null;
            }
        }
    }
}

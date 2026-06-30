using System;
using System.Collections.Generic;

namespace Authdog.Mcp.Sdk.Types
{
    /// <summary>
    /// The verified identity resolved from a bearer access token. It is the value
    /// an MCP server attaches to its request context to authorize tool and
    /// resource calls.
    /// </summary>
    public class AuthInfo
    {
        /// <summary>
        /// The raw bearer access token that was verified.
        /// </summary>
        public string Token { get; set; } = string.Empty;

        /// <summary>
        /// The stable identifier of the authenticated user (<see cref="User.Id"/>).
        /// </summary>
        public string Subject { get; set; } = string.Empty;

        /// <summary>
        /// The user's username (<see cref="Types.User.UserName"/>).
        /// </summary>
        public string Username { get; set; } = string.Empty;

        /// <summary>
        /// The user's primary email address (first <see cref="Types.User.Emails"/>
        /// value), or <c>null</c> if none is present.
        /// </summary>
        public string? Email { get; set; }

        /// <summary>
        /// The OAuth scopes granted to the token. The userinfo endpoint does not
        /// yet return scopes, so this is currently always empty.
        /// </summary>
        public IReadOnlyList<string> Scopes { get; set; } = Array.Empty<string>();

        /// <summary>
        /// The absolute time at which the session expires, derived from
        /// <see cref="Session.RemainingSeconds"/>. It is <c>null</c> when the
        /// response carries no session expiry.
        /// </summary>
        public DateTimeOffset? ExpiresAt { get; set; }

        /// <summary>
        /// The full user record returned by the userinfo endpoint.
        /// </summary>
        public User User { get; set; } = new();
    }
}

using System;
using System.Collections.Generic;
using System.Text.Json;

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
        /// The OAuth scopes granted to the token. Populated from the token's
        /// <c>scope</c> or <c>scp</c> claim when it was verified locally or
        /// introspected; always empty for tokens verified through the userinfo
        /// endpoint, which does not return scopes.
        /// </summary>
        public IReadOnlyList<string> Scopes { get; set; } = Array.Empty<string>();

        /// <summary>
        /// The absolute time at which the token or session expires: the token's
        /// <c>exp</c> when verified locally or introspected, otherwise derived from
        /// <see cref="Session.RemainingSeconds"/>. It is <c>null</c> when no
        /// expiry is known.
        /// </summary>
        public DateTimeOffset? ExpiresAt { get; set; }

        /// <summary>
        /// The full user record returned by the userinfo endpoint. <c>null</c>
        /// when the token was verified locally (JWT) or introspected; use
        /// <see cref="Claims"/> instead.
        /// </summary>
        public User? User { get; set; }

        /// <summary>
        /// The token's claims (JWT payload or introspection response) when it was
        /// verified locally or introspected; <c>null</c> for userinfo results.
        /// </summary>
        public IReadOnlyDictionary<string, JsonElement>? Claims { get; set; }

        internal AuthInfo Clone() => (AuthInfo)MemberwiseClone();
    }
}

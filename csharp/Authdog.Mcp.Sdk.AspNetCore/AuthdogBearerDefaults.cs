namespace Authdog.Mcp.Sdk.AspNetCore
{
    /// <summary>
    /// Constants for the Authdog bearer authentication scheme.
    /// </summary>
    public static class AuthdogBearerDefaults
    {
        /// <summary>The default authentication scheme name.</summary>
        public const string AuthenticationScheme = "AuthdogBearer";

        /// <summary>Claim type holding the subject (user id).</summary>
        public const string SubjectClaimType = "sub";

        /// <summary>Claim type holding the OAuth client id (<c>client_id</c> or <c>azp</c> claim, else the subject).</summary>
        public const string ClientIdClaimType = "client_id";

        /// <summary>Claim type used once per granted scope.</summary>
        public const string ScopeClaimType = "scope";

        /// <summary>Claim type holding the username. Also the identity's name claim type.</summary>
        public const string UsernameClaimType = "username";

        /// <summary>Claim type holding the primary email address (when known).</summary>
        public const string EmailClaimType = "email";

        /// <summary>Claim type holding the RFC 8707 resource identifier (when configured).</summary>
        public const string ResourceClaimType = "resource";

        /// <summary>
        /// <c>HttpContext.Items</c> key under which the verified
        /// <see cref="Authdog.Mcp.Sdk.Types.AuthInfo"/> is stored.
        /// </summary>
        public const string AuthInfoItemKey = "Authdog.Mcp.Sdk.AuthInfo";
    }
}

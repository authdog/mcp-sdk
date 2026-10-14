namespace Authdog.Mcp.Sdk
{
    /// <summary>
    /// How <see cref="AuthdogVerifier"/> verifies a bearer token.
    /// </summary>
    public enum VerificationMode
    {
        /// <summary>
        /// Local JWT verification when an issuer is configured and the token is
        /// JWT-shaped, otherwise introspection (when configured) or userinfo.
        /// </summary>
        Auto = 0,

        /// <summary>
        /// Always call the Authdog userinfo endpoint (the 0.1.0 behavior).
        /// </summary>
        Userinfo = 1,

        /// <summary>
        /// Always verify locally against the issuer's JWKS. Opaque tokens are
        /// rejected. Requires <see cref="AuthdogVerifierOptions.Issuer"/>.
        /// </summary>
        Jwt = 2,
    }
}

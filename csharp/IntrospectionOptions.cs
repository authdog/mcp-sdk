namespace Authdog.Mcp.Sdk
{
    /// <summary>
    /// Opt-in RFC 7662 token introspection settings for opaque tokens.
    /// </summary>
    public class IntrospectionOptions
    {
        /// <summary>
        /// The introspection endpoint. Defaults to <c>{Issuer}/introspect</c>
        /// when <see cref="AuthdogVerifierOptions.Issuer"/> is set.
        /// </summary>
        public string? Endpoint { get; set; }

        /// <summary>
        /// The client id used for HTTP Basic authentication.
        /// </summary>
        public string ClientId { get; set; } = string.Empty;

        /// <summary>
        /// The client secret used for HTTP Basic authentication.
        /// </summary>
        public string ClientSecret { get; set; } = string.Empty;
    }
}

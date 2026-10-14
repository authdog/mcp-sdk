using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Authdog.Mcp.Sdk.Types;
using Microsoft.AspNetCore.Authentication;

namespace Authdog.Mcp.Sdk.AspNetCore
{
    /// <summary>
    /// Options for <see cref="AuthdogBearerHandler"/>.
    /// </summary>
    public sealed class AuthdogBearerOptions : AuthenticationSchemeOptions
    {
        /// <summary>
        /// The verifier to use. When neither this nor <see cref="VerifyToken"/>
        /// is set, an <see cref="AuthdogVerifier"/> registered in DI is used.
        /// </summary>
        public AuthdogVerifier? Verifier { get; set; }

        /// <summary>
        /// Overrides <see cref="Verifier"/> with a custom delegate (mainly for tests).
        /// </summary>
        public Func<string, CancellationToken, Task<AuthInfo>>? VerifyToken { get; set; }

        /// <summary>
        /// URL of the RFC 9728 protected resource metadata document, added to
        /// every <c>WWW-Authenticate</c> challenge as <c>resource_metadata</c>.
        /// </summary>
        public string? ResourceMetadataUrl { get; set; }

        /// <summary>
        /// The RFC 8707 resource identifier of this MCP server. Reported as the
        /// <c>resource</c> claim so handlers can compare it with what they expect.
        /// </summary>
        public string? Resource { get; set; }

        /// <summary>
        /// Scopes every token must carry. A token without them is answered with
        /// 403 <c>insufficient_scope</c>. Leave empty to enforce scopes per
        /// endpoint with <see cref="AuthdogBearerExtensions.RequireAuthdogScope"/>.
        /// </summary>
        public IList<string> RequiredScopes { get; } = new List<string>();
    }
}

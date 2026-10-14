using System;
using System.Linq;
using Authdog.Mcp.Sdk.Types;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;

namespace Authdog.Mcp.Sdk.AspNetCore
{
    /// <summary>
    /// Registration and helper extensions for the Authdog bearer scheme.
    /// </summary>
    public static class AuthdogBearerExtensions
    {
        /// <summary>
        /// Adds the <c>AuthdogBearer</c> scheme.
        /// </summary>
        public static AuthenticationBuilder AddAuthdogBearer(
            this AuthenticationBuilder builder,
            Action<AuthdogBearerOptions>? configure = null)
        {
            return builder.AddAuthdogBearer(AuthdogBearerDefaults.AuthenticationScheme, configure);
        }

        /// <summary>
        /// Adds the Authdog bearer scheme under a custom name.
        /// </summary>
        public static AuthenticationBuilder AddAuthdogBearer(
            this AuthenticationBuilder builder,
            string authenticationScheme,
            Action<AuthdogBearerOptions>? configure)
        {
            if (builder is null)
                throw new ArgumentNullException(nameof(builder));

            return builder.AddScheme<AuthdogBearerOptions, AuthdogBearerHandler>(
                authenticationScheme,
                displayName: null,
                configureOptions: configure);
        }

        /// <summary>
        /// Requires the principal to carry every listed scope (exact match).
        /// A failure is answered with 403 <c>insufficient_scope</c>.
        /// </summary>
        public static AuthorizationPolicyBuilder RequireAuthdogScope(
            this AuthorizationPolicyBuilder builder,
            params string[] scopes)
        {
            if (builder is null)
                throw new ArgumentNullException(nameof(builder));
            if (scopes is null)
                throw new ArgumentNullException(nameof(scopes));

            return builder.RequireAssertion(context =>
                scopes.All(scope => context.User.HasClaim(AuthdogBearerDefaults.ScopeClaimType, scope)));
        }

        /// <summary>
        /// The verified <see cref="AuthInfo"/> of the current request, or
        /// <c>null</c> when the request was not authenticated by this scheme.
        /// </summary>
        public static AuthInfo? GetAuthdogAuthInfo(this HttpContext context)
        {
            if (context is null)
                throw new ArgumentNullException(nameof(context));

            return context.Items.TryGetValue(AuthdogBearerDefaults.AuthInfoItemKey, out var value)
                ? value as AuthInfo
                : null;
        }
    }
}

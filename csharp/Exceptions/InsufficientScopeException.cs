using System;
using System.Collections.Generic;

namespace Authdog.Mcp.Sdk.Exceptions
{
    /// <summary>
    /// Exception thrown when a verified token lacks scopes a caller requires
    /// (maps to HTTP 403).
    /// </summary>
    public class InsufficientScopeException : AuthdogException
    {
        public InsufficientScopeException(IReadOnlyList<string> missingScopes, IReadOnlyList<string> requiredScopes)
            : base("Insufficient scope: missing " + string.Join(" ", missingScopes ?? throw new ArgumentNullException(nameof(missingScopes))))
        {
            MissingScopes = missingScopes;
            RequiredScopes = requiredScopes ?? throw new ArgumentNullException(nameof(requiredScopes));
        }

        /// <summary>
        /// Scopes that were required but not granted, in the order they were required.
        /// </summary>
        public IReadOnlyList<string> MissingScopes { get; }

        /// <summary>
        /// Every scope that was required (deduplicated, in order).
        /// </summary>
        public IReadOnlyList<string> RequiredScopes { get; }
    }
}

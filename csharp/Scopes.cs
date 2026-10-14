using System;
using System.Collections.Generic;
using Authdog.Mcp.Sdk.Exceptions;
using Authdog.Mcp.Sdk.Types;

namespace Authdog.Mcp.Sdk
{
    /// <summary>
    /// Scope authorization helpers.
    /// </summary>
    public static class Scopes
    {
        /// <summary>
        /// Throw <see cref="InsufficientScopeException"/> unless the token was
        /// granted every required scope. Comparison is exact and case sensitive;
        /// a longer scope never satisfies a shorter one. Duplicates in
        /// <paramref name="required"/> are reported once.
        /// </summary>
        public static void Require(AuthInfo auth, IEnumerable<string> required)
        {
            if (auth is null)
                throw new ArgumentNullException(nameof(auth));
            Require(auth.Scopes, required);
        }

        /// <inheritdoc cref="Require(AuthInfo, IEnumerable{string})"/>
        public static void Require(IEnumerable<string> granted, IEnumerable<string> required)
        {
            if (granted is null)
                throw new ArgumentNullException(nameof(granted));
            if (required is null)
                throw new ArgumentNullException(nameof(required));

            var grantedSet = new HashSet<string>(granted, StringComparer.Ordinal);
            var seen = new HashSet<string>(StringComparer.Ordinal);
            var wanted = new List<string>();
            var missing = new List<string>();
            foreach (var scope in required)
            {
                if (!seen.Add(scope))
                    continue;
                wanted.Add(scope);
                if (!grantedSet.Contains(scope))
                    missing.Add(scope);
            }

            if (missing.Count > 0)
                throw new InsufficientScopeException(missing, wanted);
        }
    }
}

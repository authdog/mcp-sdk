using System;
using System.Collections.Generic;
using System.Text.Json.Nodes;

namespace Authdog.Mcp.Sdk
{
    /// <summary>
    /// Builds the RFC 9728 protected resource metadata document.
    /// </summary>
    public static class ProtectedResourceMetadata
    {
        /// <summary>
        /// Build the document. Key order is part of the contract: <c>resource</c>,
        /// <c>authorization_servers</c>, <c>scopes_supported</c>,
        /// <c>bearer_methods_supported</c>, <c>resource_name</c>. Empty lists are
        /// omitted rather than published as empty arrays.
        /// </summary>
        /// <exception cref="ArgumentException">When <paramref name="resource"/> is blank.</exception>
        public static JsonObject Build(
            string resource,
            IEnumerable<string>? authorizationServers = null,
            IEnumerable<string>? scopesSupported = null,
            string? resourceName = null)
        {
            if (string.IsNullOrWhiteSpace(resource))
                throw new ArgumentException("resource is required", nameof(resource));

            var doc = new JsonObject();
            doc.Add("resource", JsonValue.Create(resource));

            var servers = ToArray(authorizationServers);
            if (servers is not null)
                doc.Add("authorization_servers", servers);

            var scopes = ToArray(scopesSupported);
            if (scopes is not null)
                doc.Add("scopes_supported", scopes);

            doc.Add("bearer_methods_supported", ToArray(new[] { "header" }));

            if (!string.IsNullOrEmpty(resourceName))
                doc.Add("resource_name", JsonValue.Create(resourceName));

            return doc;
        }

        private static JsonArray? ToArray(IEnumerable<string>? values)
        {
            if (values is null)
                return null;

            var array = new JsonArray();
            var any = false;
            foreach (var value in values)
            {
                array.Add(JsonValue.Create(value));
                any = true;
            }

            return any ? array : null;
        }
    }
}

export interface ProtectedResourceMetadataOptions {
  /** The protected resource identifier (the MCP server URL). */
  resource: string;
  /** Authorization servers (issuer URLs). Omitted from the document when empty. */
  authorizationServers?: string[];
  scopesSupported?: string[];
  resourceName?: string;
}

export interface ProtectedResourceMetadata {
  resource: string;
  authorization_servers?: string[];
  scopes_supported?: string[];
  bearer_methods_supported: string[];
  resource_name?: string;
}

/**
 * Build the RFC 9728 protected resource metadata document. Empty lists are
 * omitted rather than published as empty arrays.
 */
export function buildProtectedResourceMetadata(
  options: ProtectedResourceMetadataOptions,
): ProtectedResourceMetadata {
  if (!options.resource || !options.resource.trim()) {
    throw new TypeError("resource is required");
  }
  const doc: ProtectedResourceMetadata = {
    resource: options.resource,
    bearer_methods_supported: ["header"],
  };
  if (options.authorizationServers?.length) doc.authorization_servers = options.authorizationServers;
  if (options.scopesSupported?.length) doc.scopes_supported = options.scopesSupported;
  if (options.resourceName) doc.resource_name = options.resourceName;
  // Stable key order for byte-for-byte comparable output.
  const ordered: ProtectedResourceMetadata = { resource: doc.resource } as ProtectedResourceMetadata;
  if (doc.authorization_servers) ordered.authorization_servers = doc.authorization_servers;
  if (doc.scopes_supported) ordered.scopes_supported = doc.scopes_supported;
  ordered.bearer_methods_supported = doc.bearer_methods_supported;
  if (doc.resource_name) ordered.resource_name = doc.resource_name;
  return ordered;
}

package com.authdog.mcp;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonPropertyOrder;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * RFC 9728 protected resource metadata document. Serializes with a stable
 * key order: {@code resource}, {@code authorization_servers},
 * {@code scopes_supported}, {@code bearer_methods_supported},
 * {@code resource_name}.
 */
@JsonPropertyOrder({"resource", "authorization_servers", "scopes_supported",
    "bearer_methods_supported", "resource_name"})
@JsonInclude(JsonInclude.Include.NON_NULL)
public final class ProtectedResourceMetadata {
    /**
     * The resource identifier.
     */
    private final String resource;

    /**
     * Authorization servers, or {@code null} when none.
     */
    private final List<String> authorizationServers;

    /**
     * Supported scopes, or {@code null} when none.
     */
    private final List<String> scopesSupported;

    /**
     * Human readable name, or {@code null}.
     */
    private final String resourceName;

    private ProtectedResourceMetadata(final String resourceParam,
            final List<String> serversParam, final List<String> scopesParam,
            final String nameParam) {
        this.resource = resourceParam;
        this.authorizationServers = serversParam;
        this.scopesSupported = scopesParam;
        this.resourceName = nameParam;
    }

    /**
     * Build the metadata document. Empty lists are omitted.
     * @param resource The protected resource identifier (required)
     * @param authorizationServers Issuer URLs, may be {@code null}
     * @param scopesSupported Supported scopes, may be {@code null}
     * @param resourceName Human readable name, may be {@code null}
     * @return The document
     * @throws IllegalArgumentException When {@code resource} is blank
     */
    public static ProtectedResourceMetadata build(final String resource,
            final List<String> authorizationServers,
            final List<String> scopesSupported, final String resourceName) {
        if (resource == null || resource.trim().isEmpty()) {
            throw new IllegalArgumentException("resource is required");
        }
        return new ProtectedResourceMetadata(resource,
                copyOrNull(authorizationServers), copyOrNull(scopesSupported),
                resourceName == null || resourceName.isEmpty()
                        ? null : resourceName);
    }

    private static List<String> copyOrNull(final List<String> list) {
        if (list == null || list.isEmpty()) {
            return null;
        }
        return Collections.unmodifiableList(new ArrayList<>(list));
    }

    /**
     * Get the resource identifier.
     * @return The resource
     */
    @JsonProperty("resource")
    public String getResource() {
        return resource;
    }

    /**
     * Get the authorization servers.
     * @return The servers, or {@code null} when omitted
     */
    @JsonProperty("authorization_servers")
    public List<String> getAuthorizationServers() {
        return authorizationServers;
    }

    /**
     * Get the supported scopes.
     * @return The scopes, or {@code null} when omitted
     */
    @JsonProperty("scopes_supported")
    public List<String> getScopesSupported() {
        return scopesSupported;
    }

    /**
     * Get the supported bearer methods.
     * @return Always {@code ["header"]}
     */
    @JsonProperty("bearer_methods_supported")
    public List<String> getBearerMethodsSupported() {
        return Collections.singletonList("header");
    }

    /**
     * Get the resource name.
     * @return The name, or {@code null} when omitted
     */
    @JsonProperty("resource_name")
    public String getResourceName() {
        return resourceName;
    }

    /**
     * Get the document as an ordered map.
     * @return A map whose iteration order is the contract key order
     */
    public Map<String, Object> toMap() {
        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("resource", resource);
        if (authorizationServers != null) {
            doc.put("authorization_servers", authorizationServers);
        }
        if (scopesSupported != null) {
            doc.put("scopes_supported", scopesSupported);
        }
        doc.put("bearer_methods_supported", getBearerMethodsSupported());
        if (resourceName != null) {
            doc.put("resource_name", resourceName);
        }
        return doc;
    }
}

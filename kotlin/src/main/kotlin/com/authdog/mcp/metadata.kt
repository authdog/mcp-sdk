package com.authdog.mcp

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/**
 * Builds the RFC 9728 protected resource metadata document. Key order is part of the contract:
 * `resource`, `authorization_servers`, `scopes_supported`, `bearer_methods_supported`,
 * `resource_name`. Empty lists are omitted. A blank [resource] throws [IllegalArgumentException].
 */
fun buildProtectedResourceMetadata(
    resource: String,
    authorizationServers: List<String> = emptyList(),
    scopesSupported: List<String> = emptyList(),
    resourceName: String? = null
): JsonObject {
    require(resource.isNotBlank()) { "resource is required" }
    return buildJsonObject {
        put("resource", resource)
        if (authorizationServers.isNotEmpty()) put("authorization_servers", JsonArray(authorizationServers.map(::JsonPrimitive)))
        if (scopesSupported.isNotEmpty()) put("scopes_supported", JsonArray(scopesSupported.map(::JsonPrimitive)))
        put("bearer_methods_supported", JsonArray(listOf(JsonPrimitive("header"))))
        if (!resourceName.isNullOrEmpty()) put("resource_name", resourceName)
    }
}

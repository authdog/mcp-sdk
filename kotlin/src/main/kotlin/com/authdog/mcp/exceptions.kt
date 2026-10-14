package com.authdog.mcp

/**
 * Base exception for all Authdog MCP SDK errors
 */
open class AuthdogException(message: String) : Exception(message)

/**
 * Raised when token verification fails due to an invalid or expired token (HTTP 401)
 */
class AuthenticationException(message: String) : AuthdogException(message)

/**
 * Raised when the userinfo request fails for any other reason (non-2xx response or transport error)
 */
class ApiException(message: String) : AuthdogException(message)

/**
 * Raised by [requireScopes] when a verified token lacks scopes the caller requires (maps to HTTP 403).
 *
 * @property missingScopes scopes that were required but not granted, in the order they were required
 * @property requiredScopes every scope that was required (deduplicated, in order)
 */
class InsufficientScopeException(
    val missingScopes: List<String>,
    val requiredScopes: List<String>
) : AuthdogException("Insufficient scope: missing ${missingScopes.joinToString(" ")}")

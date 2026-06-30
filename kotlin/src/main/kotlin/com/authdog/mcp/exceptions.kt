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

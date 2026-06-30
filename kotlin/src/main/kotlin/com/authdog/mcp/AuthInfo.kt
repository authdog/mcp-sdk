package com.authdog.mcp

import java.time.Instant

/**
 * Normalized authentication information produced by [AuthdogVerifier.verifyToken].
 *
 * This is the MCP-facing view of a verified bearer token: the fields a server
 * typically needs to authorize a request, derived from the Authdog userinfo response.
 *
 * @property token the verified access token
 * @property subject the stable subject identifier (maps to [User.id])
 * @property username the user's login name (maps to [User.userName])
 * @property email the user's primary email, or `null` if none is present
 * @property scopes the granted scopes (currently always empty; reserved for future use)
 * @property expiresAt the instant the session expires, or `null` if unknown
 * @property user the full user record from the userinfo response
 */
data class AuthInfo(
    val token: String,
    val subject: String,
    val username: String,
    val email: String?,
    val scopes: List<String>,
    val expiresAt: Instant?,
    val user: User
)

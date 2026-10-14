package com.authdog.mcp

import kotlinx.serialization.json.JsonObject
import java.time.Instant

/**
 * Normalized authentication information produced by [AuthdogVerifier.verifyToken].
 *
 * This is the MCP-facing view of a verified bearer token: the fields a server
 * typically needs to authorize a request. It is derived from the Authdog userinfo
 * response, from the claims of a locally verified JWT, or from an RFC 7662
 * introspection response.
 *
 * @property token the verified access token
 * @property subject the stable subject identifier (`user.id`, or the `sub` claim)
 * @property username the login name (`user.userName`; for tokens `preferred_username`, else `username`, else `sub`)
 * @property email the primary email, or `null` if none is present
 * @property scopes the granted scopes (empty for userinfo; from `scope`/`scp` for JWTs and introspection)
 * @property expiresAt the instant the token or session expires, or `null` if unknown
 * @property user the full user record from the userinfo response; `null` for locally verified
 *   or introspected tokens (pre-1.0 breaking change: it used to be non-null)
 * @property claims the token claims for locally verified JWTs and introspection responses; `null` for userinfo
 */
data class AuthInfo(
    val token: String,
    val subject: String,
    val username: String,
    val email: String?,
    val scopes: List<String>,
    val expiresAt: Instant?,
    val user: User?,
    val claims: JsonObject? = null
)

package com.authdog.mcp

/** The reason a request is being challenged (RFC 6750). */
enum class ChallengeKind(val wireName: String) {
    MISSING_TOKEN("missing_token"),
    INVALID_TOKEN("invalid_token"),
    INSUFFICIENT_SCOPE("insufficient_scope");

    companion object {
        /** Parses the wire name; throws [IllegalArgumentException] for an unknown kind. */
        fun fromWireName(name: String): ChallengeKind =
            values().firstOrNull { it.wireName == name }
                ?: throw IllegalArgumentException("Unknown challenge kind: $name")
    }
}

/** HTTP status and `WWW-Authenticate` header value for a failed request. */
data class Challenge(val status: Int, val header: String)

/** Response to send for a verification error; [header] is `null` when no `Bearer` challenge applies (503). */
data class ErrorChallenge(val status: Int, val header: String?)

private fun quote(value: String): String = "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"") + "\""

/**
 * Builds the RFC 6750 / RFC 9728 `WWW-Authenticate` challenge: 401 when credentials are
 * missing or rejected, 403 when the token is valid but lacks scopes. [scopes] is only used
 * for [ChallengeKind.INSUFFICIENT_SCOPE]. `resource_metadata` is appended last when given.
 */
fun buildChallenge(
    kind: ChallengeKind,
    scopes: List<String> = emptyList(),
    resourceMetadataUrl: String? = null
): Challenge {
    val params = mutableListOf<String>()
    val status: Int
    when (kind) {
        ChallengeKind.MISSING_TOKEN -> status = 401
        ChallengeKind.INVALID_TOKEN -> {
            status = 401
            params += "error=${quote("invalid_token")}"
        }
        ChallengeKind.INSUFFICIENT_SCOPE -> {
            status = 403
            params += "error=${quote("insufficient_scope")}"
            if (scopes.isNotEmpty()) params += "scope=${quote(scopes.joinToString(" "))}"
        }
    }
    if (!resourceMetadataUrl.isNullOrEmpty()) params += "resource_metadata=${quote(resourceMetadataUrl)}"
    return Challenge(status, if (params.isEmpty()) "Bearer" else "Bearer ${params.joinToString(", ")}")
}

/** String-kind overload; an unknown [kind] throws [IllegalArgumentException]. */
fun buildChallenge(
    kind: String,
    scopes: List<String> = emptyList(),
    resourceMetadataUrl: String? = null
): Challenge = buildChallenge(ChallengeKind.fromWireName(kind), scopes, resourceMetadataUrl)

/**
 * Maps a verification error to an HTTP response: [AuthenticationException] to 401
 * `invalid_token`, [InsufficientScopeException] to 403 with the required scopes, and
 * [ApiException] to 503 with no `Bearer` challenge (the client did nothing wrong).
 * Returns `null` for errors this SDK does not own.
 */
fun challengeForError(error: Throwable, resourceMetadataUrl: String? = null): ErrorChallenge? = when (error) {
    is InsufficientScopeException -> buildChallenge(ChallengeKind.INSUFFICIENT_SCOPE, error.requiredScopes, resourceMetadataUrl)
        .let { ErrorChallenge(it.status, it.header) }
    is AuthenticationException -> buildChallenge(ChallengeKind.INVALID_TOKEN, emptyList(), resourceMetadataUrl)
        .let { ErrorChallenge(it.status, it.header) }
    is ApiException -> ErrorChallenge(503, null)
    else -> null
}

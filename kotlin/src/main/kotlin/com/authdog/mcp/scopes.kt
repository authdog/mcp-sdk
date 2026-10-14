package com.authdog.mcp

/**
 * Throws [InsufficientScopeException] unless every scope in [required] is in [granted].
 *
 * Matching is exact and case sensitive; a longer scope never satisfies a shorter one.
 * Duplicates in [required] are reported once, in required order.
 */
fun requireScopes(granted: Collection<String>, required: Collection<String>) {
    val have = granted.toSet()
    val wanted = required.distinct()
    val missing = wanted.filter { it !in have }
    if (missing.isNotEmpty()) {
        throw InsufficientScopeException(missing, wanted)
    }
}

/** Convenience overload taking the verified [AuthInfo]. */
fun requireScopes(auth: AuthInfo, required: Collection<String>) = requireScopes(auth.scopes, required)

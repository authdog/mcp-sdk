package com.authdog.mcp.exceptions;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Exception thrown when a valid token lacks required scopes (HTTP 403).
 */
public class InsufficientScopeException extends AuthdogException {
    private static final long serialVersionUID = 1L;

    /**
     * Scopes that were required but not granted.
     */
    private final List<String> missingScopes;

    /**
     * All required scopes, deduplicated.
     */
    private final List<String> requiredScopes;

    /**
     * Constructor.
     * @param missingParam Missing scopes, in required order
     * @param requiredParam Required scopes, deduplicated
     */
    public InsufficientScopeException(final List<String> missingParam,
                                      final List<String> requiredParam) {
        super("Insufficient scope: missing "
                + String.join(" ", missingParam));
        this.missingScopes = Collections.unmodifiableList(
                new ArrayList<>(missingParam));
        this.requiredScopes = Collections.unmodifiableList(
                new ArrayList<>(requiredParam));
    }

    /**
     * Get the missing scopes.
     * @return An unmodifiable list in required order
     */
    public List<String> getMissingScopes() {
        return missingScopes;
    }

    /**
     * Get the required scopes.
     * @return An unmodifiable, deduplicated list
     */
    public List<String> getRequiredScopes() {
        return requiredScopes;
    }
}

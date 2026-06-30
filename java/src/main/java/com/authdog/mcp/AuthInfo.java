package com.authdog.mcp;

import com.authdog.mcp.types.User;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Immutable authentication information resolved from a verified bearer token.
 *
 * <p>Produced by {@link AuthdogVerifier#verifyToken(String)} after a token has
 * been validated against the Authdog API. Instances are immutable and safe to
 * pass into an MCP server's authentication context.</p>
 */
public final class AuthInfo {
    /**
     * The verified access token.
     */
    private final String token;

    /**
     * The subject (user) identifier.
     */
    private final String subject;

    /**
     * The username.
     */
    private final String username;

    /**
     * The primary email address, or {@code null} when none is present.
     */
    private final String email;

    /**
     * The granted scopes.
     */
    private final List<String> scopes;

    /**
     * The instant at which the token expires, or {@code null} when unknown.
     */
    private final Instant expiresAt;

    /**
     * The full user record.
     */
    private final User user;

    /**
     * Create an immutable authentication result.
     * @param tokenParam The verified access token
     * @param subjectParam The subject (user) identifier
     * @param usernameParam The username
     * @param emailParam The primary email address, or {@code null}
     * @param scopesParam The granted scopes
     * @param expiresAtParam The token expiry instant, or {@code null}
     * @param userParam The full user record
     */
    public AuthInfo(final String tokenParam, final String subjectParam,
                    final String usernameParam, final String emailParam,
                    final List<String> scopesParam,
                    final Instant expiresAtParam, final User userParam) {
        this.token = tokenParam;
        this.subject = subjectParam;
        this.username = usernameParam;
        this.email = emailParam;
        this.scopes = scopesParam != null
                ? Collections.unmodifiableList(new ArrayList<>(scopesParam))
                : Collections.emptyList();
        this.expiresAt = expiresAtParam;
        this.user = userParam;
    }

    /**
     * Get the verified access token.
     * @return The access token
     */
    public String getToken() {
        return token;
    }

    /**
     * Get the subject (user) identifier.
     * @return The subject identifier
     */
    public String getSubject() {
        return subject;
    }

    /**
     * Get the username.
     * @return The username
     */
    public String getUsername() {
        return username;
    }

    /**
     * Get the primary email address.
     * @return The email address, or {@code null} when none is present
     */
    public String getEmail() {
        return email;
    }

    /**
     * Get the granted scopes.
     * @return An unmodifiable list of scopes
     */
    public List<String> getScopes() {
        return scopes;
    }

    /**
     * Get the token expiry instant.
     * @return The expiry instant, or {@code null} when unknown
     */
    public Instant getExpiresAt() {
        return expiresAt;
    }

    /**
     * Get the full user record.
     * @return The user record
     */
    public User getUser() {
        return user;
    }
}

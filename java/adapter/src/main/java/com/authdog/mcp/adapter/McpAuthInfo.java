package com.authdog.mcp.adapter;

import com.authdog.mcp.AuthInfo;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * The verified identity exposed to MCP handlers, shaped like the official
 * SDKs' auth info: token, client id, scopes, expiry and resource.
 */
public final class McpAuthInfo {
    /**
     * The bearer token. Never log it.
     */
    private final String token;

    /**
     * Subject (user) id.
     */
    private final String subject;

    /**
     * The {@code client_id} or {@code azp} claim, else the subject.
     */
    private final String clientId;

    /**
     * Granted scopes.
     */
    private final List<String> scopes;

    /**
     * Expiry, or {@code null} when unknown.
     */
    private final Instant expiresAt;

    /**
     * Username.
     */
    private final String username;

    /**
     * Email, or {@code null}.
     */
    private final String email;

    /**
     * RFC 8707 resource identifier, or {@code null}.
     */
    private final String resource;

    /**
     * Create the identity from a verified result.
     * @param info The verified result
     * @param resourceParam The RFC 8707 resource identifier, or {@code null}
     */
    public McpAuthInfo(final AuthInfo info, final String resourceParam) {
        this.token = info.getToken();
        this.subject = info.getSubject();
        this.clientId = clientIdOf(info);
        this.scopes = info.getScopes();
        this.expiresAt = info.getExpiresAt();
        this.username = info.getUsername();
        this.email = info.getEmail();
        this.resource = resourceParam;
    }

    private static String clientIdOf(final AuthInfo info) {
        Map<String, Object> claims = info.getClaims();
        for (String name : new String[] {"client_id", "azp"}) {
            Object value = claims.get(name);
            if (value instanceof String && !((String) value).isEmpty()) {
                return (String) value;
            }
        }
        return info.getSubject();
    }

    /**
     * Get the bearer token.
     * @return The token
     */
    public String getToken() {
        return token;
    }

    /**
     * Get the subject.
     * @return The subject (user) id
     */
    public String getSubject() {
        return subject;
    }

    /**
     * Get the client id.
     * @return The {@code client_id} or {@code azp} claim, else the subject
     */
    public String getClientId() {
        return clientId;
    }

    /**
     * Get the scopes.
     * @return An unmodifiable list
     */
    public List<String> getScopes() {
        return scopes;
    }

    /**
     * Get the expiry.
     * @return The expiry, or {@code null} when unknown
     */
    public Instant getExpiresAt() {
        return expiresAt;
    }

    /**
     * Get the username.
     * @return The username
     */
    public String getUsername() {
        return username;
    }

    /**
     * Get the email.
     * @return The email, or {@code null}
     */
    public String getEmail() {
        return email;
    }

    /**
     * Get the resource identifier.
     * @return The RFC 8707 resource, or {@code null} when not configured
     */
    public String getResource() {
        return resource;
    }

    @Override
    public String toString() {
        return "McpAuthInfo{subject=" + subject + ", clientId=" + clientId
                + ", scopes=" + scopes + "}";
    }
}

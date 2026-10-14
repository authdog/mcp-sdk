package com.authdog.mcp;

import com.authdog.mcp.exceptions.ApiException;
import com.authdog.mcp.exceptions.AuthenticationException;
import com.authdog.mcp.exceptions.InsufficientScopeException;

import java.util.List;

/**
 * An HTTP status and {@code WWW-Authenticate} value for a failed request
 * (RFC 6750 and RFC 9728).
 */
public final class Challenge {
    /**
     * HTTP 401.
     */
    private static final int UNAUTHORIZED = 401;

    /**
     * HTTP 403.
     */
    private static final int FORBIDDEN = 403;

    /**
     * HTTP 503.
     */
    private static final int UNAVAILABLE = 503;

    /**
     * Response status.
     */
    private final int status;

    /**
     * Header value, or {@code null} when none should be sent.
     */
    private final String header;

    private Challenge(final int statusParam, final String headerParam) {
        this.status = statusParam;
        this.header = headerParam;
    }

    /**
     * Get the HTTP status.
     * @return 401, 403 or 503
     */
    public int getStatus() {
        return status;
    }

    /**
     * Get the {@code WWW-Authenticate} header value.
     * @return The value, or {@code null} for a 503
     */
    public String getHeader() {
        return header;
    }

    /**
     * Build a challenge.
     * @param kind The kind, by wire name
     * @param scopes Scopes the resource requires (insufficient_scope only);
     *               may be {@code null}
     * @param resourceMetadataUrl RFC 9728 metadata URL, or {@code null}
     * @return The challenge
     * @throws IllegalArgumentException When the kind is unknown
     */
    public static Challenge build(final String kind,
                                  final List<String> scopes,
                                  final String resourceMetadataUrl) {
        return build(ChallengeKind.fromWire(kind), scopes,
                resourceMetadataUrl);
    }

    /**
     * Build a challenge.
     * @param kind The kind
     * @param scopes Scopes the resource requires (insufficient_scope only);
     *               may be {@code null}
     * @param resourceMetadataUrl RFC 9728 metadata URL, or {@code null}
     * @return The challenge
     */
    public static Challenge build(final ChallengeKind kind,
                                  final List<String> scopes,
                                  final String resourceMetadataUrl) {
        if (kind == null) {
            throw new IllegalArgumentException("Unknown challenge kind: null");
        }
        StringBuilder params = new StringBuilder();
        int code = UNAUTHORIZED;
        switch (kind) {
            case MISSING_TOKEN:
                break;
            case INVALID_TOKEN:
                append(params, "error", "invalid_token");
                break;
            default:
                code = FORBIDDEN;
                append(params, "error", "insufficient_scope");
                if (scopes != null && !scopes.isEmpty()) {
                    append(params, "scope", String.join(" ", scopes));
                }
                break;
        }
        if (resourceMetadataUrl != null && !resourceMetadataUrl.isEmpty()) {
            append(params, "resource_metadata", resourceMetadataUrl);
        }
        return new Challenge(code,
                params.length() == 0 ? "Bearer" : "Bearer " + params);
    }

    /**
     * Map a verification error to an HTTP response: an authentication error
     * is a 401 invalid_token, an insufficient scope error a 403, and an API
     * error a 503 with no {@code Bearer} challenge.
     * @param error The error
     * @param resourceMetadataUrl RFC 9728 metadata URL, or {@code null}
     * @return The challenge, or {@code null} for errors this SDK does not own
     */
    public static Challenge forError(final Throwable error,
                                     final String resourceMetadataUrl) {
        if (error instanceof InsufficientScopeException) {
            return build(ChallengeKind.INSUFFICIENT_SCOPE,
                    ((InsufficientScopeException) error).getRequiredScopes(),
                    resourceMetadataUrl);
        }
        if (error instanceof AuthenticationException) {
            return build(ChallengeKind.INVALID_TOKEN, null,
                    resourceMetadataUrl);
        }
        if (error instanceof ApiException) {
            return new Challenge(UNAVAILABLE, null);
        }
        return null;
    }

    private static void append(final StringBuilder params, final String name,
                               final String value) {
        if (params.length() > 0) {
            params.append(", ");
        }
        params.append(name).append("=\"");
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '"' || c == '\\') {
                params.append('\\');
            }
            params.append(c);
        }
        params.append('"');
    }
}

package com.authdog.mcp.adapter;

import com.authdog.mcp.AuthInfo;
import com.authdog.mcp.AuthdogVerifier;
import com.authdog.mcp.Challenge;
import com.authdog.mcp.ChallengeKind;
import com.authdog.mcp.Scopes;
import com.authdog.mcp.exceptions.AuthenticationException;
import com.authdog.mcp.exceptions.InsufficientScopeException;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Authenticates MCP HTTP requests with Authdog before the MCP transport
 * servlet runs.
 *
 * <p>The official MCP Java SDK's servlet transports have no bearer-token
 * hook, so this is a standard {@code jakarta.servlet.Filter}. On success the
 * identity is stored as a {@link McpAuthInfo} in the request attribute
 * {@link #ATTRIBUTE}. Failures are answered here with RFC 6750 / RFC 9728
 * challenges: 401 for a missing, malformed or rejected token, 403 for
 * insufficient scope, 503 when verification could not be completed (no
 * challenge, never 401). No token is ever echoed in a response.</p>
 */
public final class AuthdogMcpFilter implements Filter {
    /**
     * Request attribute holding the {@link McpAuthInfo}.
     */
    public static final String ATTRIBUTE = "com.authdog.mcp.auth";

    /**
     * HTTP 500.
     */
    private static final int INTERNAL_ERROR = 500;

    /**
     * Scheme prefix length, {@code "Bearer "}.
     */
    private static final int SCHEME_LENGTH = 7;

    /**
     * Verifier.
     */
    private final TokenVerifier verifier;

    /**
     * Scopes every request must carry.
     */
    private final List<String> requiredScopes;

    /**
     * RFC 9728 metadata URL, or {@code null}.
     */
    private final String resourceMetadataUrl;

    /**
     * RFC 8707 resource, or {@code null}.
     */
    private final String resource;

    /**
     * Create a filter with no required scopes.
     * @param verifierParam The Authdog verifier
     */
    public AuthdogMcpFilter(final AuthdogVerifier verifierParam) {
        this(verifierParam::verifyToken, null, null, null);
    }

    /**
     * Create a filter.
     * @param verifierParam Verifier, e.g. {@code verifier::verifyToken}
     * @param requiredScopesParam Scopes every request needs, or {@code null}
     * @param resourceMetadataUrlParam RFC 9728 metadata URL for the
     *        challenges, or {@code null}
     * @param resourceParam RFC 8707 resource identifier reported on the
     *        identity, or {@code null}
     */
    public AuthdogMcpFilter(final TokenVerifier verifierParam,
                            final List<String> requiredScopesParam,
                            final String resourceMetadataUrlParam,
                            final String resourceParam) {
        this.verifier = verifierParam;
        this.requiredScopes = requiredScopesParam == null
                ? Collections.emptyList()
                : Collections.unmodifiableList(
                        new ArrayList<>(requiredScopesParam));
        this.resourceMetadataUrl = resourceMetadataUrlParam;
        this.resource = resourceParam;
    }

    @Override
    public void doFilter(final ServletRequest request,
                         final ServletResponse response,
                         final FilterChain chain)
            throws IOException, ServletException {
        HttpServletRequest req = (HttpServletRequest) request;
        HttpServletResponse res = (HttpServletResponse) response;

        String token = bearerToken(req.getHeader("Authorization"));
        if (token == null) {
            reply(res, Challenge.build(ChallengeKind.MISSING_TOKEN, null,
                    resourceMetadataUrl), "unauthorized");
            return;
        }
        AuthInfo info;
        try {
            info = verifier.verifyToken(token);
            Scopes.requireScopes(info, requiredScopes);
        } catch (Exception e) {
            fail(res, e);
            return;
        }
        req.setAttribute(ATTRIBUTE, new McpAuthInfo(info, resource));
        chain.doFilter(request, response);
    }

    private void fail(final HttpServletResponse res, final Throwable error)
            throws IOException {
        Challenge challenge = Challenge.forError(error, resourceMetadataUrl);
        if (challenge == null) {
            // Unknown failure: a server error, never "authenticated".
            res.setStatus(INTERNAL_ERROR);
            writeBody(res, "server_error");
            return;
        }
        String code = error instanceof InsufficientScopeException
                ? "insufficient_scope"
                : error instanceof AuthenticationException
                ? "invalid_token" : "temporarily_unavailable";
        reply(res, challenge, code);
    }

    private static void reply(final HttpServletResponse res,
                              final Challenge challenge, final String code)
            throws IOException {
        res.setStatus(challenge.getStatus());
        if (challenge.getHeader() != null) {
            res.setHeader("WWW-Authenticate", challenge.getHeader());
        }
        writeBody(res, code);
    }

    private static void writeBody(final HttpServletResponse res,
                                  final String code) throws IOException {
        res.setContentType("application/json");
        res.setCharacterEncoding("UTF-8");
        res.setHeader("Cache-Control", "no-store");
        res.getOutputStream().write(("{\"error\":\"" + code + "\"}")
                .getBytes(StandardCharsets.UTF_8));
    }

    private static String bearerToken(final String header) {
        if (header == null || header.length() <= SCHEME_LENGTH
                || !header.regionMatches(true, 0, "Bearer ", 0,
                        SCHEME_LENGTH)) {
            return null;
        }
        String token = header.substring(SCHEME_LENGTH).trim();
        if (token.isEmpty() || token.chars().anyMatch(
                Character::isWhitespace)) {
            return null;
        }
        return token;
    }

    /**
     * Read the identity set by the filter.
     * @param request The request
     * @return The identity, or {@code null} when the filter did not run
     */
    public static McpAuthInfo authInfo(final ServletRequest request) {
        Object value = request.getAttribute(ATTRIBUTE);
        return value instanceof McpAuthInfo ? (McpAuthInfo) value : null;
    }
}

package com.authdog.mcp.adapter;

import com.authdog.mcp.AuthInfo;
import com.authdog.mcp.exceptions.ApiException;
import com.authdog.mcp.exceptions.AuthenticationException;

/**
 * The part of {@code AuthdogVerifier} the adapter needs. Pass
 * {@code verifier::verifyToken}.
 */
@FunctionalInterface
public interface TokenVerifier {
    /**
     * Verify a bearer token.
     * @param token The bearer token
     * @return The verified identity
     * @throws AuthenticationException When the token is rejected
     * @throws ApiException When verification could not be completed
     */
    AuthInfo verifyToken(String token)
            throws AuthenticationException, ApiException;
}

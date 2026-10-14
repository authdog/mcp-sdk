package com.authdog.mcp;

/**
 * How {@link AuthdogVerifier} resolves a bearer token.
 */
public enum VerificationMode {
    /**
     * Always resolve the token against the Authdog userinfo endpoint.
     */
    USERINFO,

    /**
     * Verify locally as a JWT; opaque tokens are rejected. Requires an
     * issuer.
     */
    JWT,

    /**
     * Verify JWT-shaped tokens locally when an issuer is configured and fall
     * back to introspection or userinfo for opaque tokens.
     */
    AUTO
}

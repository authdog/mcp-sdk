package com.authdog.mcp;

/**
 * Credentials and endpoint for opt-in RFC 7662 token introspection.
 */
public final class IntrospectionConfig {
    /**
     * Introspection endpoint, or {@code null} to use
     * {@code {issuer}/introspect}.
     */
    private final String endpoint;

    /**
     * OAuth client identifier.
     */
    private final String clientId;

    /**
     * OAuth client secret.
     */
    private final String clientSecret;

    /**
     * Create an introspection configuration.
     * @param endpointParam The endpoint, or {@code null} for the default
     * @param clientIdParam The client id
     * @param clientSecretParam The client secret
     */
    public IntrospectionConfig(final String endpointParam,
                               final String clientIdParam,
                               final String clientSecretParam) {
        if (clientIdParam == null || clientSecretParam == null) {
            throw new IllegalArgumentException(
                    "clientId and clientSecret are required");
        }
        this.endpoint = endpointParam;
        this.clientId = clientIdParam;
        this.clientSecret = clientSecretParam;
    }

    /**
     * Create a configuration that uses the default endpoint.
     * @param clientIdParam The client id
     * @param clientSecretParam The client secret
     */
    public IntrospectionConfig(final String clientIdParam,
                               final String clientSecretParam) {
        this(null, clientIdParam, clientSecretParam);
    }

    /**
     * Get the endpoint.
     * @return The endpoint, or {@code null} for the default
     */
    public String getEndpoint() {
        return endpoint;
    }

    /**
     * Get the client id.
     * @return The client id
     */
    public String getClientId() {
        return clientId;
    }

    /**
     * Get the client secret.
     * @return The client secret
     */
    public String getClientSecret() {
        return clientSecret;
    }
}

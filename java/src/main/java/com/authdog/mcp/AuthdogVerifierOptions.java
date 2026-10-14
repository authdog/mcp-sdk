package com.authdog.mcp;

import java.time.Clock;
import java.time.Duration;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Immutable configuration for {@link AuthdogVerifier}. Create one with
 * {@link #builder(String)}.
 *
 * <p>Defaults follow the shared SDK contract: mode {@code AUTO}, a 10 second
 * timeout, algorithms RS256/ES256/EdDSA, 60 seconds of clock skew, no
 * retries, a 300 second JWKS cache with a 30 second refetch cooldown and no
 * userinfo cache.</p>
 */
public final class AuthdogVerifierOptions {
    /**
     * Default request timeout in milliseconds.
     */
    static final int DEFAULT_TIMEOUT_MS = 10000;

    /**
     * Default clock skew in seconds.
     */
    private static final long DEFAULT_SKEW_SECONDS = 60;

    /**
     * Default retry base delay in milliseconds.
     */
    private static final long DEFAULT_RETRY_DELAY_MS = 100;

    /**
     * Default JWKS cache lifetime in seconds.
     */
    private static final long DEFAULT_JWKS_CACHE_SECONDS = 300;

    /**
     * Default JWKS refetch cooldown in seconds.
     */
    private static final long DEFAULT_JWKS_COOLDOWN_SECONDS = 30;

    /**
     * Authdog API base URL.
     */
    private final String baseUrl;

    /**
     * Request timeout in milliseconds.
     */
    private final int timeoutMs;

    /**
     * Verification mode.
     */
    private final VerificationMode mode;

    /**
     * Expected issuer, or {@code null}.
     */
    private final String issuer;

    /**
     * Expected audience, or {@code null}.
     */
    private final String audience;

    /**
     * JWKS URI, or {@code null} to discover it.
     */
    private final String jwksUri;

    /**
     * Allowed JWS algorithms.
     */
    private final List<String> algorithms;

    /**
     * Allowed clock skew.
     */
    private final Duration clockSkew;

    /**
     * Clock used for every time-based decision.
     */
    private final Clock clock;

    /**
     * Maximum retries for idempotent requests.
     */
    private final int maxRetries;

    /**
     * Base retry delay.
     */
    private final Duration retryBaseDelay;

    /**
     * JWKS cache lifetime.
     */
    private final Duration jwksCacheTtl;

    /**
     * Minimum gap between JWKS fetch attempts.
     */
    private final Duration jwksCooldown;

    /**
     * Userinfo cache lifetime; zero disables the cache.
     */
    private final Duration userinfoCacheTtl;

    /**
     * Introspection settings, or {@code null}.
     */
    private final IntrospectionConfig introspection;

    private AuthdogVerifierOptions(final Builder b) {
        this.baseUrl = b.baseUrl;
        this.timeoutMs = b.timeoutMs;
        this.mode = b.mode;
        this.issuer = b.issuer;
        this.audience = b.audience;
        this.jwksUri = b.jwksUri;
        this.algorithms = Collections.unmodifiableList(
                Arrays.asList(b.algorithms.toArray(new String[0])));
        this.clockSkew = b.clockSkew;
        this.clock = b.clock;
        this.maxRetries = Math.max(0, b.maxRetries);
        this.retryBaseDelay = b.retryBaseDelay;
        this.jwksCacheTtl = b.jwksCacheTtl;
        this.jwksCooldown = b.jwksCooldown;
        this.userinfoCacheTtl = b.userinfoCacheTtl;
        this.introspection = b.introspection;
    }

    /**
     * Start building options.
     * @param baseUrlParam The Authdog API base URL (required)
     * @return A new builder
     */
    public static Builder builder(final String baseUrlParam) {
        return new Builder(baseUrlParam);
    }

    /**
     * Get the base URL.
     * @return The base URL as configured
     */
    public String getBaseUrl() {
        return baseUrl;
    }

    /**
     * Get the request timeout.
     * @return Timeout in milliseconds
     */
    public int getTimeoutMs() {
        return timeoutMs;
    }

    /**
     * Get the verification mode.
     * @return The mode
     */
    public VerificationMode getMode() {
        return mode;
    }

    /**
     * Get the expected issuer.
     * @return The issuer, or {@code null}
     */
    public String getIssuer() {
        return issuer;
    }

    /**
     * Get the expected audience.
     * @return The audience, or {@code null}
     */
    public String getAudience() {
        return audience;
    }

    /**
     * Get the JWKS URI.
     * @return The URI, or {@code null} when discovered
     */
    public String getJwksUri() {
        return jwksUri;
    }

    /**
     * Get the configured JWS algorithms.
     * @return An unmodifiable list
     */
    public List<String> getAlgorithms() {
        return algorithms;
    }

    /**
     * Get the clock skew.
     * @return The skew
     */
    public Duration getClockSkew() {
        return clockSkew;
    }

    /**
     * Get the clock.
     * @return The clock
     */
    public Clock getClock() {
        return clock;
    }

    /**
     * Get the retry budget.
     * @return Maximum retries
     */
    public int getMaxRetries() {
        return maxRetries;
    }

    /**
     * Get the retry base delay.
     * @return The delay, doubled per attempt with jitter
     */
    public Duration getRetryBaseDelay() {
        return retryBaseDelay;
    }

    /**
     * Get the JWKS cache lifetime.
     * @return The lifetime
     */
    public Duration getJwksCacheTtl() {
        return jwksCacheTtl;
    }

    /**
     * Get the JWKS refetch cooldown.
     * @return The cooldown
     */
    public Duration getJwksCooldown() {
        return jwksCooldown;
    }

    /**
     * Get the userinfo cache lifetime.
     * @return The lifetime; zero means the cache is off
     */
    public Duration getUserinfoCacheTtl() {
        return userinfoCacheTtl;
    }

    /**
     * Get the introspection settings.
     * @return The settings, or {@code null}
     */
    public IntrospectionConfig getIntrospection() {
        return introspection;
    }

    /**
     * Builder for {@link AuthdogVerifierOptions}.
     */
    public static final class Builder {
        /**
         * Base URL.
         */
        private final String baseUrl;

        /**
         * Timeout in milliseconds.
         */
        private int timeoutMs = DEFAULT_TIMEOUT_MS;

        /**
         * Mode.
         */
        private VerificationMode mode = VerificationMode.AUTO;

        /**
         * Issuer.
         */
        private String issuer;

        /**
         * Audience.
         */
        private String audience;

        /**
         * JWKS URI.
         */
        private String jwksUri;

        /**
         * Algorithms.
         */
        private List<String> algorithms =
                Arrays.asList("RS256", "ES256", "EdDSA");

        /**
         * Clock skew.
         */
        private Duration clockSkew = Duration.ofSeconds(DEFAULT_SKEW_SECONDS);

        /**
         * Clock.
         */
        private Clock clock = Clock.systemUTC();

        /**
         * Maximum retries.
         */
        private int maxRetries;

        /**
         * Retry base delay.
         */
        private Duration retryBaseDelay =
                Duration.ofMillis(DEFAULT_RETRY_DELAY_MS);

        /**
         * JWKS cache lifetime.
         */
        private Duration jwksCacheTtl =
                Duration.ofSeconds(DEFAULT_JWKS_CACHE_SECONDS);

        /**
         * JWKS cooldown.
         */
        private Duration jwksCooldown =
                Duration.ofSeconds(DEFAULT_JWKS_COOLDOWN_SECONDS);

        /**
         * Userinfo cache lifetime.
         */
        private Duration userinfoCacheTtl = Duration.ZERO;

        /**
         * Introspection settings.
         */
        private IntrospectionConfig introspection;

        private Builder(final String baseUrlParam) {
            this.baseUrl = baseUrlParam;
        }

        /**
         * Set the per-request timeout.
         * @param value Timeout in milliseconds
         * @return This builder
         */
        public Builder timeoutMs(final int value) {
            this.timeoutMs = value;
            return this;
        }

        /**
         * Set the verification mode.
         * @param value The mode
         * @return This builder
         */
        public Builder mode(final VerificationMode value) {
            this.mode = value;
            return this;
        }

        /**
         * Set the expected issuer; enables local verification.
         * @param value The issuer
         * @return This builder
         */
        public Builder issuer(final String value) {
            this.issuer = value;
            return this;
        }

        /**
         * Set the expected audience.
         * @param value The audience
         * @return This builder
         */
        public Builder audience(final String value) {
            this.audience = value;
            return this;
        }

        /**
         * Set the JWKS URI, skipping OIDC discovery.
         * @param value The URI
         * @return This builder
         */
        public Builder jwksUri(final String value) {
            this.jwksUri = value;
            return this;
        }

        /**
         * Set the allowed algorithms. {@code none} and HMAC are never
         * accepted, even when listed.
         * @param value The algorithm names
         * @return This builder
         */
        public Builder algorithms(final List<String> value) {
            this.algorithms = value;
            return this;
        }

        /**
         * Set the clock skew applied to {@code exp} and {@code nbf}.
         * @param value The skew
         * @return This builder
         */
        public Builder clockSkew(final Duration value) {
            this.clockSkew = value;
            return this;
        }

        /**
         * Set the clock used for token times, caches and {@code expiresAt}.
         * @param value The clock
         * @return This builder
         */
        public Builder clock(final Clock value) {
            this.clock = value;
            return this;
        }

        /**
         * Set the retry budget for idempotent requests.
         * @param value Maximum retries after the first attempt
         * @return This builder
         */
        public Builder maxRetries(final int value) {
            this.maxRetries = value;
            return this;
        }

        /**
         * Set the base retry delay (doubles per attempt with jitter).
         * @param value The delay
         * @return This builder
         */
        public Builder retryBaseDelay(final Duration value) {
            this.retryBaseDelay = value;
            return this;
        }

        /**
         * Set the JWKS cache lifetime.
         * @param value The lifetime
         * @return This builder
         */
        public Builder jwksCacheTtl(final Duration value) {
            this.jwksCacheTtl = value;
            return this;
        }

        /**
         * Set the minimum gap between JWKS fetch attempts caused by a stale
         * cache or an unknown key id.
         * @param value The cooldown
         * @return This builder
         */
        public Builder jwksCooldown(final Duration value) {
            this.jwksCooldown = value;
            return this;
        }

        /**
         * Set the userinfo cache lifetime; zero (the default) disables it.
         * @param value The lifetime
         * @return This builder
         */
        public Builder userinfoCacheTtl(final Duration value) {
            this.userinfoCacheTtl = value;
            return this;
        }

        /**
         * Enable RFC 7662 introspection for opaque tokens.
         * @param value The introspection settings
         * @return This builder
         */
        public Builder introspection(final IntrospectionConfig value) {
            this.introspection = value;
            return this;
        }

        /**
         * Build the immutable options.
         * @return The options
         */
        public AuthdogVerifierOptions build() {
            return new AuthdogVerifierOptions(this);
        }
    }
}

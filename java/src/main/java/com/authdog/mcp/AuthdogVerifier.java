package com.authdog.mcp;

import com.authdog.mcp.exceptions.ApiException;
import com.authdog.mcp.exceptions.AuthenticationException;
import com.authdog.mcp.types.Email;
import com.authdog.mcp.types.Session;
import com.authdog.mcp.types.User;
import com.authdog.mcp.types.UserInfoResponse;
import com.fasterxml.jackson.databind.ObjectMapper;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.ResponseBody;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Instant;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * Verifies Authdog bearer tokens for use in Model Context Protocol (MCP)
 * servers.
 *
 * <p>Call {@link #verifyToken(String)} with the bearer token presented by an
 * MCP client. The verifier resolves the token against the Authdog
 * {@code /v1/userinfo} endpoint and returns an immutable {@link AuthInfo} that
 * can be attached to the request's authentication context.</p>
 *
 * <p>With an issuer configured (see {@link AuthdogVerifierOptions}) JWT
 * access tokens are verified locally against the issuer's JWKS, opaque tokens
 * may be introspected (RFC 7662), and everything else goes to userinfo. A
 * JWT-shaped token that fails local verification is never retried against
 * userinfo.</p>
 */
public class AuthdogVerifier implements AutoCloseable {
    /**
     * Default timeout in milliseconds.
     */
    private static final int DEFAULT_TIMEOUT_MS = 10000;

    /**
     * HTTP 401 status code.
     */
    private static final int HTTP_UNAUTHORIZED = 401;

    /**
     * Lowest 2xx (success) HTTP status code.
     */
    private static final int HTTP_OK_MIN = 200;

    /**
     * Lowest 3xx HTTP status code (exclusive upper bound for success).
     */
    private static final int HTTP_OK_MAX = 300;

    /**
     * Maximum number of cached userinfo results.
     */
    private static final int MAX_CACHE_ENTRIES = 1000;

    /**
     * Configuration.
     */
    private final AuthdogVerifierOptions options;

    /**
     * HTTP support (client and retries).
     */
    private final HttpSupport http;

    /**
     * Base URL without trailing slashes.
     */
    private final String baseUrl;

    /**
     * Object mapper.
     */
    private final ObjectMapper objectMapper;

    /**
     * Clock.
     */
    private final Clock clock;

    /**
     * Local JWT verifier, or {@code null} when local verification is off.
     */
    private final JwtVerifier jwt;

    /**
     * Introspector, or {@code null} when introspection is off.
     */
    private final Introspector introspector;

    /**
     * Bounded cache of successful userinfo results, keyed by token hash.
     */
    private final Map<String, CacheEntry> userinfoCache =
            new LinkedHashMap<>();

    /**
     * Initialize the verifier with the default timeout.
     * @param baseUrlParam The base URL of the Authdog API
     */
    public AuthdogVerifier(final String baseUrlParam) {
        this(baseUrlParam, DEFAULT_TIMEOUT_MS);
    }

    /**
     * Initialize the verifier with a custom timeout.
     * @param baseUrlParam The base URL of the Authdog API
     * @param timeoutMsParam Timeout in milliseconds
     */
    public AuthdogVerifier(final String baseUrlParam,
                           final int timeoutMsParam) {
        this(AuthdogVerifierOptions.builder(baseUrlParam)
                .timeoutMs(timeoutMsParam).build());
    }

    /**
     * Initialize the verifier from options.
     * @param optionsParam The options
     * @throws IllegalArgumentException When the configuration is invalid:
     *         no base URL, mode {@code JWT} without an issuer, or an
     *         algorithm list with no asymmetric algorithm
     */
    public AuthdogVerifier(final AuthdogVerifierOptions optionsParam) {
        if (optionsParam.getBaseUrl() == null
                || optionsParam.getBaseUrl().trim().isEmpty()) {
            throw new IllegalArgumentException("baseUrl is required");
        }
        VerificationMode mode = optionsParam.getMode();
        boolean hasIssuer = optionsParam.getIssuer() != null
                && !optionsParam.getIssuer().isEmpty();
        if (mode == VerificationMode.JWT && !hasIssuer) {
            throw new IllegalArgumentException(
                    "issuer is required when mode is JWT");
        }
        this.options = optionsParam;
        this.baseUrl = JwtVerifier.stripSlashes(optionsParam.getBaseUrl());
        this.objectMapper = new ObjectMapper();
        this.clock = optionsParam.getClock();

        int timeoutMs = optionsParam.getTimeoutMs();
        OkHttpClient client = new OkHttpClient.Builder()
                .connectTimeout(timeoutMs, TimeUnit.MILLISECONDS)
                .readTimeout(timeoutMs, TimeUnit.MILLISECONDS)
                .writeTimeout(timeoutMs, TimeUnit.MILLISECONDS)
                .build();
        this.http = new HttpSupport(client, optionsParam.getMaxRetries(),
                optionsParam.getRetryBaseDelay());
        this.jwt = hasIssuer && mode != VerificationMode.USERINFO
                ? new JwtVerifier(optionsParam, http, objectMapper) : null;
        this.introspector = optionsParam.getIntrospection() != null
                && mode != VerificationMode.USERINFO
                ? new Introspector(optionsParam, http, objectMapper) : null;
    }

    /**
     * Verify a bearer token and resolve the associated authentication info.
     * @param accessTokenParam The bearer token to verify
     * @return Immutable authentication information for the token
     * @throws AuthenticationException When the token is invalid or expired
     * @throws ApiException When the request fails for any other reason
     */
    public AuthInfo verifyToken(final String accessTokenParam)
            throws AuthenticationException, ApiException {
        if (accessTokenParam == null || accessTokenParam.trim().isEmpty()) {
            throw new AuthenticationException(
                    "Access token must not be empty");
        }

        if (jwt != null
                && (options.getMode() == VerificationMode.JWT
                || JwtVerifier.looksLikeJwt(accessTokenParam))) {
            // A JWT-shaped token that fails local verification is final:
            // it is never retried against userinfo.
            return jwt.verify(accessTokenParam);
        }

        if (introspector != null) {
            return introspector.introspect(accessTokenParam);
        }

        return verifyViaUserinfoCached(accessTokenParam);
    }

    private AuthInfo verifyViaUserinfoCached(final String token) {
        long ttlMs = options.getUserinfoCacheTtl().toMillis();
        if (ttlMs <= 0) {
            return verifyViaUserinfo(token);
        }
        String key = sha256Hex(token);
        long now = clock.millis();
        synchronized (userinfoCache) {
            CacheEntry cached = userinfoCache.get(key);
            if (cached != null && now < cached.validUntil) {
                return cached.info;
            }
            userinfoCache.remove(key);
        }

        AuthInfo info = verifyViaUserinfo(token);

        long after = clock.millis();
        long tokenEnd = info.getExpiresAt() != null
                ? info.getExpiresAt().toEpochMilli() : Long.MAX_VALUE;
        long validUntil = Math.min(after + ttlMs, tokenEnd);
        if (validUntil > after) {
            synchronized (userinfoCache) {
                if (userinfoCache.size() >= MAX_CACHE_ENTRIES) {
                    Iterator<String> oldest =
                            userinfoCache.keySet().iterator();
                    oldest.next();
                    oldest.remove();
                }
                userinfoCache.put(key, new CacheEntry(info, validUntil));
            }
        }
        return info;
    }

    private static String sha256Hex(final String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder();
            for (byte b : digest) {
                hex.append(String.format("%02x", b));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private AuthInfo verifyViaUserinfo(final String accessTokenParam) {
        String url = baseUrl + "/v1/userinfo";

        Request request = new Request.Builder()
                .url(url)
                .addHeader("Content-Type", "application/json")
                .addHeader("User-Agent", "authdog-mcp-java-sdk/0.1.0")
                .header("Authorization", "Bearer " + accessTokenParam)
                .build();

        try (Response response = http.executeWithRetry(request)) {
            ResponseBody body = response.body();
            String responseBody = body != null ? body.string() : "";

            if (response.code() == HTTP_UNAUTHORIZED) {
                throw new AuthenticationException(
                        "Unauthorized - invalid or expired token");
            }

            if (response.code() < HTTP_OK_MIN
                    || response.code() >= HTTP_OK_MAX) {
                throw new ApiException("HTTP error " + response.code()
                        + ": " + responseBody);
            }

            final UserInfoResponse userInfo;
            try {
                userInfo = objectMapper.readValue(responseBody,
                        UserInfoResponse.class);
            } catch (Exception e) {
                throw new ApiException("Failed to parse response: "
                        + e.getMessage(), e);
            }

            if (userInfo == null || userInfo.getUser() == null
                    || userInfo.getUser().getId() == null
                    || userInfo.getUser().getId().isEmpty()) {
                throw new ApiException("Invalid response: missing user id "
                        + "in userinfo payload");
            }

            return toAuthInfo(accessTokenParam, userInfo);

        } catch (IOException e) {
            throw new ApiException("Request failed: " + e.getMessage(), e);
        }
    }

    /**
     * Map a userinfo response onto an immutable {@link AuthInfo}.
     * @param accessTokenParam The verified token
     * @param userInfoParam The parsed userinfo response
     * @return The resolved authentication info
     */
    private AuthInfo toAuthInfo(final String accessTokenParam,
                                final UserInfoResponse userInfoParam) {
        User user = userInfoParam.getUser();

        String subject = user != null ? user.getId() : null;
        String username = user != null ? user.getUserName() : null;

        String email = null;
        if (user != null) {
            List<Email> emails = user.getEmails();
            if (emails != null && !emails.isEmpty()) {
                for (Email entry : emails) {
                    if (entry != null && entry.getValue() != null
                            && !entry.getValue().isEmpty()) {
                        email = entry.getValue();
                        break;
                    }
                }
            }
        }

        List<String> scopes = Collections.emptyList();

        Instant expiresAt = null;
        Session session = userInfoParam.getSession();
        if (session != null && session.getRemainingSeconds() > 0) {
            expiresAt = clock.instant()
                    .plusSeconds(session.getRemainingSeconds());
        }

        return new AuthInfo(accessTokenParam, subject, username, email,
                scopes, expiresAt, user);
    }

    /**
     * Close the HTTP client and release resources.
     */
    @Override
    public void close() {
        http.close();
    }

    /**
     * A cached userinfo result.
     */
    private static final class CacheEntry {
        /**
         * The cached result.
         */
        private final AuthInfo info;

        /**
         * Epoch millis until which the entry is valid.
         */
        private final long validUntil;

        CacheEntry(final AuthInfo infoParam, final long validUntilParam) {
            this.info = infoParam;
            this.validUntil = validUntilParam;
        }
    }
}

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
import java.time.Instant;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * Verifies Authdog bearer tokens for use in Model Context Protocol (MCP)
 * servers.
 *
 * <p>Call {@link #verifyToken(String)} with the bearer token presented by an
 * MCP client. The verifier resolves the token against the Authdog
 * {@code /v1/userinfo} endpoint and returns an immutable {@link AuthInfo} that
 * can be attached to the request's authentication context.</p>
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
     * HTTP client.
     */
    private final OkHttpClient httpClient;

    /**
     * Base URL.
     */
    private final String baseUrl;

    /**
     * Object mapper.
     */
    private final ObjectMapper objectMapper;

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
        this.baseUrl = baseUrlParam.endsWith("/")
                ? baseUrlParam.substring(0, baseUrlParam.length() - 1)
                : baseUrlParam;
        this.objectMapper = new ObjectMapper();

        this.httpClient = new OkHttpClient.Builder()
                .connectTimeout(timeoutMsParam, TimeUnit.MILLISECONDS)
                .readTimeout(timeoutMsParam, TimeUnit.MILLISECONDS)
                .writeTimeout(timeoutMsParam, TimeUnit.MILLISECONDS)
                .build();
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
        String url = baseUrl + "/v1/userinfo";

        Request request = new Request.Builder()
                .url(url)
                .addHeader("Content-Type", "application/json")
                .addHeader("User-Agent", "authdog-mcp-java-sdk/0.1.0")
                .header("Authorization", "Bearer " + accessTokenParam)
                .build();

        try (Response response = httpClient.newCall(request).execute()) {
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
                email = emails.get(0).getValue();
            }
        }

        List<String> scopes = Collections.emptyList();

        Instant expiresAt = null;
        Session session = userInfoParam.getSession();
        if (session != null) {
            expiresAt = Instant.now()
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
        httpClient.dispatcher().executorService().shutdown();
        httpClient.connectionPool().evictAll();
    }
}

package com.authdog.mcp;

import com.authdog.mcp.exceptions.ApiException;
import com.authdog.mcp.exceptions.AuthenticationException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import okhttp3.MediaType;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import okhttp3.ResponseBody;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;

/**
 * RFC 7662 token introspection for opaque tokens.
 *
 * <p>{@code active: false}, a wrong issuer or audience, or a missing subject
 * is a rejected token. Everything else that goes wrong, including the
 * platform refusing our own client credentials, is an {@link ApiException}:
 * the token was not judged. Introspection is not retried.</p>
 */
final class Introspector {
    /**
     * Generic rejection message; never includes the token.
     */
    private static final String REJECTED = "Invalid or expired token";

    /**
     * Lowest 2xx status.
     */
    private static final int HTTP_OK_MIN = 200;

    /**
     * Exclusive upper bound of 2xx.
     */
    private static final int HTTP_OK_MAX = 300;

    /**
     * Options.
     */
    private final AuthdogVerifierOptions options;

    /**
     * HTTP support.
     */
    private final HttpSupport http;

    /**
     * JSON mapper.
     */
    private final ObjectMapper mapper;

    Introspector(final AuthdogVerifierOptions optionsParam,
                 final HttpSupport httpParam, final ObjectMapper mapperParam) {
        this.options = optionsParam;
        this.http = httpParam;
        this.mapper = mapperParam;
    }

    /**
     * Introspect a token.
     * @param token The opaque token
     * @return The authentication info
     * @throws AuthenticationException When the token is not active or does
     *         not match the configured issuer, audience or subject rules
     * @throws ApiException When introspection could not be completed
     */
    AuthInfo introspect(final String token) {
        IntrospectionConfig settings = options.getIntrospection();
        String endpoint = settings.getEndpoint();
        if (endpoint == null || endpoint.isEmpty()) {
            if (options.getIssuer() == null) {
                throw new ApiException(
                        "Introspection needs an endpoint or an issuer");
            }
            endpoint = JwtVerifier.stripSlashes(options.getIssuer())
                    + "/introspect";
        }

        JsonNode data = post(endpoint, settings, token);

        if (!data.path("active").isBoolean()
                || !data.get("active").asBoolean()) {
            throw new AuthenticationException(REJECTED);
        }
        if (options.getIssuer() != null && data.has("iss")
                && !(data.get("iss").isTextual()
                && options.getIssuer().equals(data.get("iss").asText()))) {
            throw new AuthenticationException(REJECTED);
        }
        if (options.getAudience() != null
                && !audienceMatches(data.get("aud"), options.getAudience())) {
            throw new AuthenticationException(REJECTED);
        }
        String subject = data.path("sub").isTextual()
                ? data.get("sub").asText() : "";
        if (subject.isEmpty()) {
            throw new AuthenticationException(REJECTED);
        }

        Map<String, Object> claims = mapper.convertValue(data,
                JwtVerifier.MAP_TYPE);
        String username = JwtVerifier.firstNonEmpty(claims.get("username"),
                claims.get("preferred_username"));
        Instant expiresAt = data.path("exp").isNumber()
                ? Instant.ofEpochSecond(data.get("exp").asLong()) : null;
        return new AuthInfo(token, subject,
                username != null ? username : subject,
                JwtVerifier.firstNonEmpty(claims.get("email")),
                JwtVerifier.scopesFromClaims(claims), expiresAt, claims);
    }

    private JsonNode post(final String endpoint,
                          final IntrospectionConfig settings,
                          final String token) {
        String basic = Base64.getEncoder().encodeToString(
                (settings.getClientId() + ":" + settings.getClientSecret())
                        .getBytes(StandardCharsets.UTF_8));
        try {
            Request request = new Request.Builder().url(endpoint)
                    .header("Accept", "application/json")
                    .header("Authorization", "Basic " + basic)
                    .post(RequestBody.create(
                            "token=" + encode(token)
                                    + "&token_type_hint=access_token",
                            MediaType.get(
                                    "application/x-www-form-urlencoded")))
                    .build();
            try (Response response = http.executeOnce(request)) {
                int code = response.code();
                ResponseBody body = response.body();
                if (code < HTTP_OK_MIN || code >= HTTP_OK_MAX
                        || body == null) {
                    throw new IOException("status " + code);
                }
                JsonNode data = mapper.readTree(body.string());
                if (data == null || !data.isObject()) {
                    throw new IOException("invalid body");
                }
                return data;
            }
        } catch (IOException | RuntimeException e) {
            throw new ApiException("Token introspection failed: the "
                    + "introspection endpoint did not return a usable "
                    + "response");
        }
    }

    private static boolean audienceMatches(final JsonNode aud,
                                           final String expected) {
        if (aud == null || aud.isNull()) {
            return false;
        }
        if (aud.isArray()) {
            for (JsonNode item : aud) {
                if (item.isTextual() && expected.equals(item.asText())) {
                    return true;
                }
            }
            return false;
        }
        return aud.isTextual() && expected.equals(aud.asText());
    }

    private static String encode(final String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8)
                .replace("+", "%20").replace("%7E", "~");
    }
}

package com.authdog.mcp;

import com.authdog.mcp.exceptions.ApiException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.jwk.JWK;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.ResponseBody;

import java.io.IOException;
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;

/**
 * Keeps the issuer's signing keys.
 *
 * <p>Concurrent callers share one in-flight fetch. Keys are refreshed after
 * the cache lifetime; if the refresh fails the cached keys keep being used
 * for at most a day. A token naming an unknown {@code kid} triggers at most
 * one refresh per cooldown. With no cached keys, a failed fetch is an
 * {@link ApiException} (fail closed).</p>
 */
final class JwksStore {
    /**
     * Longest a cached key set may be served after refreshes start failing.
     */
    private static final Duration MAX_STALE = Duration.ofHours(24);

    /**
     * Lowest 2xx status.
     */
    private static final int HTTP_OK_MIN = 200;

    /**
     * Exclusive upper bound of 2xx.
     */
    private static final int HTTP_OK_MAX = 300;

    /**
     * Guards the mutable state below.
     */
    private final Object lock = new Object();

    /**
     * HTTP support.
     */
    private final HttpSupport http;

    /**
     * JSON mapper.
     */
    private final ObjectMapper mapper;

    /**
     * JWKS URI.
     */
    private final String jwksUri;

    /**
     * Clock.
     */
    private final Clock clock;

    /**
     * Cache lifetime.
     */
    private final Duration cacheTtl;

    /**
     * Cooldown between attempts.
     */
    private final Duration cooldown;

    /**
     * Cached keys, or {@code null} while cold.
     */
    private List<JWK> keys;

    /**
     * Epoch millis of the last successful fetch.
     */
    private long fetchedAt;

    /**
     * Epoch millis of the last attempt, or {@code null} before any.
     */
    private Long lastAttempt;

    /**
     * The fetch currently running, or {@code null}.
     */
    private CompletableFuture<Void> inflight;

    JwksStore(final HttpSupport httpParam, final ObjectMapper mapperParam,
              final String jwksUriParam, final Clock clockParam,
              final Duration cacheTtlParam, final Duration cooldownParam) {
        this.http = httpParam;
        this.mapper = mapperParam;
        this.jwksUri = jwksUriParam;
        this.clock = clockParam;
        this.cacheTtl = cacheTtlParam;
        this.cooldown = cooldownParam;
    }

    /**
     * Get the keys to try for a token.
     * @param kid The token's {@code kid}, or {@code null}
     * @return The current key set
     * @throws ApiException When keys cannot be obtained
     */
    List<JWK> keysFor(final String kid) {
        long now = clock.millis();
        CompletableFuture<Void> wait = null;
        boolean leader = false;
        boolean cold;
        synchronized (lock) {
            cold = keys == null;
            boolean refresh = cold;
            if (!cold) {
                boolean stale = now - fetchedAt >= cacheTtl.toMillis();
                boolean unknown = kid != null && !hasKid(kid);
                refresh = (stale || unknown) && cooldownElapsed(now);
            }
            if (refresh) {
                if (inflight == null) {
                    inflight = new CompletableFuture<>();
                    lastAttempt = now;
                    leader = true;
                }
                wait = inflight;
            }
        }
        if (wait != null) {
            if (leader) {
                runFetch(wait);
            }
            awaitRefresh(wait, cold, now);
        }
        synchronized (lock) {
            return keys;
        }
    }

    private void runFetch(final CompletableFuture<Void> future) {
        try {
            List<JWK> fetched = fetch();
            synchronized (lock) {
                keys = fetched;
                fetchedAt = clock.millis();
                inflight = null;
            }
            future.complete(null);
        } catch (RuntimeException e) {
            synchronized (lock) {
                inflight = null;
            }
            future.completeExceptionally(e);
        }
    }

    private void awaitRefresh(final CompletableFuture<Void> future,
                              final boolean cold, final long now) {
        try {
            future.get();
        } catch (ExecutionException e) {
            long age;
            synchronized (lock) {
                age = now - fetchedAt;
            }
            if (cold || age > MAX_STALE.toMillis()) {
                Throwable cause = e.getCause();
                if (cause instanceof ApiException) {
                    throw (ApiException) cause;
                }
                throw new ApiException(
                        "Token verification failed: JWKS unavailable");
            }
            // Warm cache: keep serving the cached keys.
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ApiException("Interrupted while fetching the JWKS", e);
        }
    }

    private boolean hasKid(final String kid) {
        for (JWK key : keys) {
            if (kid.equals(key.getKeyID())) {
                return true;
            }
        }
        return false;
    }

    private boolean cooldownElapsed(final long now) {
        return lastAttempt == null
                || now - lastAttempt >= cooldown.toMillis();
    }

    private List<JWK> fetch() {
        Request request = new Request.Builder().url(jwksUri)
                .header("Accept", "application/json").build();
        try (Response response = http.executeWithRetry(request)) {
            int code = response.code();
            ResponseBody body = response.body();
            if (code < HTTP_OK_MIN || code >= HTTP_OK_MAX || body == null) {
                throw new IOException("status " + code);
            }
            JsonNode root = mapper.readTree(body.string());
            if (root == null || !root.path("keys").isArray()) {
                throw new IOException("invalid JWKS");
            }
            List<JWK> parsed = new ArrayList<>();
            for (JsonNode node : root.get("keys")) {
                try {
                    Map<String, Object> map = mapper.convertValue(node,
                            JwtVerifier.MAP_TYPE);
                    parsed.add(JWK.parse(map));
                } catch (ParseException | IllegalArgumentException e) {
                    continue; // unusable key: skip it, never trust it
                }
            }
            return Collections.unmodifiableList(parsed);
        } catch (IOException | RuntimeException e) {
            throw new ApiException("Token verification failed: could not "
                    + "reach the JWKS endpoint or it returned an invalid "
                    + "response");
        }
    }
}

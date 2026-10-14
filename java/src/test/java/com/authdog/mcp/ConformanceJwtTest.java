package com.authdog.mcp;

import com.authdog.mcp.exceptions.ApiException;
import com.authdog.mcp.exceptions.AuthenticationException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

import java.io.File;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Runs the jwt tier in ../conformance/jwt against a local HTTP server with
 * per-path routes, sequences and an advancing injected clock.
 */
class ConformanceJwtTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** Clock the test can advance. */
    static final class MutableClock extends Clock {
        private final AtomicLong millis;

        MutableClock(final long startMillis) {
            this.millis = new AtomicLong(startMillis);
        }

        void advanceSeconds(final long seconds) {
            millis.addAndGet(seconds * 1000);
        }

        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(final java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return Instant.ofEpochMilli(millis.get());
        }
    }

    private static List<JsonNode> loadVectors() throws Exception {
        File dir = new File("../conformance/jwt");
        File[] files = dir.listFiles((d, n) -> n.endsWith(".json"));
        assertTrue(files != null && files.length > 0, "no vectors found");
        List<JsonNode> all = new ArrayList<>();
        for (File f : files) {
            for (JsonNode v : MAPPER.readTree(f).get("vectors")) {
                all.add(v);
            }
        }
        return all;
    }

    @TestFactory
    Stream<DynamicTest> vectors() throws Exception {
        List<JsonNode> vectors = loadVectors();
        assertTrue(vectors.size() >= 50, "expected 50 vectors");
        return vectors.stream().map(v -> DynamicTest.dynamicTest(
                v.get("id").asText(), () -> run(v)));
    }

    private static MockResponse reply(final JsonNode r) {
        MockResponse m = new MockResponse()
                .setResponseCode(r.path("status").asInt(200))
                .setHeader("Content-Type", "application/json");
        try {
            if (r.has("rawBody")) {
                m.setBody(r.get("rawBody").asText());
            } else {
                m.setBody(MAPPER.writeValueAsString(
                        r.has("body") ? r.get("body")
                                : MAPPER.createObjectNode()));
            }
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        if (r.has("delayMs")) {
            m.setBodyDelay(r.get("delayMs").asLong(), TimeUnit.MILLISECONDS);
        }
        return m;
    }

    private void run(final JsonNode vector) throws Exception {
        JsonNode routes = vector.get("upstream").get("routes");
        Map<String, AtomicInteger> hits = new ConcurrentHashMap<>();
        Dispatcher dispatcher = new Dispatcher() {
            @Override
            public MockResponse dispatch(final RecordedRequest req) {
                String path = req.getPath().split("\\?")[0];
                int index = hits.computeIfAbsent(path,
                        k -> new AtomicInteger()).getAndIncrement();
                JsonNode route = routes.get(path);
                if (route == null) {
                    return new MockResponse().setResponseCode(404);
                }
                if (route.has("requireMethod") && !route.get("requireMethod")
                        .asText().equals(req.getMethod())) {
                    return new MockResponse().setResponseCode(405);
                }
                if (route.has("requireAuthorization")
                        && !route.get("requireAuthorization").asText()
                        .equals(req.getHeader("Authorization"))) {
                    return new MockResponse().setResponseCode(401);
                }
                if (route.has("requireBody") && !route.get("requireBody")
                        .asText().equals(req.getBody().readUtf8())) {
                    return new MockResponse().setResponseCode(400);
                }
                if (route.has("sequence")) {
                    JsonNode seq = route.get("sequence");
                    return reply(seq.get(Math.min(index, seq.size() - 1)));
                }
                return reply(route);
            }
        };

        try (MockWebServer server = new MockWebServer()) {
            server.setDispatcher(dispatcher);
            server.start();
            String base = server.url("/").toString();
            base = base.substring(0, base.length() - 1);

            JsonNode c = vector.path("config");
            long start = c.has("nowEpoch") ? c.get("nowEpoch").asLong() * 1000
                    : System.currentTimeMillis();
            MutableClock clock = new MutableClock(start);
            AuthdogVerifierOptions.Builder b =
                    AuthdogVerifierOptions.builder(base).clock(clock);
            if (c.has("mode")) {
                b.mode(VerificationMode.valueOf(
                        c.get("mode").asText().toUpperCase()));
            }
            if (c.has("issuer")) {
                b.issuer(c.get("issuer").asText());
            }
            if (c.has("audience")) {
                b.audience(c.get("audience").asText());
            }
            if (c.has("jwksUri")) {
                b.jwksUri(c.get("jwksUri").asText().replace("{{base}}",
                        base));
            }
            if (c.has("clockSkewSeconds")) {
                b.clockSkew(Duration.ofSeconds(
                        c.get("clockSkewSeconds").asLong()));
            }
            if (c.has("maxRetries")) {
                b.maxRetries(c.get("maxRetries").asInt());
            }
            if (c.has("retryBaseDelayMs")) {
                b.retryBaseDelay(Duration.ofMillis(
                        c.get("retryBaseDelayMs").asLong()));
            }
            if (c.has("jwksCacheSeconds")) {
                b.jwksCacheTtl(Duration.ofSeconds(
                        c.get("jwksCacheSeconds").asLong()));
            }
            if (c.has("jwksCooldownSeconds")) {
                b.jwksCooldown(Duration.ofSeconds(
                        c.get("jwksCooldownSeconds").asLong()));
            }
            if (c.has("userinfoCacheSeconds")) {
                b.userinfoCacheTtl(Duration.ofSeconds(
                        c.get("userinfoCacheSeconds").asLong()));
            }
            if (c.has("introspection")) {
                JsonNode i = c.get("introspection");
                b.introspection(new IntrospectionConfig(
                        i.has("endpoint") ? i.get("endpoint").asText()
                                .replace("{{base}}", base) : null,
                        i.get("clientId").asText(),
                        i.get("clientSecret").asText()));
            }

            try (AuthdogVerifier verifier = new AuthdogVerifier(b.build())) {
                String token = vector.path("token").asText(null);
                if (vector.has("steps")) {
                    for (JsonNode step : vector.get("steps")) {
                        clock.advanceSeconds(
                                step.path("advanceSeconds").asLong(0));
                        check(step.get("expect"), verifier,
                                step.has("token") ? step.get("token")
                                        .asText() : token);
                    }
                } else if (vector.has("concurrent")) {
                    int n = vector.get("concurrent").asInt();
                    ExecutorService pool = Executors.newFixedThreadPool(n);
                    try {
                        List<Future<?>> futures = new ArrayList<>();
                        for (int i = 0; i < n; i++) {
                            futures.add(pool.submit(() -> {
                                check(vector.get("expect"), verifier, token);
                                return null;
                            }));
                        }
                        for (Future<?> f : futures) {
                            f.get();
                        }
                    } finally {
                        pool.shutdownNow();
                    }
                } else {
                    check(vector.get("expect"), verifier, token);
                }
            }

            JsonNode want = vector.has("expectAfter")
                    ? vector.get("expectAfter").path("requestsTo")
                    : vector.path("expect").path("requestsTo");
            Iterator<Map.Entry<String, JsonNode>> it = want.fields();
            while (it.hasNext()) {
                Map.Entry<String, JsonNode> e = it.next();
                AtomicInteger got = hits.get(e.getKey());
                assertEquals(e.getValue().asInt(), got == null ? 0
                        : got.get(), "requests to " + e.getKey());
            }
        }
    }

    private static void check(final JsonNode want,
                              final AuthdogVerifier verifier,
                              final String token) {
        AuthInfo info = null;
        RuntimeException failure = null;
        try {
            info = verifier.verifyToken(token);
        } catch (AuthenticationException | ApiException e) {
            failure = e;
        }
        switch (want.get("outcome").asText()) {
            case "ok":
                assertEquals(null, failure, "unexpected error");
                JsonNode a = want.path("authInfo");
                if (a.has("subject")) {
                    assertEquals(a.get("subject").asText(),
                            info.getSubject());
                }
                if (a.has("username")) {
                    assertEquals(a.get("username").asText(),
                            info.getUsername());
                }
                if (a.has("email")) {
                    assertEquals(a.get("email").isNull() ? null
                            : a.get("email").asText(), info.getEmail());
                }
                if (a.has("scopes")) {
                    List<String> scopes = new ArrayList<>();
                    a.get("scopes").forEach(s -> scopes.add(s.asText()));
                    assertEquals(scopes, info.getScopes());
                }
                if (a.has("hasExpiresAt")) {
                    assertEquals(a.get("hasExpiresAt").asBoolean(),
                            info.getExpiresAt() != null, "hasExpiresAt");
                }
                if (a.has("expiresAtEpoch")) {
                    assertEquals(a.get("expiresAtEpoch").asLong(),
                            info.getExpiresAt().getEpochSecond());
                }
                break;
            case "authentication_error":
                assertTrue(failure instanceof AuthenticationException,
                        "want authentication error, got " + failure);
                break;
            default:
                assertTrue(failure instanceof ApiException,
                        "want API error, got " + failure);
        }
        if (failure != null && !token.trim().isEmpty()) {
            assertFalse(failure.getMessage().contains(token),
                    "error message contains the token");
        }
    }
}

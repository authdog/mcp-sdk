package com.authdog.mcp;

import com.authdog.mcp.exceptions.ApiException;
import com.authdog.mcp.exceptions.AuthenticationException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import okhttp3.mockwebserver.SocketPolicy;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Runs the shared vectors in ../conformance against a real local HTTP server.
 */
class ConformanceTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final int DEFAULT_TIMEOUT_MS = 10000;

    private static List<JsonNode> loadVectors() throws Exception {
        File dir = new File("../conformance/vectors");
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

    @Test
    void vectors() throws Exception {
        List<String> failures = new ArrayList<>();
        for (JsonNode vector : loadVectors()) {
            String id = vector.get("id").asText();
            try {
                run(vector);
            } catch (Throwable t) {
                failures.add(id + ": " + t.getMessage());
            }
        }
        assertTrue(failures.isEmpty(),
                "conformance failures:\n" + String.join("\n", failures));
    }

    private void run(final JsonNode vector) throws Exception {
        String token = vector.get("token").asText();
        JsonNode up = vector.get("upstream");
        JsonNode config = vector.path("config");
        JsonNode want = vector.get("expect");

        try (MockWebServer server = new MockWebServer()) {
            MockResponse response = new MockResponse();
            if (up.path("drop").asBoolean(false)) {
                response.setSocketPolicy(SocketPolicy.DISCONNECT_AFTER_REQUEST);
            } else {
                response.setResponseCode(up.path("status").asInt(200));
                response.setHeader("Content-Type", "application/json");
                if (up.has("rawBody")) {
                    response.setBody(up.get("rawBody").asText());
                } else if (up.has("body")) {
                    response.setBody(MAPPER.writeValueAsString(up.get("body")));
                } else {
                    response.setBody("{}");
                }
                if (up.has("delayMs")) {
                    response.setBodyDelay(up.get("delayMs").asLong(),
                            TimeUnit.MILLISECONDS);
                }
            }
            server.enqueue(response);
            server.start();

            String base = server.url("/").toString();
            base = base.substring(0, base.length() - 1)
                    + config.path("baseUrlSuffix").asText("");
            int timeout = config.path("timeoutMs").asInt(DEFAULT_TIMEOUT_MS);

            AuthInfo info = null;
            Exception failure = null;
            try (AuthdogVerifier verifier = new AuthdogVerifier(base, timeout)) {
                info = verifier.verifyToken(token);
            } catch (AuthenticationException | ApiException e) {
                failure = e;
            }

            switch (want.get("outcome").asText()) {
                case "ok":
                    assertEquals(null, failure, "unexpected error");
                    JsonNode a = want.path("authInfo");
                    assertEquals(token, info.getToken());
                    if (a.has("subject")) {
                        assertEquals(a.get("subject").asText(), info.getSubject());
                    }
                    if (a.has("username")) {
                        assertEquals(a.get("username").asText(), info.getUsername());
                    }
                    if (a.has("email")) {
                        assertEquals(a.get("email").isNull() ? null : a.get("email").asText(),
                                info.getEmail());
                    }
                    assertTrue(info.getScopes().isEmpty(), "scopes");
                    if (a.has("hasExpiresAt")) {
                        assertEquals(a.get("hasExpiresAt").asBoolean(),
                                info.getExpiresAt() != null, "hasExpiresAt");
                    }
                    if (a.has("expiresInSecondsApprox")) {
                        long delta = Duration.between(Instant.now(),
                                info.getExpiresAt()).getSeconds();
                        assertTrue(Math.abs(delta - a.get("expiresInSecondsApprox").asLong()) < 5,
                                "expiresAt delta " + delta);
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

            if (want.has("requests")) {
                assertEquals(want.get("requests").asInt(), server.getRequestCount(),
                        "request count");
            }
            JsonNode req = want.path("request");
            if (!req.isMissingNode() && server.getRequestCount() > 0) {
                RecordedRequest got = server.takeRequest(1, TimeUnit.SECONDS);
                if (req.has("method")) {
                    assertEquals(req.get("method").asText(), got.getMethod());
                }
                if (req.has("path")) {
                    assertEquals(req.get("path").asText(), got.getPath());
                }
                if (req.has("authorization")) {
                    assertEquals(req.get("authorization").asText(),
                            got.getHeader("Authorization"));
                }
            }
            if (failure != null && want.path("messageMustNotContainToken").asBoolean(true)
                    && !token.trim().isEmpty()) {
                assertFalse(failure.getMessage().contains(token),
                        "error message contains the token");
            }
        }
    }
}

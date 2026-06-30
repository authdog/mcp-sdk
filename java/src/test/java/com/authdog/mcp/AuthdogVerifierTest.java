package com.authdog.mcp;

import com.authdog.mcp.exceptions.ApiException;
import com.authdog.mcp.exceptions.AuthenticationException;
import com.authdog.mcp.types.Email;
import com.authdog.mcp.types.Session;
import com.authdog.mcp.types.User;
import com.authdog.mcp.types.UserInfoResponse;
import com.fasterxml.jackson.databind.ObjectMapper;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.junit.jupiter.MockitoExtension;

import java.io.IOException;
import java.time.Instant;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@ExtendWith(MockitoExtension.class)
class AuthdogVerifierTest {

    private MockWebServer mockServer;
    private AuthdogVerifier verifier;
    private ObjectMapper objectMapper;

    @BeforeEach
    void setUp() throws IOException {
        mockServer = new MockWebServer();
        mockServer.start();
        objectMapper = new ObjectMapper();
    }

    @AfterEach
    void tearDown() throws IOException {
        if (verifier != null) {
            verifier.close();
        }
        mockServer.shutdown();
    }

    @Test
    void testConstructorWithBaseUrl() {
        verifier = new AuthdogVerifier("https://api.authdog.com");
        assertNotNull(verifier);
    }

    @Test
    void testConstructorWithBaseUrlAndTimeout() {
        verifier = new AuthdogVerifier("https://api.authdog.com", 5000);
        assertNotNull(verifier);
    }

    @Test
    void testConstructorStripsTrailingSlash() {
        verifier = new AuthdogVerifier("https://api.authdog.com/");
        assertNotNull(verifier);
    }

    @Test
    void testVerifyTokenSuccessMapping() throws Exception {
        UserInfoResponse mockResponse = new UserInfoResponse();

        Session session = new Session();
        session.setRemainingSeconds(3600);
        mockResponse.setSession(session);

        User user = new User();
        user.setId("user-123");
        user.setUserName("jane.doe");
        user.setEmails(Collections.singletonList(
                new Email("e1", "jane@example.com", "work")));
        mockResponse.setUser(user);

        mockServer.enqueue(new MockResponse()
                .setResponseCode(200)
                .setHeader("Content-Type", "application/json")
                .setBody(objectMapper.writeValueAsString(mockResponse)));

        verifier = new AuthdogVerifier(mockServer.url("/").toString());

        Instant before = Instant.now();
        AuthInfo info = verifier.verifyToken("test-token");
        Instant after = Instant.now();

        assertNotNull(info);
        assertEquals("test-token", info.getToken());
        assertEquals("user-123", info.getSubject());
        assertEquals("jane.doe", info.getUsername());
        assertEquals("jane@example.com", info.getEmail());
        assertNotNull(info.getScopes());
        assertTrue(info.getScopes().isEmpty());
        assertNotNull(info.getUser());
        assertEquals("user-123", info.getUser().getId());

        // expiresAt = now + remainingSeconds, within the request window
        assertNotNull(info.getExpiresAt());
        assertTrue(!info.getExpiresAt().isBefore(before.plusSeconds(3600)));
        assertTrue(!info.getExpiresAt().isAfter(after.plusSeconds(3600)));

        RecordedRequest request = mockServer.takeRequest();
        assertEquals("GET", request.getMethod());
        assertEquals("/v1/userinfo", request.getPath());
        assertEquals("Bearer test-token",
                request.getHeader("Authorization"));
        assertEquals("authdog-mcp-java-sdk/0.1.0",
                request.getHeader("User-Agent"));
    }

    @Test
    void testVerifyTokenNullEmailWhenNoEmails() throws Exception {
        UserInfoResponse mockResponse = new UserInfoResponse();
        User user = new User();
        user.setId("user-123");
        user.setUserName("jane.doe");
        mockResponse.setUser(user);

        mockServer.enqueue(new MockResponse()
                .setResponseCode(200)
                .setHeader("Content-Type", "application/json")
                .setBody(objectMapper.writeValueAsString(mockResponse)));

        verifier = new AuthdogVerifier(mockServer.url("/").toString());
        AuthInfo info = verifier.verifyToken("test-token");

        assertNull(info.getEmail());
        assertNull(info.getExpiresAt());
    }

    @Test
    void testVerifyTokenUnauthorized() {
        mockServer.enqueue(new MockResponse()
                .setResponseCode(401)
                .setBody("Unauthorized"));

        verifier = new AuthdogVerifier(mockServer.url("/").toString());

        AuthenticationException exception = assertThrows(
                AuthenticationException.class,
                () -> verifier.verifyToken("invalid-token"));

        assertEquals("Unauthorized - invalid or expired token",
                exception.getMessage());
    }

    @Test
    void testVerifyTokenServerError() {
        mockServer.enqueue(new MockResponse()
                .setResponseCode(500)
                .setHeader("Content-Type", "application/json")
                .setBody("{\"error\": \"internal\"}"));

        verifier = new AuthdogVerifier(mockServer.url("/").toString());

        ApiException exception = assertThrows(ApiException.class,
                () -> verifier.verifyToken("test-token"));

        assertTrue(exception.getMessage().contains("HTTP error 500"));
    }

    @Test
    void testVerifyTokenOtherHttpError() {
        mockServer.enqueue(new MockResponse()
                .setResponseCode(400)
                .setBody("Bad Request"));

        verifier = new AuthdogVerifier(mockServer.url("/").toString());

        ApiException exception = assertThrows(ApiException.class,
                () -> verifier.verifyToken("test-token"));

        assertTrue(exception.getMessage().contains("HTTP error 400"));
        assertTrue(exception.getMessage().contains("Bad Request"));
    }

    @Test
    void testVerifyTokenParseError() {
        mockServer.enqueue(new MockResponse()
                .setResponseCode(200)
                .setHeader("Content-Type", "application/json")
                .setBody("invalid json"));

        verifier = new AuthdogVerifier(mockServer.url("/").toString());

        ApiException exception = assertThrows(ApiException.class,
                () -> verifier.verifyToken("test-token"));

        assertTrue(exception.getMessage().contains("Failed to parse response"));
    }

    @Test
    void testClose() {
        verifier = new AuthdogVerifier("https://api.authdog.com");
        assertDoesNotThrow(() -> verifier.close());
    }

    @Test
    void testAutoCloseable() {
        try (AuthdogVerifier autoVerifier =
                     new AuthdogVerifier("https://api.authdog.com")) {
            assertNotNull(autoVerifier);
        }
    }
}

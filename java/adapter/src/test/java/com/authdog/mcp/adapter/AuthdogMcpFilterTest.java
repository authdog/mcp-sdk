package com.authdog.mcp.adapter;

import com.authdog.mcp.AuthInfo;
import com.authdog.mcp.AuthdogVerifier;
import com.authdog.mcp.exceptions.ApiException;
import com.authdog.mcp.exceptions.AuthenticationException;
import com.authdog.mcp.exceptions.InsufficientScopeException;
import com.sun.net.httpserver.HttpServer;
import io.modelcontextprotocol.client.McpClient;
import io.modelcontextprotocol.client.McpSyncClient;
import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import io.modelcontextprotocol.server.McpServer;
import io.modelcontextprotocol.server.McpSyncServer;
import io.modelcontextprotocol.server.transport.HttpServletStreamableServerTransportProvider;
import io.modelcontextprotocol.spec.McpSchema;
import org.eclipse.jetty.ee11.servlet.ServletContextHandler;
import org.eclipse.jetty.ee11.servlet.ServletHolder;
import org.eclipse.jetty.ee11.servlet.FilterHolder;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Instant;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Real Jetty + the real official MCP SDK server transport and client, with
 * the filter in front. Verification outcomes are driven by a stub verifier,
 * plus the real AuthdogVerifier against a local userinfo stub.
 */
class AuthdogMcpFilterTest {
    private static final String META =
            "https://mcp.example.test/.well-known/oauth-protected-resource";
    private static final String SECRET = "tok-SECRET-123";
    private static final Instant EXPIRY = Instant.parse("2030-01-01T00:00:00Z");
    private static final String INIT = "{\"jsonrpc\":\"2.0\",\"id\":1,"
            + "\"method\":\"initialize\",\"params\":{\"protocolVersion\":"
            + "\"2025-06-18\",\"capabilities\":{},\"clientInfo\":"
            + "{\"name\":\"t\",\"version\":\"1\"}}}";

    private static Server jetty;
    private static String base;
    private static McpSyncServer mcp;
    private static final AtomicInteger TOOL_CALLS = new AtomicInteger();
    private static final AtomicReference<McpAuthInfo> SEEN =
            new AtomicReference<>();
    private static volatile TokenVerifier behavior;
    private static final HttpClient HTTP = HttpClient.newHttpClient();

    @BeforeAll
    static void start() throws Exception {
        HttpServletStreamableServerTransportProvider provider =
                HttpServletStreamableServerTransportProvider.builder()
                        .contextExtractor(AuthdogMcpContext.extractor())
                        .build();
        McpSchema.Tool tool = McpSchema.Tool.builder().name("whoami")
                .description("identity").inputSchema(
                        Collections.<String, Object>singletonMap(
                                "type", "object"))
                .build();
        mcp = McpServer.sync(provider).serverInfo("t", "1")
                .toolCall(tool, (exchange, req) -> {
                    TOOL_CALLS.incrementAndGet();
                    McpAuthInfo who = AuthdogMcpContext.authInfo(
                            exchange.transportContext());
                    SEEN.set(who);
                    return McpSchema.CallToolResult.builder()
                            .addTextContent(who.getSubject()).build();
                }).build();

        AuthdogMcpFilter filter = new AuthdogMcpFilter(
                t -> behavior.verifyToken(t),
                List.of("tools:call"), META, "https://mcp.example.test");
        ServletContextHandler ctx = new ServletContextHandler("/");
        ctx.addFilter(new FilterHolder(filter), "/mcp",
                null);
        ctx.addServlet(new ServletHolder(provider), "/mcp");
        jetty = new Server();
        ServerConnector conn = new ServerConnector(jetty);
        conn.setHost("127.0.0.1");
        jetty.addConnector(conn);
        jetty.setHandler(ctx);
        jetty.start();
        base = "http://127.0.0.1:" + conn.getLocalPort();
    }

    @AfterAll
    static void stop() throws Exception {
        mcp.close();
        jetty.stop();
    }

    private static AuthInfo info(final List<String> scopes) {
        return new AuthInfo(SECRET, "user-1", "jdoe", "j@example.com",
                scopes, EXPIRY, Map.<String, Object>of("azp", "client-9"));
    }

    private static HttpResponse<String> post(final String auth)
            throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(
                URI.create(base + "/mcp"))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream")
                .POST(HttpRequest.BodyPublishers.ofString(INIT));
        if (auth != null) {
            b.header("Authorization", auth);
        }
        return HTTP.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void authenticatedRealToolCallSeesIdentity() throws Exception {
        behavior = t -> info(List.of("tools:call", "extra"));
        int before = TOOL_CALLS.get();
        HttpClientStreamableHttpTransport transport =
                HttpClientStreamableHttpTransport.builder(base)
                        .httpRequestCustomizer((b, m, u, body, c) ->
                                b.header("Authorization", "Bearer " + SECRET))
                        .build();
        try (McpSyncClient client = McpClient.sync(transport).build()) {
            client.initialize();
            McpSchema.CallToolResult result = client.callTool(
                    new McpSchema.CallToolRequest("whoami",
                            Collections.emptyMap()));
            assertEquals("user-1", ((McpSchema.TextContent)
                    result.content().get(0)).text());
        }
        assertEquals(before + 1, TOOL_CALLS.get());
        McpAuthInfo who = SEEN.get();
        assertEquals(SECRET, who.getToken());
        assertEquals("client-9", who.getClientId());
        assertEquals(List.of("tools:call", "extra"), who.getScopes());
        assertEquals(EXPIRY, who.getExpiresAt());
        assertEquals("jdoe", who.getUsername());
        assertEquals("j@example.com", who.getEmail());
        assertEquals("https://mcp.example.test", who.getResource());
    }

    @Test
    void unauthenticatedRealClientIsRejectedBeforeTools() {
        behavior = t -> {
            throw new AssertionError("verifier must not run");
        };
        int before = TOOL_CALLS.get();
        HttpClientStreamableHttpTransport transport =
                HttpClientStreamableHttpTransport.builder(base).build();
        try (McpSyncClient client = McpClient.sync(transport).build()) {
            assertThrows(RuntimeException.class, client::initialize);
        }
        assertEquals(before, TOOL_CALLS.get());
    }

    @Test
    void missingHeaderIs401Bearer() throws Exception {
        behavior = t -> info(List.of("tools:call"));
        HttpResponse<String> r = post(null);
        assertEquals(401, r.statusCode());
        assertEquals("Bearer resource_metadata=\"" + META + "\"",
                r.headers().firstValue("WWW-Authenticate").orElse(null));
    }

    @Test
    void malformedHeaderIs401() throws Exception {
        behavior = t -> info(List.of("tools:call"));
        assertEquals(401, post("Basic abc").statusCode());
        assertEquals(401, post("Bearer ").statusCode());
        assertEquals(401, post("Bearer a b").statusCode());
    }

    @Test
    void rejectedTokenIs401InvalidToken() throws Exception {
        behavior = t -> {
            throw new AuthenticationException("bad " + t);
        };
        HttpResponse<String> r = post("Bearer " + SECRET);
        assertEquals(401, r.statusCode());
        assertEquals("Bearer error=\"invalid_token\", resource_metadata=\""
                + META + "\"",
                r.headers().firstValue("WWW-Authenticate").orElse(null));
        assertFalse(r.body().contains(SECRET));
    }

    @Test
    void insufficientScopeIs403() throws Exception {
        behavior = t -> info(List.of("other"));
        HttpResponse<String> r = post("Bearer " + SECRET);
        assertEquals(403, r.statusCode());
        assertEquals("Bearer error=\"insufficient_scope\", "
                + "scope=\"tools:call\", resource_metadata=\"" + META + "\"",
                r.headers().firstValue("WWW-Authenticate").orElse(null));
    }

    @Test
    void verifierInsufficientScopeIs403() throws Exception {
        behavior = t -> {
            throw new InsufficientScopeException(List.of("a"),
                    List.of("a"));
        };
        assertEquals(403, post("Bearer " + SECRET).statusCode());
    }

    @Test
    void apiErrorIs503WithoutChallenge() throws Exception {
        behavior = t -> {
            throw new ApiException("upstream down " + t);
        };
        HttpResponse<String> r = post("Bearer " + SECRET);
        assertEquals(503, r.statusCode());
        assertTrue(r.headers().firstValue("WWW-Authenticate").isEmpty());
        assertFalse(r.body().contains(SECRET));
    }

    @Test
    void unexpectedErrorIs500NeverAuthenticated() throws Exception {
        int before = TOOL_CALLS.get();
        behavior = t -> {
            throw new IllegalStateException(t);
        };
        HttpResponse<String> r = post("Bearer " + SECRET);
        assertEquals(500, r.statusCode());
        assertFalse(r.body().contains(SECRET));
        assertEquals(before, TOOL_CALLS.get());
    }

    @Test
    void realVerifierMapsUserinfoOutcomes() throws Exception {
        HttpServer stub = HttpServer.create(
                new java.net.InetSocketAddress("127.0.0.1", 0), 0);
        stub.createContext("/", ex -> {
            String h = ex.getRequestHeaders().getFirst("Authorization");
            int code = "Bearer bad".equals(h) ? 401 : 500;
            ex.sendResponseHeaders(code, -1);
            ex.close();
        });
        stub.start();
        try (AuthdogVerifier real = new AuthdogVerifier(
                "http://127.0.0.1:" + stub.getAddress().getPort())) {
            behavior = real::verifyToken;
            assertEquals(401, post("Bearer bad").statusCode());
            assertEquals(503, post("Bearer other").statusCode());
        } finally {
            stub.stop(0);
        }
    }

    @Test
    void attributeAbsentWhenFilterDidNotRun() {
        assertNull(AuthdogMcpContext.authInfo(
                io.modelcontextprotocol.common.McpTransportContext.EMPTY));
        assertNotNull(AuthdogMcpFilter.ATTRIBUTE);
    }
}

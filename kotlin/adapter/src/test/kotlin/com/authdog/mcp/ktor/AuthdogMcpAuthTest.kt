package com.authdog.mcp.ktor

import com.authdog.mcp.AuthdogVerifier
import com.authdog.mcp.AuthdogVerifierConfig
import com.authdog.mcp.IntrospectionConfig
import com.authdog.mcp.VerificationMode
import com.sun.net.httpserver.HttpServer
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.request
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.server.application.Application
import io.ktor.server.application.install
import io.ktor.server.auth.Authentication
import io.ktor.server.auth.authenticate
import io.ktor.server.auth.principal
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import io.modelcontextprotocol.kotlin.sdk.server.Server
import io.modelcontextprotocol.kotlin.sdk.server.ServerOptions
import io.modelcontextprotocol.kotlin.sdk.server.mcpStatelessStreamableHttp
import io.modelcontextprotocol.kotlin.sdk.types.CallToolResult
import io.modelcontextprotocol.kotlin.sdk.types.Implementation
import io.modelcontextprotocol.kotlin.sdk.types.ServerCapabilities
import io.modelcontextprotocol.kotlin.sdk.types.TextContent
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.TestInstance
import java.net.InetSocketAddress
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

private const val SECRET_TOKEN = "tok-secret-good"
private const val RESOURCE_METADATA = "https://mcp.example.com/.well-known/oauth-protected-resource"

/**
 * Real Ktor test host + the real official Kotlin MCP SDK server (`mcpStatelessStreamableHttp`),
 * real AuthdogVerifier (RFC 7662 introspection) against a local fake authorization server.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class AuthdogMcpAuthTest {
    private lateinit var idp: HttpServer
    private lateinit var verifier: AuthdogVerifier

    @BeforeAll
    fun start() {
        idp = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        idp.createContext("/introspect") { ex ->
            val form = ex.requestBody.readBytes().toString(Charsets.UTF_8)
            val (status, body) = when {
                form.contains("token=$SECRET_TOKEN") ->
                    200 to """{"active":true,"sub":"user-1","username":"ada","email":"ada@example.com","scope":"mcp:tools read","client_id":"client-9","exp":4102444800}"""
                form.contains("token=azp-token") ->
                    200 to """{"active":true,"sub":"user-2","azp":"azp-client","scope":"mcp:tools","exp":4102444800}"""
                form.contains("token=readonly") ->
                    200 to """{"active":true,"sub":"user-3","scope":"read","exp":4102444800}"""
                form.contains("token=outage") -> 500 to "{}"
                else -> 200 to """{"active":false}"""
            }
            val bytes = body.toByteArray()
            ex.sendResponseHeaders(status, bytes.size.toLong())
            ex.responseBody.use { it.write(bytes) }
        }
        idp.start()
        verifier = AuthdogVerifier(
            AuthdogVerifierConfig(
                baseUrl = "http://127.0.0.1:${idp.address.port}",
                mode = VerificationMode.AUTO,
                introspection = IntrospectionConfig("c", "s", "http://127.0.0.1:${idp.address.port}/introspect")
            )
        )
    }

    @AfterAll
    fun stop() = idp.stop(0)

    private fun Application.mcpServer() {
        install(AuthdogMcpAuth) {
            verifier = this@AuthdogMcpAuthTest.verifier
            requiredScopes = listOf("mcp:tools")
            resourceMetadataUrl = RESOURCE_METADATA
            resource = "https://mcp.example.com/mcp"
            protectedPaths = listOf("/mcp")
        }
        mcpStatelessStreamableHttp {
            val who = call.authdogPrincipal
            val server = Server(
                Implementation("test", "1.0.0"),
                ServerOptions(ServerCapabilities(tools = ServerCapabilities.Tools(listChanged = false)))
            )
            server.addTool("whoami", "Who is calling") {
                CallToolResult(
                    listOf(
                        TextContent(
                            "sub=${who?.subject};client=${who?.clientId};user=${who?.username};" +
                                "email=${who?.email};scopes=${who?.scopes?.joinToString(",")};" +
                                "exp=${who?.expiresAt?.epochSecond};res=${who?.resource}"
                        )
                    )
                )
            }
            server
        }
        routing { get("/open") { call.respondText("open") } }
    }

    private suspend fun ApplicationTestBuilder.call(token: String?, authorization: String? = null): HttpResponse =
        client.post("/mcp") {
            contentType(ContentType.Application.Json)
            header(HttpHeaders.Accept, "application/json, text/event-stream")
            header(HttpHeaders.Host, "localhost")
            (authorization ?: token?.let { "Bearer $it" })?.let { header(HttpHeaders.Authorization, it) }
            setBody("""{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"whoami","arguments":{}}}""")
        }

    @Test
    fun `authenticated tool call reaches the real SDK handler with the identity`() = testApplication {
        application { mcpServer() }
        val r = call(SECRET_TOKEN)
        val body = r.bodyAsText()
        assertEquals(HttpStatusCode.OK, r.status, body)
        assertTrue(body.contains("sub=user-1;client=client-9;user=ada;email=ada@example.com;scopes=mcp:tools,read;exp=4102444800;res=https://mcp.example.com/mcp"), body)
        assertFalse(body.contains(SECRET_TOKEN))
    }

    @Test
    fun `client id falls back to azp`() = testApplication {
        application { mcpServer() }
        assertTrue(call("azp-token").bodyAsText().contains("client=azp-client"))
    }

    @Test
    fun `unauthenticated call is 401 with Bearer challenge and resource_metadata`() = testApplication {
        application { mcpServer() }
        val r = call(null)
        assertEquals(HttpStatusCode.Unauthorized, r.status)
        assertEquals("Bearer resource_metadata=\"$RESOURCE_METADATA\"", r.headers[HttpHeaders.WWWAuthenticate])
        assertFalse(r.bodyAsText().contains("whoami"))
    }

    @Test
    fun `malformed Authorization header is 401 Bearer`() = testApplication {
        application { mcpServer() }
        for (h in listOf("Basic abc", "Bearer", "Bearer   ", "token abc")) {
            val r = call(null, h)
            assertEquals(HttpStatusCode.Unauthorized, r.status, h)
            assertEquals("Bearer resource_metadata=\"$RESOURCE_METADATA\"", r.headers[HttpHeaders.WWWAuthenticate], h)
        }
    }

    @Test
    fun `rejected token is 401 invalid_token and never echoes the token`() = testApplication {
        application { mcpServer() }
        val r = call("tok-rejected-xyz")
        assertEquals(HttpStatusCode.Unauthorized, r.status)
        assertEquals("Bearer error=\"invalid_token\", resource_metadata=\"$RESOURCE_METADATA\"", r.headers[HttpHeaders.WWWAuthenticate])
        assertFalse(r.bodyAsText().contains("tok-rejected-xyz"))
        assertFalse(r.headers[HttpHeaders.WWWAuthenticate]!!.contains("tok-rejected-xyz"))
    }

    @Test
    fun `insufficient scope is 403 with required scopes`() = testApplication {
        application { mcpServer() }
        val r = call("readonly")
        assertEquals(HttpStatusCode.Forbidden, r.status)
        assertEquals(
            "Bearer error=\"insufficient_scope\", scope=\"mcp:tools\", resource_metadata=\"$RESOURCE_METADATA\"",
            r.headers[HttpHeaders.WWWAuthenticate]
        )
    }

    @Test
    fun `verification outage is 503 not 401`() = testApplication {
        application { mcpServer() }
        val r = call("outage")
        assertEquals(HttpStatusCode.ServiceUnavailable, r.status)
        assertNull(r.headers[HttpHeaders.WWWAuthenticate])
    }

    @Test
    fun `unprotected paths are not challenged`() = testApplication {
        application { mcpServer() }
        assertEquals("open", client.request("/open") { }.bodyAsText())
    }

    @Test
    fun `authenticate provider maps errors identically and exposes the principal`() = testApplication {
        application {
            install(Authentication) {
                authdogBearer("authdog", verifier) {
                    requiredScopes = listOf("mcp:tools")
                    resourceMetadataUrl = RESOURCE_METADATA
                }
            }
            routing {
                authenticate("authdog") {
                    get("/secure") { call.respondText(call.principal<AuthdogPrincipal>()!!.subject) }
                }
            }
        }
        suspend fun get(auth: String?) = client.request("/secure") { auth?.let { header(HttpHeaders.Authorization, "Bearer $it") } }
        assertEquals("user-1", get(SECRET_TOKEN).bodyAsText())
        assertEquals(HttpStatusCode.Unauthorized, get(null).status)
        assertEquals(HttpStatusCode.Unauthorized, get("nope").status)
        assertEquals(HttpStatusCode.Forbidden, get("readonly").status)
        val outage = get("outage")
        assertEquals(HttpStatusCode.ServiceUnavailable, outage.status)
        assertNull(outage.headers[HttpHeaders.WWWAuthenticate])
    }

    @Test
    fun `principal toString hides the token`() {
        val p = AuthdogPrincipal(SECRET_TOKEN, "s", "c", listOf("a"), null, "u", null, null, com.authdog.mcp.AuthInfo(SECRET_TOKEN, "s", "u", null, listOf("a"), null, null))
        assertFalse(p.toString().contains(SECRET_TOKEN))
    }
}

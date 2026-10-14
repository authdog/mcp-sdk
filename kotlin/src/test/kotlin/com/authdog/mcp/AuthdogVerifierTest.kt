package com.authdog.mcp

import io.mockk.*
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class AuthdogVerifierTest {

    private lateinit var mockHttpClient: HttpClient
    private lateinit var mockResponse: HttpResponse<String>
    private lateinit var verifier: AuthdogVerifier

    private val userInfoBody = """
    {
        "meta": {"code": 200, "message": "Success"},
        "session": {"remainingSeconds": 3600},
        "user": {
            "id": "user123",
            "externalId": "ext123",
            "userName": "testuser",
            "displayName": "Test User",
            "locale": "en-US",
            "active": true,
            "names": {
                "id": "name123",
                "familyName": "User",
                "givenName": "Test"
            },
            "photos": [],
            "phoneNumbers": [],
            "addresses": [],
            "emails": [
                {"id": "email123", "value": "test@example.com", "type": "work"}
            ],
            "verifications": [],
            "provider": "test",
            "createdAt": "2023-01-01T00:00:00Z",
            "updatedAt": "2023-01-01T00:00:00Z",
            "environmentId": "env123"
        }
    }
    """.trimIndent()

    @BeforeEach
    fun setUp() {
        mockHttpClient = mockk()
        mockResponse = mockk()
        verifier = AuthdogVerifier(
            AuthdogVerifierConfig(
                baseUrl = "https://api.authdog.com",
                httpClient = mockHttpClient
            )
        )
    }

    @AfterEach
    fun tearDown() {
        clearAllMocks()
    }

    @Test
    fun `verifyToken with valid token maps response to AuthInfo`() = runTest {
        every { mockResponse.statusCode() } returns 200
        every { mockResponse.body() } returns userInfoBody
        every {
            mockHttpClient.send(any<HttpRequest>(), any<HttpResponse.BodyHandler<String>>())
        } returns mockResponse

        val info = verifier.verifyToken("valid-token")

        assertEquals("valid-token", info.token)
        assertEquals("user123", info.subject)
        assertEquals("testuser", info.username)
        assertEquals("test@example.com", info.email)
        assertTrue(info.scopes.isEmpty())
        assertNotNull(info.expiresAt)
        assertEquals("user123", info.user!!.id)
    }

    @Test
    fun `verifyToken maps null email when no emails present`() = runTest {
        val body = userInfoBody.replace(
            "\"emails\": [\n" +
                "            {\"id\": \"email123\", \"value\": \"test@example.com\", \"type\": \"work\"}\n" +
                "        ]",
            "\"emails\": []"
        )

        every { mockResponse.statusCode() } returns 200
        every { mockResponse.body() } returns body
        every {
            mockHttpClient.send(any<HttpRequest>(), any<HttpResponse.BodyHandler<String>>())
        } returns mockResponse

        val info = verifier.verifyToken("valid-token")

        assertNull(info.email)
    }

    @Test
    fun `verifyToken with unauthorized response throws AuthenticationException`() = runTest {
        every { mockResponse.statusCode() } returns 401
        every { mockResponse.body() } returns "Unauthorized"
        every {
            mockHttpClient.send(any<HttpRequest>(), any<HttpResponse.BodyHandler<String>>())
        } returns mockResponse

        val exception = assertThrows<AuthenticationException> {
            verifier.verifyToken("invalid-token")
        }

        assertTrue(exception.message!!.contains("Unauthorized"))
    }

    @Test
    fun `verifyToken with server error throws ApiException`() = runTest {
        every { mockResponse.statusCode() } returns 500
        every { mockResponse.body() } returns """{"error": "Failed to fetch user info"}"""
        every {
            mockHttpClient.send(any<HttpRequest>(), any<HttpResponse.BodyHandler<String>>())
        } returns mockResponse

        val exception = assertThrows<ApiException> {
            verifier.verifyToken("token")
        }

        assertTrue(exception.message!!.contains("HTTP error 500"))
    }

    @Test
    fun `verifyToken with non-success status throws ApiException`() = runTest {
        every { mockResponse.statusCode() } returns 404
        every { mockResponse.body() } returns "Not Found"
        every {
            mockHttpClient.send(any<HttpRequest>(), any<HttpResponse.BodyHandler<String>>())
        } returns mockResponse

        val exception = assertThrows<ApiException> {
            verifier.verifyToken("token")
        }

        assertTrue(exception.message!!.contains("HTTP error 404"))
    }

    @Test
    fun `verifyToken with invalid JSON throws ApiException`() = runTest {
        every { mockResponse.statusCode() } returns 200
        every { mockResponse.body() } returns "invalid json"
        every {
            mockHttpClient.send(any<HttpRequest>(), any<HttpResponse.BodyHandler<String>>())
        } returns mockResponse

        val exception = assertThrows<ApiException> {
            verifier.verifyToken("token")
        }

        assertTrue(exception.message!!.contains("Failed to parse"))
    }

    @Test
    fun `verifyToken with transport error throws ApiException`() = runTest {
        every {
            mockHttpClient.send(any<HttpRequest>(), any<HttpResponse.BodyHandler<String>>())
        } throws java.io.IOException("connection refused")

        val exception = assertThrows<ApiException> {
            verifier.verifyToken("token")
        }

        assertTrue(exception.message!!.contains("connection refused"))
    }

    @Test
    fun `verifyToken sets correct headers and url`() = runTest {
        every { mockResponse.statusCode() } returns 200
        every { mockResponse.body() } returns userInfoBody
        every {
            mockHttpClient.send(any<HttpRequest>(), any<HttpResponse.BodyHandler<String>>())
        } returns mockResponse

        verifier.verifyToken("test-token")

        verify {
            mockHttpClient.send(
                match<HttpRequest> { request ->
                    request.uri() == URI.create("https://api.authdog.com/v1/userinfo") &&
                        request.headers().firstValue("Authorization").orElse("") == "Bearer test-token" &&
                        request.headers().firstValue("User-Agent").orElse("") == "authdog-mcp-kotlin-sdk/0.1.0"
                },
                any<HttpResponse.BodyHandler<String>>()
            )
        }
    }

    @Test
    fun `verifyToken strips trailing slash from baseUrl`() = runTest {
        val slashVerifier = AuthdogVerifier(
            AuthdogVerifierConfig(
                baseUrl = "https://api.authdog.com/",
                httpClient = mockHttpClient
            )
        )

        every { mockResponse.statusCode() } returns 200
        every { mockResponse.body() } returns userInfoBody
        every {
            mockHttpClient.send(any<HttpRequest>(), any<HttpResponse.BodyHandler<String>>())
        } returns mockResponse

        slashVerifier.verifyToken("test-token")

        verify {
            mockHttpClient.send(
                match<HttpRequest> { request ->
                    request.uri() == URI.create("https://api.authdog.com/v1/userinfo")
                },
                any<HttpResponse.BodyHandler<String>>()
            )
        }
    }
}

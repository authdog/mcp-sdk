package com.authdog.mcp

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration
import java.time.Instant

/**
 * Configuration for [AuthdogVerifier].
 *
 * @property baseUrl base URL of the Authdog API (e.g. `https://api.authdog.com`)
 * @property timeoutMillis request/connect timeout in milliseconds (default: 10000)
 * @property httpClient optional custom HTTP client (primarily for testing)
 */
data class AuthdogVerifierConfig(
    val baseUrl: String,
    val timeoutMillis: Long = 10_000,
    val httpClient: HttpClient? = null
)

/**
 * Verifies MCP bearer tokens against the Authdog `/v1/userinfo` endpoint.
 *
 * Use this in an MCP server to authenticate incoming requests: pass the bearer
 * token from the `Authorization` header to [verifyToken] and receive an [AuthInfo]
 * describing the authenticated principal.
 */
class AuthdogVerifier(private val config: AuthdogVerifierConfig) {
    private val httpClient: HttpClient = config.httpClient ?: HttpClient.newBuilder()
        .connectTimeout(Duration.ofMillis(config.timeoutMillis))
        .build()

    private val json = Json {
        ignoreUnknownKeys = true
        coerceInputValues = true
    }

    /**
     * Verify an MCP bearer token.
     *
     * Performs `GET {baseUrl}/v1/userinfo` with an `Authorization: Bearer <accessToken>`
     * header and maps the response into an [AuthInfo].
     *
     * @param accessToken the bearer token to verify
     * @return the normalized [AuthInfo] for the authenticated user
     * @throws AuthenticationException when the token is invalid or expired (HTTP 401)
     * @throws ApiException when the request fails for any other reason
     */
    suspend fun verifyToken(accessToken: String): AuthInfo = withContext(Dispatchers.IO) {
        val url = "${config.baseUrl.removeSuffix("/")}/v1/userinfo"

        val request = HttpRequest.newBuilder()
            .uri(URI.create(url))
            .timeout(Duration.ofMillis(config.timeoutMillis))
            .header("Content-Type", "application/json")
            .header("User-Agent", USER_AGENT)
            .header("Authorization", "Bearer $accessToken")
            .GET()
            .build()

        val response = try {
            httpClient.send(request, HttpResponse.BodyHandlers.ofString())
        } catch (e: AuthdogException) {
            throw e
        } catch (e: Exception) {
            throw ApiException("Request to userinfo endpoint failed: ${e.message}")
        }

        when (val status = response.statusCode()) {
            in 200..299 -> {
                val userInfo = try {
                    json.decodeFromString<UserInfoResponse>(response.body())
                } catch (e: Exception) {
                    throw ApiException("Failed to parse userinfo response: ${e.message}")
                }
                mapToAuthInfo(accessToken, userInfo)
            }
            401 -> throw AuthenticationException("Unauthorized - invalid or expired token")
            else -> throw ApiException("HTTP error $status: ${response.body()}")
        }
    }

    private fun mapToAuthInfo(accessToken: String, userInfo: UserInfoResponse): AuthInfo {
        val user = userInfo.user
        return AuthInfo(
            token = accessToken,
            subject = user.id,
            username = user.userName,
            email = user.emails.firstOrNull()?.value,
            scopes = emptyList(),
            expiresAt = Instant.now().plusSeconds(userInfo.session.remainingSeconds.toLong()),
            user = user
        )
    }

    companion object {
        const val USER_AGENT: String = "authdog-mcp-kotlin-sdk/0.1.0"
    }
}

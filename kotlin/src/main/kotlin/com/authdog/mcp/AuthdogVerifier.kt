package com.authdog.mcp

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration
import java.security.MessageDigest
import java.time.Instant

/** How [AuthdogVerifier] verifies a token. */
enum class VerificationMode {
    /** Verify JWT-shaped tokens locally when an `issuer` is set, otherwise (or for opaque tokens) fall back. */
    AUTO,
    /** Always call `/v1/userinfo`; never verify locally or introspect. */
    USERINFO,
    /** Verify locally only; opaque tokens are rejected. Requires an `issuer`. */
    JWT
}

/** RFC 7662 introspection client settings. [endpoint] defaults to `{issuer}/introspect`. */
data class IntrospectionConfig(
    val clientId: String,
    val clientSecret: String,
    val endpoint: String? = null
) {
    // Never print the secret.
    override fun toString(): String = "IntrospectionConfig(clientId=$clientId, endpoint=$endpoint, clientSecret=***)"
}

/**
 * Configuration for [AuthdogVerifier].
 *
 * @property baseUrl base URL of the Authdog API (e.g. `https://api.authdog.com`); trailing slashes are stripped
 * @property timeoutMillis request/connect timeout in milliseconds (default: 10000)
 * @property httpClient optional custom HTTP client (primarily for testing)
 * @property mode [VerificationMode.AUTO] (default), [VerificationMode.USERINFO] or [VerificationMode.JWT]
 * @property issuer expected `iss`; enables local verification (and the default introspection endpoint)
 * @property audience expected `aud`; not checked when `null`
 * @property jwksUri JWKS location; discovered from `{issuer}/.well-known/openid-configuration` when `null`
 * @property algorithms accepted JWS algorithms (default RS256, ES256, EdDSA); `none` and HMAC are never accepted
 * @property clockSkewSeconds tolerance for `exp` and `nbf` (default 60)
 * @property clock injectable clock, also used for caches and `expiresAt` of userinfo results
 * @property maxRetries retries for idempotent requests on timeout, 502, 503, 504 (default 0); never 401 or other statuses
 * @property retryBaseDelayMillis base backoff, doubled per attempt with jitter (default 100)
 * @property jwksCacheSeconds JWKS refresh age (default 300); a failed refresh keeps the cached keys (max 24 h)
 * @property jwksCooldownSeconds minimum gap between stale/unknown-`kid` JWKS refreshes (default 30)
 * @property userinfoCacheSeconds cache successful userinfo results, keyed by SHA-256 of the token (default 0, off)
 * @property introspection opt-in RFC 7662 introspection for opaque tokens
 */
data class AuthdogVerifierConfig(
    val baseUrl: String,
    val timeoutMillis: Long = 10_000,
    val httpClient: HttpClient? = null,
    val mode: VerificationMode = VerificationMode.AUTO,
    val issuer: String? = null,
    val audience: String? = null,
    val jwksUri: String? = null,
    val algorithms: List<String>? = null,
    val clockSkewSeconds: Long = 60,
    val clock: () -> Instant = { Instant.now() },
    val maxRetries: Int = 0,
    val retryBaseDelayMillis: Long = 100,
    val jwksCacheSeconds: Long = 300,
    val jwksCooldownSeconds: Long = 30,
    val userinfoCacheSeconds: Long = 0,
    val introspection: IntrospectionConfig? = null
)

/**
 * Verifies MCP bearer tokens: locally as JWTs against the issuer's JWKS, by RFC 7662
 * introspection, or against the Authdog `/v1/userinfo` endpoint.
 *
 * Use this in an MCP server to authenticate incoming requests: pass the bearer
 * token from the `Authorization` header to [verifyToken] and receive an [AuthInfo]
 * describing the authenticated principal.
 *
 * Order: empty token is rejected; with an `issuer` (and mode not USERINFO) a JWT-shaped token
 * (or any token in JWT mode) is verified locally and a failure is final; then introspection if
 * configured; then userinfo. A JWT that fails local verification is never retried against userinfo.
 *
 * @throws IllegalArgumentException at construction for a blank `baseUrl`, JWT mode without `issuer`,
 *   or an `algorithms` list with no asymmetric algorithm
 */
class AuthdogVerifier(private val config: AuthdogVerifierConfig) {
    private val httpClient: HttpClient = config.httpClient ?: HttpClient.newBuilder()
        .connectTimeout(Duration.ofMillis(config.timeoutMillis))
        .build()

    private val json = Json {
        ignoreUnknownKeys = true
        coerceInputValues = true
    }

    private val jwt: JwtVerifier?
    private val userinfoCache = LinkedHashMap<String, CachedInfo>()

    private class CachedInfo(val info: AuthInfo, val validUntilMillis: Long)

    init {
        require(config.baseUrl.isNotBlank()) { "AuthdogVerifierConfig.baseUrl is required" }
        require(config.mode != VerificationMode.JWT || !config.issuer.isNullOrBlank()) {
            "AuthdogVerifierConfig.issuer is required when mode is JWT"
        }
        jwt = if (!config.issuer.isNullOrBlank() && config.mode != VerificationMode.USERINFO) {
            JwtVerifier(config, httpClient) { nowMillis() }
        } else {
            null
        }
    }

    private fun nowMillis(): Long = config.clock().toEpochMilli()

    /**
     * Verify an MCP bearer token.
     *
     * @param accessToken the bearer token to verify
     * @return the normalized [AuthInfo] for the authenticated principal
     * @throws AuthenticationException when the token is rejected
     * @throws ApiException when verification could not be completed
     */
    suspend fun verifyToken(accessToken: String): AuthInfo = withContext(Dispatchers.IO) {
        if (accessToken.isBlank()) {
            throw AuthenticationException("Access token must not be empty")
        }
        if (jwt != null && (config.mode == VerificationMode.JWT || looksLikeJwt(accessToken))) {
            return@withContext jwt.verify(accessToken)
        }
        if (config.introspection != null && config.mode != VerificationMode.USERINFO) {
            return@withContext introspectToken(config, httpClient, accessToken)
        }
        verifyViaUserinfoCached(accessToken)
    }

    /** Optional, bounded cache of successful userinfo results (never failures). */
    private suspend fun verifyViaUserinfoCached(accessToken: String): AuthInfo {
        val ttlMillis = config.userinfoCacheSeconds * 1000
        if (ttlMillis <= 0) return verifyViaUserinfo(accessToken)

        val key = MessageDigest.getInstance("SHA-256").digest(accessToken.toByteArray())
            .joinToString("") { "%02x".format(it) }
        synchronized(userinfoCache) {
            val hit = userinfoCache[key]
            if (hit != null) {
                if (nowMillis() < hit.validUntilMillis) return hit.info
                userinfoCache.remove(key)
            }
        }
        val info = verifyViaUserinfo(accessToken)
        val now = nowMillis()
        val tokenEnd = info.expiresAt?.toEpochMilli() ?: Long.MAX_VALUE
        val validUntil = minOf(now + ttlMillis, tokenEnd)
        if (validUntil > now) {
            synchronized(userinfoCache) {
                if (userinfoCache.size >= MAX_USERINFO_CACHE_ENTRIES) {
                    userinfoCache.remove(userinfoCache.keys.first())
                }
                userinfoCache[key] = CachedInfo(info, validUntil)
            }
        }
        return info
    }

    private suspend fun verifyViaUserinfo(accessToken: String): AuthInfo {
        val url = "${config.baseUrl.trimEnd('/')}/v1/userinfo"

        val request = HttpRequest.newBuilder()
            .uri(URI.create(url))
            .timeout(Duration.ofMillis(config.timeoutMillis))
            .header("Content-Type", "application/json")
            .header("User-Agent", USER_AGENT)
            .header("Authorization", "Bearer $accessToken")
            .GET()
            .build()

        val response = try {
            sendWithRetry(httpClient, request, config.maxRetries, config.retryBaseDelayMillis)
        } catch (e: AuthdogException) {
            throw e
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            throw ApiException("Request to userinfo endpoint failed: ${e.message}")
        }

        return when (val status = response.statusCode()) {
            in 200..299 -> {
                val userInfo = try {
                    json.decodeFromString<UserInfoResponse>(response.body())
                } catch (e: Exception) {
                    throw ApiException("Failed to parse userinfo response: ${e.message}")
                }
                if (userInfo.user.id.isEmpty()) {
                    throw ApiException("Invalid response: missing user id in userinfo payload")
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
            email = user.emails.firstOrNull { it.value.isNotEmpty() }?.value,
            scopes = emptyList(),
            expiresAt = userInfo.session.remainingSeconds.takeIf { it > 0 }
                ?.let { config.clock().plusSeconds(it.toLong()) },
            user = user
        )
    }

    companion object {
        const val USER_AGENT: String = "authdog-mcp-kotlin-sdk/0.1.0"
        private const val MAX_USERINFO_CACHE_ENTRIES = 1000
    }
}

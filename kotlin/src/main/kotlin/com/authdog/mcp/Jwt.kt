package com.authdog.mcp

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.crypto.ECDSAVerifier
import com.nimbusds.jose.crypto.RSASSAVerifier
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.JWK
import com.nimbusds.jose.jwk.OctetKeyPair
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jwt.SignedJWT
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import java.math.BigInteger
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.EdECPoint
import java.security.spec.EdECPublicKeySpec
import java.security.spec.NamedParameterSpec
import java.time.Duration
import java.time.Instant
import java.util.Base64

internal val DEFAULT_ALGORITHMS = listOf("RS256", "ES256", "EdDSA")
private val JWT_SHAPE = Regex("^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*$")
private val SUPPORTED_ALGORITHMS = setOf(
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"
)
private const val REJECTED = "Invalid or expired token"

/** True when the token has the three dot-separated segments of a compact JWS. */
internal fun looksLikeJwt(token: String): Boolean = JWT_SHAPE.matches(token)

/** Algorithms that may ever be accepted: asymmetric, never `none` or HMAC. */
internal fun asymmetricAlgorithms(requested: List<String>): List<String> =
    requested.filter { it in SUPPORTED_ALGORITHMS }

/** Scopes from `scope` (space separated string or array) or `scp`. */
internal fun scopesFromClaims(claims: JsonObject): List<String> {
    val raw = claims["scope"] ?: claims["scp"]
    return when {
        raw is JsonPrimitive && raw.isString -> raw.content.split(Regex("\\s+")).filter { it.isNotEmpty() }
        raw is JsonArray -> raw.mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }.filter { it.isNotEmpty() }
        else -> emptyList()
    }
}

internal fun JsonObject.nonEmptyString(key: String): String? =
    (this[key] as? JsonPrimitive)?.takeIf { it.isString }?.content?.takeIf { it.isNotEmpty() }

/**
 * Verifies access tokens locally: signature against the issuer's JWKS, then `iss`, `aud`,
 * `exp` and `nbf`. Anything not positively verified is an error: a rejected token is an
 * [AuthenticationException], an unreachable or broken issuer is an [ApiException].
 *
 * Library: nimbus-jose-jwt for JWK parsing and RSA/ECDSA verification. EdDSA (Ed25519) uses
 * the JDK's own provider (JDK 15+) so no extra crypto dependency is needed.
 */
internal class JwtVerifier(
    private val config: AuthdogVerifierConfig,
    private val client: HttpClient,
    private val nowMillis: () -> Long
) {
    private val json = Json { ignoreUnknownKeys = true }
    private val allowed: Set<String> = asymmetricAlgorithms(config.algorithms ?: DEFAULT_ALGORITHMS).toSet()
    private val storeMutex = Mutex()
    @Volatile private var store: JwksStore? = null

    init {
        require(allowed.isNotEmpty()) { "algorithms must contain at least one asymmetric algorithm (HMAC and none are never accepted)" }
    }

    suspend fun verify(token: String): AuthInfo {
        val header = parseHeader(token) ?: throw AuthenticationException(REJECTED)
        val alg = header["alg"]?.let { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }
        if (alg == null || alg !in allowed) throw AuthenticationException(REJECTED)
        val kid = header.nonEmptyString("kid")

        val jwt = try {
            SignedJWT.parse(token)
        } catch (_: Exception) {
            throw AuthenticationException(REJECTED)
        }

        val keys = getStore().keysFor(kid)
        val candidates = keys.filter { key ->
            (kid == null || key.keyID == kid) &&
                (key.keyUse == null || key.keyUse.value == "sig") &&
                (key.algorithm == null || key.algorithm.name == alg)
        }
        if (candidates.none { signatureValid(jwt, alg, it) }) throw AuthenticationException(REJECTED)

        val claims = try {
            json.parseToJsonElement(jwt.payload.toString()).jsonObject
        } catch (_: Exception) {
            throw AuthenticationException(REJECTED)
        }
        return toAuthInfo(token, validateClaims(claims))
    }

    private fun parseHeader(token: String): JsonObject? = try {
        val raw = Base64.getUrlDecoder().decode(token.substringBefore('.'))
        json.parseToJsonElement(String(raw, Charsets.UTF_8)).jsonObject
    } catch (_: Exception) {
        null
    }

    private fun signatureValid(jwt: SignedJWT, alg: String, key: JWK): Boolean = try {
        when {
            alg.startsWith("RS") || alg.startsWith("PS") ->
                key is RSAKey && jwt.verify(RSASSAVerifier(key))
            alg.startsWith("ES") ->
                key is ECKey && jwt.verify(ECDSAVerifier(key))
            alg == "EdDSA" ->
                key is OctetKeyPair && key.curve.name == "Ed25519" && verifyEd25519(jwt, key)
            else -> false
        }
    } catch (_: Exception) {
        false
    }

    private fun verifyEd25519(jwt: SignedJWT, key: OctetKeyPair): Boolean {
        val x = key.decodedX
        if (x.size != 32) return false
        val yBytes = x.copyOf()
        val xOdd = (yBytes[31].toInt() and 0x80) != 0
        yBytes[31] = (yBytes[31].toInt() and 0x7f).toByte()
        yBytes.reverse()
        val publicKey = KeyFactory.getInstance("EdDSA")
            .generatePublic(EdECPublicKeySpec(NamedParameterSpec.ED25519, EdECPoint(xOdd, BigInteger(1, yBytes))))
        return Signature.getInstance("Ed25519").run {
            initVerify(publicKey)
            update(jwt.signingInput)
            verify(jwt.signature.decode())
        }
    }

    private fun validateClaims(claims: JsonObject): JsonObject {
        val skewMillis = config.clockSkewSeconds * 1000
        val now = nowMillis()
        fun number(key: String): Double? = (claims[key] as? JsonPrimitive)?.takeIf { !it.isString }?.content?.toDoubleOrNull()

        if (claims.nonEmptyString("iss") != config.issuer) throw AuthenticationException(REJECTED)
        config.audience?.let { expected ->
            val aud = claims["aud"]
            val ok = when (aud) {
                is JsonPrimitive -> aud.isString && aud.content == expected
                is JsonArray -> aud.any { it is JsonPrimitive && it.isString && it.content == expected }
                else -> false
            }
            if (!ok) throw AuthenticationException(REJECTED)
        }
        val exp = number("exp") ?: throw AuthenticationException(REJECTED)
        if (now >= exp * 1000 + skewMillis) throw AuthenticationException(REJECTED)
        if (claims.containsKey("nbf")) {
            val nbf = number("nbf") ?: throw AuthenticationException(REJECTED)
            if (nbf * 1000 > now + skewMillis) throw AuthenticationException(REJECTED)
        }
        if (claims.nonEmptyString("sub") == null) throw AuthenticationException(REJECTED)
        return claims
    }

    private fun toAuthInfo(token: String, claims: JsonObject): AuthInfo {
        val sub = claims.nonEmptyString("sub")!!
        return AuthInfo(
            token = token,
            subject = sub,
            username = claims.nonEmptyString("preferred_username") ?: claims.nonEmptyString("username") ?: sub,
            email = claims.nonEmptyString("email"),
            scopes = scopesFromClaims(claims),
            expiresAt = Instant.ofEpochMilli(((claims["exp"] as JsonPrimitive).content.toDouble() * 1000).toLong()),
            user = null,
            claims = claims
        )
    }

    private suspend fun getStore(): JwksStore {
        store?.let { return it }
        return storeMutex.withLock {
            store ?: createStore().also { store = it } // a failed discovery is not cached: retried on the next call
        }
    }

    private suspend fun createStore(): JwksStore {
        val issuer = config.issuer!!.trimEnd('/')
        val jwksUri = config.jwksUri ?: discover(issuer)
        return JwksStore(
            jwksUri = jwksUri,
            client = client,
            timeoutMillis = config.timeoutMillis,
            cacheSeconds = config.jwksCacheSeconds,
            cooldownSeconds = config.jwksCooldownSeconds,
            maxRetries = config.maxRetries,
            retryBaseDelayMillis = config.retryBaseDelayMillis,
            now = nowMillis
        )
    }

    private suspend fun discover(issuer: String): String {
        try {
            val request = HttpRequest.newBuilder()
                .uri(URI.create("$issuer/.well-known/openid-configuration"))
                .timeout(Duration.ofMillis(config.timeoutMillis))
                .header("Accept", "application/json")
                .header("User-Agent", AuthdogVerifier.USER_AGENT)
                .GET()
                .build()
            val response = sendWithRetry(client, request, config.maxRetries, config.retryBaseDelayMillis)
            if (response.statusCode() !in 200..299) throw IllegalStateException("status")
            val doc = json.parseToJsonElement(response.body()).jsonObject
            val uri = (doc["jwks_uri"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                ?: throw IllegalStateException("missing jwks_uri")
            val reported = (doc["issuer"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            if (reported != null && reported.trimEnd('/') != issuer) throw IllegalStateException("issuer mismatch")
            return uri
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (_: Exception) {
            throw ApiException("OIDC discovery failed for the configured issuer")
        }
    }
}

package com.authdog.mcp

import com.nimbusds.jose.jwk.JWK
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.time.Duration

private const val MAX_STALE_MILLIS = 24L * 60 * 60 * 1000

private class KeySet(val keys: List<JWK>, val fetchedAt: Long)

/**
 * Keeps the issuer's signing keys.
 *
 * - Concurrent callers share one in-flight fetch (no stampede).
 * - Keys are refreshed after `cacheSeconds`; if the refresh fails the cached keys keep being
 *   used (for at most a day), so an issuer outage does not take verification down.
 * - A token naming an unknown `kid` triggers at most one refresh per `cooldownSeconds`.
 * - With no cached keys, a failed fetch is an [ApiException] (fail closed).
 */
internal class JwksStore(
    private val jwksUri: String,
    private val client: HttpClient,
    private val timeoutMillis: Long,
    private val cacheSeconds: Long,
    private val cooldownSeconds: Long,
    private val maxRetries: Int,
    private val retryBaseDelayMillis: Long,
    private val now: () -> Long
) {
    private val json = Json { ignoreUnknownKeys = true }

    // The fetch runs in its own scope so one caller's cancellation cannot fail the others.
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val mutex = Mutex()
    @Volatile private var current: KeySet? = null
    private var lastAttempt = Long.MIN_VALUE / 2
    private var inflight: Deferred<Unit>? = null

    suspend fun keysFor(kid: String?): List<JWK> {
        val t = now()
        val snapshot = current
        if (snapshot == null) {
            refresh(joinOnly = false, t)!!.await()
            return current!!.keys
        }
        val stale = t - snapshot.fetchedAt >= cacheSeconds * 1000
        val unknownKid = kid != null && snapshot.keys.none { it.keyID == kid }
        if (stale || unknownKid) {
            val pending = refresh(joinOnly = true, t)
            if (pending != null) {
                try {
                    pending.await()
                } catch (e: ApiException) {
                    if (t - snapshot.fetchedAt > MAX_STALE_MILLIS) throw e
                    // Otherwise keep serving the cached keys.
                }
            }
        }
        return (current ?: snapshot).keys
    }

    /**
     * Returns the shared in-flight fetch, starting one if needed. When [joinOnly] is true
     * (a warm cache) nothing starts or is joined until the cooldown since the last attempt elapsed.
     */
    private suspend fun refresh(joinOnly: Boolean, t: Long): Deferred<Unit>? = mutex.withLock {
        if (joinOnly && t - lastAttempt < cooldownSeconds * 1000) return@withLock null
        inflight ?: run {
            lastAttempt = t
            val started = scope.async {
                try {
                    fetch()
                } finally {
                    mutex.withLock { inflight = null } // waits until the starter released the lock
                }
            }
            inflight = started
            started
        }
    }

    private suspend fun fetch() {
        try {
            val request = HttpRequest.newBuilder()
                .uri(URI.create(jwksUri))
                .timeout(Duration.ofMillis(timeoutMillis))
                .header("Accept", "application/json")
                .header("User-Agent", AuthdogVerifier.USER_AGENT)
                .GET()
                .build()
            val response = sendWithRetry(client, request, maxRetries, retryBaseDelayMillis)
            if (response.statusCode() !in 200..299) throw IllegalStateException("status")
            val keys = json.parseToJsonElement(response.body()).jsonObject["keys"] as? JsonArray
                ?: throw IllegalStateException("invalid JWKS")
            val parsed = keys.mapNotNull { element ->
                try {
                    (element as? JsonObject)?.let { JWK.parse(it.toString()).toPublicJWK() }
                } catch (_: Exception) {
                    null // unusable key (unsupported type or malformed): ignore it
                }
            }
            current = KeySet(parsed, now())
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (_: Exception) {
            throw ApiException("Token verification failed: could not reach the JWKS endpoint or it returned an invalid response")
        }
    }
}

package com.authdog.mcp

import kotlinx.coroutines.delay
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.net.http.HttpTimeoutException
import kotlin.random.Random

private val RETRYABLE_STATUS = setOf(502, 503, 504)

/**
 * Sends an idempotent request, retrying timeouts and 502/503/504 up to [maxRetries] times
 * with jittered exponential backoff. Any other status (401 included) is returned at once.
 * When retries run out on a status, that last response is returned; on a timeout it is thrown.
 */
internal suspend fun sendWithRetry(
    client: HttpClient,
    request: HttpRequest,
    maxRetries: Int,
    baseDelayMillis: Long
): HttpResponse<String> {
    val max = maxRetries.coerceAtLeast(0)
    var attempt = 0
    while (true) {
        try {
            val response = client.send(request, HttpResponse.BodyHandlers.ofString())
            if (response.statusCode() !in RETRYABLE_STATUS || attempt >= max) return response
        } catch (e: HttpTimeoutException) {
            if (attempt >= max) throw e
        }
        val wait = (baseDelayMillis * (1L shl attempt.coerceAtMost(20)) * (0.5 + Random.nextDouble() / 2)).toLong()
        delay(wait)
        attempt++
    }
}

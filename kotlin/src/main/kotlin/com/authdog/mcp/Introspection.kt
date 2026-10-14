package com.authdog.mcp

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonObject
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration
import java.time.Instant
import java.util.Base64

private val json = Json { ignoreUnknownKeys = true }
private const val UNRESERVED = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.!~*'()"

/** Percent-encoding identical to JavaScript's `encodeURIComponent` (space is `%20`, not `+`). */
internal fun encodeUriComponent(value: String): String {
    val out = StringBuilder()
    for (b in value.toByteArray(Charsets.UTF_8)) {
        val c = (b.toInt() and 0xff).toChar()
        if (c in UNRESERVED) out.append(c) else out.append('%').append("%02X".format(b.toInt() and 0xff))
    }
    return out.toString()
}

/**
 * RFC 7662 token introspection for opaque tokens.
 *
 * `active` not true, a wrong issuer or audience, or a missing subject is a rejected token
 * ([AuthenticationException]). Everything else that goes wrong, including the platform
 * refusing our own client credentials, is an [ApiException]: the token was not judged.
 * Introspection is never retried.
 */
internal fun introspectToken(
    config: AuthdogVerifierConfig,
    client: HttpClient,
    token: String
): AuthInfo {
    val settings = config.introspection!!
    val endpoint = settings.endpoint
        ?: config.issuer?.let { "${it.trimEnd('/')}/introspect" }
        ?: throw ApiException("Introspection needs an endpoint or an issuer")

    val data: JsonObject = try {
        val credentials = Base64.getEncoder().encodeToString("${settings.clientId}:${settings.clientSecret}".toByteArray())
        val request = HttpRequest.newBuilder()
            .uri(URI.create(endpoint))
            .timeout(Duration.ofMillis(config.timeoutMillis))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Accept", "application/json")
            .header("User-Agent", AuthdogVerifier.USER_AGENT)
            .header("Authorization", "Basic $credentials")
            .POST(HttpRequest.BodyPublishers.ofString("token=${encodeUriComponent(token)}&token_type_hint=access_token"))
            .build()
        val response = client.send(request, HttpResponse.BodyHandlers.ofString())
        if (response.statusCode() !in 200..299) throw IllegalStateException("status")
        json.parseToJsonElement(response.body()).jsonObject
    } catch (_: Exception) {
        throw ApiException("Token introspection failed: the introspection endpoint did not return a usable response")
    }

    val rejected = { AuthenticationException("Invalid or expired token") }
    if ((data["active"] as? JsonPrimitive)?.booleanOrNull != true) throw rejected()
    config.issuer?.let { issuer ->
        data["iss"]?.let { iss -> if (!(iss is JsonPrimitive && iss.isString && iss.content == issuer)) throw rejected() }
    }
    config.audience?.let { expected ->
        val ok = when (val aud = data["aud"]) {
            null -> false
            is JsonArray -> aud.any { it is JsonPrimitive && it.isString && it.content == expected }
            is JsonPrimitive -> aud.isString && aud.content == expected
            else -> false
        }
        if (!ok) throw rejected()
    }
    val subject = data.nonEmptyString("sub") ?: throw rejected()

    val exp = (data["exp"] as? JsonPrimitive)?.takeIf { !it.isString }?.content?.toDoubleOrNull()
    return AuthInfo(
        token = token,
        subject = subject,
        username = data.nonEmptyString("username") ?: data.nonEmptyString("preferred_username") ?: subject,
        email = data.nonEmptyString("email"),
        scopes = scopesFromClaims(data),
        expiresAt = exp?.let { Instant.ofEpochMilli((it * 1000).toLong()) },
        user = null,
        claims = data
    )
}

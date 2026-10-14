package com.authdog.mcp

import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File
import java.net.InetSocketAddress
import java.time.Duration
import java.time.Instant
import kotlin.math.abs
import kotlin.test.Test
import kotlin.test.assertTrue

/** Runs the shared vectors in ../conformance against a real local HTTP server. */
class ConformanceTest {
    private fun loadVectors(): List<JsonObject> {
        val dir = File("../conformance/vectors")
        val files = dir.listFiles { _, n -> n.endsWith(".json") }.orEmpty()
        assertTrue(files.isNotEmpty(), "no vectors found")
        return files.flatMap { f ->
            Json.parseToJsonElement(f.readText()).jsonObject["vectors"]!!.jsonArray.map { it.jsonObject }
        }
    }

    private class Seen(val method: String, val uri: String, val authorization: String?)

    @Test
    fun vectors() {
        val failures = mutableListOf<String>()
        for (vector in loadVectors()) {
            val id = vector["id"]!!.jsonPrimitive.content
            try {
                run(vector)
            } catch (t: Throwable) {
                failures += "$id: ${t.message}"
            }
        }
        assertTrue(failures.isEmpty(), "conformance failures:\n" + failures.joinToString("\n"))
    }

    private fun run(vector: JsonObject) {
        val token = vector["token"]!!.jsonPrimitive.content
        val up = vector["upstream"]!!.jsonObject
        val config = vector["config"]?.jsonObject
        val want = vector["expect"]!!.jsonObject
        val seen = mutableListOf<Seen>()

        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/") { ex ->
            synchronized(seen) {
                seen += Seen(ex.requestMethod, ex.requestURI.toString(), ex.requestHeaders.getFirst("Authorization"))
            }
            if (up["drop"]?.jsonPrimitive?.boolean == true) {
                ex.close()
                return@createContext
            }
            up["delayMs"]?.jsonPrimitive?.int?.let { Thread.sleep(it.toLong()) }
            val raw = up["rawBody"]?.jsonPrimitive?.content ?: (up["body"]?.toString() ?: "{}")
            val bytes = raw.toByteArray()
            try {
                ex.responseHeaders.add("Content-Type", "application/json")
                ex.sendResponseHeaders(up["status"]?.jsonPrimitive?.int ?: 200, bytes.size.toLong())
                ex.responseBody.use { it.write(bytes) }
            } catch (_: java.io.IOException) {
                // client gave up (timeout vector)
            }
        }
        server.start()
        try {
            val base = "http://127.0.0.1:${server.address.port}" + (config?.get("baseUrlSuffix")?.jsonPrimitive?.content ?: "")
            val timeout = config?.get("timeoutMs")?.jsonPrimitive?.int?.toLong() ?: 10_000L
            val verifier = AuthdogVerifier(AuthdogVerifierConfig(baseUrl = base, timeoutMillis = timeout))

            var info: AuthInfo? = null
            var failure: AuthdogException? = null
            try {
                info = runBlocking { verifier.verifyToken(token) }
            } catch (e: AuthdogException) {
                failure = e
            }

            when (val outcome = want["outcome"]!!.jsonPrimitive.content) {
                "ok" -> {
                    check(failure == null) { "unexpected error: $failure" }
                    val a = want["authInfo"]?.jsonObject ?: JsonObject(emptyMap())
                    check(info!!.token == token) { "token" }
                    a["subject"]?.let { check(info.subject == it.jsonPrimitive.content) { "subject ${info.subject}" } }
                    a["username"]?.let { check(info.username == it.jsonPrimitive.content) { "username ${info.username}" } }
                    a["email"]?.let {
                        val expected = if (it is JsonNull) null else it.jsonPrimitive.content
                        check(info.email == expected) { "email ${info.email}" }
                    }
                    check(info.scopes.isEmpty()) { "scopes" }
                    a["hasExpiresAt"]?.let { check((info.expiresAt != null) == it.jsonPrimitive.boolean) { "hasExpiresAt" } }
                    a["expiresInSecondsApprox"]?.let {
                        val delta = Duration.between(Instant.now(), info.expiresAt).seconds
                        check(abs(delta - it.jsonPrimitive.int) < 5) { "expires delta $delta" }
                    }
                }
                "authentication_error" -> check(failure is AuthenticationException) { "want authentication error, got $failure" }
                else -> check(failure is ApiException) { "want API error ($outcome), got $failure" }
            }

            want["requests"]?.let { check(seen.size == it.jsonPrimitive.int) { "requests ${seen.size}" } }
            want["request"]?.jsonObject?.let { req ->
                val got = seen.firstOrNull() ?: return@let
                req["method"]?.let { check(got.method == it.jsonPrimitive.content) { "method ${got.method}" } }
                req["path"]?.let { check(got.uri == it.jsonPrimitive.content) { "path ${got.uri}" } }
                req["authorization"]?.let { check(got.authorization == it.jsonPrimitive.content) { "authorization ${got.authorization}" } }
            }
            val mustNot = want["messageMustNotContainToken"]?.jsonPrimitive?.boolean ?: true
            if (failure != null && mustNot && token.isNotBlank()) {
                check(!(failure.message ?: "").contains(token)) { "error message contains the token" }
            }
        } finally {
            server.stop(0)
        }
    }
}

package com.authdog.mcp

import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.int
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import java.io.File
import java.net.InetSocketAddress
import java.time.Instant
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.test.Test
import kotlin.test.assertTrue

/** Runs the jwt tier in ../conformance/jwt against a real local HTTP server. */
class ConformanceJwtTest {
    private fun loadVectors(): List<JsonObject> {
        val files = File("../conformance/jwt").listFiles { _, n -> n.endsWith(".json") }.orEmpty()
        assertTrue(files.isNotEmpty(), "no jwt vectors found")
        return files.sortedBy { it.name }.flatMap { f ->
            Json.parseToJsonElement(f.readText()).jsonObject["vectors"]!!.jsonArray.map { it.jsonObject }
        }
    }

    @Test
    fun vectors() {
        val vectors = loadVectors()
        assertTrue(vectors.size >= 50, "expected at least 50 jwt vectors, got ${vectors.size}")
        val failures = mutableListOf<String>()
        for (vector in vectors) {
            val id = vector["id"]!!.jsonPrimitive.content
            try {
                run(vector)
            } catch (t: Throwable) {
                failures += "$id: ${t.message}"
            }
        }
        assertTrue(failures.isEmpty(), "jwt conformance failures (${failures.size}/${vectors.size}):\n" + failures.joinToString("\n"))
    }

    private fun bodyOf(r: JsonObject): String =
        r["rawBody"]?.jsonPrimitive?.content ?: (r["body"]?.toString() ?: "{}")

    private fun run(vector: JsonObject) {
        val routes = vector["upstream"]!!.jsonObject["routes"]!!.jsonObject
        val hits = ConcurrentHashMap<String, AtomicInteger>()

        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.executor = Executors.newCachedThreadPool()
        server.createContext("/") { ex ->
            val path = ex.requestURI.path
            val index = hits.computeIfAbsent(path) { AtomicInteger() }.getAndIncrement()
            val requestBody = ex.requestBody.readBytes().toString(Charsets.UTF_8)
            val route = routes[path]?.jsonObject

            fun send(status: Int, raw: String, delayMs: Int = 0) {
                if (delayMs > 0) Thread.sleep(delayMs.toLong())
                val bytes = raw.toByteArray()
                try {
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(status, bytes.size.toLong())
                    ex.responseBody.use { it.write(bytes) }
                } catch (_: java.io.IOException) {
                }
            }

            if (route == null) return@createContext send(404, "{}")
            route["requireMethod"]?.let { if (ex.requestMethod != it.jsonPrimitive.content) return@createContext send(405, "{}") }
            route["requireAuthorization"]?.let {
                if (ex.requestHeaders.getFirst("Authorization") != it.jsonPrimitive.content) return@createContext send(401, "{}")
            }
            route["requireBody"]?.let { if (requestBody != it.jsonPrimitive.content) return@createContext send(400, "{}") }
            val sequence = route["sequence"]?.jsonArray
            val response = if (sequence != null) sequence[minOf(index, sequence.size - 1)].jsonObject else route
            send(response["status"]?.jsonPrimitive?.int ?: 200, bodyOf(response), response["delayMs"]?.jsonPrimitive?.int ?: 0)
        }
        server.start()
        try {
            val base = "http://127.0.0.1:${server.address.port}"
            val c = vector["config"]?.jsonObject ?: JsonObject(emptyMap())
            val clockMs = AtomicLong((c["nowEpoch"]?.jsonPrimitive?.long ?: (System.currentTimeMillis() / 1000)) * 1000)
            fun sub(v: String?) = v?.replace("{{base}}", base)
            fun str(k: String) = c[k]?.jsonPrimitive?.content
            fun long(k: String) = c[k]?.jsonPrimitive?.long

            val cfg = AuthdogVerifierConfig(
                baseUrl = base,
                mode = when (str("mode")) {
                    "jwt" -> VerificationMode.JWT
                    "userinfo" -> VerificationMode.USERINFO
                    else -> VerificationMode.AUTO
                },
                issuer = str("issuer"),
                audience = str("audience"),
                jwksUri = sub(str("jwksUri")),
                clockSkewSeconds = long("clockSkewSeconds") ?: 60,
                clock = { Instant.ofEpochMilli(clockMs.get()) },
                maxRetries = long("maxRetries")?.toInt() ?: 0,
                retryBaseDelayMillis = long("retryBaseDelayMs") ?: 100,
                jwksCacheSeconds = long("jwksCacheSeconds") ?: 300,
                jwksCooldownSeconds = long("jwksCooldownSeconds") ?: 30,
                userinfoCacheSeconds = long("userinfoCacheSeconds") ?: 0,
                introspection = c["introspection"]?.jsonObject?.let {
                    IntrospectionConfig(
                        clientId = it["clientId"]!!.jsonPrimitive.content,
                        clientSecret = it["clientSecret"]!!.jsonPrimitive.content,
                        endpoint = sub(it["endpoint"]?.jsonPrimitive?.content)
                    )
                }
            )
            val verifier = AuthdogVerifier(cfg)

            suspend fun runOne(token: String, want: JsonObject) {
                var info: AuthInfo? = null
                var failure: AuthdogException? = null
                try {
                    info = verifier.verifyToken(token)
                } catch (e: AuthdogException) {
                    failure = e
                }
                check(want, info, failure, token)
            }

            runBlocking {
                val steps = vector["steps"]?.jsonArray
                if (steps != null) {
                    for (step in steps) {
                        val s = step.jsonObject
                        clockMs.addAndGet((s["advanceSeconds"]?.jsonPrimitive?.long ?: 0) * 1000)
                        runOne(s["token"]?.jsonPrimitive?.content ?: vector["token"]!!.jsonPrimitive.content, s["expect"]!!.jsonObject)
                    }
                } else if (vector["concurrent"] != null) {
                    val n = vector["concurrent"]!!.jsonPrimitive.int
                    val token = vector["token"]!!.jsonPrimitive.content
                    coroutineScope {
                        (1..n).map { async(Dispatchers.Default) { runOne(token, vector["expect"]!!.jsonObject) } }.awaitAll()
                    }
                } else {
                    runOne(vector["token"]!!.jsonPrimitive.content, vector["expect"]!!.jsonObject)
                }
            }

            val wantHits = vector["expectAfter"]?.jsonObject?.get("requestsTo")?.jsonObject
                ?: vector["expect"]?.jsonObject?.get("requestsTo")?.jsonObject
            wantHits?.forEach { (path, count) ->
                val got = hits[path]?.get() ?: 0
                check(got == count.jsonPrimitive.int) { "requests to $path: want ${count.jsonPrimitive.int}, got $got" }
            }
        } finally {
            server.stop(0)
        }
    }

    private fun check(want: JsonObject, info: AuthInfo?, failure: AuthdogException?, token: String) {
        when (val outcome = want["outcome"]!!.jsonPrimitive.content) {
            "ok" -> {
                check(failure == null) { "unexpected error: $failure" }
                info!!
                val a = want["authInfo"]?.jsonObject ?: JsonObject(emptyMap())
                a["subject"]?.let { check(info.subject == it.jsonPrimitive.content) { "subject ${info.subject}" } }
                a["username"]?.let { check(info.username == it.jsonPrimitive.content) { "username ${info.username}" } }
                a["email"]?.let {
                    val expected = if (it is JsonNull) null else it.jsonPrimitive.content
                    check(info.email == expected) { "email ${info.email}" }
                }
                a["scopes"]?.let { s ->
                    val expected = s.jsonArray.map { it.jsonPrimitive.content }
                    check(info.scopes == expected) { "scopes ${info.scopes}" }
                }
                a["hasExpiresAt"]?.let { check((info.expiresAt != null) == it.jsonPrimitive.boolean) { "hasExpiresAt" } }
                a["expiresAtEpoch"]?.let { check(info.expiresAt?.epochSecond == it.jsonPrimitive.long) { "expiresAt ${info.expiresAt}" } }
            }
            "authentication_error" -> check(failure is AuthenticationException) { "want authentication error, got $failure" }
            else -> check(failure is ApiException) { "want API error ($outcome), got $failure" }
        }
        if (failure != null && token.isNotBlank()) {
            check(!(failure.message ?: "").contains(token)) { "error message contains the token" }
        }
    }
}

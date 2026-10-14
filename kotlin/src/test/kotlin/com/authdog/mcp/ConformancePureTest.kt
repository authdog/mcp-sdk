package com.authdog.mcp

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.fail

/** Runs the pure-function vectors in ../conformance/pure. */
class ConformancePureTest {
    private fun strings(v: kotlinx.serialization.json.JsonElement?): List<String> =
        (v as? JsonArray)?.map { it.jsonPrimitive.content } ?: emptyList()

    @Test
    fun vectors() {
        val files = File("../conformance/pure").listFiles { _, n -> n.endsWith(".json") }.orEmpty()
        val vectors = files.sortedBy { it.name }.flatMap {
            Json.parseToJsonElement(it.readText()).jsonObject["vectors"]!!.jsonArray.map { v -> v.jsonObject }
        }
        assertTrue(vectors.size >= 20, "expected at least 20 pure vectors, got ${vectors.size}")
        val failures = mutableListOf<String>()
        for (v in vectors) {
            val id = v["id"]!!.jsonPrimitive.content
            try {
                run(v)
            } catch (t: Throwable) {
                failures += "$id: ${t.message}"
            }
        }
        assertTrue(failures.isEmpty(), "pure conformance failures:\n" + failures.joinToString("\n"))
    }

    private fun run(v: JsonObject) {
        val input = v["input"]!!.jsonObject
        val want = v["expect"]!!.jsonObject
        val call: () -> Any? = {
            when (val op = v["op"]!!.jsonPrimitive.content) {
                "requireScopes" -> requireScopes(strings(input["granted"]), strings(input["required"]))
                "challenge" -> buildChallenge(
                    input["kind"]!!.jsonPrimitive.content,
                    strings(input["scopes"]),
                    input["resourceMetadataUrl"]?.jsonPrimitive?.content
                )
                "resourceMetadata" -> buildProtectedResourceMetadata(
                    input["resource"]!!.jsonPrimitive.content,
                    strings(input["authorizationServers"]),
                    strings(input["scopesSupported"]),
                    input["resourceName"]?.jsonPrimitive?.content
                )
                else -> fail("unknown op $op")
            }
        }
        when (want["error"]?.jsonPrimitive?.content) {
            "invalid_argument" -> {
                try { call(); fail("expected IllegalArgumentException") } catch (_: IllegalArgumentException) {}
            }
            "insufficient_scope" -> {
                try { call(); fail("expected InsufficientScopeException") } catch (e: InsufficientScopeException) {
                    assertEquals(strings(want["missing"]), e.missingScopes)
                }
            }
            else -> when (v["op"]!!.jsonPrimitive.content) {
                "requireScopes" -> call()
                "challenge" -> {
                    val c = call() as Challenge
                    assertEquals(want["status"]!!.jsonPrimitive.content.toInt(), c.status)
                    assertEquals(want["header"]!!.jsonPrimitive.content, c.header)
                }
                else -> {
                    val doc = call() as JsonObject
                    val expected = want["document"]!!.jsonObject
                    assertEquals(expected, doc)
                    assertEquals(expected.keys.toList(), doc.keys.toList(), "key order is part of the contract")
                }
            }
        }
    }
}

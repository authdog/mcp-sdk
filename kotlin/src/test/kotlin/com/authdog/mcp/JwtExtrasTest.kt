package com.authdog.mcp

import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.runBlocking
import java.net.InetSocketAddress
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.EdECPublicKey
import java.time.Instant
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

class JwtExtrasTest {
    private val b64 = Base64.getUrlEncoder().withoutPadding()
    private val issuer = "https://auth.example.test/oidc/env1"
    private val now = 1_767_225_600L

    private fun ed25519Jwk(pub: EdECPublicKey, kid: String): String {
        val y = pub.point.y.toByteArray().reversed().toByteArray().copyOf(32) // little endian, 32 bytes
        if (pub.point.isXOdd) y[31] = (y[31].toInt() or 0x80).toByte()
        return """{"kty":"OKP","crv":"Ed25519","x":"${b64.encodeToString(y)}","kid":"$kid"}"""
    }

    private fun sign(alg: String, kid: String, priv: java.security.PrivateKey): String {
        val header = b64.encodeToString("""{"alg":"$alg","kid":"$kid"}""".toByteArray())
        val payload = b64.encodeToString("""{"iss":"$issuer","sub":"u1","exp":${now + 600}}""".toByteArray())
        val sig = Signature.getInstance("Ed25519").run { initSign(priv); update("$header.$payload".toByteArray()); sign() }
        return "$header.$payload.${b64.encodeToString(sig)}"
    }

    private fun withJwks(jwks: String, block: (String) -> Unit) {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/jwks") { ex ->
            val bytes = jwks.toByteArray()
            ex.sendResponseHeaders(200, bytes.size.toLong())
            ex.responseBody.use { it.write(bytes) }
        }
        server.start()
        try { block("http://127.0.0.1:${server.address.port}/jwks") } finally { server.stop(0) }
    }

    private fun verifier(jwksUri: String, algorithms: List<String>? = null) = AuthdogVerifier(
        AuthdogVerifierConfig(
            baseUrl = "http://127.0.0.1:1", mode = VerificationMode.JWT, issuer = issuer, jwksUri = jwksUri,
            algorithms = algorithms, clock = { Instant.ofEpochSecond(now) }
        )
    )

    @Test
    fun eddsaVerifiesAndRejectsWrongKey() {
        val gen = KeyPairGenerator.getInstance("Ed25519")
        // Several keys so both parities of x are exercised.
        repeat(8) {
            val good = gen.generateKeyPair()
            val other = gen.generateKeyPair()
            val jwks = """{"keys":[${ed25519Jwk(good.public as EdECPublicKey, "k1")}]}"""
            withJwks(jwks) { uri ->
                val v = verifier(uri)
                val info = runBlocking { v.verifyToken(sign("EdDSA", "k1", good.private)) }
                assertEquals("u1", info.subject)
                assertNull(info.user)
                assertFailsWith<AuthenticationException> { runBlocking { v.verifyToken(sign("EdDSA", "k1", other.private)) } }
            }
        }
    }

    @Test
    fun eddsaNotAcceptedWhenNotListed() {
        val pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        withJwks("""{"keys":[${ed25519Jwk(pair.public as EdECPublicKey, "k1")}]}""") { uri ->
            assertFailsWith<AuthenticationException> {
                runBlocking { verifier(uri, listOf("RS256")).verifyToken(sign("EdDSA", "k1", pair.private)) }
            }
        }
    }

    @Test
    fun configurationErrors() {
        assertFailsWith<IllegalArgumentException> { AuthdogVerifier(AuthdogVerifierConfig(baseUrl = "https://x", mode = VerificationMode.JWT)) }
        assertFailsWith<IllegalArgumentException> {
            AuthdogVerifier(AuthdogVerifierConfig(baseUrl = "https://x", issuer = issuer, algorithms = listOf("HS256", "none")))
        }
        assertFailsWith<IllegalArgumentException> { AuthdogVerifier(AuthdogVerifierConfig(baseUrl = " ")) }
    }

    @Test
    fun errorMapping() {
        assertEquals(ErrorChallenge(401, "Bearer error=\"invalid_token\""), challengeForError(AuthenticationException("x")))
        assertEquals(
            ErrorChallenge(403, "Bearer error=\"insufficient_scope\", scope=\"a b\", resource_metadata=\"u\""),
            challengeForError(InsufficientScopeException(listOf("b"), listOf("a", "b")), "u")
        )
        assertEquals(ErrorChallenge(503, null), challengeForError(ApiException("x")))
        assertNull(challengeForError(RuntimeException("x")))
    }

    @Test
    fun encodeUriComponentMatchesJs() {
        assertEquals("a%20b%2Bc%2F%3D~*'()!-_.", encodeUriComponent("a b+c/=~*'()!-_."))
        assertTrue(encodeUriComponent("é") == "%C3%A9")
    }
}

package com.authdog.mcp;

import com.authdog.mcp.exceptions.AuthenticationException;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Extra coverage beyond the shared vectors: EdDSA and configuration errors.
 */
class JwtLocalVerificationTest {

    private static final String ISS = "https://auth.example.test/o";
    private static final long NOW = 1767225600L;

    private static String b64(final byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String b64(final String s) {
        return b64(s.getBytes(StandardCharsets.UTF_8));
    }

    private AuthdogVerifier verifier(final String base,
                                     final AuthdogVerifierOptions.Builder b) {
        return new AuthdogVerifier(b.issuer(ISS).jwksUri(base + "/jwks")
                .mode(VerificationMode.JWT)
                .clock(Clock.fixed(Instant.ofEpochSecond(NOW),
                        ZoneOffset.UTC)).build());
    }

    @Test
    void verifiesEdDsaAndRejectsTamperedSignature() throws Exception {
        KeyPair pair;
        try {
            pair = KeyPairGenerator.getInstance("Ed25519")
                    .generateKeyPair();
        } catch (java.security.NoSuchAlgorithmException e) {
            Assumptions.abort("Ed25519 needs Java 15+");
            return;
        }
        byte[] spki = pair.getPublic().getEncoded();
        byte[] x = Arrays.copyOfRange(spki, spki.length - 32, spki.length);
        String jwks = "{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\","
                + "\"kid\":\"ed-1\",\"x\":\"" + b64(x) + "\"}]}";
        String input = b64("{\"alg\":\"EdDSA\",\"kid\":\"ed-1\"}") + "."
                + b64("{\"iss\":\"" + ISS + "\",\"sub\":\"u1\",\"exp\":"
                + (NOW + 60) + "}");
        Signature sig = Signature.getInstance("Ed25519");
        sig.initSign(pair.getPrivate());
        sig.update(input.getBytes(StandardCharsets.US_ASCII));
        String token = input + "." + b64(sig.sign());

        try (MockWebServer server = new MockWebServer()) {
            server.enqueue(new MockResponse().setBody(jwks));
            server.start();
            String base = server.url("/").toString().replaceAll("/$", "");
            try (AuthdogVerifier v = verifier(base,
                    AuthdogVerifierOptions.builder(base))) {
                assertEquals("u1", v.verifyToken(token).getSubject());
                String bad = token.substring(0, token.length() - 2)
                        + (token.endsWith("AA") ? "BB" : "AA");
                assertThrows(AuthenticationException.class,
                        () -> v.verifyToken(bad));
            }
        }
    }

    @Test
    void configurationErrorsAreRaisedAtConstruction() {
        assertThrows(IllegalArgumentException.class,
                () -> new AuthdogVerifier(AuthdogVerifierOptions
                        .builder("http://x").mode(VerificationMode.JWT)
                        .build()));
        assertThrows(IllegalArgumentException.class,
                () -> new AuthdogVerifier(AuthdogVerifierOptions
                        .builder("http://x").issuer(ISS)
                        .algorithms(Arrays.asList("HS256", "none"))
                        .build()));
    }
}

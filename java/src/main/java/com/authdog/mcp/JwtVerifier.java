package com.authdog.mcp;

import com.authdog.mcp.exceptions.ApiException;
import com.authdog.mcp.exceptions.AuthenticationException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.KeyType;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.jwk.RSAKey;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.ResponseBody;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.text.ParseException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Verifies access tokens locally: signature against the issuer's JWKS, then
 * {@code iss}, {@code aud}, {@code exp}, {@code nbf} and {@code sub}.
 * Anything not positively verified is an error: a rejected token is an
 * {@link AuthenticationException}, an unreachable or broken issuer an
 * {@link ApiException}.
 */
final class JwtVerifier {
    /**
     * Shape of a compact JWS: three base64url segments.
     */
    private static final Pattern JWT_SHAPE = Pattern.compile(
            "^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*$");

    /**
     * Generic rejection message; never includes the token.
     */
    private static final String REJECTED = "Invalid or expired token";

    /**
     * DER prefix of an Ed25519 SubjectPublicKeyInfo.
     */
    private static final byte[] ED25519_SPKI_PREFIX = {
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21,
        0x00};

    /**
     * Length of an Ed25519 public key.
     */
    private static final int ED25519_KEY_LENGTH = 32;

    /**
     * Lowest 2xx status.
     */
    private static final int HTTP_OK_MIN = 200;

    /**
     * Exclusive upper bound of 2xx.
     */
    private static final int HTTP_OK_MAX = 300;

    /**
     * Milliseconds per second.
     */
    private static final double MILLIS = 1000.0;

    /**
     * Jackson type for a generic JSON object.
     */
    static final TypeReference<LinkedHashMap<String, Object>> MAP_TYPE =
            new TypeReference<LinkedHashMap<String, Object>>() { };

    /**
     * Options.
     */
    private final AuthdogVerifierOptions options;

    /**
     * HTTP support.
     */
    private final HttpSupport http;

    /**
     * JSON mapper.
     */
    private final ObjectMapper mapper;

    /**
     * Allowed algorithms (asymmetric only).
     */
    private final List<String> algorithms;

    /**
     * Lazily created key store.
     */
    private JwksStore store;

    JwtVerifier(final AuthdogVerifierOptions optionsParam,
                final HttpSupport httpParam, final ObjectMapper mapperParam) {
        this.options = optionsParam;
        this.http = httpParam;
        this.mapper = mapperParam;
        this.algorithms = allowedAlgorithms(optionsParam.getAlgorithms());
        if (algorithms.isEmpty()) {
            throw new IllegalArgumentException(
                    "algorithms has no asymmetric algorithm");
        }
    }

    /**
     * Whether a token has the three segments of a compact JWS.
     * @param token The token
     * @return True when it is JWT-shaped
     */
    static boolean looksLikeJwt(final String token) {
        return JWT_SHAPE.matcher(token).matches();
    }

    /**
     * Filter an algorithm list down to asymmetric algorithms: {@code none}
     * and HMAC are never acceptable for tokens signed by an issuer.
     * @param configured The configured names
     * @return The usable names
     */
    static List<String> allowedAlgorithms(final List<String> configured) {
        List<String> out = new ArrayList<>();
        for (String alg : configured) {
            if (alg != null && !"none".equalsIgnoreCase(alg)
                    && !alg.toUpperCase(java.util.Locale.ROOT)
                            .startsWith("HS")) {
                out.add(alg);
            }
        }
        return out;
    }

    /**
     * Verify a token.
     * @param token The compact JWT
     * @return The authentication info
     * @throws AuthenticationException When the token is rejected
     * @throws ApiException When verification could not be completed
     */
    AuthInfo verify(final String token) {
        if (!looksLikeJwt(token)) {
            throw new AuthenticationException(REJECTED);
        }
        JWSObject jws;
        String alg;
        String kid;
        try {
            jws = JWSObject.parse(token);
            alg = jws.getHeader().getAlgorithm().getName();
            kid = jws.getHeader().getKeyID();
        } catch (ParseException | RuntimeException e) {
            throw new AuthenticationException(REJECTED);
        }
        if (!algorithms.contains(alg)) {
            throw new AuthenticationException(REJECTED);
        }

        List<JWK> keys = getStore().keysFor(kid);
        if (!signatureValid(jws, alg, kid, keys)) {
            throw new AuthenticationException(REJECTED);
        }
        return toAuthInfo(token, validateClaims(jws));
    }

    private boolean signatureValid(final JWSObject jws, final String alg,
                                   final String kid, final List<JWK> keys) {
        for (JWK key : keys) {
            if (kid != null && !kid.equals(key.getKeyID())) {
                continue;
            }
            if (key.getKeyUse() != null
                    && !KeyUse.SIGNATURE.equals(key.getKeyUse())) {
                continue;
            }
            if (key.getAlgorithm() != null
                    && !alg.equals(key.getAlgorithm().getName())) {
                continue;
            }
            if (verifiesWith(jws, alg, key)) {
                return true;
            }
        }
        return false;
    }

    private boolean verifiesWith(final JWSObject jws, final String alg,
                                 final JWK key) {
        try {
            if (JWSAlgorithm.EdDSA.getName().equals(alg)) {
                return key instanceof OctetKeyPair
                        && verifyEd25519(jws, (OctetKeyPair) key);
            }
            JWSVerifier verifier;
            if (key.getKeyType() == KeyType.RSA && key instanceof RSAKey) {
                verifier = new RSASSAVerifier((RSAKey) key);
            } else if (key.getKeyType() == KeyType.EC
                    && key instanceof ECKey) {
                verifier = new ECDSAVerifier((ECKey) key);
            } else {
                return false;
            }
            return jws.verify(verifier);
        } catch (JOSEException | RuntimeException e) {
            return false;
        }
    }

    /**
     * Ed25519 via the JDK (Java 15+). On older runtimes the algorithm is
     * unavailable and the token is rejected, never accepted.
     * @param jws The parsed token
     * @param key The candidate key
     * @return True when the signature verifies
     */
    private boolean verifyEd25519(final JWSObject jws,
                                  final OctetKeyPair key) {
        if (!"Ed25519".equals(key.getCurve().getName())) {
            return false;
        }
        byte[] x = key.getDecodedX();
        if (x.length != ED25519_KEY_LENGTH) {
            return false;
        }
        byte[] spki = new byte[ED25519_SPKI_PREFIX.length + x.length];
        System.arraycopy(ED25519_SPKI_PREFIX, 0, spki, 0,
                ED25519_SPKI_PREFIX.length);
        System.arraycopy(x, 0, spki, ED25519_SPKI_PREFIX.length, x.length);
        try {
            PublicKey publicKey = KeyFactory.getInstance("Ed25519")
                    .generatePublic(new X509EncodedKeySpec(spki));
            Signature signature = Signature.getInstance("Ed25519");
            signature.initVerify(publicKey);
            signature.update(jws.getSigningInput());
            return signature.verify(jws.getSignature().decode());
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    private Map<String, Object> validateClaims(final JWSObject jws) {
        Map<String, Object> claims;
        try {
            claims = mapper.readValue(jws.getPayload().toBytes(),
                    MAP_TYPE);
        } catch (IOException | RuntimeException e) {
            throw new AuthenticationException(REJECTED);
        }
        if (claims == null) {
            throw new AuthenticationException(REJECTED);
        }
        double now = options.getClock().millis() / MILLIS;
        double skew = options.getClockSkew().toMillis() / MILLIS;

        if (options.getIssuer() != null
                && !options.getIssuer().equals(claims.get("iss"))) {
            throw new AuthenticationException(REJECTED);
        }
        if (options.getAudience() != null
                && !audienceMatches(claims.get("aud"),
                        options.getAudience())) {
            throw new AuthenticationException(REJECTED);
        }
        Object exp = claims.get("exp");
        if (!(exp instanceof Number)
                || now - skew >= ((Number) exp).doubleValue()) {
            throw new AuthenticationException(REJECTED);
        }
        Object nbf = claims.get("nbf");
        if (nbf != null && (!(nbf instanceof Number)
                || ((Number) nbf).doubleValue() > now + skew)) {
            throw new AuthenticationException(REJECTED);
        }
        Object sub = claims.get("sub");
        if (!(sub instanceof String) || ((String) sub).isEmpty()) {
            throw new AuthenticationException(REJECTED);
        }
        return claims;
    }

    private static boolean audienceMatches(final Object aud,
                                           final String expected) {
        if (aud instanceof String) {
            return expected.equals(aud);
        }
        if (aud instanceof List) {
            return ((List<?>) aud).contains(expected);
        }
        return false;
    }

    private AuthInfo toAuthInfo(final String token,
                                final Map<String, Object> claims) {
        String sub = (String) claims.get("sub");
        String username = firstNonEmpty(claims.get("preferred_username"),
                claims.get("username"));
        long exp = ((Number) claims.get("exp")).longValue();
        return new AuthInfo(token, sub, username != null ? username : sub,
                firstNonEmpty(claims.get("email")), scopesFromClaims(claims),
                Instant.ofEpochSecond(exp),
                Collections.unmodifiableMap(claims));
    }

    /**
     * Scopes from {@code scope} (space separated string or array) or
     * {@code scp}.
     * @param claims The claims
     * @return The scopes, never {@code null}
     */
    static List<String> scopesFromClaims(final Map<String, Object> claims) {
        Object raw = claims.get("scope") != null
                ? claims.get("scope") : claims.get("scp");
        List<String> out = new ArrayList<>();
        if (raw instanceof String) {
            for (String part : ((String) raw).trim().split("\\s+")) {
                if (!part.isEmpty()) {
                    out.add(part);
                }
            }
        } else if (raw instanceof List) {
            for (Object item : (List<?>) raw) {
                if (item instanceof String && !((String) item).isEmpty()) {
                    out.add((String) item);
                }
            }
        }
        return out;
    }

    /**
     * First value that is a non-empty string.
     * @param values Candidates
     * @return The first non-empty string, or {@code null}
     */
    static String firstNonEmpty(final Object... values) {
        for (Object value : values) {
            if (value instanceof String && !((String) value).isEmpty()) {
                return (String) value;
            }
        }
        return null;
    }

    private synchronized JwksStore getStore() {
        if (store == null) {
            store = createStore();
        }
        return store;
    }

    private JwksStore createStore() {
        String jwksUri = options.getJwksUri();
        if (jwksUri == null || jwksUri.isEmpty()) {
            jwksUri = discover();
        }
        return new JwksStore(http, mapper, jwksUri, options.getClock(),
                options.getJwksCacheTtl(), options.getJwksCooldown());
    }

    private String discover() {
        String issuer = stripSlashes(options.getIssuer());
        Request request = new Request.Builder()
                .url(issuer + "/.well-known/openid-configuration")
                .header("Accept", "application/json").build();
        try (Response response = http.executeWithRetry(request)) {
            int code = response.code();
            ResponseBody body = response.body();
            if (code < HTTP_OK_MIN || code >= HTTP_OK_MAX || body == null) {
                throw new IOException("status " + code);
            }
            JsonNode doc = mapper.readTree(body.string());
            if (doc == null || !doc.path("jwks_uri").isTextual()) {
                throw new IOException("missing jwks_uri");
            }
            if (doc.path("issuer").isTextual()
                    && !stripSlashes(doc.get("issuer").asText())
                            .equals(issuer)) {
                throw new IOException("issuer mismatch");
            }
            return doc.get("jwks_uri").asText();
        } catch (IOException | RuntimeException e) {
            throw new ApiException(
                    "OIDC discovery failed for the configured issuer");
        }
    }

    /**
     * Remove trailing slashes.
     * @param value The value
     * @return The value without trailing slashes
     */
    static String stripSlashes(final String value) {
        String out = value;
        while (out.endsWith("/")) {
            out = out.substring(0, out.length() - 1);
        }
        return out;
    }
}

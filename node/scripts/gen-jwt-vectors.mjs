// Regenerates ../conformance/jwt/jwt.json.
//
// Tokens are signed with TEST-ONLY keys that exist only so the vectors are
// deterministic. They protect nothing. Keys are created on first run and kept
// in scripts/test-keys.json; delete that file to rotate (then commit both).
//
// Run from this directory: node scripts/gen-jwt-vectors.mjs
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { SignJWT, exportJWK, generateKeyPair, importJWK } from "jose";

const keysPath = new URL("./test-keys.json", import.meta.url);
async function loadKeys() {
  const out = existsSync(keysPath) ? JSON.parse(readFileSync(keysPath, "utf8")) : {};
  for (const [name, alg] of [["rsa", "RS256"], ["ec", "ES256"], ["rogue", "RS256"], ["rsa2", "RS256"]]) {
    if (out[name]) continue;
    const { privateKey, publicKey } = await generateKeyPair(alg, { extractable: true });
    out[name] = {
      alg,
      private: await exportJWK(privateKey),
      public: await exportJWK(publicKey),
    };
  }
  writeFileSync(keysPath, JSON.stringify(out, null, 2) + "\n");
  return out;
}

const keys = await loadKeys();
const NOW = 1767225600; // 2026-01-01T00:00:00Z
const ISSUER = "https://auth.example.test/oidc/env1";
const AUDIENCE = "https://mcp.example.test";
const TOKEN_FAKE = "fake-";

const publicJwks = {
  keys: [
    { ...keys.rsa.public, kid: "rsa-1", alg: "RS256", use: "sig" },
    { ...keys.ec.public, kid: "ec-1", alg: "ES256", use: "sig" },
  ],
};

async function sign(keyName, kid, claims, header = {}) {
  const k = keys[keyName];
  const key = await importJWK(k.private, k.alg);
  const payload = {
    iss: ISSUER, aud: AUDIENCE, sub: "user-1", iat: NOW - 60, exp: NOW + 3600,
    scope: "read write", preferred_username: "jdoe", email: "jane@example.com",
    ...claims,
  };
  for (const [name, value] of Object.entries(payload)) if (value === undefined) delete payload[name];
  return new SignJWT(payload).setProtectedHeader({ alg: k.alg, kid, typ: "at+jwt", ...header }).sign(key);
}

const b64u = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
const routes = (jwks = publicJwks, status = 200) => ({
  "/jwks": status === 200 ? { status, body: jwks } : { status, rawBody: "upstream failure" },
});

const base = {
  mode: "jwt", issuer: ISSUER, audience: AUDIENCE, jwksUri: "{{base}}/jwks", nowEpoch: NOW,
};
const ok = (extra = {}) => ({
  outcome: "ok",
  authInfo: {
    subject: "user-1", username: "jdoe", email: "jane@example.com",
    scopes: ["read", "write"], hasExpiresAt: true, expiresAtEpoch: NOW + 3600, ...extra,
  },
});
const authErr = { outcome: "authentication_error" };
// Rejected from the token alone: the issuer must not be contacted.
const authErrOffline = { ...authErr, requestsTo: { "/jwks": 0 } };

const vectors = [];
const add = (id, description, token, expect, config = {}, upstream = { routes: routes() }) =>
  vectors.push({ id, description, token, config: { ...base, ...config }, upstream, expect });

add("jwt-valid-rs256", "RS256 token verifies and maps claims", await sign("rsa", "rsa-1", {}), ok());
add("jwt-valid-es256", "ES256 token verifies", await sign("ec", "ec-1", {}), ok());
add("jwt-scope-array", "scope as an array of strings", await sign("rsa", "rsa-1", { scope: ["read", "write"] }), ok());
add("jwt-scp-claim", "scp claim is accepted when scope is absent", await sign("rsa", "rsa-1", { scope: undefined, scp: ["read", "write"] }), ok());
add("jwt-no-scope", "token without scope yields empty scopes", await sign("rsa", "rsa-1", { scope: undefined }), ok({ scopes: [] }));
add("jwt-audience-array", "aud as an array containing the resource", await sign("rsa", "rsa-1", { aud: ["other", AUDIENCE] }), ok());
add("jwt-audience-not-configured", "audience is not checked when not configured", await sign("rsa", "rsa-1", { aud: "someone-else" }), ok(), { audience: undefined });
add("jwt-expired", "expired token is rejected", await sign("rsa", "rsa-1", { exp: NOW - 3600 }), authErr);
add("jwt-expired-within-skew", "expired 30s ago is accepted with 60s skew", await sign("rsa", "rsa-1", { exp: NOW - 30 }), ok({ expiresAtEpoch: NOW - 30 }), { clockSkewSeconds: 60 });
add("jwt-expired-outside-skew", "expired 120s ago is rejected with 60s skew", await sign("rsa", "rsa-1", { exp: NOW - 120 }), authErr, { clockSkewSeconds: 60 });
add("jwt-expired-at-skew-boundary", "exp plus skew equal to now is expired (RFC 7519: on or after)", await sign("rsa", "rsa-1", { exp: NOW - 60 }), authErr, { clockSkewSeconds: 60 });
add("jwt-not-yet-valid", "nbf in the future is rejected", await sign("rsa", "rsa-1", { nbf: NOW + 3600 }), authErr);
add("jwt-wrong-issuer", "iss mismatch is rejected", await sign("rsa", "rsa-1", { iss: "https://evil.example.test" }), authErr);
add("jwt-wrong-audience", "aud mismatch is rejected", await sign("rsa", "rsa-1", { aud: "https://other.example.test" }), authErr);
add("jwt-missing-subject", "token without sub is rejected", await sign("rsa", "rsa-1", { sub: undefined }), authErr);
add("jwt-bad-signature", "valid structure signed by an unlisted key under a listed kid", await sign("rogue", "rsa-1", {}), authErr);
add("jwt-unknown-kid", "kid not present in the JWKS is rejected", await sign("rsa", "rsa-unknown", {}), authErr);

const unsignedHeader = b64u({ alg: "none", typ: "JWT" });
const unsignedPayload = b64u({ iss: ISSUER, aud: AUDIENCE, sub: "user-1", exp: NOW + 3600, scope: "read" });
add("jwt-alg-none", "alg none is rejected", `${unsignedHeader}.${unsignedPayload}.`, authErrOffline);

// Classic confusion attack: HMAC signature computed with the public RSA key as the secret.
const { createHmac } = await import("node:crypto");
const hsHeader = b64u({ alg: "HS256", typ: "JWT", kid: "rsa-1" });
const hsPayload = b64u({ iss: ISSUER, aud: AUDIENCE, sub: "user-1", exp: NOW + 3600 });
const hsSig = createHmac("sha256", JSON.stringify(publicJwks.keys[0])).update(`${hsHeader}.${hsPayload}`).digest("base64url");
add("jwt-hs256-confusion", "HMAC token keyed with public key material is rejected", `${hsHeader}.${hsPayload}.${hsSig}`, authErrOffline);

add("jwt-jwks-unreachable", "JWKS endpoint failure with a cold cache fails closed as an API error", await sign("rsa", "rsa-1", {}), { outcome: "api_error" }, {}, { routes: routes(null, 500) });
add("jwt-mode-jwt-opaque-token", "mode jwt rejects an opaque token", `${TOKEN_FAKE}opaque-token`, authErrOffline);

const userinfoBody = {
  meta: { code: 200, message: "Success" }, session: { remainingSeconds: 3600 },
  user: { id: "user-9", userName: "opaque-user", emails: [{ value: "o@example.com", type: null }] },
};
add("auto-opaque-falls-back-to-userinfo", "mode auto sends an opaque token through userinfo", `${TOKEN_FAKE}opaque-token`,
  { outcome: "ok", authInfo: { subject: "user-9", username: "opaque-user", email: "o@example.com", scopes: [], hasExpiresAt: true } },
  { mode: "auto" }, { routes: { ...routes(), "/v1/userinfo": { status: 200, body: userinfoBody } } });
add("auto-jwt-uses-local-verification", "mode auto verifies a JWT locally and never calls userinfo", await sign("rsa", "rsa-1", {}),
  { ...ok(), requestsTo: { "/v1/userinfo": 0 } }, { mode: "auto" });
add("auto-invalid-jwt-does-not-fall-back", "mode auto does not retry a rejected JWT against userinfo", await sign("rsa", "rsa-1", { exp: NOW - 3600 }),
  { ...authErr, requestsTo: { "/v1/userinfo": 0 } }, { mode: "auto" },
  { routes: { ...routes(), "/v1/userinfo": { status: 200, body: userinfoBody } } });


// ---- Wave 4: introspection (opt-in, opaque tokens only) ----
const OPAQUE = `${TOKEN_FAKE}opaque-token`;
const introspection = { endpoint: "{{base}}/introspect", clientId: "client-1", clientSecret: "fake-secret" };
const introAuth = "Basic " + Buffer.from("client-1:fake-secret").toString("base64");
const introRoute = (body, status = 200) => ({
  requireMethod: "POST", requireAuthorization: introAuth,
  requireBody: `token=${OPAQUE}&token_type_hint=access_token`,
  ...(status === 200 ? { status, body } : { status, rawBody: "introspection failure" }),
});
const none = { "/v1/userinfo": 0 };
const intro = (route, extra = {}) => ({ routes: { ...routes(), "/introspect": route, "/v1/userinfo": { status: 200, body: userinfoBody }, ...extra } });
const activeBody = { active: true, sub: "user-7", scope: "read write", exp: NOW + 3600, username: "intro-user", email: "i@example.com", aud: AUDIENCE, iss: ISSUER, client_id: "c1" };
const introOk = { outcome: "ok", authInfo: { subject: "user-7", username: "intro-user", email: "i@example.com", scopes: ["read", "write"], hasExpiresAt: true, expiresAtEpoch: NOW + 3600 }, requestsTo: { "/introspect": 1, ...none } };
add("introspection-active", "active introspection result maps to AuthInfo and skips userinfo", OPAQUE, introOk, { mode: "auto", introspection }, intro(introRoute(activeBody)));
add("introspection-inactive", "active false is an authentication error", OPAQUE, { ...authErr, requestsTo: { "/introspect": 1, ...none } }, { mode: "auto", introspection }, intro(introRoute({ active: false })));
add("introspection-wrong-audience", "active but for another audience is rejected", OPAQUE, { ...authErr, requestsTo: { "/introspect": 1 } }, { mode: "auto", introspection }, intro(introRoute({ ...activeBody, aud: "https://other.example.test" })));
add("introspection-wrong-issuer", "active but from another issuer is rejected", OPAQUE, { ...authErr, requestsTo: { "/introspect": 1 } }, { mode: "auto", introspection }, intro(introRoute({ ...activeBody, iss: "https://evil.example.test" })));
add("introspection-active-without-subject", "active without sub cannot identify anyone", OPAQUE, { ...authErr, requestsTo: { "/introspect": 1 } }, { mode: "auto", introspection }, intro(introRoute({ active: true, scope: "read" })));
add("introspection-no-expiry", "introspection without exp yields a null expiry", OPAQUE, { outcome: "ok", authInfo: { subject: "user-7", scopes: ["read"], hasExpiresAt: false } }, { mode: "auto", introspection }, intro(introRoute({ active: true, sub: "user-7", scope: "read", aud: AUDIENCE })));
add("introspection-bad-client-credentials", "the platform rejecting our client credentials is an API error, not a rejected token", OPAQUE, { outcome: "api_error", requestsTo: { "/introspect": 1 } }, { mode: "auto", introspection }, intro({ ...introRoute({}), requireAuthorization: "Basic never-matches" }));
add("introspection-server-error", "introspection 500 fails closed as an API error without calling userinfo", OPAQUE, { outcome: "api_error", requestsTo: { "/introspect": 1, ...none } }, { mode: "auto", introspection }, intro(introRoute({}, 500)));
add("introspection-not-used-for-jwt", "a JWT is verified locally even when introspection is configured", await sign("rsa", "rsa-1", {}), { ...ok(), requestsTo: { "/introspect": 0, ...none } }, { mode: "auto", introspection }, intro(introRoute(activeBody)));
add("introspection-mode-userinfo-ignores-it", "mode userinfo never introspects", OPAQUE, { outcome: "ok", authInfo: { subject: "user-9", scopes: [] }, requestsTo: { "/introspect": 0, "/v1/userinfo": 1 } }, { mode: "userinfo", introspection }, intro(introRoute(activeBody)));

// ---- Wave 5: retry ----
const ui = (extra = {}, exp = {}) => ({ ...extra });
const seq = (...s) => ({ sequence: s });
const infoOk = { status: 200, body: userinfoBody };
const retryCfg = { mode: "userinfo", maxRetries: 2, retryBaseDelayMs: 1 };
add("retry-userinfo-503-then-ok", "a transient 503 is retried", OPAQUE, { outcome: "ok", authInfo: { subject: "user-9" }, requestsTo: { "/v1/userinfo": 2 } }, retryCfg, { routes: { "/v1/userinfo": seq({ status: 503, rawBody: "x" }, infoOk) } });
add("retry-userinfo-exhausted", "retries are bounded", OPAQUE, { outcome: "api_error", requestsTo: { "/v1/userinfo": 3 } }, retryCfg, { routes: { "/v1/userinfo": seq({ status: 503, rawBody: "x" }) } });
add("retry-disabled-by-default", "no retry unless maxRetries is set", OPAQUE, { outcome: "api_error", requestsTo: { "/v1/userinfo": 1 } }, { mode: "userinfo" }, { routes: { "/v1/userinfo": seq({ status: 503, rawBody: "x" }, infoOk) } });
add("retry-never-on-401", "a 401 is never retried", OPAQUE, { ...authErr, requestsTo: { "/v1/userinfo": 1 } }, retryCfg, { routes: { "/v1/userinfo": seq({ status: 401, rawBody: "x" }, infoOk) } });
add("retry-never-on-500", "only 502, 503, 504 and timeouts are retried", OPAQUE, { outcome: "api_error", requestsTo: { "/v1/userinfo": 1 } }, retryCfg, { routes: { "/v1/userinfo": seq({ status: 500, rawBody: "x" }, infoOk) } });
add("retry-jwks-503-then-ok", "the JWKS fetch is retried too", await sign("rsa", "rsa-1", {}), { ...ok(), requestsTo: { "/jwks": 2 } }, { mode: "jwt", maxRetries: 2, retryBaseDelayMs: 1 }, { routes: { "/jwks": seq({ status: 503, rawBody: "x" }, { status: 200, body: publicJwks }) } });

// ---- Wave 5: JWKS cache ----
const goodToken = await sign("rsa", "rsa-1", {});
const stepOk = (token) => ({ ...(token ? { token } : {}), expect: { outcome: "ok", authInfo: { subject: "user-1" } } });
const stepErr = (advanceSeconds, token) => ({ ...(advanceSeconds ? { advanceSeconds } : {}), ...(token ? { token } : {}), expect: authErr });
const addSteps = (id, description, token, steps, expectAfter, config = {}, upstream = { routes: routes() }) =>
  vectors.push({ id, description, token, config: { ...base, ...config }, upstream, steps, expectAfter });
const delayedJwks = { "/jwks": { status: 200, body: publicJwks, delayMs: 50 } };
vectors.push({ id: "jwks-stampede", description: "100 concurrent verifications on a cold cache fetch the JWKS once", token: goodToken, concurrent: 100, config: { ...base }, upstream: { routes: delayedJwks }, expect: { ...ok(), requestsTo: { "/jwks": 1 } } });
addSteps("jwks-warm-cache", "a second verification makes no JWKS request", goodToken, [stepOk(), stepOk()], { requestsTo: { "/jwks": 1 } });
addSteps("jwks-ttl-refresh", "keys are refetched after the cache TTL", goodToken, [stepOk(), { advanceSeconds: 301, ...stepOk() }], { requestsTo: { "/jwks": 2 } }, { jwksCacheSeconds: 300 });
addSteps("jwks-stale-if-error", "a failed refresh keeps using the cached keys", goodToken, [stepOk(), { advanceSeconds: 301, ...stepOk() }], { requestsTo: { "/jwks": 2 } }, { jwksCacheSeconds: 300 }, { routes: { "/jwks": seq({ status: 200, body: publicJwks }, { status: 500, rawBody: "down" }) } });
const rotated = { keys: [...publicJwks.keys, { ...keys.rsa2.public, kid: "rsa-2", alg: "RS256", use: "sig" }] };
const rsa2Token = await sign("rsa2", "rsa-2", {});
addSteps("jwks-rotation-refetch-on-unknown-kid", "an unknown kid triggers one refresh that picks up the rotated key", goodToken, [stepOk(), { advanceSeconds: 31, ...stepOk(rsa2Token) }], { requestsTo: { "/jwks": 2 } }, { jwksCacheSeconds: 3600, jwksCooldownSeconds: 30 }, { routes: { "/jwks": seq({ status: 200, body: publicJwks }, { status: 200, body: rotated }) } });
const unknownKidToken = await sign("rsa", "rsa-unknown", {});
addSteps("jwks-unknown-kid-cooldown", "repeated unknown kids refresh at most once per cooldown", unknownKidToken, [stepErr(0), stepErr(0), stepErr(31)], { requestsTo: { "/jwks": 2 } }, { jwksCacheSeconds: 3600, jwksCooldownSeconds: 30 });

// ---- Wave 5: userinfo cache (opt-in) ----
const uinfo = (remaining = 3600) => ({ routes: { "/v1/userinfo": { status: 200, body: { ...userinfoBody, session: { remainingSeconds: remaining } } } } });
const stepInfo = (advanceSeconds) => ({ ...(advanceSeconds ? { advanceSeconds } : {}), expect: { outcome: "ok", authInfo: { subject: "user-9" } } });
addSteps("userinfo-cache-off-by-default", "no caching unless configured", OPAQUE, [stepInfo(), stepInfo()], { requestsTo: { "/v1/userinfo": 2 } }, { mode: "userinfo" }, uinfo());
addSteps("userinfo-cache-hit", "a repeated token is served from cache", OPAQUE, [stepInfo(), stepInfo()], { requestsTo: { "/v1/userinfo": 1 } }, { mode: "userinfo", userinfoCacheSeconds: 60 }, uinfo());
addSteps("userinfo-cache-ttl-expiry", "the entry expires after the TTL", OPAQUE, [stepInfo(), stepInfo(61)], { requestsTo: { "/v1/userinfo": 2 } }, { mode: "userinfo", userinfoCacheSeconds: 60 }, uinfo());
addSteps("userinfo-cache-bounded-by-token-expiry", "an entry never outlives the token's own expiry", OPAQUE, [stepInfo(), stepInfo(31)], { requestsTo: { "/v1/userinfo": 2 } }, { mode: "userinfo", userinfoCacheSeconds: 60 }, uinfo(30));
addSteps("userinfo-cache-never-caches-failures", "a rejected token is not cached", OPAQUE, [{ expect: authErr }, stepInfo()], { requestsTo: { "/v1/userinfo": 2 } }, { mode: "userinfo", userinfoCacheSeconds: 60 }, { routes: { "/v1/userinfo": seq({ status: 401, rawBody: "x" }, { status: 200, body: userinfoBody }) } });

// ---- Discovery. The issuer is the stub itself, so a token signed for ISSUER is
// rejected once keys are loaded; the request counts show which path was taken. ----
const DISCOVERY = "/.well-known/openid-configuration";
const FALLBACK = "/.well-known/jwks.json";
const discovered = { issuer: "{{base}}", jwksUri: undefined };
const disco = (route) => ({ routes: { [DISCOVERY]: route, ...routes(), [FALLBACK]: { status: 200, body: publicJwks } } });
const discoDoc = (body) => disco({ status: 200, body });
add("discovery-uses-jwks-uri", "keys come from the discovered jwks_uri", goodToken, { ...authErr, requestsTo: { [DISCOVERY]: 1, "/jwks": 1, [FALLBACK]: 0 } }, discovered, discoDoc({ issuer: "{{base}}", jwks_uri: "{{base}}/jwks" }));
add("discovery-omits-jwks-uri", "discovery without jwks_uri falls back to {issuer}/.well-known/jwks.json", goodToken, { ...authErr, requestsTo: { [DISCOVERY]: 1, "/jwks": 0, [FALLBACK]: 1 } }, discovered, discoDoc({ issuer: "{{base}}" }));
add("discovery-missing-issuer", "a discovery document that names no issuer is not trusted", goodToken, { outcome: "api_error", requestsTo: { [DISCOVERY]: 1, "/jwks": 0, [FALLBACK]: 0 } }, discovered, discoDoc({ jwks_uri: "{{base}}/jwks" }));
add("discovery-issuer-mismatch", "a discovery document for another issuer is not trusted", goodToken, { outcome: "api_error", requestsTo: { [DISCOVERY]: 1, "/jwks": 0, [FALLBACK]: 0 } }, discovered, discoDoc({ issuer: "https://evil.example.test", jwks_uri: "{{base}}/jwks" }));
add("discovery-unreachable", "a failed discovery fails closed and does not guess a JWKS URL", goodToken, { outcome: "api_error", requestsTo: { [DISCOVERY]: 1, [FALLBACK]: 0 } }, discovered, disco({ status: 500, rawBody: "down" }));

writeFileSync(
  new URL("../../conformance/jwt/jwt.json", import.meta.url),
  JSON.stringify({
    suite: "jwt",
    description: "Local JWT verification (JWKS). Time is pinned with config.nowEpoch. Keys are test-only.",
    vectors,
  }, null, 2) + "\n",
);
console.log(`wrote ${vectors.length} vectors`);

# Changelog

## Unreleased

### Added
- `package:authdog_mcp/shelf.dart`: `authdogAuth` shelf middleware that
  authenticates MCP HTTP requests (401/403/503 mapping via `buildChallenge`),
  with `authInfoOf` / `clientIdOf` helpers. Not exported from
  `authdog_mcp.dart`. Adds the `shelf` dependency.
- `requireScopes`, `InsufficientScopeException`, `buildChallenge`,
  `challengeForError`, `buildProtectedResourceMetadata`.
- Opt-in RFC 7662 introspection for opaque tokens (`IntrospectionOptions`).
- Local JWT verification against the issuer's JWKS (`issuer`, `audience`,
  `mode`, `jwksUri`, `algorithms`, `clockSkew`, `now`). `scopes` and
  `expiresAt` are populated from the token. RS256/384/512, ES256/384 and
  EdDSA (Ed25519); `none` and HMAC are never accepted.
- JWKS cache with TTL, shared in-flight fetch, unknown-`kid` cooldown and
  stale-on-error; opt-in retry (`maxRetries`, `retryBaseDelay`); opt-in
  userinfo cache (`userinfoCacheTtl`).
- `AuthInfo.claims` for locally verified and introspected tokens.
- Dependencies: `pointycastle` (RSA/ECDSA), `cryptography` (Ed25519).

### Changed (breaking for Dart consumers)
- `AuthInfo.user` is `Map<String, dynamic>?`; it is null when the token was
  verified locally or by introspection.
- A userinfo response without a non-empty `user.id` is now an `ApiException`.
- A `remainingSeconds` of 0 now yields `expiresAt: null`.
- An empty token is an `AuthenticationException` and makes no request.

### Behavior
- With no `issuer` configured, `VerifierMode.auto` behaves exactly like 0.1.0.

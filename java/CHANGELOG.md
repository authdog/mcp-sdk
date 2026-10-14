# Changelog

## Unreleased

### Added
- `adapter/` module (`authdog-mcp-sdk-java-sdk-adapter`, Java 17): servlet
  filter `AuthdogMcpFilter` for the official MCP Java SDK
  (`io.modelcontextprotocol.sdk:mcp` 2.0.1, `jakarta.servlet` 6.1, both
  `provided`), `McpAuthInfo` and `AuthdogMcpContext` (transport context
  extractor). Maps 401/403/503 via `Challenge`; tested with real Jetty, the
  SDK server transport and client.
- `AuthdogVerifierOptions` builder and `AuthdogVerifier(AuthdogVerifierOptions)`:
  `mode`, `issuer`, `audience`, `jwksUri`, `algorithms`, `clockSkew`, `clock`,
  `maxRetries`, `retryBaseDelay`, `jwksCacheTtl`, `jwksCooldown`,
  `userinfoCacheTtl`, `introspection`.
- Local JWT verification against the issuer's JWKS (RS256, ES256, EdDSA);
  `none` and HMAC are never accepted. Uses `nimbus-jose-jwt`; Ed25519 is
  verified with the JDK (Java 15+).
- JWKS cache with TTL, shared in-flight fetch, unknown-`kid` cooldown and
  stale-on-error; opt-in retry; opt-in userinfo cache.
- Opt-in RFC 7662 introspection for opaque tokens.
- `Scopes.requireScopes`, `InsufficientScopeException`, `Challenge.build` and
  `Challenge.forError`, `ProtectedResourceMetadata.build`.
- `AuthInfo.getClaims()`; `scopes` and `expiresAt` are populated for locally
  verified and introspected tokens.
- Conformance runners for the `jwt` and `pure` tiers.

### Changed
- `AuthInfo.getUser()` is `null` for locally verified and introspected tokens.
- `AuthInfo.expiresAt` for userinfo now uses the injected clock.

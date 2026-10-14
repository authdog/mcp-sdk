# Changelog

## Unreleased

### Added
- `AuthdogMCPServerAdapter` product: framework-neutral `AuthdogBearerAuthenticator`
  (Authorization header to `AuthdogIdentity` or `AuthResponse`: 401/403/503 with
  `WWW-Authenticate`), options for required scopes and `resource_metadata`.
- `AuthdogMCPOfficialSDK` product: bridge to the official MCP Swift SDK
  (`modelcontextprotocol/swift-sdk` 0.12.1) HTTP server transports. The SDK has no
  verifier hook that can await, so the adapter runs before `handleRequest`.
- Local JWT verification against the issuer's JWKS (`issuer`, `audience`, `mode`,
  `jwksURI`, `algorithms`, `clockSkew`, injectable `now`). RS256, ES256 and EdDSA
  (Ed25519); `none` and HMAC are never accepted. `scopes` and `expiresAt` come
  from the token; `AuthInfo.claims` holds the verified claims.
- JWKS cache with TTL, one shared in-flight fetch (actor), unknown-`kid` cooldown,
  stale-on-error (max 24 h) and OIDC discovery with issuer check.
- Opt-in RFC 7662 introspection (`introspection`) for opaque tokens.
- Opt-in retry (`maxRetries`, `retryBaseDelay`) for timeouts and 502/503/504, and
  opt-in userinfo cache (`userinfoCacheSeconds`, SHA-256 keyed, max 1000 entries).
- `requireScopes`, `AuthdogError.insufficientScope(missing:required:)`,
  `buildChallenge`, `challengeForError`, `buildProtectedResourceMetadata`
  (`ProtectedResourceMetadata.json()` emits keys in contract order).
- `AuthdogVerifier(validating:session:)` throws `AuthdogInvalidArgument` for an
  invalid configuration.
- Dependency: `swift-crypto` (`Crypto`, `_CryptoExtras`).

### Changed (breaking, pre-1.0)
- Minimum platforms raised to iOS 16, macOS 13, watchOS 9, tvOS 16 (required by the
  official MCP Swift SDK dependency of the adapter target).
- `AuthInfo.user` is now `User?`; it is `nil` for locally verified and
  introspected tokens.
- `AuthdogError` gained the `insufficientScope` case; exhaustive `switch`
  statements need updating.
- `AuthInfo.expiresAt` on the userinfo path uses the injectable clock.

### Behavior
- With no `issuer` configured, `mode: .auto` behaves like 0.1.0.
- `init(config:session:)` stays non-throwing: an invalid configuration makes every
  `verifyToken` fail closed with `.api`. Use `init(validating:session:)` to fail early.

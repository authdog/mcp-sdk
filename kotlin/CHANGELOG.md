# Changelog

## Unreleased

### Added
- Ktor adapter for the official Kotlin MCP SDK (`kotlin/adapter`, artifact `authdog-mcp-sdk-ktor`):
  `AuthdogMcpAuth` application plugin and `authdogBearer` Ktor Authentication provider,
  `AuthdogPrincipal`, 401/403/503 mapping with `WWW-Authenticate` via `buildChallenge`.
  Separate Gradle build (composite with core, Kotlin 2.4.0, kotlin-sdk 0.15.0, Ktor 3.5.1); core has no new dependencies.
  Core gains a `settings.gradle.kts` naming the project `authdog-mcp-sdk`.
- Local JWT verification against the issuer's JWKS (`issuer`, `audience`, `mode`,
  `jwksUri`, `algorithms`, `clockSkewSeconds`, injectable `clock`). `scopes` and
  `expiresAt` are populated from the token. `none` and HMAC are never accepted.
- `AuthInfo.claims` for locally verified and introspected tokens.
- JWKS cache with TTL, shared in-flight fetch (coroutine `Mutex` + shared `Deferred`),
  unknown-`kid` cooldown and stale-on-error; opt-in retry (`maxRetries`,
  `retryBaseDelayMillis`); opt-in userinfo cache (`userinfoCacheSeconds`).
- Opt-in RFC 7662 introspection for opaque tokens (`IntrospectionConfig`).
- `requireScopes`, `InsufficientScopeException`, `buildChallenge`, `challengeForError`,
  `buildProtectedResourceMetadata`.
- Dependency: `com.nimbusds:nimbus-jose-jwt` 9.37.3. EdDSA uses the JDK provider.
- Conformance runners for the jwt and pure tiers.

### Changed (breaking pre-1.0)
- `AuthInfo.user` is now `User?`; it is `null` when the token was verified locally or introspected.
- A userinfo response without a non-empty `user.id` is an `ApiException`; a
  `remainingSeconds` of 0 yields `expiresAt = null`.
- `AuthdogVerifierConfig` gains defaulted parameters; existing constructor calls still compile.
  A blank `baseUrl`, `VerificationMode.JWT` without `issuer`, or an `algorithms` list without an
  asymmetric algorithm throws `IllegalArgumentException` at construction.

### Behavior
- With no `issuer` configured, `VerificationMode.AUTO` behaves exactly like 0.1.0.

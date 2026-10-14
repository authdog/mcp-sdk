# Changelog

## Unreleased

### Added
- `Authdog.Mcp.Sdk.AspNetCore` (separate project/package): `AuthdogBearer` ASP.NET Core
  authentication scheme (`AddAuthdogBearer`, `AuthdogBearerDefaults`) for servers built on the
  official `ModelContextProtocol.AspNetCore` SDK. Builds a `ClaimsPrincipal`, writes the
  `WWW-Authenticate` challenge (401 / 403 `insufficient_scope`), answers 503 for API errors,
  and adds `RequireAuthdogScope` and `HttpContext.GetAuthdogAuthInfo()`. The core package gains
  no new dependency.
- Local JWT verification against the issuer's JWKS (`Issuer`, `Audience`, `Mode`,
  `JwksUri`, `Algorithms`, `ClockSkew`, injectable `TimeProvider`). `Scopes` and
  `ExpiresAt` are populated from the token; `AuthInfo.Claims` carries the claims.
  Implemented with `System.Security.Cryptography` (RS/PS/ES algorithms); `none`
  and HMAC are never accepted. EdDSA tokens are rejected (no BCL support).
- JWKS cache with TTL, shared in-flight fetch, unknown-`kid` cooldown and
  stale-on-error; opt-in retry (`MaxRetries`, `RetryBaseDelay`); opt-in userinfo
  cache (`UserinfoCacheTtl`).
- Opt-in RFC 7662 introspection for opaque tokens (`Introspection`).
- `Scopes.Require`, `InsufficientScopeException`, `Challenge.Build` /
  `Challenge.ForError`, `ProtectedResourceMetadata.Build`.
- `VerifyTokenAsync` takes a `CancellationToken` (default).
- Conformance runners for the `jwt` and `pure` tiers.

### Changed (breaking before 1.0)
- `AuthInfo.User` is now `User?`; it is `null` when the token was verified
  locally or introspected.

### Behavior
- With no `Issuer` configured, `Mode.Auto` behaves exactly like 0.1.0.
- `AuthInfo.ExpiresAt` for userinfo results now uses the injected `TimeProvider`.
